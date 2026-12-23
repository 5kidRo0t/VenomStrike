# SPDX-License-Identifier: GPL-3.0-or-later
"""Test the update transaction without Podman, networking, or malware."""
import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from modules import engine_state as state, image_update as updater


class FakePodman:
    def __init__(self):
        self.ids = {tag: f'{i+1:064x}' for i, tag in enumerate(state.LOGICAL.values())}
        self.calls = []
        self.removed = []
        self.events = []
        self.pruned = 0

    def image_id(self, ref, optional=False):
        if ref in self.ids:
            return self.ids[ref]
        if ref in self.ids.values():
            return ref
        if optional:
            return None
        raise RuntimeError('missing image')

    def build(self, tag, directory, args):
        self.events.append(("build",tag))
        self.calls.append(tag)
        self.ids[tag] = f'{len(self.calls)+100:064x}'
        return self.ids[tag]

    def remove_image(self,tag):
        self.events.append(("remove",tag))
        self.removed.append(tag)
        del self.ids[tag]


    def project_tags(self):
        repos={t.rsplit(':',1)[0] for t in state.LOGICAL.values()}
        return sorted(tag for tag in self.ids if tag.rsplit(':',1)[0] in repos)

    def prune_project(self):
        self.events.append(("prune",None))
        self.pruned+=1


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.file = Path(self.tmp.name) / 'project-state' / 'engine-images.json'
        self.override = patch.object(state, 'STATE', self.file)
        self.override.start()
        self.addCleanup(self.override.stop)
        self.output = contextlib.redirect_stdout(io.StringIO())
        self.output.__enter__()
        self.addCleanup(self.output.__exit__, None, None, None)
        self.podman = FakePodman()

    def build(self, podman, role, tag, root):
        return podman.build(tag, root, {})

    def verify(self, role, iid, root, candidate):
        self.assertIn(iid, self.podman.ids.values())
        return {'tool': '2.4.3'} if candidate else {}

    def test_removes_all_old_tags_before_any_build_and_commits_one_set(self):
        original = set(self.podman.ids)
        seen = []
        def verify(role, iid, root, candidate):
            self.assertIsNone(state.read_state())
            self.assertFalse(original & set(self.podman.ids))
            seen.append(role)
            return self.verify(role, iid, root, candidate)

        updater.refresh(self.podman, self.build, verify)
        current=state.read_state()
        self.assertEqual(seen,list(state.ROLES))
        self.assertIsNone(current['previous'])
        self.assertEqual(set(self.podman.removed),original)
        first_build=next(i for i,e in enumerate(self.podman.events) if e[0]=='build')
        self.assertEqual(set(t for kind,t in self.podman.events[:first_build] if kind=='remove'),original)
        for role, record in current['active']['images'].items():
            self.assertEqual(state.resolve_image(state.LOGICAL[role]),record['id'])
            self.assertEqual(record['versions']['tool'],'2.4.3')

    def test_repeat_updates_do_not_accumulate_and_preserve_other_projects(self):
        self.podman.ids['localhost/hextopsy-tools:latest']='f'*64
        self.podman.ids['docker.io/library/python:3.12-slim']='e'*64
        self.podman.ids['localhost/venomstrike-static:gen-'+'a'*32]='a'*64
        self.podman.ids['localhost/venomstrike-static:legacy']='b'*64
        for _ in range(3):
            updater.refresh(self.podman,self.build,self.verify)
            self.assertEqual(len(self.podman.project_tags()),4)
            self.assertIsNone(state.read_state()['previous'])
            self.assertIn('localhost/hextopsy-tools:latest',self.podman.ids)
            self.assertIn('docker.io/library/python:3.12-slim',self.podman.ids)

    def test_cleanup_failed_candidate_leaves_no_active_manifest_and_no_tags(self):
        updater.refresh(self.podman,self.build,self.verify)
        def fail(podman,role,tag,root):
            if role=='pe':
                podman.build(tag,root,{})
                raise RuntimeError('out of space')
            return self.build(podman,role,tag,root)
        with self.assertRaisesRegex(RuntimeError,'out of space'):
            updater.refresh(self.podman,fail,self.verify)
        self.assertIsNone(state.read_state())
        self.assertEqual(self.podman.project_tags(),[])

    def test_failed_verification_never_activates_unverified_images(self):
        updater.refresh(self.podman,self.build,self.verify)
        with self.assertRaisesRegex(RuntimeError,'isolation'):
            updater.refresh(self.podman,self.build,
                lambda *args: (_ for _ in ()).throw(RuntimeError('isolation')))
        self.assertFalse(self.file.exists())
        self.assertEqual(self.podman.project_tags(),[])

    def test_postcommit_fsync_failure_keeps_committed_verified_set(self):
        updater.refresh(self.podman,self.build,self.verify)
        original=state.write_state
        def fail_after_commit(active,previous):
            original(active,previous)
            raise OSError('synthetic fsync failure')
        with patch.object(state,'write_state',side_effect=fail_after_commit):
            with self.assertRaises(OSError):
                updater.refresh(self.podman,self.build,self.verify)
        after=state.read_state()
        self.assertIsNone(after['previous'])
        for record in after['active']['images'].values():
            self.assertEqual(self.podman.ids[record['tag']],record['id'])

    def test_migrates_existing_manifest_with_previous_generation(self):
        old=updater.legacy_generation(self.podman)
        current={'created_at':updater.now(),'images':{}}
        for role, logical in state.LOGICAL.items():
            tag=logical.rsplit(':',1)[0]+':gen-'+'d'*32
            iid=self.podman.build(tag,Path('/tmp'),{})
            current['images'][role]={'id':iid,'tag':tag,'versions':{}}
        state.write_state(current,old)
        old_tags=set(self.podman.project_tags())
        updater.refresh(self.podman,self.build,self.verify)
        self.assertFalse(old_tags & set(self.podman.project_tags()))
        self.assertIsNone(state.read_state()['previous'])
        self.assertEqual(len(self.podman.project_tags()),4)

    def test_prune_failure_stops_before_build(self):
        before=len(self.podman.calls)
        with patch.object(self.podman,'prune_project',side_effect=RuntimeError('prune failure')):
            with self.assertRaisesRegex(RuntimeError,'prune failure'):
                updater.refresh(self.podman,self.build,self.verify)
        self.assertEqual(len(self.podman.calls),before)

    def test_removal_failure_stops_before_build(self):
        updater.refresh(self.podman,self.build,self.verify)
        before=self.file.read_bytes()
        count=len(self.podman.calls)
        with patch.object(self.podman,'remove_image',side_effect=RuntimeError('in use')):
            with self.assertRaisesRegex(RuntimeError,'in use'):
                updater.refresh(self.podman,self.build,self.verify)
        self.assertEqual(len(self.podman.calls),count)
        self.assertEqual(self.file.read_bytes(),before)

    def test_invalid_source_preflight_preserves_old_images(self):
        before=self.podman.ids.copy()
        with self.assertRaisesRegex(ValueError,'missing'):
            updater.refresh(self.podman,self.build,self.verify,
                preflight=lambda: (_ for _ in ()).throw(ValueError('missing source')))
        self.assertEqual(self.podman.ids,before)
        self.assertFalse(self.podman.calls)

    def test_actual_cli_image_filter_and_prune_scope(self):
        podman=object.__new__(updater.Podman)
        podman.base=['podman','--remote=false']
        podman.env={}
        with patch.object(podman,'capture',return_value='localhost/venomstrike-pe:latest\n'
                'localhost/hextopsy-tools:latest\nlocalhost/venomstrike-static:gen-'+ 'a'*32+
                '\n<none>:<none>\ndocker.io/library/python:3.12-slim\n'
                'localhost/venomstrike-static-copy:latest') as capture:
            self.assertEqual(podman.project_tags(),['localhost/venomstrike-pe:latest',
                'localhost/venomstrike-static:gen-'+'a'*32])
        with patch('modules.image_update.subprocess.run') as run:
            podman.prune_project()
            self.assertEqual(run.call_args.args[0],['podman','--remote=false','image','prune','--force','--filter',
                                                      'label='+updater.PROJECT_LABEL])
            podman.remove_image('localhost/venomstrike-pe:latest')
            self.assertEqual(run.call_args.args[0],['podman','--remote=false','image','rm','localhost/venomstrike-pe:latest'])

    def test_build_disables_persistent_cache_and_marks_images(self):
        podman=object.__new__(updater.Podman)
        podman.base=['podman','--remote=false']
        podman.env={}
        with patch('modules.image_update.subprocess.run') as run, patch.object(podman,'image_id',return_value='a'*64):
            podman.build('localhost/venomstrike-pe:latest',Path('/tmp/context'),{})
        args=run.call_args.args[0]
        self.assertIn('--layers=false',args)
        self.assertIn('--no-cache',args)
        self.assertEqual(args[args.index('--label')+1],updater.PROJECT_LABEL)
        self.assertEqual(args[args.index('--layer-label')+1],updater.PROJECT_LABEL)

    def test_fresh_install_has_no_fake_previous(self):
        self.podman.ids = {}
        updater.refresh(self.podman, self.build, self.verify)
        self.assertIsNone(state.read_state()['previous'])

    def test_rejects_bad_state_instead_of_falling_back(self):
        updater.refresh(self.podman, self.build, self.verify)
        data = state.read_state()
        role = state.ROLES[0]
        data['active']['images'][role]['id'] = 'docker.io/untrusted/image:latest'
        self.file.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            state.resolve_image(state.LOGICAL[role])

    def test_rejects_state_symlink(self):
        self.file.parent.mkdir()
        target = self.file.parent / 'other'
        target.write_text('{}')
        self.file.symlink_to(target)
        with self.assertRaises(OSError):
            state.read_state()

    def test_lock_excludes_other_operation(self):
        with updater.locked():
            with self.assertRaisesRegex(RuntimeError, 'Close'):
                with updater.locked():
                    self.fail('unexpected concurrent lock')

    def test_shared_analysis_lock_blocks_update(self):
        import fcntl
        fd = updater.open_lock()
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            with self.assertRaisesRegex(RuntimeError, 'Close'):
                with updater.locked():
                    self.fail('update ran during analysis')
        finally:
            os.close(fd)

    def test_accepts_installer_lock_and_rejects_unrelated_fd(self):
        state.check_directory(create=True)
        path = self.file.parent / state.LOCK_NAME
        with path.open('a') as f:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with updater.locked(f.fileno()):
                pass
            with tempfile.TemporaryFile() as other:
                with self.assertRaises(ValueError):
                    with updater.locked(other.fileno()):
                        self.fail('accepted invalid inherited lock')

    def test_config_cannot_introduce_url_or_another_package(self):
        path = Path(self.tmp.name) / 'versions.json'
        path.write_text(json.dumps({'SPEC': 'example>=2,<3'}))
        self.assertEqual(updater.specs(path, {'SPEC': 'example'})['SPEC'], 'example>=2,<3')
        for bad in ('example @ https://evil.invalid/x.whl', 'other>=2', '--extra-index-url'):
            path.write_text(json.dumps({'SPEC': bad}))
            with self.assertRaises(ValueError):
                updater.specs(path, {'SPEC': 'example'})

    def test_build_context_contains_only_explicit_sources(self):
        root = Path(self.tmp.name) / 'contexts'
        from modules import update_tools
        for role in state.ROLES:
            update_tools.construct(self.podman, role, state.LOGICAL[role], root)
        for file in root.rglob('*'):
            if file.is_file():
                self.assertIn(file.name, ('Containerfile', 'inspect_pe.py', 'pecheck.py', 'guard.py', 'inspect_intel.py', 'fetch_ember_models.py', 'ember_models.json', 'inspect_cil.py', 'fetch_ilspy.py'))
        self.assertFalse(any(f.name in ('Malware_Info', 'Queue', '.venv') for f in root.rglob('*')))


if __name__ == '__main__':
    unittest.main()
