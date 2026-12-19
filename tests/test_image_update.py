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

    def image_id(self, ref, optional=False):
        if ref in self.ids:
            return self.ids[ref]
        if ref in self.ids.values():
            return ref
        if optional:
            return None
        raise RuntimeError('missing image')

    def build(self, tag, directory, args):
        self.calls.append(tag)
        self.ids[tag] = f'{len(self.ids)+100:064x}'
        return self.ids[tag]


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

    def test_selects_all_candidate_ids_at_commit(self):
        original = updater.legacy_generation(self.podman)
        seen = []

        def verify(role, iid, root, candidate):
            self.assertIsNone(state.read_state())
            self.assertEqual(state.resolve_image(state.LOGICAL[role]), state.LOGICAL[role])
            seen.append(role)
            return self.verify(role, iid, root, candidate)

        updater.refresh(self.podman, self.build, verify)
        current = state.read_state()
        self.assertEqual(seen, list(state.ROLES))
        self.assertEqual(current['previous']['images'], original['images'])
        for role, record in current['active']['images'].items():
            self.assertEqual(state.resolve_image(state.LOGICAL[role]), record['id'])
            self.assertEqual(record['versions']['tool'], '2.4.3')
            self.assertEqual(state.resolve_image(record['id']), record['id'])
            self.assertEqual(self.podman.ids[state.LOGICAL[role]], original['images'][role]['id'])

    def test_failed_build_preserves_active_manifest(self):
        updater.refresh(self.podman, self.build, self.verify)
        before = self.file.read_bytes()

        def fail(*args):
            raise subprocess.CalledProcessError(1, 'podman build')

        with self.assertRaises(subprocess.CalledProcessError):
            updater.refresh(self.podman, fail, self.verify)
        self.assertEqual(self.file.read_bytes(), before)

    def test_failed_verification_preserves_active_manifest(self):
        updater.refresh(self.podman, self.build, self.verify)
        before = self.file.read_bytes()

        def fail(*args):
            raise RuntimeError('isolation test failed')

        with self.assertRaisesRegex(RuntimeError, 'isolation'):
            updater.refresh(self.podman, self.build, fail)
        self.assertEqual(self.file.read_bytes(), before)

    def test_first_failed_update_does_not_create_manifest(self):
        with self.assertRaises(RuntimeError):
            updater.refresh(self.podman, self.build,
                            lambda *args: (_ for _ in ()).throw(RuntimeError('failure')))
        self.assertFalse(self.file.exists())

    def test_rollback_switches_whole_generation_and_can_switch_back(self):
        updater.refresh(self.podman, self.build, self.verify)
        before = state.read_state()
        updater.rollback(self.podman, self.verify)
        after = state.read_state()
        self.assertEqual(after['active'], before['previous'])
        self.assertEqual(after['previous'], before['active'])
        updater.rollback(self.podman, self.verify)
        self.assertEqual(state.read_state(), before)

    def test_rollback_missing_image_does_not_switch(self):
        updater.refresh(self.podman, self.build, self.verify)
        before = self.file.read_bytes()
        del self.podman.ids[next(iter(state.LOGICAL.values()))]
        with self.assertRaises(RuntimeError):
            updater.rollback(self.podman, self.verify)
        self.assertEqual(self.file.read_bytes(), before)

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
                self.assertIn(file.name, ('Containerfile', 'inspect_pe.py', 'pecheck.py', 'guard.py'))
        self.assertFalse(any(f.name in ('Malware_Info', 'Queue', '.venv') for f in root.rglob('*')))


if __name__ == '__main__':
    unittest.main()
