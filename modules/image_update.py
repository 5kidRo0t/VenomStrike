# SPDX-License-Identifier: GPL-3.0-or-later
"""Clean rebuild of local Podman engines; activate only an entirely verified set."""
import argparse
import fcntl
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from . import engine_state as state


PROJECT_LABEL = "io.venomstrike.project=venomstrike"

def now():
    return datetime.now(timezone.utc).isoformat()


def open_lock():
    """Open and validate the same on-disk lock for analysis or updating."""
    state.check_directory(create=True)
    path = state.STATE.parent / state.LOCK_NAME
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise ValueError('Unsafe update lock.')
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def locked(inherited_fd=None):
    """Use the analysis worker lock (VenomStrike) or updater lock (Hextopsy)."""
    fd = open_lock()
    try:
        info = os.fstat(fd)
        if inherited_fd is not None:
            inherited = os.fstat(inherited_fd)
            if (inherited.st_dev, inherited.st_ino) != (info.st_dev, info.st_ino):
                raise ValueError('Installer lock does not match the project lock.')
            fcntl.flock(inherited_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    except BlockingIOError as exc:
        raise RuntimeError('Close the application or other updater before proceeding.') from exc
    finally:
        os.close(fd)


class Podman:
    def __init__(self, flags=()):
        if os.getuid() == 0 or os.geteuid() == 0:
            raise RuntimeError('Run as your regular user, never with sudo.')
        binary = shutil.which('podman')
        if not binary:
            raise RuntimeError('Podman missing. Run install.sh first.')
        self.base = [binary, '--remote=false', *flags]
        self.env = os.environ.copy()
        for key in ('CONTAINER_HOST', 'CONTAINER_CONNECTION', 'DOCKER_HOST'):
            self.env.pop(key, None)
        host = json.loads(self.capture(['info', '--format', 'json']))['host']
        security = host['security']
        if (security['rootless'] is not True or security['seccompEnabled'] is not True
                or host['cgroupVersion'] != 'v2' or host.get('serviceIsRemote') is not False):
            raise RuntimeError('Local rootless Podman with seccomp and cgroups v2 is required.')

    def capture(self, args):
        return subprocess.check_output(self.base + args, env=self.env, text=True,
                                       stdin=subprocess.DEVNULL, timeout=30).strip()

    def image_id(self, ref, optional=False):
        result = subprocess.run(self.base + ['image', 'exists', ref], env=self.env,
                                stdin=subprocess.DEVNULL, timeout=30)
        if optional and result.returncode == 1:
            return None
        result.check_returncode()
        value = self.capture(['image', 'inspect', '--format', '{{.Id}}', ref])
        if not state.ID.fullmatch(value):
            raise ValueError('Unexpected local image ID.')
        return value.removeprefix('sha256:')

    def build(self, tag, context, args):
        command = ['build', '--pull=always', '--no-cache', '--layers=false', '--rm=true', '--force-rm=true',
                   '--label', PROJECT_LABEL, '--layer-label', PROJECT_LABEL, '--tag', tag,
                   '--file', str(context / 'Containerfile')]
        for name, value in args.items():
            command.extend(['--build-arg', f'{name}={value}'])
        # No sample directory, volume, remote build context or privileged mode.
        command.append(str(context))
        subprocess.run(self.base + command, env=self.env, check=True,
                       stdin=subprocess.DEVNULL)
        return self.image_id(tag)

    def remove_image(self, tag):
        # Remove only the specific local tag. No force, no global pruning,
        # no removal of a container using the image. Podman may prune
        # dangling parents of this specific image, not a global sweep.
        subprocess.run(self.base + ['image','rm',tag],env=self.env,check=True,
                       stdin=subprocess.DEVNULL,timeout=60)


    def project_tags(self):
        names = {logical.rsplit(':',1)[0] for logical in state.LOGICAL.values()}
        tags = set()
        for line in self.capture(['images','--all','--format','{{.Repository}}:{{.Tag}}']).splitlines():
            repo, sep, tag = line.strip().rpartition(':')
            if repo in names:
                if not sep or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}',tag):
                    raise ValueError(f'Unexpected VenomStrike image tag: {line!r}')
                tags.add(repo+':'+tag)
        return sorted(tags)

    def prune_project(self):
        # Only dangling images explicitly marked by our own build. Never
        # prune other projects, remove volumes, or force-remove containers.
        subprocess.run(self.base + ['image','prune','--force','--filter','label='+PROJECT_LABEL],
                       env=self.env, check=True, stdin=subprocess.DEVNULL, timeout=120)


def legacy_generation(podman):
    images = {}
    for role, tag in state.LOGICAL.items():
        iid = podman.image_id(tag, optional=True)
        if iid is None:
            return None
        images[role] = {'id': iid, 'tag': tag, 'versions': {}}
    return {'created_at': now(), 'images': images}


def display(generation):
    if generation is None:
        print('No complete image set. Run install.sh first.')
        return
    print('Image set:', generation['created_at'])
    for role, info in generation['images'].items():
        print(f"\n{role}: {info['tag']} ({info['id']})")
        for name, version in sorted(info['versions'].items()):
            print(f"  {name}: {version}")
        if not info['versions']:
            print('  Legacy image: version inventory was not recorded.')


def generation_tag(role, tag):
    return isinstance(tag,str) and re.fullmatch(
        re.escape(state.LOGICAL[role].rsplit(':',1)[0])+r':gen-[0-9a-f]{32}',tag) is not None


def cleanup_known(podman, records, fallback=None):
    """Best-effort cleanup, limited to attempted generation tags.

    Re-read the committed manifest immediately before removals. Do not sweep
    other installations, legacy tags, arbitrary dangling images, or containers.
    A cleanup problem must never invalidate a tested active generation.
    """
    if not records:
        return
    try:
        current=state.read_state()
        protected=list((current['active'],current['previous'])) if current else [fallback]
        tags={record['tag'] for g in protected if g for record in g['images'].values()}
        ids={record['id'].removeprefix('sha256:') for g in protected if g for record in g['images'].values()}
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        print(f'[!] Image cleanup skipped: cannot verify protected image set: {exc}',file=sys.stderr)
        return
    for role,record in records.items():
        tag=record['tag']
        if not generation_tag(role,tag) or tag in tags:
            continue
        try:
            actual=podman.image_id(tag,optional=True)
            if actual is None or actual.removeprefix('sha256:') in ids:
                continue
            if record.get('id') and actual.removeprefix('sha256:')!=record['id'].removeprefix('sha256:'):
                print(f'[!] Image cleanup skipped changed tag: {tag}',file=sys.stderr)
                continue
            podman.remove_image(tag)
            print(f'[OK] Removed obsolete image {tag}',flush=True)
        except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
            print(f'[!] Could not remove {tag}: {exc}',file=sys.stderr)


def clean_project(podman):
    """Remove old project images before the first build, under the worker lock."""
    state.read_state()  # Validate any existing manifest; refuses a symlink.
    tags=podman.project_tags()
    print(f'[*] Removing {len(tags)} old VenomStrike image tags (no rollback).',flush=True)
    for tag in tags:
        if podman.image_id(tag,optional=True) is not None:
            podman.remove_image(tag)
            print(f'[OK] Removed {tag}',flush=True)
    if podman.project_tags():
        raise RuntimeError('Old VenomStrike images remain; no new build attempted.')
    podman.prune_project()
    # Do not keep a manifest pointing at deleted IDs. Preserve queue, reports,
    # lock and any unrelated data. Only the verified new set is committed.
    if state.STATE.exists():
        state.STATE.unlink()
        fd=os.open(state.STATE.parent,os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def prune_best_effort(podman):
    try:
        podman.prune_project()
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print(f'[!] Project-only dangling image cleanup failed: {exc}',file=sys.stderr)


def refresh(podman, construct, verify, preflight=None):
    if preflight:
        preflight()  # Refuse incomplete or invalid source before cleanup.
    generation = uuid.uuid4().hex
    images = {}
    attempted = {}
    print('[*] Clean rebuild: old images are removed first; rollback is disabled. '
          'Recommended free disk space: at least 20 GB (provisional).', flush=True)
    clean_project(podman)
    # No previous generation now. A failed build leaves analysis unavailable;
    # candidate tags are removed, unless they already became the active set.
    try:
        with tempfile.TemporaryDirectory(prefix='analysis-update-') as tmp:
            root = Path(tmp)
            for role, logical in state.LOGICAL.items():
                tag = logical.rsplit(':', 1)[0] + ':gen-' + generation
                print(f'[*] Building {tag}', flush=True)
                if podman.image_id(tag,optional=True) is not None:
                    raise RuntimeError('Candidate tag already exists.')
                attempted[role]={'tag':tag}
                iid = construct(podman, role, tag, root)
                attempted[role]['id']=iid
                images[role] = {'id': iid, 'tag': tag, 'versions': {}}
            for role, info in images.items():
                print(f'[*] Testing {role} before activation', flush=True)
                info['versions'] = verify(role, info['id'], root, True)
                if podman.image_id(info['tag']) != info['id']:
                    raise RuntimeError('Candidate tag changed before activation.')
        active = {'created_at': now(), 'images': images}
        state.write_state(active, None)
    except BaseException:
        cleanup_known(podman,attempted)
        prune_best_effort(podman)
        raise
    print('[OK] All image tests passed; the only active generation is the new one.', flush=True)
    prune_best_effort(podman)
    display(active)


def specs(path, expected):
    config = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(config, dict) or set(config) != set(expected):
        raise ValueError('Missing/unexpected keys in containers/versions.json.')
    for key, name in expected.items():
        value = config[key]
        # Only version ranges for the expected PyPI package, never URLs,
        # additional CLI switches or alternative package names.
        if not isinstance(value, str) or not re.fullmatch(
                re.escape(name) + r'(?:[<>=!~]{1,2}[0-9][0-9A-Za-z.]*)(?:,[<>=!~]{1,2}[0-9][0-9A-Za-z.]*)*', value):
            raise ValueError(f'Invalid version range for {name}.')
    return config


def copy_input(source, destination):
    if source.is_symlink() or not source.is_file():
        raise ValueError(f'Missing or unsafe build source: {source}')
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(0o644)


def main(construct, verify, flags=(), description='Tool image updater', before_change=None, preflight=None):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument('--versions', action='store_true', help='Show active image versions')
    parser.add_argument('--lock-fd', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        podman = Podman(flags)
        with locked(args.lock_fd):
            if args.versions:
                current = state.read_state()
                active=current['active'] if current else legacy_generation(podman)
                if active and any(podman.image_id(r['id'],optional=True) is None for r in active['images'].values()):
                    raise RuntimeError('No complete image set remains. Run update.sh to rebuild.')
                display(active)
            else:
                if before_change:
                    before_change()
                refresh(podman, construct, verify, preflight)
        return 0
    except KeyboardInterrupt:
        print('\n[!] Interrupted. Check --versions before retrying.', file=sys.stderr)
        return 130
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
        print(f'[!] {exc}\n[!] The clean update may have removed old images. No analysis data was deleted. '
              'Correct the error and rerun update.sh; check --versions before analyzing.', file=sys.stderr)
        return 1
