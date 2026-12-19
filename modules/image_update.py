# SPDX-License-Identifier: GPL-3.0-or-later
"""Transactional local Podman image updates. No samples enter build contexts."""
import argparse
import fcntl
import json
import os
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
        command = ['build', '--pull=always', '--no-cache', '--tag', tag,
                   '--file', str(context / 'Containerfile')]
        for name, value in args.items():
            command.extend(['--build-arg', f'{name}={value}'])
        # No sample directory, volume, remote build context or privileged mode.
        command.append(str(context))
        subprocess.run(self.base + command, env=self.env, check=True,
                       stdin=subprocess.DEVNULL)
        return self.image_id(tag)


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


def refresh(podman, construct, verify):
    current = state.read_state()
    previous = current['active'] if current else legacy_generation(podman)
    generation = uuid.uuid4().hex
    images = {}
    # Never retag or remove existing images. A failed/interrupted build leaves
    # only unused candidate tags; no partial set can become active.
    with tempfile.TemporaryDirectory(prefix='analysis-update-') as tmp:
        root = Path(tmp)
        for role, logical in state.LOGICAL.items():
            tag = logical.rsplit(':', 1)[0] + ':gen-' + generation
            print(f'[*] Building {tag}', flush=True)
            iid = construct(podman, role, tag, root)
            images[role] = {'id': iid, 'tag': tag, 'versions': {}}
        for role, info in images.items():
            print(f'[*] Testing {role} before activation', flush=True)
            info['versions'] = verify(role, info['id'], root, True)
            if podman.image_id(info['tag']) != info['id']:
                raise RuntimeError('Candidate tag changed before activation.')
    active = {'created_at': now(), 'images': images}
    state.write_state(active, previous)
    print('[OK] All image tests passed; the new generation is active.', flush=True)
    display(active)


def rollback(podman, verify):
    current = state.read_state()
    if not current or current['previous'] is None:
        raise RuntimeError('No previous complete image set is recorded.')
    previous = current['previous']
    with tempfile.TemporaryDirectory(prefix='analysis-rollback-') as tmp:
        for role, info in previous['images'].items():
            if podman.image_id(info['id']) != info['id']:
                raise RuntimeError('Previous image is no longer available.')
            verify(role, info['id'], Path(tmp), False)
    state.write_state(previous, current['active'])
    print('[OK] Previous image set reactivated.', flush=True)
    display(previous)


def specs(path, expected):
    config = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(config, dict) or set(config) != set(expected):
        raise ValueError('Missing/unexpected keys in containers/versions.json.')
    for key, name in expected.items():
        value = config[key]
        # Only version ranges for the expected PyPI package, never URLs,
        # additional CLI switches or alternative package names.
        import re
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


def main(construct, verify, flags=(), description='Tool image updater', before_change=None):
    parser = argparse.ArgumentParser(description=description)
    options = parser.add_mutually_exclusive_group()
    options.add_argument('--versions', action='store_true', help='Show active image versions')
    options.add_argument('--rollback', action='store_true', help='Verify and switch to previous images')
    parser.add_argument('--lock-fd', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        podman = Podman(flags)
        with locked(args.lock_fd):
            if args.versions:
                current = state.read_state()
                display(current['active'] if current else legacy_generation(podman))
            elif args.rollback:
                if before_change:
                    before_change()
                rollback(podman, verify)
            else:
                if before_change:
                    before_change()
                refresh(podman, construct, verify)
        return 0
    except KeyboardInterrupt:
        print('\n[!] Interrupted. Check --versions before retrying.', file=sys.stderr)
        return 130
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
        print(f'[!] {exc}\n[!] Existing image sets and analysis data were not deleted. '
              'Check --versions and retry after correcting the error.', file=sys.stderr)
        return 1
