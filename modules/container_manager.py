# SPDX-License-Identifier: GPL-3.0-or-later
import os
import json
import shutil
import subprocess
import uuid
import signal
import time
from contextlib import contextmanager
from pathlib import Path
from .cancellation import checkpoint
from .engine_state import resolve_image

IMAGE = 'localhost/venomstrike-speakeasy:latest'
MAX_REPORT = 64 * 1024 * 1024
CRUN = '/usr/bin/crun'

class ContainerError(RuntimeError):
    pass

class UnsupportedEmulationError(ContainerError):
    """The emulator explicitly rejected the sample's execution format."""


class ContainerCleanupError(ContainerError):
    """The container or its client could not be confirmed stopped."""


_cleanup_failure = None


# A durable, project-local ledger doubles as the private mount directory.
# The worker lock is acquired before recovery; never sweep other projects' containers.
RUNTIME = Path(__file__).resolve().parent.parent / 'Queue' / 'runtime'

def _remove_container(podman, name):
    cleanup = subprocess.run(
        [podman, '--remote=false', '--cgroup-manager=systemd', '--runtime=' + CRUN,
         'rm', '--force', '--ignore', name], capture_output=True, timeout=30)
    exists = subprocess.run([podman, '--remote=false', 'container', 'exists', name],
                            capture_output=True, timeout=10)
    if cleanup.returncode or exists.returncode != 1:
        raise ContainerCleanupError(f'Container absence not confirmed: {name}')

def _runtime_dir():
    RUNTIME.mkdir(mode=0o700, exist_ok=True)
    if RUNTIME.is_symlink() or not RUNTIME.is_dir() or RUNTIME.stat().st_uid != os.getuid():
        raise ContainerCleanupError('Unsafe runtime directory.')
    RUNTIME.chmod(0o700)
    return RUNTIME

def _stop_orphan_client(podman, name):
    """Stop only a surviving same-UID Podman run client for this ledger entry."""
    # The instance lock is already held, so no worker can be launching this name.
    expected = os.path.realpath(podman)
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if entry.stat().st_uid != os.getuid():
                continue
            args = (entry/'cmdline').read_bytes().split(b'\0')
            if os.path.realpath(os.fsdecode(args[0])) != expected or b'run' not in args or b'--name' not in args:
                continue
            index = args.index(b'--name')
            if args[index+1] != name.encode():
                continue
            # pidfd prevents signaling a process whose PID was recycled.
            pidfd = os.pidfd_open(int(entry.name))
            try:
                if (entry/'cmdline').read_bytes().split(b'\0') != args:
                    continue
                signal.pidfd_send_signal(pidfd,signal.SIGKILL)
                import select
                poller = select.poll()
                poller.register(pidfd, select.POLLIN)
                if not poller.poll(5000):
                    raise ContainerCleanupError(f'Orphan client still active: {name}')
            finally:
                os.close(pidfd)
        except (FileNotFoundError, ProcessLookupError, PermissionError, IndexError):
            continue

def recover_containers():
    global _cleanup_failure
    import re
    root = _runtime_dir()
    for folder in root.iterdir():
        if not re.fullmatch(r'venomstrike-[0-9a-f]{32}', folder.name):
            continue
        if folder.is_symlink() or not folder.is_dir() or folder.stat().st_uid != os.getuid():
            raise ContainerCleanupError('Unsafe container recovery record.')
        podman = shutil.which('podman')
        if not podman:
            raise ContainerCleanupError('Podman required to recover interrupted analysis.')
        _stop_orphan_client(podman, folder.name)
        _remove_container(podman, folder.name)
        shutil.rmtree(folder)
    _cleanup_failure = None

@contextmanager
def _tracked_mount(name):
    folder = _runtime_dir() / name
    folder.mkdir(mode=0o700)
    fd = os.open(folder.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        yield folder
    finally:
        # Keep the ledger and raw mount private until absence is confirmed.
        if _cleanup_failure is None:
            shutil.rmtree(folder)

def check_image_availability(image_name):
    try:
        image_name = resolve_image(image_name)
    except (OSError, ValueError, KeyError) as exc:
        return False, f'Invalid engine state: {exc}'
    if _cleanup_failure is not None:
        return False, _cleanup_failure
    podman = shutil.which('podman')
    if not podman or os.geteuid() == 0:
        return False, 'Rootless Podman is required.'
    if not os.path.isfile(CRUN) or not os.access(CRUN, os.X_OK):
        return False, 'crun is required at ' + CRUN
    try:
        runtime = subprocess.run([CRUN, '--version'], capture_output=True, text=True, timeout=10)
        if runtime.returncode or not runtime.stdout.startswith('crun version '):
            return False, 'Cannot verify crun runtime.'
        info = subprocess.run([podman, '--remote=false', '--cgroup-manager=systemd', 'info', '--format', 'json'], capture_output=True, text=True, timeout=10)
        if info.returncode:
            return False, 'Podman info failed: ' + info.stderr.strip()[:500]
        try:
            host = json.loads(info.stdout)['host']
            security = host['security']
            if security['rootless'] is not True:
                return False, 'Rootless Podman is required.'
            if security['seccompEnabled'] is not True:
                return False, 'Seccomp is required.'
            if host.get('serviceIsRemote') is not False:
                return False, 'Local Podman is required.'
            if host['cgroupVersion'] != 'v2':
                return False, 'Cgroups v2 are required.'
        except (ValueError, KeyError, TypeError):
            return False, 'Cannot verify Podman security settings from JSON.'
        image = subprocess.run([podman, '--remote=false', 'image', 'exists', image_name], timeout=10, capture_output=True)
        if image.returncode:
            return False, 'Local analysis image is missing: ' + image_name
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return True, 'Rootless Podman, crun and local image available.'

def check_speakeasy_availability():
    return check_image_availability(IMAGE)

def run_emulator(sample):
    result = run_isolated(IMAGE, sample, ['/bin/sh', '-c',
        'set -eu; speakeasy -t /input/sample.exe -o /tmp/report.json --no-auto-mount '
        '--limits-per-run-time 60 --limits-total-time 120 >&2; cat /tmp/report.json'],
        timeout=180, max_output=MAX_REPORT + 4*1024*1024,
        stream_limits=(MAX_REPORT, 4*1024*1024), raw=True)
    if result.returncode:
        diagnostic = result.stderr.decode(errors='replace')
        rejection = '.net assemblies are not currently supported'
        # Match the engine's diagnosis, not an arbitrary sample string or
        # an "unsupported API" error from an otherwise compatible binary.
        if result.returncode == 1 and any(
                line.strip().casefold() == rejection or
                line.strip().casefold().endswith('finished emulating error: ' + rejection)
                for line in diagnostic.splitlines()):
            raise UnsupportedEmulationError('Speakeasy does not support .NET assembly emulation.')
        raise ContainerError(f'Speakeasy exit {result.returncode}: ' + diagnostic[:4096])
    return result.stdout

STATIC_IMAGE = 'localhost/venomstrike-static:latest'
PE_IMAGE = 'localhost/venomstrike-pe:latest'
CLAM_IMAGE = 'localhost/venomstrike-clamav:latest'
INPUT = '/input/sample.exe'


def run_isolated(image, sample, command, *, timeout=120, max_output=15*1024*1024,
                 memory_mb=1024, rules=None, database=None, stream_limits=None, raw=False):
    """Run a trusted command in an ephemeral sandbox; return bounded text streams."""
    global _cleanup_failure
    checkpoint()
    if _cleanup_failure is not None:
        raise ContainerCleanupError(_cleanup_failure)
    try:
        image = resolve_image(image)
    except (OSError, ValueError, KeyError) as exc:
        raise ContainerError(f'Invalid engine state: {exc}') from exc
    available, reason = check_image_availability(image)
    if not available:
        raise ContainerError(reason)
    podman = shutil.which('podman')
    name = 'venomstrike-' + uuid.uuid4().hex
    with _tracked_mount(name) as tmp:
        source = Path(tmp) / 'sample.exe'
        shutil.copyfile(sample, source)
        source.chmod(0o400)
        cmd = [podman, '--remote=false', '--cgroup-manager=systemd', '--runtime=' + CRUN, 'run', '--rm', '--name', name,
            '--pull=never', '--stop-timeout=0',
            '--network=none', '--cap-drop=ALL',
            '--security-opt=no-new-privileges', '--read-only',
            '--read-only-tmpfs=false', '--userns=keep-id',
            '--user', f'{os.getuid()}:{os.getgid()}',
            f'--memory={memory_mb}m', f'--memory-swap={memory_mb}m',
            '--cpus=1', '--pids-limit=64', '--ipc=private', '--log-driver=none',
            '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=128m',
            '--tmpfs', '/dev/shm:rw,nosuid,nodev,noexec,size=64m,mode=1777',
            '--env', 'LC_ALL=C', '--env', 'HOME=/tmp',
            '--volume', f'{source}:{INPUT}:ro,nosuid,nodev,noexec']
        if rules is not None:
            folder = Path(tmp) / 'rules'
            folder.mkdir(mode=0o700)
            for item in Path(rules).iterdir():
                if item.is_file() and not item.is_symlink() and item.suffix.lower() in ('.yar', '.yara'):
                    shutil.copyfile(item, folder / item.name)
                    (folder / item.name).chmod(0o400)
            cmd += ['--volume', f'{folder}:/rules:ro,nosuid,nodev,noexec']
        if database is not None:
            db = Path(database).resolve(strict=True)
            if not db.is_dir():
                raise ContainerError('ClamAV database directory missing.')
            cmd += ['--volume', f'{db}:/var/lib/clamav:ro,nosuid,nodev,noexec']
        # Fail closed if the configured cgroup limits are not visible.
        guard = (f'set -eu; test "$(cat /sys/fs/cgroup/memory.max)" = {memory_mb*1024*1024}; '
                 'test "$(cat /sys/fs/cgroup/memory.swap.max)" = 0; '
                 'test "$(cat /sys/fs/cgroup/cpu.max)" = "100000 100000"; '
                 'test "$(cat /sys/fs/cgroup/pids.max)" = 64; exec "$@"')
        cmd += ['--entrypoint', '/bin/sh', image, '-c', guard, 'guard', *command]
        # Drain pipes with bounded buffers, not unbounded temporary files.
        import selectors
        proc = None
        try:
            checkpoint()
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
            buffers = [bytearray(), bytearray()]
            deadline = time.monotonic() + timeout
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ, 0)
                sel.register(proc.stderr, selectors.EVENT_READ, 1)
                while sel.get_map():
                    checkpoint()
                    if time.monotonic() >= deadline:
                        raise subprocess.TimeoutExpired(cmd, timeout)
                    for key, _ in sel.select(min(.1, max(0, deadline-time.monotonic()))):
                        block = os.read(key.fileobj.fileno(), 65536)
                        if not block:
                            sel.unregister(key.fileobj)
                            continue
                        if (sum(map(len, buffers)) + len(block) > max_output or
                            (stream_limits is not None and len(buffers[key.data]) + len(block) > stream_limits[key.data])):
                            raise ContainerError('Container output limit exceeded.')
                        buffers[key.data].extend(block)
            while proc.poll() is None:
                checkpoint()
                if time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(cmd, timeout)
                time.sleep(.05)
            code = proc.returncode
            checkpoint()
            return subprocess.CompletedProcess(command, code, *(bytes(b) if raw else b.decode('utf-8', errors='replace') for b in buffers))
        finally:
            errors = []
            try:
                if proc is not None:
                    try:
                        if proc.poll() is None:
                            proc.kill()
                            proc.wait(timeout=5)
                    except (OSError, subprocess.TimeoutExpired) as exc:
                        errors.append(f'Podman client termination failed: {exc}')
                    finally:
                        for pipe in (proc.stdout, proc.stderr):
                            if pipe is not None:
                                try:
                                    pipe.close()
                                except OSError as exc:
                                    errors.append(f'Pipe cleanup failed: {exc}')
            finally:
                try:
                    _remove_container(podman, name)
                except (OSError, subprocess.TimeoutExpired, ContainerCleanupError) as exc:
                    errors.append(f'Container cleanup failed: {exc}')
                if errors:
                    _cleanup_failure = (
                        f'Analysis blocked: cleanup of {name} could not be confirmed. '
                        + ' '.join(errors)
                    )
                    raise ContainerCleanupError(_cleanup_failure)
