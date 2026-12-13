# SPDX-License-Identifier: GPL-3.0-or-later
import os
import json
import shutil
import subprocess
import uuid
import tempfile
import time
from pathlib import Path

IMAGE = 'localhost/venomstrike-speakeasy:latest'
MAX_REPORT = 64 * 1024 * 1024

class ContainerError(RuntimeError):
    pass

def check_speakeasy_availability():
    podman = shutil.which('podman')
    if not podman or os.geteuid() == 0:
        return False, 'Rootless Podman is required.'
    try:
        info = subprocess.run([podman, 'info', '--format', 'json'], capture_output=True, text=True, timeout=10)
        if info.returncode:
            return False, 'Podman info failed: ' + info.stderr.strip()[:500]
        try:
            host = json.loads(info.stdout)['host']
            security = host['security']
            if security['rootless'] is not True:
                return False, 'Rootless Podman is required.'
            if security['seccompEnabled'] is not True:
                return False, 'Seccomp is required.'
            if host['cgroupVersion'] != 'v2':
                return False, 'Cgroups v2 are required.'
        except (ValueError, KeyError, TypeError):
            return False, 'Cannot verify Podman security settings from JSON.'
        image = subprocess.run([podman, 'image', 'exists', IMAGE], timeout=10, capture_output=True)
        if image.returncode:
            return False, 'Local Speakeasy image is missing.'
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return True, 'Rootless Podman and local image available.'

def run_emulator(sample):
    available, reason = check_speakeasy_availability()
    if not available:
        raise ContainerError(reason)
    name = 'venomstrike-' + uuid.uuid4().hex
    podman = shutil.which('podman')
    with tempfile.TemporaryDirectory(prefix='venomstrike-emulation-') as tmp:
        source = Path(tmp) / 'sample.exe'
        shutil.copyfile(sample, source)
        source.chmod(0o400)
        # Report travels through stdout; no writable host bind mount.
        cmd = [podman, 'run', '--rm', '--name', name, '--pull=never',
               '--network=none', '--cap-drop=ALL', '--security-opt=no-new-privileges',
               '--read-only', '--read-only-tmpfs=false', '--userns=keep-id',
               '--user', f'{os.getuid()}:{os.getgid()}', '--memory=1g', '--memory-swap=1g',
               '--cpus=1', '--pids-limit=64', '--ipc=private', '--log-driver=none',
               '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=128m',
               '--tmpfs', '/dev/shm:rw,nosuid,nodev,noexec,size=64m,mode=1777',
               '--volume', f'{source}:/input/sample.exe:ro,nosuid,nodev,noexec',
               '--entrypoint', '/bin/sh', IMAGE, '-c',
               'set -eu; test "$(cat /sys/fs/cgroup/memory.max)" = 1073741824; '
               'test "$(cat /sys/fs/cgroup/memory.swap.max)" = 0; '
               'test "$(cat /sys/fs/cgroup/cpu.max)" = "100000 100000"; '
               'test "$(cat /sys/fs/cgroup/pids.max)" = 64; '
               'speakeasy -t /input/sample.exe -o /tmp/report.json --no-auto-mount '
               '--limits-per-run-time 60 --limits-total-time 120 >&2; cat /tmp/report.json']
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            process = None
            try:
                process = subprocess.Popen(cmd, stdout=out, stderr=err)
                deadline = time.monotonic() + 180
                while process.poll() is None:
                    if time.monotonic() > deadline:
                        raise ContainerError('Container timeout (180 seconds).')
                    if os.fstat(out.fileno()).st_size > MAX_REPORT or os.fstat(err.fileno()).st_size > 4*1024*1024:
                        raise ContainerError('Container output limit exceeded.')
                    time.sleep(.1)
                if process.returncode:
                    err.seek(0)
                    raise ContainerError(f'Speakeasy exit {process.returncode}: ' + err.read(4096).decode(errors='replace'))
                if os.fstat(out.fileno()).st_size > MAX_REPORT:
                    raise ContainerError('Report too large.')
                out.seek(0)
                return out.read(MAX_REPORT + 1)
            finally:
                if process is not None and process.poll() is None:
                    process.kill()
                    process.wait()
                cleanup = subprocess.run([podman, 'rm', '--force', '--ignore', name], capture_output=True, timeout=30)
                if cleanup.returncode:
                    raise ContainerError('Container cleanup could not be confirmed.')
