# SPDX-License-Identifier: GPL-3.0-or-later
import os
import select
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
import shutil
from .cape_api import check_connection, CapeAPIError
from .cancellation import checkpoint, wait, AnalysisCancelled

HELPER = '/usr/local/libexec/venomstrike/cape-supervisor'

CAPE_ROOT = Path('/opt/CAPEv2')
CAPE_UNITS = ('cape.service', 'cape-web.service',
              'cape-processor.service', 'cape-rooter.service')


def check_cape_availability():
    """Check local prerequisites without starting services or requesting privileges."""
    try:
        if not CAPE_ROOT.is_dir():
            return False, 'CAPE Sandbox is not installed or accessible at /opt/CAPEv2.'
        if not os.path.isfile(HELPER) or not os.access(HELPER, os.X_OK):
            return False, 'The VenomStrike CAPE supervisor is missing or not executable.'
        auth = '/usr/bin/sudo' if os.environ.get('VENOMSTRIKE_AUTH') == 'terminal' else '/usr/bin/pkexec'
        if not os.path.isfile(auth) or not os.access(auth, os.X_OK):
            return False, f'Authorization executable unavailable: {auth}.'
        systemctl = shutil.which('systemctl')
        if not systemctl:
            return False, 'systemctl is unavailable.'
        for unit in CAPE_UNITS:
            result = subprocess.run(
                [systemctl, 'show', '--property=LoadState', '--value', unit],
                capture_output=True, text=True, timeout=3, check=False
            )
            if result.returncode != 0 or result.stdout.strip() != 'loaded':
                return False, f'CAPE service unavailable: {unit}.'
        return True, 'CAPE prerequisites detected. Services will start on demand.'
    except (OSError, subprocess.SubprocessError) as error:
        return False, f'CAPE availability check failed: {error}'


class CapeManagerError(Exception):
    pass

class CapeSession:
    def __init__(self):
        self.process = None

    def _expect(self, expected, timeout):
        deadline = time.monotonic() + timeout
        line = bytearray()
        while time.monotonic() < deadline:
            if not select.select([self.process.stdout], [], [], min(1, max(0, deadline-time.monotonic())))[0]:
                continue
            byte = self.process.stdout.read(1)
            if not byte:
                break
            line.extend(byte)
            if byte == b'\n' or len(line) > 128:
                break
        if bytes(line).strip() != expected:
            raise CapeManagerError(f'Supervisor did not confirm {expected.decode()}.')

    def authorize(self):
        if self.process is not None and self.process.poll() is None:
            return
        self.close()
        available, reason = check_cape_availability()
        if not available:
            raise CapeManagerError(reason)
        if os.geteuid() == 0 or not os.path.isfile(HELPER):
            raise CapeManagerError('Run without root and install the updated supervisor.')
        terminal = None
        try:
            if os.environ.get('VENOMSTRIKE_AUTH') == 'terminal':
                terminal = open('/dev/tty', 'wb', buffering=0)
                command = ['/usr/bin/sudo', '-k', '--', HELPER]
            else:
                command = ['/usr/bin/pkexec', '--disable-internal-agent', HELPER]
            self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=terminal, close_fds=True, bufsize=0)
            self._expect(b'SESSION_READY_V2', 300)
        except (OSError, CapeManagerError) as error:
            self.close()
            raise CapeManagerError(f'CAPE authorization failed: {error}') from error
        finally:
            if terminal is not None:
                terminal.close()

    def command(self, action, expected, timeout=600):
        try:
            self.process.stdin.write(action + b'\n')
            self._expect(expected, timeout)
        except (OSError, CapeManagerError) as error:
            self.close()
            raise CapeManagerError(str(error)) from error

    @contextmanager
    def analysis(self):
        checkpoint()
        self.authorize()
        checkpoint()
        self.command(b'START', b'START_OK')
        cleaned = False
        try:
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                try:
                    if check_connection():
                        break
                except CapeAPIError:
                    pass
                wait(1)
            else:
                raise CapeManagerError('CAPE API did not become ready.')
            def cleanup():
                nonlocal cleaned
                self.command(b'CLEAN_AFTER_SAVE', b'CLEAN_OK')
                cleaned = True
            yield cleanup
        finally:
            if not cleaned and self.process is not None:
                self.command(b'STOP', b'STOP_OK')

    def close(self):
        process, self.process = self.process, None
        if process is None:
            return
        # EOF triggers the privileged helper's EXIT trap; no password is retained.
        try:
            process.stdin.close()
            process.wait(timeout=600)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise CapeManagerError('Supervisor shutdown not confirmed.') from error
        finally:
            process.stdout.close()
        if process.returncode:
            raise CapeManagerError('Supervisor exited with an error; verify CAPE status.')

session = CapeSession()
cape_session = session.analysis
