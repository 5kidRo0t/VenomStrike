# SPDX-License-Identifier: GPL-3.0-or-later
import os
import select
import subprocess
import time
from contextlib import contextmanager
from .cape_api import check_connection, CapeAPIError

HELPER = '/usr/local/libexec/venomstrike/cape-supervisor'

class CapeManagerError(Exception):
    pass

@contextmanager
def cape_session():
    if os.geteuid() == 0:
        raise CapeManagerError('Run VenomStrike as a normal user.')
    if not os.path.isfile(HELPER):
        raise CapeManagerError('Install the CAPE supervisor first (see INSTALL.txt).')
    terminal = None
    try:
        if os.environ.get('VENOMSTRIKE_AUTH') == 'terminal':
            terminal = open('/dev/tty', 'wb', buffering=0)
            command = ['/usr/bin/sudo', '--', HELPER]
        else:
            command = ['/usr/bin/pkexec', '--disable-internal-agent', HELPER]
        process = subprocess.Popen(command, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=terminal,
                                   close_fds=True, bufsize=0)
        try:
            deadline = time.monotonic() + 300
            line = bytearray()
            while time.monotonic() < deadline:
                if not select.select([process.stdout], [], [], 1)[0]:
                    continue
                byte = process.stdout.read(1)
                if not byte:
                    break
                line.extend(byte)
                if byte == b'\n' or len(line) > 128:
                    break
            if bytes(line).strip() != b'CAPE_READY':
                raise CapeManagerError('CAPE authorization or startup failed. Check the terminal and Polkit agent. Existing services are not taken over.')
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                try:
                    if check_connection():
                        break
                except CapeAPIError:
                    pass
                time.sleep(1)
            else:
                raise CapeManagerError('CAPE API did not become ready.')
            def request_cleanup():
                process.stdin.write(b"CLEAN_AFTER_SAVE\n")
                process.stdin.flush()
            yield request_cleanup
        finally:
            process.stdin.close()
            try:
                code = process.wait(timeout=600)
                if code and bytes(line).strip() == b'CAPE_READY':
                    raise CapeManagerError('CAPE cleanup failed; verify service status.')
            except subprocess.TimeoutExpired as error:
                raise CapeManagerError('CAPE cleanup not confirmed; verify service status.') from error
            finally:
                process.stdout.close()
    except OSError as error:
        raise CapeManagerError(f'CAPE authorization unavailable: {error}') from error
    finally:
        if terminal is not None:
            terminal.close()
