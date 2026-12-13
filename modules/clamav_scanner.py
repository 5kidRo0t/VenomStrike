# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only local ClamAV scanning; no privileged operations."""
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def scan_clamav(sample):
    result = dict(status='unavailable', signature=None, signatures=[],
                  engine_version=None, database_version=None, database_date=None,
                  scan_date=datetime.now(timezone.utc).isoformat(), error=None,
                  exit_code=None)
    binary = shutil.which('clamscan')
    if not binary:
        result['error'] = 'clamscan is not installed.'
        return result
    env = dict(os.environ, LC_ALL='C')
    try:
        version = subprocess.run([binary, '--version'], capture_output=True,
                                 text=True, errors='replace', timeout=15, env=env)
        if version.returncode == 0:
            parts = version.stdout.strip().split('/', 2)
            result['engine_version'] = parts[0].removeprefix('ClamAV ')
            if len(parts) > 1:
                result['database_version'] = parts[1]
            if len(parts) > 2:
                result['database_date'] = parts[2]
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        path = str(Path(sample).resolve())
        scan = subprocess.run([binary, '--no-summary', '--allmatch=yes',
                               '--alert-exceeds-max=yes', '--max-filesize=100M',
                               '--max-scansize=400M', '--', path],
                              capture_output=True, text=True, errors='replace',
                              timeout=180, env=env)
        result['exit_code'] = scan.returncode
        prefix = path + ': '
        lines = [line[len(prefix):] for line in scan.stdout.splitlines()
                 if line.startswith(prefix)]
        signatures = list(dict.fromkeys(line[:-6].strip() for line in lines
                          if line.endswith(' FOUND') and line[:-6].strip()))
        limits = [s for s in signatures if s.startswith('Heuristics.Limits.Exceeded')]
        signatures = [s for s in signatures if s not in limits]
        result['signatures'] = signatures
        result['signature'] = signatures[0] if signatures else None
        if scan.returncode == 1 and signatures:
            result['status'] = 'detected'
            if limits:
                result['error'] = 'Scan limits exceeded: ' + ', '.join(limits)
        elif scan.returncode == 0 and 'OK' in lines and not limits and not signatures:
            result['status'] = 'undetected'
        else:
            result['status'] = 'error'
            result['error'] = (', '.join(limits) or scan.stderr.strip() or
                               scan.stdout.strip() or 'Unexpected ClamAV result.')[:4000]
    except subprocess.TimeoutExpired:
        result.update(status='error', error='ClamAV scan timed out (180 seconds).')
    except OSError as exc:
        result.update(status='error', error=str(exc))
    return result
