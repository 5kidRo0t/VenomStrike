# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline capa adapter and bounded, structured capability evidence."""
import json
import os
import re
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from ..cancellation import checkpoint
from ..container_manager import (INPUT, STATIC_IMAGE, ContainerError,
                                 ContainerCleanupError, run_isolated)

REPORT = 'capa.json'
ENGINE = '10.0.0'
RULES_REVISION = '805f9eaccfb6a4e1ddffc809d71d1e2b5ccc15e5'
SOURCE_REVISION = '85813ebc5b99ccdbe43147e46796d0bd6700f30a'
COMMAND = ('/usr/bin/env', 'XDG_CACHE_HOME=/opt/capa-cache', 'CAPA_LOAD_VIV_WORKSPACE=0',
           '/opt/capa/bin/capa', '--color', 'never', '--json',
           '--rules', '/opt/capa-data/rules', '--signatures', '/opt/capa-data/sigs', INPUT)
MAX_REPORT = 64 * 1024 * 1024
TIMEOUT = 300
MEMORY_MB = 2048
MAX_CAPABILITIES = 120
MAX_MAPPINGS = 80
SUMMARY_SCHEMA = 1


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, list) else []


def _text(value, limit=200):
    return ''.join(c for c in value[:limit] if c.isprintable()) if isinstance(value, str) else ''


def _location(value):
    address = _mapping(value)
    kind = address.get('type')
    data = address.get('value')
    if kind == 'dn token offset' and isinstance(data, list) and len(data) == 2:
        if all(type(n) is int and 0 <= n < 2**64 for n in data):
            return f'CIL token 0x{data[0]:X} + 0x{data[1]:X}'
    if isinstance(kind, str) and kind in ('absolute', 'relative', 'file', 'dn token') and type(data) is int and 0 <= data < 2**64:
        label = {'absolute': 'VA', 'relative': 'Relative', 'file': 'File offset', 'dn token': 'CIL token'}[kind]
        return f'{label} 0x{data:X}'
    return ''


def _taxonomy(entries, fields, pattern):
    result = {}
    for value in _list(entries)[:100]:
        entry = _mapping(value)
        ident = _text(entry.get('id'), 32)
        if not re.fullmatch(pattern, ident):
            continue
        label = ' / '.join(filter(None, (_text(entry.get(key), 120) for key in fields)))
        result.setdefault(ident, {'id': ident, 'label': label})
    return list(result.values())


def project_report(report, expected_sha256):
    """Validate the known capa result envelope; never infer maliciousness from matches."""
    meta = _mapping(_mapping(report).get('meta'))
    analysis = _mapping(meta.get('analysis'))
    rules = _mapping(report).get('rules')
    if (meta.get('flavor') != 'static' or meta.get('version') != ENGINE
            or _mapping(meta.get('sample')).get('sha256') != expected_sha256
            or analysis.get('format') not in ('pe', 'dotnet')
            or not isinstance(rules, dict)):
        raise ValueError('Unexpected capa result format, version or sample SHA256.')
    capabilities, limitations = [], []
    groups, attack, mbc = Counter(), {}, {}
    for rule_name, rule in rules.items():
        if not isinstance(rule, dict) or not isinstance(rule.get('meta'), dict) or not isinstance(rule.get('matches'), list):
            raise ValueError('Malformed capa rule match.')
        rule_meta = rule['meta']
        matches = rule['matches']
        if not matches:
            continue
        name = _text(rule_meta.get('name') or rule_name)
        namespace = _text(rule_meta.get('namespace'), 180)
        if not name:
            raise ValueError('Unnamed capa rule match.')
        if namespace.startswith('internal/limitation'):
            limitations.append(name)
            continue
        if rule_meta.get('lib') or rule_meta.get('capa/subscope-rule') or rule_meta.get('is_subscope_rule') or namespace.startswith('internal/'):
            continue
        techniques = _taxonomy(rule_meta.get('att&ck', rule_meta.get('attack')), ('tactic','technique','subtechnique'), r'T\d{4}(?:\.\d{3})?')
        behaviors = _taxonomy(rule_meta.get('mbc'), ('objective','behavior','method'), r'[A-Z]{1,3}\d{4}(?:\.[A-Za-z0-9]{1,8})?')
        for entry in techniques:
            attack.setdefault(entry['id'], entry)
        for entry in behaviors:
            mbc.setdefault(entry['id'], entry)
        category = namespace.split('/', 1)[0] or 'uncategorized'
        groups[category] += 1
        locations = []
        for match in matches[:20]:
            loc = _location(match[0]) if isinstance(match, list) and match else ''
            if loc and loc not in locations and len(locations) < 3:
                locations.append(loc)
        scope = _text(_mapping(rule_meta.get('scopes')).get('static'), 50)
        capabilities.append({'name': name, 'namespace': namespace, 'category': category,
                             'scope': scope, 'matches': len(matches), 'locations': locations,
                             'attack': [e['id'] for e in techniques[:12]],
                             'mbc': [e['id'] for e in behaviors[:12]]})
    # Prefer ATT&CK/MBC-mapped capabilities in the compact view. All original
    # matches (including library rules and evidence trees) remain in capa.json.
    capabilities.sort(key=lambda c: (not bool(c['attack'] or c['mbc']), c['category'], c['name'].casefold()))
    groups_display = [{'name': k, 'count': v} for k, v in groups.most_common(24)]
    return {'schema': SUMMARY_SCHEMA, 'version': ENGINE, 'rules_revision': RULES_REVISION,
            'sha256': expected_sha256, 'format': _text(analysis.get('format')),
            'extractor': _text(analysis.get('extractor')), 'architecture': _text(analysis.get('arch')),
            'count': len(capabilities), 'capabilities': capabilities[:MAX_CAPABILITIES],
            'groups': groups_display, 'group_count': len(groups),
            'attack_count': len(attack), 'attack': sorted(attack.values(), key=lambda e: e['id'])[:MAX_MAPPINGS],
            'mbc_count': len(mbc), 'mbc': sorted(mbc.values(), key=lambda e: e['id'])[:MAX_MAPPINGS],
            'limitations': sorted(set(limitations))[:24], 'limitation_count': len(set(limitations))}


def _reject_constant(value):
    raise ValueError('Non-JSON numeric constant.')


def parse_report(raw, sha256):
    if not isinstance(raw, bytes) or len(raw) > MAX_REPORT:
        raise ValueError('Invalid or oversized capa report.')
    return project_report(json.loads(raw, parse_constant=_reject_constant), sha256)


def _write_raw(path, raw):
    fd, name = tempfile.mkstemp(prefix='.capa-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def scan(sample, output_dir, sha256):
    """Return a status, optional summary and diagnostic; retain previous valid reports on failure."""
    try:
        result = run_isolated(STATIC_IMAGE, sample, list(COMMAND), timeout=TIMEOUT,
                              memory_mb=MEMORY_MB, max_output=MAX_REPORT + 1024*1024,
                              stream_limits=(MAX_REPORT, 1024*1024), raw=True)
        diagnostic = result.stderr.decode('utf-8', errors='replace')
        if result.returncode:
            status = 'unsupported' if result.returncode in (16, 17, 18, 25) else 'failed'
            return status, None, _text(f'capa exit {result.returncode}: {diagnostic[-1100:]}', 1200)
        summary = parse_report(result.stdout, sha256)
        checkpoint()
        _write_raw(output_dir / REPORT, result.stdout)
        if summary['limitation_count']:
            return 'partial', summary, 'capa reported analysis limitations; capabilities may be incomplete.'
        return 'completed', summary, ''
    except ContainerCleanupError:
        raise  # fail closed: do not continue to other engines after unconfirmed cleanup
    except subprocess.TimeoutExpired:
        return 'timeout', None, f'capa exceeded the {TIMEOUT}-second limit.'
    except (ContainerError, OSError, ValueError, RecursionError, TypeError) as error:
        message = _text(str(error), 1200)
        return ('output_limit' if 'output limit' in message.lower() else 'failed'), None, message
