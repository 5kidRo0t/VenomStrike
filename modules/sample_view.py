# SPDX-License-Identifier: GPL-3.0-or-later
"""Compact defensive report projection; keep full reports unchanged on disk."""
import json
import os
import tempfile
import re
from collections import Counter
from pathlib import Path
from .report_storage import payload_info
from .scoring_engine import assessment, local_yara_matches, emulation_scoring_summary

VERSION = 3
CAPE_VERSION = 3  # Invalidate only the previous CAPE artifact projection.
MAX_JSON = 256 * 1024 * 1024

def mapping(value):
    return value if isinstance(value, dict) else {}

def items(value):
    return value if isinstance(value, list) else []

def text(value, limit=500):
    return value[:limit] if isinstance(value, str) else ''

def number(value):
    return value if type(value) is int and value >= 0 else None

def _artifact_name(value):
    """Display a filename only, never a path for filesystem access."""
    if not isinstance(value, str):
        return ''
    # CAPE can emit either Windows or POSIX paths. Remove control/format
    # characters from untrusted metadata, and keep only the final component.
    value = value.replace('\\', '/').rsplit('/', 1)[-1]
    value = ''.join(c for c in value if c.isprintable()).strip()
    if not value or value in ('.', '..'):
        return ''
    # CAPE frequently uses the hash as its storage name. It is not a useful
    # original filename and is already displayed in a dedicated hash field.
    if re.fullmatch(r'[0-9a-f]{64}(?:\.[a-z0-9]{1,12})?', value, re.I):
        return ''
    return value[:240]


def _artifact_names(value):
    values = value if isinstance(value, list) else [value]
    names = {}
    for value in values[:20]:
        name = _artifact_name(value)
        if name:
            names.setdefault(name.casefold(), name)
    return list(names.values())


def _pe_artifact_names(entry):
    pe = mapping(entry.get('pe'))
    result = []
    export = _artifact_name(pe.get('exported_dll_name'))
    if export:
        result.append((export, 'PE export name'))
    versioninfo = pe.get('versioninfo')
    pairs = (versioninfo.items() if isinstance(versioninfo, dict) else
             ((item.get('name'), item.get('value')) for item in items(versioninfo)[:100]
              if isinstance(item, dict)))
    version = {}
    for key, value in pairs:
        if isinstance(key, str):
            name = _artifact_name(value)
            if name:
                version.setdefault(key.casefold(), name)
    for key, source in [('originalfilename', 'PE original filename'),
                        ('internalname', 'PE internal name')]:
        if key in version:
            result.append((version[key], source))
    # Do not repeat aliases differing only in case.
    seen = set()
    unique = []
    for name, source in result:
        folded = name.casefold()
        if folded not in seen:
            unique.append((name, source))
            seen.add(folded)
    return unique


def artifacts(report):
    result = []
    dropped = items(report.get('dropped'))
    # A dropped-file record with the exact same SHA256 can give a payload
    # a real reported filename. A process/module path is not a filename
    # for an unpacked payload and is deliberately never used.
    dropped_names = {}
    for entry in dropped:
        if isinstance(entry, dict):
            digest = entry.get('sha256')
            if isinstance(digest, str) and re.fullmatch(r'[a-f0-9]{64}', digest):
                names = dropped_names.setdefault(digest, {})
                for name in _artifact_names(entry.get('name')):
                    if len(names) < 20:
                        names.setdefault(name.casefold(), name)
    for kind, entries in [('Dropped file', dropped),
                          ('Payload', items(mapping(report.get('CAPE')).get('payloads')))]: 
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            digest = entry.get('sha256')
            if not isinstance(digest, str) or not re.fullmatch(r'[a-f0-9]{64}', digest):
                continue
            names = _artifact_names(entry.get('name'))
            source = ''
            pe_names = _pe_artifact_names(entry)
            if not names and kind == 'Payload' and digest in dropped_names:
                names = list(dropped_names[digest].values())
                if names:
                    source = 'Matching dropped file'
            if not names and pe_names:
                name, source = pe_names[0]
                names = [name]
            # One distinct PE original filename can be useful when the DLL
            # export name differs. Mark it explicitly as PE metadata.
            primary = {n.casefold() for n in names}
            alternative = next((name for name, label in pe_names
                                if label == 'PE original filename' and name.casefold() not in primary), '')
            file_type = next((text(entry.get(key), 220).strip()
                              for key in ('type', 'file_type', 'filetype')
                              if text(entry.get(key), 220).strip()), '')
            classification = text(entry.get('cape_type'), 220).strip() if kind == 'Payload' else ''
            if classification.casefold() == file_type.casefold():
                classification = ''
            result.append(dict(kind=kind, sha256=digest, size=number(entry.get('size')),
                               names=names, name_source=source, alternative_name=alternative,
                               type=file_type, classification=classification))
    return result

def project_cape(report):
    behavior = mapping(report.get('behavior'))
    summary = mapping(behavior.get('summary'))
    network = mapping(report.get('network'))
    proc = []
    for entry in items(behavior.get('processes'))[:500]:
        if isinstance(entry, dict):
            proc.append(dict(name=text(entry.get('process_name')), pid=number(entry.get('process_id')),
                             parent=number(entry.get('parent_id'))))
    techniques = sorted({t for entry in items(report.get('ttps')) if isinstance(entry,dict)
                         for t in items(entry.get('ttps')) if isinstance(t,str) and re.fullmatch(r'T\d{4}(?:\.\d{3})?',t)})
    return dict(processes=proc, techniques=techniques, artifacts=artifacts(report),
                behavior={k:len(items(summary[k])) for k in ('read_files','write_files','delete_files',
                          'read_keys','write_keys','delete_keys','mutexes','started_services') if k in summary},
                network={k:len(items(network[k])) for k in ('domains','dns','http','tcp','udp') if k in network},
                duration=mapping(report.get('info')).get('duration'))

def project_emulation(report):
    runs = [r for r in items(report.get('runs', report.get('entry_points'))) if isinstance(r,dict)]
    counts = Counter()
    errors = Counter()
    api = Counter()
    for entry in runs:
        err = mapping(entry.get('error'))
        if err.get('type'):
            errors[text(err.get('type'),100)] += 1
        for event in items(entry.get('events')):
            if not isinstance(event,dict):
                continue
            event_type = text(event.get('event'),100)
            if event_type:
                counts[event_type] += 1
            if event_type == 'api' and isinstance(event.get('api_name'),str):
                api[text(event['api_name'],150)] += 1
    for err in items(report.get('errors')):
        if isinstance(err,dict) and isinstance(err.get('type'),str):
            errors[text(err['type'],100)] += 1
    return dict(runtime=report.get('emulation_total_runtime'), runs=len(runs),
                api_calls=sum(number(r.get('api_call_count')) or 0 for r in runs),
                instructions=sum(number(r.get('instruction_count')) or 0 for r in runs),
                events=dict(counts), errors=dict(errors), top_api=api.most_common(12),
                processes=len(items(report.get('processes'))),
                scoring=emulation_scoring_summary(report))

def read_projection(directory, filename, project, warnings, *, cache_suffix='.view.json',
                    projection_version=None, text_input=False, max_bytes=MAX_JSON):
    source = directory / filename
    cache = directory / (filename + cache_suffix)
    version = projection_version if projection_version is not None else (CAPE_VERSION if filename == 'cape.json' else VERSION)
    if source.is_symlink():
        return {}
    if not source.is_file():
        # An explicitly deleted full report may leave its compact projection
        # behind so the sample details and payload downloads remain available.
        if not source.exists() and cache.is_file() and not cache.is_symlink():
            try:
                saved = json.loads(cache.read_text(encoding='utf-8'))
                if (saved.get('retained_after_delete') is True
                        and isinstance(saved.get('identity'), list)
                        and len(saved['identity']) == 3 and saved['identity'][0] == version
                        and isinstance(saved.get('data'), dict)):
                    return saved['data']
            except (OSError, ValueError, AttributeError, RecursionError):
                pass
        return {}
    try:
        info = source.stat()
        identity = [version, info.st_size, info.st_mtime_ns]
        if cache.is_file() and not cache.is_symlink():
            try:
                saved = json.loads(cache.read_text(encoding='utf-8'))
                if saved.get('identity') == identity and isinstance(saved.get('data'),dict):
                    return saved['data']
            except (OSError,ValueError,AttributeError):
                pass
        if info.st_size > max_bytes:
            raise ValueError('Report exceeds projection size limit')
        with source.open(encoding='utf-8', errors='replace' if text_input else 'strict') as stream:
            if text_input:
                report = stream.read(max_bytes + 1)
                if len(report) > max_bytes:
                    raise ValueError('Text report exceeds projection limit')
            else:
                report = json.load(stream)
        if not text_input and not isinstance(report, dict):
            raise ValueError('Invalid report format')
        data = project(report)
        # Atomic cache; the source JSON is never rewritten.
        write_projection(directory, cache, {'identity': identity, 'data': data})
        return data
    except (OSError, ValueError, RecursionError, TypeError) as error:
        warnings.append(f'{filename}: summary unavailable ({type(error).__name__}).')
        return {}

def write_projection(directory, cache, content):
    fd, name = tempfile.mkstemp(prefix='.view-', dir=directory)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(content, stream, ensure_ascii=False)
        os.replace(name, cache)
    finally:
        Path(name).unlink(missing_ok=True)


def retain_projection(directory, filename, project, *, cache_suffix='.view.json',
                      projection_version=None, text_input=False, max_bytes=MAX_JSON):
    """Preserve compact UI data, not the full report, before manual removal."""
    source = directory / filename
    data = read_projection(directory, filename, project, [], cache_suffix=cache_suffix,
                           projection_version=projection_version, text_input=text_input, max_bytes=max_bytes)
    if not data:
        return
    info = source.stat()
    version = projection_version if projection_version is not None else (CAPE_VERSION if filename == 'cape.json' else VERSION)
    write_projection(directory, directory / (filename + cache_suffix),
                     {'identity': [version, info.st_size, info.st_mtime_ns],
                      'data': data, 'retained_after_delete': True})


def build_view(sample, directory, reports):
    cape = mapping(sample.get('cape_summary'))
    detections = mapping(cape.get('detections'))
    av = mapping(sample.get('clamav'))
    stats = mapping(cape.get('statistics'))
    warnings = []
    dynamic = read_projection(directory,'cape.json',project_cape,warnings)
    emulation_available = sample.get('speakeasy_status') in (None, 'reported', 'partial')
    emulation = read_projection(directory,'speakeasy.json',project_emulation,warnings) if emulation_available else {}
    # Don't count mirrored AV data from both reports.
    signatures = list(dict.fromkeys(x for x in items(av.get('signatures')) if isinstance(x,str)))
    rule_names = local_yara_matches(sample)
    for key in ('yara','cape_yara'):
        for entry in items(detections.get(key)):
            name = mapping(entry).get('name')
            if isinstance(name,str):
                rule_names.append(name)
    signatures_behavior = [x for x in items(cape.get('signatures')) if isinstance(x,dict)]
    signatures_behavior.sort(key=lambda x: number(x.get('severity')) or 0,reverse=True)
    manifest = mapping(sample.get('artifact_archives'))
    entries = dynamic.setdefault('artifacts', [])
    # Explicit manifest entries remain manageable if the full CAPE report
    # or its compact projection is no longer available.
    projected = {entry['sha256'] for entry in entries if entry.get('kind') == 'Payload'}
    for digest, record in manifest.items():
        if (digest not in projected and isinstance(digest, str)
                and re.fullmatch(r'[a-f0-9]{64}', digest)
                and isinstance(record, dict) and record.get('kind') == 'payload'
                and record.get('status') in ('verified', 'deleted')):
            entries.append(dict(kind='Payload', sha256=digest, size=number(record.get('size')),
                                names=[], name_source='', alternative_name='', type='', classification=''))
    # Payloads first so their download actions are visible even when there are
    # many dropped-file metadata records. Preserve ordering within each group.
    entries.sort(key=lambda entry: entry.get('kind') != 'Payload')
    for entry in entries:
        digest = entry['sha256']
        record = mapping(manifest.get(digest))
        is_payload = entry.get('kind') == 'Payload'
        entry['archive_file'] = (payload_info(directory.parent, directory.name, digest)
                                 if is_payload and record.get('kind') in (None, 'payload')
                                 and record.get('status') == 'verified' else None)
        entry['available'] = bool(entry['archive_file'])
        entry['archive_status'] = ('metadata_only' if not is_payload else
                                   'verified' if entry['available'] else
                                   'deleted' if record.get('status') == 'deleted' else
                                   'skipped' if record.get('status') == 'skipped' else 'unavailable')
        entry['archive_reason'] = record.get('reason') if is_payload else None
    available_reports = {key: filename for key,filename in reports.items()
                         if (key not in ('emulation','emulation_summary') or emulation_available)
                         and not (directory/filename).is_symlink() and (directory/filename).is_file()}
    capa = mapping(sample.get('capa_summary'))
    if capa.get('schema') != 1 or capa.get('sha256') != sample.get('sha256'):
        capa = {}
    risk = assessment(sample)
    return dict(verdict=risk["verdict"], risk=risk, detections=detections, av=av, av_signatures=signatures,
                yara=list(dict.fromkeys(rule_names)), signatures=signatures_behavior, stats=stats,
                dynamic=dynamic, emulation=emulation, capa=capa, warnings=warnings, reports=available_reports,
                families=list({f.casefold():f for f in items(detections.get('families')) if isinstance(f,str)}.values()))
