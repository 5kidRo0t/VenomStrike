# SPDX-License-Identifier: GPL-3.0-or-later
"""Deterministic, local evidence scoring. The score is not a probability."""
import math
import re

VERSION = 1

# Small, capped groups of observed emulation APIs. Observed calls do not
# establish successful execution. Ordinary API volume is not a signal.
_EMULATION_GROUPS = {
    'remote_memory_activity': (
        'Correlated remote-memory and thread API activity', 2.5),
    'service_configuration': (
        'Service configuration and start API activity', 0.75),
    'process_memory_read': (
        'Process memory read API activity', 0.5),
}

def mapping(value):
    return value if isinstance(value, dict) else {}

def items(value):
    return value if isinstance(value, list) else []

def valid_number(value):
    return type(value) is int or (type(value) is float and math.isfinite(value))

def local_yara_matches(sample):
    """Recognize successful local CLI matches, never diagnostic blocks."""
    result = []
    if sample.get('yara_status') not in ('COMPLETED', 'PARTIAL'):
        return result
    for block in items(sample.get('yara_matches')):
        if not isinstance(block, str) or block.lstrip().startswith(('ERROR [', 'TIMEOUT [')):
            continue
        for line in block.splitlines():
            # The isolated YARA runner has one fixed input path.
            match = re.fullmatch(r'([A-Za-z_][A-Za-z0-9_]*)\s+/input/sample\.exe', line.strip())
            if match:
                result.append(match.group(1))
    return list(dict.fromkeys(result))

def emulation_scoring_summary(report):
    """Extract compact group IDs from actual API events, scoped to each run."""
    signals = set()
    observed = False
    for run in items(report.get('runs')):
        if not isinstance(run, dict):
            continue
        apis = set()
        for event in items(run.get('events')):
            if not isinstance(event, dict) or event.get('event') != 'api':
                continue
            name = event.get('api_name')
            if not isinstance(name, str) or len(name) > 250:
                continue
            # Speakeasy may qualify the function with the library name.
            name = name.rsplit('.', 1)[-1].rsplit('!', 1)[-1].casefold()
            apis.add(name)
            observed = True
        if (apis & {'writeprocessmemory', 'ntwritevirtualmemory'}
                and apis & {'virtualallocex', 'ntallocatevirtualmemory'}
                and apis & {'createremotethread', 'createremotethreadex', 'ntcreatethreadex'}):
            signals.add('remote_memory_activity')
        if (apis & {'createservicea', 'createservicew', 'changeserviceconfiga', 'changeserviceconfigw'}
                and apis & {'startservicea', 'startservicew'}):
            signals.add('service_configuration')
        if apis & {'readprocessmemory', 'ntreadvirtualmemory'} and 'openprocess' in apis:
            signals.add('process_memory_read')

    return {'version': VERSION, 'observed_api_events': observed,
            'signals': sorted(signals)}

def local_score(sample):
    """Score only available local data; cap correlated signature evidence."""
    evidence = []
    coverage = []
    av = mapping(sample.get('clamav'))
    av_detected = av.get('status') == 'detected'
    yara_matches = local_yara_matches(sample)
    if av.get('status') in ('detected', 'undetected'):
        coverage.append('Antivirus scan')
    if sample.get('yara_status') == 'COMPLETED' or yara_matches:
        coverage.append('YARA scan' if sample.get('yara_status') == 'COMPLETED' else 'YARA scan (partial)')
    if av_detected:
        evidence.append({'label': 'Antivirus detection (all signatures combined)', 'points': 8.0})
        if yara_matches:
            evidence.append({'label': 'YARA corroboration (not counted twice)', 'points': 0.0})
    elif yara_matches:
        evidence.append({'label': 'Local YARA rule match (all matches combined)', 'points': 4.0})

    pe = mapping(sample.get('pe'))
    sections = items(pe.get('sections'))
    if sections:
        coverage.append('PE section inspection')
    high_entropy = any(
        isinstance(section, dict)
        and valid_number(section.get('entropy')) and 7.2 <= section['entropy'] <= 8
        and type(section.get('raw_size')) is int and section['raw_size'] >= 4096
        for section in sections
    )
    if high_entropy:
        evidence.append({'label':'High section entropy (weak indicator; compression is possible)', 'points':0.5})

    emulation = mapping(mapping(sample.get('speakeasy_summary')).get('scoring'))
    emu_scored = (sample.get('speakeasy_status') in ('reported', 'partial')
                  and emulation.get('version') == VERSION
                  and emulation.get('observed_api_events') is True)
    strong = False
    if emu_scored:
        coverage.append('Emulation API events (partial)' if sample.get('speakeasy_status') == 'partial'
                        else 'Emulation API events')
        signals = {x for x in items(emulation.get('signals')) if isinstance(x,str)}
        for key,(label,points) in _EMULATION_GROUPS.items():
            if key in signals:
                # The read-memory group is correlated with the more specific one.
                if key == 'process_memory_read' and 'remote_memory_activity' in signals:
                    continue
                evidence.append({'label': label + ' (observed, not proof of success)', 'points': points})
        strong = 'remote_memory_activity' in signals

    total = min(10.0, sum(row['points'] for row in evidence))
    # A parsed PE alone, with no meaningful indicator, is not score coverage.
    sufficient = av.get('status') in ('detected','undetected') or sample.get('yara_status') == 'COMPLETED' or bool(yara_matches) or emu_scored or high_entropy
    verdict = 'malicious' if av_detected else 'suspicious' if yara_matches or strong else 'unknown'
    return {'score': round(total,1) if sufficient else None,
            'source':'VenomStrike', 'version':VERSION, 'verdict':verdict,
            'evidence':evidence, 'coverage':coverage}

def assessment(sample):
    """Use a valid CAPE score when available, otherwise the local score."""
    local = local_score(sample)
    cape = mapping(mapping(sample.get('cape_summary')).get('detections'))
    cape_reported = sample.get('cape_status') == 'reported'
    cape_score = cape.get('malscore')
    cape_verdict = str(cape.get('malstatus','')).lower() if cape_reported else ''

    # Retain the pre-existing conservative AV / CAPE classification priority.
    verdict = local['verdict']
    if cape_verdict == 'malicious' or verdict == 'malicious':
        verdict = 'malicious'
    elif cape_verdict == 'suspicious' or verdict == 'suspicious':
        verdict = 'suspicious'
    elif cape_verdict == 'clean':
        verdict = 'clean'

    if cape_reported and valid_number(cape_score) and 0 <= cape_score <= 10:
        return {'score': float(cape_score), 'source':'CAPE', 'verdict':verdict,
                'evidence':[], 'coverage':[], 'version':None}
    result = dict(local)
    result['verdict'] = verdict
    if result['score'] is None:
        result['source'] = None
    return result
