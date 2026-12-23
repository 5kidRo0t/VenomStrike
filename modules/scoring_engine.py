# SPDX-License-Identifier: GPL-3.0-or-later
"""Deterministic, local evidence scoring. The score is not a probability."""
import math
import re
from decimal import Decimal, ROUND_HALF_UP

from .analyzers.intelligence import MODEL_HASHES, SOURCE, select_model
from .risk_sources import CAPE_SCHEMA, TEXT_SCHEMA

VERSION = 4
EMULATION_SCHEMA_VERSION = 2

# Small, capped groups of observed emulation APIs. Observed calls do not
# establish successful execution. Ordinary API volume is not a signal.
_EMULATION_GROUPS = {
    'remote_memory_activity': (
        'Correlated remote-memory and thread API activity', 2.5),
    'service_configuration': (
        'Service configuration and start API activity', 0.75),
    'process_memory_read': (
        'Process memory read API activity', 0.5),
    'resource_staging': ('Resource loading and memory allocation in one emulation run', 0.75),
    'environment_timing': ('Correlated environment and timing queries in one run', 0.5),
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

        if (apis & {'findresourcea','findresourcew','findresourceexa','findresourceexw'}
                and {'loadresource','lockresource'} <= apis
                and apis & {'heapalloc','virtualalloc','ntallocatevirtualmemory'}):
            signals.add('resource_staging')
        if (apis & {'gettickcount','gettickcount64','queryperformancecounter'}
                and apis & {'getcurrenthwprofilea','getcurrenthwprofilew','getsystemmetrics'}
                and apis & {'getusernamea','getusernamew','getsysteminfo'}):
            signals.add('environment_timing')
    return {'version': EMULATION_SCHEMA_VERSION, 'observed_api_events': observed,
            'signals': sorted(signals), 'sha256':report.get('sha256')}

# Evidence weights are policy, not fitted probabilities. Correlated observations
# share a bucket (max, rather than sum). Coverage never subtracts risk.
_BUCKET_CAPS = {'detection': 8.0, 'static_behavior': 3.5, 'structure': 1.0,
                'injection': 3.0, 'persistence': 2.0, 'credential_access': 2.0,
                'destruction': 3.0, 'other_dynamic': 4.0,
                'resource_staging': 0.75, 'environment_timing': 0.5}
_BUCKET_LABELS = {
    'detection':'Signature / ML detection', 'static_behavior':'Inferred static behavior',
    'structure':'PE structure / packer', 'injection':'Process memory / injection',
    'persistence':'Persistence / services', 'credential_access':'Credential access',
    'destruction':'Destructive behavior', 'other_dynamic':'Other dynamic evidence',
    'resource_staging':'Emulated resource staging', 'environment_timing':'Environmental / timing queries',
}
_EMU_BUCKETS = {'remote_memory_activity':'injection', 'process_memory_read':'injection',
                'service_configuration':'persistence', 'resource_staging':'resource_staging',
                'environment_timing':'environment_timing'}
# Do not score based on the number of signatures or generic categories like
# discovery, static, stealth, obfuscation, privileges or network alone.
_CAPE_GROUPS = {
    'injection': {'injection','process_injection','code_injection','process hollowing','process_hollowing'},
    'persistence': {'persistence','autostart'},
    'credential_access': {'credential_access','credential theft','credential_theft','credential stealer','credential_stealer'},
    'destruction': {'ransomware','destruction','file_encryption'},
}
_CAPE_SKIP = {'privilege_elevation_check', 'static_authenticode', 'invalid_authenticode_signature',
              'overlay', 'contains_pe_overlay', 'pe_deep_entrypoint', 'stealth_timeout',
              'antidebug_setunhandledexceptionfilter'}

def score_verdict(score):
    if not valid_number(score):
        return 'unknown'
    if score >= 7:
        return 'malicious'
    if score >= 3:
        return 'suspicious'
    return 'unknown'

def _valid_summary(sample, summary, schema=1):
    return (summary.get('schema') == schema and bool(sample.get('sha256'))
            and summary.get('sha256') == sample['sha256'])

def _cape_has_av(detections):
    value = detections.get('clamav')
    if isinstance(value, str):
        value = [value]
    for entry in items(value):
        if isinstance(entry, dict):
            entry = entry.get('name') or entry.get('signature')
        if (isinstance(entry,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/()-]{1,199}',entry)
                and entry.casefold() not in ('ok','undetected','clean','none','error','failed','unavailable','unknown','skipped','timeout')
                and not entry.startswith('Heuristics.Limits.Exceeded')):
            return True
    return False

def _cape_has_yara(detections):
    return any(isinstance(row, dict) and isinstance(row.get('name'), str) and row['name'].strip()
               for key in ('yara','cape_yara') for row in items(detections.get(key)))

def _score(sample, include_cape=True):
    candidates = {}
    coverage, limitations = [], []
    meaningful = False
    cape_context = None
    ml_context = None

    def add(bucket, label, points, source):
        if points > 0:
            candidates.setdefault(bucket, []).append({'label':label, 'points':min(points,_BUCKET_CAPS[bucket]), 'source':source})
    def cover(label):
        if label not in coverage:
            coverage.append(label)
    def limit(label):
        if label not in limitations:
            limitations.append(label)

    av = mapping(sample.get('clamav'))
    if av.get('status') in ('detected','undetected'):
        cover('Antivirus scan')
        meaningful = True
        if av.get('status') == 'detected':
            add('detection','Local ClamAV detection',8.0,'ClamAV')
        if av.get('error'):
            limit('ClamAV reported scan limitations.')
    elif av.get('status'):
        limit('ClamAV: ' + str(av['status'])[:50])
    yara_matches = local_yara_matches(sample)
    if sample.get('yara_status') == 'COMPLETED' or yara_matches:
        cover('YARA scan' if sample.get('yara_status') == 'COMPLETED' else 'YARA scan (partial)')
        meaningful = True
    if yara_matches:
        add('detection','Local YARA rule match (all matches combined)',4.0,'YARA')
    if sample.get('yara_status') not in (None,'COMPLETED'):
        limit('YARA: ' + str(sample['yara_status'])[:50])

    model = mapping(sample.get('ember_summary'))
    raw_model = model.get('score')
    model_key = model.get('model')
    model_ok = (sample.get('ember_status') == 'completed' and _valid_summary(sample,model)
                and isinstance(model_key,str) and model_key == select_model(mapping(sample.get('pe')))
                and model_key in MODEL_HASHES and model.get('model_sha256') == MODEL_HASHES[model_key]
                and model.get('source_revision') == SOURCE and model.get('feature_version') == 3
                and valid_number(raw_model) and 0 <= raw_model <= 1)
    if model_ok:
        cover('EMBER2024 static classifier')
        meaningful = True
        ml_context = {'model':model_key,'score':raw_model,'model_sha256':model['model_sha256'],
                      'source_revision':SOURCE,'feature_version':3}
        points = 6.0 if raw_model >= .95 else 4.5 if raw_model >= .85 else 2.5 if raw_model >= .70 else 1.0 if raw_model >= .50 else 0.0
        add('detection','EMBER2024 model signal (uncalibrated)',points,'EMBER2024')
    elif sample.get('ember_status'):
        limit('EMBER2024 unavailable or unvalidated (' + str(sample['ember_status'])[:50] + ').')

    capa = mapping(sample.get('capa_summary'))
    if sample.get('capa_status') in ('completed','partial') and _valid_summary(sample,capa):
        partial = sample.get('capa_status') == 'partial'
        meaningful = True
        cover('capa inferred static capabilities (partial)' if partial else 'capa inferred static capabilities')
        if partial:
            limit('capa reported limitations.')
        # File-scope string matches can arise by chance in encoded resources;
        # do not count them as evidence of actual anti-analysis code.
        categories = {row.get('category') for row in items(capa.get('capabilities'))
                      if isinstance(row,dict) and isinstance(row.get('category'),str)
                      and not (row.get('category') == 'anti-analysis' and row.get('scope') == 'file')}
        evasive, coding = 'anti-analysis' in categories, 'data-manipulation' in categories
        loading = bool(categories & {'load-code','linking'})
        if evasive and coding and loading:
            add('static_behavior','capa: correlated anti-analysis, data manipulation and code loading (inferred)',
                1.0 if partial else 2.0,'capa')
        elif evasive and (coding or loading):
            add('static_behavior','capa: correlated anti-analysis and code/data manipulation (inferred)',
                0.5 if partial else 1.0,'capa')
    elif sample.get('capa_status'):
        limit('capa unavailable or unvalidated (' + str(sample['capa_status'])[:50] + ').')

    # FLOSS/strings may recover the same data. The union is one evidence group.
    text_sources = mapping(sample.get('text_scoring'))
    text_groups = set()
    for tool in ('floss','strings'):
        projected = mapping(text_sources.get(tool))
        if (mapping(sample.get('hextopsy')).get(tool) == 'COMPLETED' and
                projected.get('schema') == TEXT_SCHEMA and projected.get('sha256') == sample.get('sha256') and sample.get('sha256')):
            cover(tool.upper() + ' diagnostic string review')
            meaningful = True
            text_groups.update(s for s in items(projected.get('signals')) if isinstance(s,str))
        elif mapping(sample.get('hextopsy')).get(tool) == 'COMPLETED':
            limit(tool.upper() + ' compact diagnostic review unavailable.')
    # Require a cluster of specific loader-related diagnostics; ordinary API
    # names, encryption, or a single suspicious string do not raise this score.
    if {'hook_removal','embedded_payload','callback_execution'} <= text_groups:
        add('static_behavior','FLOSS/strings: correlated hook-removal, embedded payload and callback diagnostics (inferred)',3.0,'FLOSS / strings')
    elif {'embedded_payload','callback_execution','memory_staging'} <= text_groups:
        add('static_behavior','FLOSS/strings: correlated embedded payload, memory staging and callback diagnostics (inferred)',2.0,'FLOSS / strings')

    pe = mapping(sample.get('pe'))
    sections = items(pe.get('sections'))
    if sections:
        cover('PE section inspection')
    high_entropy = any(isinstance(section,dict) and valid_number(section.get('entropy')) and
        7.2 <= section['entropy'] <= 8 and type(section.get('raw_size')) is int and section['raw_size'] >= 4096
        for section in sections)
    if high_entropy:
        meaningful = True
        add('structure','High section entropy (weak; compression is possible)',0.5,'PE')
    die = mapping(sample.get('die_summary'))
    if sample.get('die_status') == 'completed' and _valid_summary(sample,die):
        cover('Detect It Easy')
        if any(isinstance(row,dict) and isinstance(row.get('type'),str) and
               row['type'].casefold() in ('packer','protector') for row in items(die.get('findings'))):
            meaningful = True
            add('structure','Detected packer/protector (weak; legitimate packing is possible)',0.75,'DiE')
    elif sample.get('die_status'):
        limit('Detect It Easy unavailable or unvalidated (' + str(sample['die_status'])[:50] + ').')
    for tool in ('binwalk','pecheck','peframe','exiftool','floss','strings'):
        status = mapping(sample.get('hextopsy')).get(tool)
        if status == 'COMPLETED':
            cover(tool + ' report')
        elif status:
            limit(tool + ': ' + str(status)[:50])
    for key,label in (('dotnet','CLR metadata'),('cil','Static CIL disassembly'),('ilspy','C# decompilation'),
                      ('dotscope','Dotscope CIL emulation'),('dotnetutils','dotnetutils CIL emulation')):
        summary = mapping(sample.get(key+'_summary'))
        if sample.get(key+'_status') in ('completed','partial','reported') and _valid_summary(sample,summary):
            cover(label + (' (partial)' if sample[key+'_status']=='partial' else ''))
        elif sample.get(key+'_status') not in (None,'not_applicable','not_requested'):
            limit(label + ': ' + str(sample[key+'_status'])[:50])

    emu = mapping(mapping(sample.get('speakeasy_summary')).get('scoring'))
    emu_status = sample.get('speakeasy_status')
    if (emu_status in ('reported','partial') and emu.get('version') in (1,EMULATION_SCHEMA_VERSION)
            and emu.get('observed_api_events') is True
            and (not emu.get('sha256') or emu.get('sha256') == sample.get('sha256'))):
        meaningful = True
        cover('Emulation API events (partial)' if emu_status == 'partial' else 'Emulation API events')
        signals = {x for x in items(emu.get('signals')) if isinstance(x,str)}
        for key,(label,points) in _EMULATION_GROUPS.items():
            if key in signals and (emu.get('version') == EMULATION_SCHEMA_VERSION or key not in ('resource_staging','environment_timing')):
                add(_EMU_BUCKETS[key],label + ' (observed, not proof of success)',points,'Speakeasy')
    if emu_status not in (None,'reported','not_requested','not_applicable'):
        limit('Speakeasy: ' + str(emu_status)[:50])
    if emu_status == 'reported' and not emu.get('observed_api_events'):
        limit('Speakeasy reported without usable API evidence.')
    if emu_status == 'not_requested':
        limit('Speakeasy not requested.')

    if include_cape:
        cape_status = sample.get('cape_status')
        summary = mapping(sample.get('cape_summary'))
        detections = mapping(summary.get('detections'))
        fileinfo = mapping(summary.get('file_information'))
        projection = mapping(summary.get('scoring'))
        identity_ok = not fileinfo.get('sha256') or fileinfo.get('sha256') == sample.get('sha256')
        if cape_status == 'reported' and identity_ok:
            cape_score = detections.get('malscore')
            raw = float(cape_score) if valid_number(cape_score) and 0 <= cape_score <= 10 else None
            cape_verdict = detections.get('malstatus')
            projection = projection if _valid_summary(sample,projection,CAPE_SCHEMA) else {}
            state = projection.get('state','unconfirmed')
            if state not in ('load_failed','loaded','observed','no_activity','unconfirmed'):
                state = 'unconfirmed'
            cape_context = {'score':raw, 'verdict':cape_verdict[:80] if isinstance(cape_verdict,str) else None,
                            'execution':state, 'load_errors': [x for x in items(projection.get('load_errors')) if isinstance(x,str)][:10]}
            cover('CAPE report (' + state.replace('_',' ') + ')')
            if state not in ('observed','loaded'):
                limit('CAPE target execution ' + state.replace('_',' ') + '; not a negative finding.')
            if projection.get('timeout') is True or mapping(summary.get('analysis_information')).get('timeout') is True:
                limit('CAPE analysis timed out.')
            if mapping(summary.get('analysis_information')).get('route') == 'none':
                limit('CAPE network disabled.')
            # CAPE target-file static detections can be valid even when loading failed.
            target_verified = bool(sample.get('sha256')) and (fileinfo.get('sha256') == sample['sha256'] or bool(projection))
            if target_verified and _cape_has_av(detections):
                meaningful = True
                add('detection','CAPE target-file ClamAV detection',8.0,'CAPE / ClamAV')
            if target_verified and _cape_has_yara(detections):
                meaningful = True
                add('detection','CAPE target-file YARA match (all matches combined)',4.0,'CAPE / YARA')
            if projection.get('payload_rule_match') is True and state in ('observed','loaded'):
                meaningful = True
                add('detection','CAPE extracted payload YARA match (all matches combined)',4.0,'CAPE / YARA')
            # Only score dynamic signatures if the target was actually observed
            # or loaded. A valid CAPE report alone says nothing about execution.
            if state in ('observed','loaded'):
                meaningful = True
                for sig in items(summary.get('signatures')):
                    sig = mapping(sig)
                    name = sig.get('name')
                    sev, conf = sig.get('severity'), sig.get('confidence')
                    flags = mapping(mapping(projection.get('signature_flags')).get(name)) if isinstance(name,str) else {}
                    weight = sig.get('weight',flags.get('weight'))
                    alert = sig.get('alert',flags.get('alert'))
                    if (not isinstance(name,str) or not name or name.casefold() in _CAPE_SKIP or
                            not valid_number(sev) or not 1 <= sev <= 5 or
                            not valid_number(conf) or not 50 <= conf <= 100 or
                            (valid_number(weight) and weight <= 0)):
                        continue
                    categories = {v.casefold() for v in items(sig.get('categories')) if isinstance(v,str)}
                    if 'static' in categories or 'packer' in categories:
                        continue
                    matched = [bucket for bucket, tags in _CAPE_GROUPS.items() if categories & tags]
                    if matched:
                        # One rule, one bucket: pick strongest deterministic group.
                        bucket = max(matched,key=lambda b:(_BUCKET_CAPS[b],b))
                        points = min(_BUCKET_CAPS[bucket], sev * conf / 100)
                        add(bucket,'CAPE signature: ' + name[:120],points,'CAPE')
                    elif sev >= 3 and conf >= 70 and alert is True:
                        add('other_dynamic','CAPE alert: ' + name[:120],min(1.5,sev * conf / 200),'CAPE')
                # Use the CAPE aggregate only as a capped fallback when
                # detailed dynamic signatures are absent. Count only its residual
                # beyond already observed (possibly overlapping) dynamic groups.
                if raw is not None and raw >= 3 and not any(row['source']=='CAPE' for rows in candidates.values() for row in rows):
                    existing = sum(max((r['points'] for r in candidates.get(b,[])),default=0.0)
                                   for b in ('injection','persistence','credential_access','destruction','other_dynamic',
                                             'resource_staging','environment_timing'))
                    add('other_dynamic','CAPE aggregate (bounded fallback, not authoritative)',
                        max(0.0,min(4.0,raw * 0.4)-existing),'CAPE')
        elif cape_status not in (None,'not_requested'):
            limit('CAPE unavailable or unvalidated (' + str(cape_status)[:50] + ').')
        elif cape_status == 'not_requested':
            limit('CAPE not requested.')

    if sample.get('static_status') not in (None,'completed'):
        limit('Static analysis: ' + str(sample['static_status'])[:50])
    # Deterministic max per correlated bucket; expose suppressed corroboration.
    evidence = []
    remaining = 10.0
    for bucket in _BUCKET_CAPS:
        rows = candidates.get(bucket,[])
        if not rows:
            continue
        ordered = sorted(rows,key=lambda x:(-x['points'],x['source'],x['label']))
        winner = ordered[0]
        awarded = round(min(remaining,winner['points']),2)
        remaining = max(0.0,remaining-awarded)
        evidence.append({**winner,'points':awarded,'group':_BUCKET_LABELS[bucket],
                         'candidate_points':round(winner['points'],2),
                         'corroboration':list(dict.fromkeys(r['label'] for r in ordered[1:]))[:12]})
    total = float(Decimal(str(min(10.0, sum(row['points'] for row in evidence)))).quantize(Decimal('0.1'),rounding=ROUND_HALF_UP)) if meaningful else None
    # Explicitly no automatic "clean". Low score can coexist with weak coverage.
    verdict = score_verdict(total)
    coverage_level = ('unavailable' if not meaningful else
                      'limited' if limitations or not any('Emulation API events' in c or 'CAPE report (observed)' in c or 'CAPE report (loaded)' in c for c in coverage)
                      else 'available')
    return {'score':total,'source':'VenomStrike' if total is not None else None,
            'version':VERSION,'verdict':verdict,'evidence':evidence,'coverage':coverage,
            'coverage_level':coverage_level,'limitations':limitations,'cape':cape_context,'ember':ml_context}

def local_score(sample):
    """Local-only score, retained for consumers that explicitly omit CAPE."""
    return _score(sample,include_cape=False)

def assessment(sample):
    """Unified assessment, identical for dashboard and sample pages."""
    return _score(sample,include_cape=True)
