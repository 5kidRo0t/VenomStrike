# SPDX-License-Identifier: GPL-3.0-or-later
"""Compact, validated projections from the isolated PE intelligence tools."""
import json
import math
from pathlib import Path
import subprocess
from ..cancellation import checkpoint
from ..container_manager import ContainerError, ContainerCleanupError, STATIC_IMAGE, INPUT, run_isolated

SCHEMA = 1
MAX_REPORT = 16 * 1024 * 1024
TIMEOUT = 120
MEMORY_MB = 2048
SOURCE = '0ef753e81d98bf209f71b03cd331dfc190b5b54d'
MODEL_HASHES = json.loads((Path(__file__).resolve().parents[2] / 'containers/ember_models.json').read_text())
LABELS = {'ember':'EMBER2024', 'die':'Detect It Easy', 'dotnet':'dnfile · .NET metadata'}

def managed(pe):
    return pe.get('clr') in ('il_only','mixed_or_native')

def select_model(pe):
    if managed(pe):
        return 'Dot_Net'
    if pe.get('clr') == 'none':
        if pe.get('architecture') == 'x86':
            return 'Win32'
        if pe.get('architecture') == 'x64':
            return 'Win64'
    return 'PE'

def command(tool, model=None):
    cmd = ['/opt/intel/bin/python','/opt/inspect_intel.py',tool,INPUT]
    if tool == 'ember':
        cmd += ['--model',model]
    return cmd

def _string(v, limit=400):
    return v[:limit] if isinstance(v,str) else ''

def _count(v):
    if type(v) is not int or not 0 <= v <= 2**40:
        raise ValueError('Invalid tool count')
    return v

def _strings(v, limit=80):
    if not isinstance(v,list):
        raise ValueError('Invalid tool list')
    return [_string(x) for x in v[:limit] if isinstance(x,str)]

def parse_report(raw, tool, sha256, model=None):
    if not isinstance(raw,bytes) or len(raw)>MAX_REPORT:
        raise ValueError('Oversized or invalid intelligence report')
    def reject(v):
        raise ValueError('Non-JSON numeric constant')
    value = json.loads(raw,parse_constant=reject)
    if not isinstance(value,dict) or value.get('schema') != SCHEMA or value.get('tool') != tool or value.get('sha256') != sha256:
        raise ValueError('Unexpected intelligence report identity')
    d = value.get('details')
    version = _string(value.get('version'))
    if not isinstance(d,dict) or not version:
        raise ValueError('Invalid tool details')
    summary = {'schema':SCHEMA,'tool':tool,'version':version,'sha256':sha256}
    if tool == 'ember':
        score = d.get('score')
        if (type(score) not in (int,float) or not math.isfinite(score) or not 0<=score<=1
                or model not in MODEL_HASHES or d.get('model') != model
                or d.get('model_sha256') != MODEL_HASHES[model] or d.get('source_revision') != SOURCE
                or d.get('feature_version') != 3 or not 0 < _count(d.get('feature_count')) < 100000):
            raise ValueError('Invalid EMBER score or model provenance')
        summary.update(score=score, model=model, model_sha256=MODEL_HASHES[model], feature_version=3,
            source_revision=SOURCE, feature_count=d['feature_count'],lightgbm_version=_string(d.get('lightgbm_version')))
    elif tool == 'die':
        findings = d.get('findings')
        if not isinstance(findings,list):
            raise ValueError('Invalid DiE findings')
        summary.update(finding_count=_count(d.get('finding_count')),
            findings=[{k:_string(row.get(k)) for k in ('type','name','version','info')}
                for row in findings[:30] if isinstance(row,dict)])
    elif tool == 'dotnet':
        counts = d.get('table_counts')
        if not isinstance(counts,dict):
            raise ValueError('Invalid metadata table counts')
        summary.update(table_counts={k:_count(counts[k]) for k in ('Assembly','AssemblyRef','TypeDef','TypeRef','MethodDef','MemberRef','ImplMap','ManifestResource','ModuleRef')},
            **{k:_strings(d.get(k),30) for k in ('assembly','references','native_modules','pinvoke_names','resources')},
            metadata_version=_string(d.get('metadata_version')))
    else:
        raise ValueError('Unknown tool')
    return summary

def scan(tool, sample, output_dir, sha256, pe):
    model = select_model(pe) if tool == 'ember' else None
    try:
        result = run_isolated(STATIC_IMAGE,sample,command(tool,model),timeout=TIMEOUT,memory_mb=MEMORY_MB,
            max_output=MAX_REPORT+1024*1024,stream_limits=(MAX_REPORT,1024*1024),raw=True)
        if result.returncode:
            return 'failed',None,f'{LABELS[tool]} exit {result.returncode}: '+result.stderr.decode('utf-8','replace')[-1000:]
        summary = parse_report(result.stdout,tool,sha256,model)
        checkpoint()
        # Internal tools retain only validated compact metadata; no user-facing file is created.
        return 'completed',summary,''
    except ContainerCleanupError:
        raise
    except subprocess.TimeoutExpired:
        return 'timeout',None,f'{LABELS[tool]} exceeded its {TIMEOUT}-second limit.'
    except (ContainerError,OSError,ValueError,TypeError,KeyError,RecursionError) as error:
        return 'failed',None,str(error)[:1200]
