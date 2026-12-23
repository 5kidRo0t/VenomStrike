# SPDX-License-Identifier: GPL-3.0-or-later
"""Isolated static CIL and C# reports; counts are not execution evidence."""
import json
import subprocess

from .capa import _write_raw
from ..cancellation import checkpoint
from ..container_manager import STATIC_IMAGE, INPUT, ContainerError, ContainerCleanupError, run_isolated

SCHEMA = 1
DN_CIL_VERSION = '1.0.2'
ILSPY_VERSION = '10.1.1.8388'
REPORTS = {'cil':'cil.json', 'ilspy':'ilspy.txt'}
MAX_REPORT = 8 * 1024 * 1024
TIMEOUT = 120
MEMORY_MB = 2048

def command(key):
    if key == 'cil':
        return ['/opt/intel/bin/python', '/opt/inspect_cil.py', INPUT]
    if key == 'ilspy':
        return ['/opt/dotnet/dotnet', '/opt/ilspy/ilspycmd.dll', '--disable-updatecheck', INPUT]
    raise ValueError('Unknown static CLR analyzer')

def parse_cil(raw, sha256):
    if not isinstance(raw,bytes) or len(raw)>MAX_REPORT:
        raise ValueError('Invalid CIL report size')
    def invalid(_):
        raise ValueError('Invalid CIL JSON number')
    value=json.loads(raw,parse_constant=invalid)
    if (not isinstance(value,dict) or value.get('schema')!=SCHEMA or value.get('tool')!='cil'
            or value.get('sha256')!=sha256 or value.get('version')!=DN_CIL_VERSION
            or not isinstance(value.get('dnfile_version'),str)):
        raise ValueError('Unexpected CIL report identity')
    d=value.get('details')
    if not isinstance(d,dict):
        raise ValueError('Invalid CIL details')
    def count(k):
        n=d.get(k)
        if type(n) is not int or not 0<=n<=2**32:
            raise ValueError('Invalid CIL count')
        return n
    summary={k:count(k) for k in ('method_count','methods_examined','methods_disassembled','no_cil_body','method_errors','instruction_count','assembly_rows')}
    methods=d.get('methods')
    if (not isinstance(methods,list) or len(methods)!=summary['methods_disassembled']
            or not 0<=summary['methods_disassembled']+summary['no_cil_body']+summary['method_errors']<=summary['methods_examined']<=summary['method_count']
            or any(not isinstance(m,dict) or not isinstance(m.get('instructions'),list) for m in methods)
            or sum(len(m['instructions']) for m in methods)!=summary['instruction_count']):
        raise ValueError('Inconsistent CIL report counts')
    limits=d.get('limitations')
    calls=d.get('calls')
    if not isinstance(limits,list) or not isinstance(calls,list):
        raise ValueError('Invalid CIL summary lists')
    if any(not isinstance(c,dict) or not isinstance(c.get('target'),str) or type(c.get('count')) is not int
           or not 0<c['count']<=summary['instruction_count'] for c in calls):
        raise ValueError('Invalid static reference count')
    summary.update(schema=SCHEMA,sha256=sha256,version=DN_CIL_VERSION,
                   dnfile_version=value['dnfile_version'][:40],limitations=[s[:400] for s in limits[:20] if isinstance(s,str)],
                   calls=[{'target':c['target'][:240], 'count':c['count']} for c in calls[:20]],
                   types=[v[:240] for v in d.get('types',[])[:30] if isinstance(v,str)] if isinstance(d.get('types',[]),list) else [])
    return summary

def parse_ilspy(raw, sha256):
    if not isinstance(raw,bytes) or not raw.strip() or len(raw)>MAX_REPORT:
        raise ValueError('Empty or oversized decompilation')
    source=raw.decode('utf-8')
    if '\0' in source:
        raise ValueError('Unexpected binary decompilation output')
    return {'schema':SCHEMA,'sha256':sha256,'version':ILSPY_VERSION,
            'lines':len(source.splitlines()),'bytes':len(raw)}

def scan(key, sample, output_dir, sha256):
    try:
        result=run_isolated(STATIC_IMAGE,sample,command(key),timeout=TIMEOUT,memory_mb=MEMORY_MB,
            max_output=MAX_REPORT+1024*1024,stream_limits=(MAX_REPORT,1024*1024),raw=True)
        if result.returncode:
            return 'failed',None,f'{key} exit {result.returncode}: '+result.stderr.decode('utf-8','replace')[-1000:]
        summary=(parse_cil if key=='cil' else parse_ilspy)(result.stdout,sha256)
        checkpoint()
        _write_raw(output_dir/REPORTS[key],result.stdout)
        if key=='cil' and (summary['limitations'] or summary['methods_examined']<summary['method_count']):
            return 'partial',summary,'; '.join(summary['limitations'])[:1000] or 'Not all methods were examined.'
        return 'completed',summary,''
    except ContainerCleanupError:
        raise
    except subprocess.TimeoutExpired:
        return 'timeout',None,f'{key} exceeded its {TIMEOUT}-second container limit.'
    except (ContainerError,OSError,ValueError,TypeError,KeyError,RecursionError) as error:
        return 'failed',None,str(error)[:1000]
