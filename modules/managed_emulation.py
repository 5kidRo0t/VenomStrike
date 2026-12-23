# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent, bounded CIL engines, using the existing rootless emulation image."""
import json
import re
import subprocess
from .analyzers.capa import _write_raw
from .analysis_progress import report_stage
from .cancellation import checkpoint
from .container_manager import IMAGE, INPUT, ContainerError, ContainerCleanupError, run_isolated

ENGINES = ('dotscope','dotnetutils')
REPORTS = {key:f'{key}.json' for key in ENGINES}
DOTNETUTILS_REVISION = '07f2cc56986385337a7ddeb1b88e9ab7c99263d1'
VERSIONS = {'dotscope':'0.9.1','dotnetutils':'2.0.0'}
TIMEOUT = 60
MEMORY_MB = 2048
MAX_REPORT = 8*1024*1024

def command(engine):
    if engine == 'dotscope':
        return ['/usr/local/bin/venomstrike-managed',INPUT]
    if engine == 'dotnetutils':
        return ['/opt/managed-python/bin/python','/opt/dotnetutils_runner.py',INPUT]
    raise ValueError('Unknown managed engine')

def parse_report(raw,engine,sha256):
    if not isinstance(raw,bytes) or len(raw)>MAX_REPORT:
        raise ValueError('Invalid managed report size')
    def invalid(_):
        raise ValueError('Invalid JSON number')
    report=json.loads(raw,parse_constant=invalid)
    if (not isinstance(report,dict) or report.get('schema')!=1 or report.get('tool')!=engine
            or report.get('sha256')!=sha256 or report.get('version')!=VERSIONS[engine]
            or (engine=='dotnetutils' and report.get('source_revision')!=DOTNETUTILS_REVISION)):
        raise ValueError('Unexpected managed report identity or engine version')
    d=report.get('details')
    if not isinstance(d,dict) or d.get('status') not in ('reported','partial','failed','unsupported'):
        raise ValueError('Invalid managed execution status')
    def integer(key):
        n=d.get(key)
        if type(n) is not int or not 0<=n<=2**40:
            raise ValueError('Invalid managed execution count')
        return n
    summary={'schema':1,'sha256':sha256,'tool':engine,'version':report['version'],
             'status':d['status'],'reason':str(d.get('reason') or '')[:800],
             'instructions':integer('instructions'),'method_calls':integer('method_calls')}
    token=d.get('entry_token')
    if token is not None and (type(token) is not int or not 0x06000001 <= token <= 0x06ffffff):
        raise ValueError('Invalid managed entry token')
    summary['entry_token']=token
    returned=d.get('return_i32')
    if returned is not None and (type(returned) is not int or not -(2**31)<=returned<2**31):
        raise ValueError('Invalid managed return value')
    summary['return_i32']=returned
    if summary['status']=='reported' and (not token or not summary['instructions']):
        raise ValueError('No confirmed instruction execution')
    if engine=='dotscope':
        for k in ('stub_calls','exceptions','file_operations','assembly_loads'):
            summary[k]=integer(k)
        key='hooks'
    else:
        key='calls'
        summary['source_revision']=DOTNETUTILS_REVISION
    counts=d.get(key)
    if not isinstance(counts,dict) or len(counts)>128:
        raise ValueError('Invalid managed event groups')
    filtered={}
    for name,total in counts.items():
        if not isinstance(name,str) or len(name)>240 or type(total) is not int or not 0<=total<=2**40:
            raise ValueError('Invalid managed event')
        filtered[name]=total
    summary[key]=dict(sorted(filtered.items(),key=lambda item:(-item[1],item[0]))[:12])
    if engine=='dotnetutils':
        # The only extra emulation approximation is an exact UI initializer.
        simulated=d.get('simulated_ui_calls',{})
        if not isinstance(simulated,dict) or any(
                name!='System.Windows.Forms.Application.EnableVisualStyles'
                or type(total) is not int or not 1<=total<=min(filtered.get(name,0),summary['method_calls'],summary['instructions'])
                for name,total in simulated.items()):
            raise ValueError('Invalid simulated UI call counts')
        summary['simulated_ui_calls']=simulated
        # Legacy reports retain the upstream message. Surface the resolved
        # unsupported API separately even if older call tracing missed it.
        match=re.search(r"unknown (?:static|instance) function called 0x[0-9a-f]+ b['\"]([^'\"]{1,240})",summary['reason'])
        if match and summary['status'] in ('partial','failed'):
            summary['unsupported_api']=match.group(1)
    if engine=='dotscope' and summary['status']=='failed' and summary['instructions']==0:
        match=re.search(r'Assembly table contains ([0-9]{1,10}) rows but can contain at most 1 row',summary['reason'])
        if match and int(match.group(1))>1:
            summary['assembly_rows']=int(match.group(1))
            summary['metadata_validation']='assembly_table_row_count'
    return summary

def scan(engine,sample,dir_path,sha256):
    try:
        result=run_isolated(IMAGE,sample,command(engine),timeout=TIMEOUT,memory_mb=MEMORY_MB,
            max_output=MAX_REPORT+1024*1024,stream_limits=(MAX_REPORT,1024*1024),raw=True)
        if result.returncode:
            return 'failed',None,f'{engine} exit {result.returncode}: '+result.stderr.decode('utf-8','replace')[-700:]
        summary=parse_report(result.stdout,engine,sha256)
        checkpoint()
        _write_raw(dir_path/REPORTS[engine],result.stdout)
        return summary['status'],summary,summary['reason']
    except ContainerCleanupError:
        raise
    except subprocess.TimeoutExpired:
        return 'partial',None,f'{engine} hit the {TIMEOUT}-second container limit.'
    except (ContainerError,OSError,ValueError,TypeError,KeyError,RecursionError) as error:
        return 'failed',None,str(error)[:800]

def aggregate(statuses):
    if not statuses:
        return 'unsupported'
    if all(s=='reported' for s in statuses):
        return 'reported'
    if all(s=='unsupported' for s in statuses):
        return 'unsupported'
    if all(s=='failed' for s in statuses):
        return 'failed'
    return 'partial'

def run_managed(sample,output_dir,metadata,images,save):
    statuses=[]
    for index,key in enumerate(ENGINES):
        checkpoint()
        report_stage('speakeasy',detail=f'Managed emulation · {key}',fraction=index/len(ENGINES))
        metadata[f'{key}_status']='running'
        metadata.pop(f'{key}_error',None)
        metadata.pop(f'{key}_summary',None)
        save()
        try:
            status,summary,reason=scan(key,sample,output_dir,metadata['sha256'])
        except ContainerCleanupError as error:
            metadata[f'{key}_status']='failed'
            metadata[f'{key}_error']=str(error)[:800]
            metadata['managed_emulation_status']='failed'
            metadata['emulation_status']='failed'
            save()
            raise
        metadata[f'{key}_status']=status
        if summary is not None:
            metadata[f'{key}_summary']=summary
            if images:
                metadata.setdefault('analysis_engines',{})[key]=images['speakeasy']
        if status!='reported':
            metadata[f'{key}_error']=reason
        statuses.append(status)
        save()
    return aggregate(statuses)
