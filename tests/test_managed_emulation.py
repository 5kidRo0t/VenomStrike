# SPDX-License-Identifier: GPL-3.0-or-later
"""Managed adapter contracts; no native sample execution."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from modules import managed_emulation as managed, scoring_engine
from modules.container_manager import ContainerCleanupError
from modules.update_tools import managed_entry_fixture

def raw_report(engine, sha, status='reported', **kwargs):
    data = {'schema':1,'tool':engine,'sha256':sha,'version':managed.VERSIONS[engine],
            'details':{'status':status,'reason':'Synthetic test','entry_token':0x06000001,
                       'instructions':2,'method_calls':0,'return_i32':42}}
    if engine=='dotscope':
        data['details'].update(stub_calls=0, exceptions=0, file_operations=0, assembly_loads=0, hooks={})
    else:
        data['source_revision']=managed.DOTNETUTILS_REVISION
        data['details']['calls']={}
    data['details'].update(kwargs)
    return json.dumps(data).encode()

class ManagedTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.sample=self.root/'fixture'
        self.sample.write_bytes(managed_entry_fixture())
        self.sha=hashlib.sha256(self.sample.read_bytes()).hexdigest()

    def test_identity_validation_and_execution_counts(self):
        for key in managed.ENGINES:
            summary=managed.parse_report(raw_report(key,self.sha),key,self.sha)
            self.assertEqual(summary['return_i32'],42)
            self.assertEqual(summary['instructions'],2)
            for raw in (raw_report(key,'0'*64),raw_report(key,self.sha,instructions=0),
                        raw_report(key,self.sha,entry_token=1), raw_report(key,self.sha,method_calls=True)):
                with self.assertRaises(ValueError):
                    managed.parse_report(raw,key,self.sha)
        invalid=json.loads(raw_report('dotnetutils',self.sha))
        invalid['source_revision']='fake'
        with self.assertRaises(ValueError):
            managed.parse_report(json.dumps(invalid).encode(),'dotnetutils',self.sha)

    def test_simulated_ui_calls_and_unsupported_api(self):
        name='System.Windows.Forms.Application.EnableVisualStyles'
        raw=raw_report('dotnetutils',self.sha,method_calls=1,calls={name:1},
                       simulated_ui_calls={name:1})
        summary=managed.parse_report(raw,'dotnetutils',self.sha)
        self.assertEqual(summary['simulated_ui_calls'],{name:1})
        for invalid in ({'System.IO.File.Delete':1},{name:2},{name:True},{name:0}):
            with self.assertRaises(ValueError):
                managed.parse_report(raw_report('dotnetutils',self.sha,method_calls=1,calls={name:1},
                                                simulated_ui_calls=invalid),'dotnetutils',self.sha)
        reason="EmulatorExecutionException: unknown static function called 0xa000001 b'System.Windows.Forms.Application.EnableVisualStyles'"
        legacy=managed.parse_report(raw_report('dotnetutils',self.sha,'partial',reason=reason,
                    method_calls=1),'dotnetutils',self.sha)
        self.assertEqual(legacy['unsupported_api'],name)
        self.assertEqual(legacy['simulated_ui_calls'],{})

    def test_dotscope_metadata_diagnostic_without_evidence_inflation(self):
        reason='Validation failed: Assembly table contains 2 rows but can contain at most 1 row'
        summary=managed.parse_report(raw_report('dotscope',self.sha,'failed',reason=reason,
                       instructions=0,entry_token=None,return_i32=None),'dotscope',self.sha)
        self.assertEqual(summary['assembly_rows'],2)
        self.assertEqual(summary['metadata_validation'],'assembly_table_row_count')
        self.assertEqual(summary['instructions'],0)
        data={'sha256':self.sha,'clamav':{'status':'undetected'},
              'dotscope_status':'failed','dotscope_summary':summary}
        self.assertEqual(scoring_engine.local_score(data)['score'],0)

    def test_two_independent_engines_and_stored_report(self):
        meta={'sha256':self.sha}
        def runner(image,sample,command,**opts):
            self.assertEqual(opts['timeout'],managed.TIMEOUT)
            self.assertEqual(opts['memory_mb'],managed.MEMORY_MB)
            key=next(key for key in managed.ENGINES if command==managed.command(key))
            if key=='dotscope':
                raise subprocess.TimeoutExpired(command,managed.TIMEOUT)
            return subprocess.CompletedProcess(command,0,raw_report(key,self.sha),b'')
        with patch.object(managed,'run_isolated',side_effect=runner) as run:
            self.assertEqual(managed.run_managed(self.sample,self.root,meta,{'speakeasy':{'id':'test'}},lambda:None),'partial')
        self.assertEqual(run.call_count,2)
        self.assertEqual(meta['dotscope_status'],'partial')
        self.assertEqual(meta['dotnetutils_status'],'reported')
        self.assertTrue((self.root/'dotnetutils.json').is_file())
        self.assertFalse((self.root/'dotscope.json').exists())
        (self.root/'dotnetutils.json').unlink()
        self.assertEqual(meta['dotnetutils_summary']['instructions'],2)

    def test_failed_cleanup_stops_next_engine(self):
        meta={'sha256':self.sha}
        with patch.object(managed,'run_isolated',side_effect=ContainerCleanupError('fixture')) as run:
            with self.assertRaises(ContainerCleanupError):
                managed.run_managed(self.sample,self.root,meta,{},lambda:None)
        self.assertEqual(run.call_count,1)
        self.assertEqual(meta['dotscope_status'],'failed')
        self.assertEqual(meta['emulation_status'],'failed')

    def test_score_boundaries_and_managed_coverage(self):
        for score,expected in ((0,'unknown'),(2.9,'unknown'),(3,'suspicious'),(6.9,'suspicious'),(7,'malicious'),(10,'malicious')):
            self.assertEqual(scoring_engine.score_verdict(score),expected)
            meta={'cape_status':'reported','cape_summary':{'detections':{'malscore':score}}}
            self.assertEqual(scoring_engine.assessment(meta)['verdict'],'unknown')
            self.assertIsNone(scoring_engine.assessment(meta)['score'])
        meta={'sha256':self.sha,'clamav':{'status':'undetected'},'dotscope_status':'reported',
              'dotscope_summary':managed.parse_report(raw_report('dotscope',self.sha),'dotscope',self.sha)}
        score=scoring_engine.local_score(meta)
        self.assertEqual(score['score'],0)
        self.assertIn('Dotscope CIL emulation',score['coverage'])

    def test_synthetic_entry_fixture_is_managed(self):
        from containers.inspect_pe import inspect_pe
        for args in (False,True):
            self.sample.write_bytes(managed_entry_fixture(args))
            self.assertEqual(inspect_pe(self.sample)['clr'],'il_only')
