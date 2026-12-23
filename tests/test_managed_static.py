# SPDX-License-Identifier: GPL-3.0-or-later
"""Static analyzer contracts and real parser tests on synthetic CLR bytes only."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from modules.analyzers import managed_static as managed
from modules.update_tools import managed_entry_fixture, native_header_fixture
from modules.container_manager import STATIC_IMAGE, ContainerCleanupError
from modules import scoring_engine

def cil_report(digest, *, malformed=False):
    return json.dumps({'schema':1,'sha256':digest,'tool':'cil','version':managed.DN_CIL_VERSION,
        'dnfile_version':'0.18.0','details':{'method_count':1,'methods_examined':1,'methods_disassembled':1,
        'no_cil_body':0,'method_errors':0,'instruction_count':2,'assembly_rows':2 if malformed else 1,
        'limitations':['Nonconforming CLR metadata'] if malformed else [],'calls':[],
        'methods':[{'instructions':[[0,'ldc.i4.s','42'],[2,'ret','']]}]}}).encode()

class StaticTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.sample=self.root/'safe.txt'
        self.sample.write_bytes(b'Inert fixture')
        self.sha=hashlib.sha256(self.sample.read_bytes()).hexdigest()

    def test_isolated_static_results_and_error_independence(self):
        with patch.object(managed,'run_isolated',side_effect=[
            subprocess.CompletedProcess([],0,cil_report(self.sha,malformed=True),b''),
            subprocess.CompletedProcess([],1,b'',b'Invalid metadata')]) as run:
            status,summary,reason=managed.scan('cil',self.sample,self.root,self.sha)
            self.assertEqual(status,'partial')
            self.assertEqual(summary['instruction_count'],2)
            self.assertTrue(reason)
            self.assertEqual(managed.scan('ilspy',self.sample,self.root,self.sha)[0],'failed')
            self.assertTrue((self.root/'cil.json').exists())
            self.assertFalse((self.root/'ilspy.txt').exists())
        self.assertEqual(run.call_args.args[0],STATIC_IMAGE)
        self.assertEqual(run.call_args.kwargs['memory_mb'],managed.MEMORY_MB)
        self.assertIn('--disable-updatecheck',managed.command('ilspy'))
        self.assertEqual(managed.command('ilspy')[1],'/opt/ilspy/ilspycmd.dll')

    def test_invalid_identity_and_counts_rejected(self):
        with self.assertRaises(ValueError):
            managed.parse_cil(cil_report(self.sha),'0'*64)
        bad=json.loads(cil_report(self.sha))
        bad['details']['instruction_count']=3
        with self.assertRaises(ValueError):
            managed.parse_cil(json.dumps(bad).encode(),self.sha)
        with self.assertRaises(ValueError):
            managed.parse_ilspy(b'',self.sha)

    def test_timeout_and_cleanup_failure(self):
        with patch.object(managed,'run_isolated',side_effect=subprocess.TimeoutExpired([],120)):
            self.assertEqual(managed.scan('ilspy',self.sample,self.root,self.sha)[0],'timeout')
        with patch.object(managed,'run_isolated',side_effect=ContainerCleanupError('fixture')):
            with self.assertRaises(ContainerCleanupError):
                managed.scan('cil',self.sample,self.root,self.sha)

    def test_does_not_inflate_risk_score(self):
        base={'sha256':self.sha,'clamav':{'status':'undetected'}}
        old=scoring_engine.local_score(base)
        base.update(cil_status='completed',cil_summary=managed.parse_cil(cil_report(self.sha),self.sha),
                    ilspy_status='completed',ilspy_summary=managed.parse_ilspy(b'class C {}',self.sha))
        score=scoring_engine.local_score(base)
        self.assertEqual(score['score'],old['score'])
        self.assertIn('Static CIL disassembly',score['coverage'])

    @unittest.skipUnless(importlib.util.find_spec('dnfile') and importlib.util.find_spec('dncil'),
                        'dnfile/dncil installed in static image; run integration test with parser packages locally')
    def test_real_cil_parser_normal_malformed_and_call_metadata(self):
        from containers.inspect_cil import disassemble
        for kwargs in ({},{'duplicate_assembly':True},{'ui_call':'unknown'}):
            self.sample.write_bytes(managed_entry_fixture(**kwargs))
            data=disassemble(self.sample)
            self.assertEqual(data['methods_disassembled'],1)
            self.assertEqual(data['method_errors'],0)
            self.assertEqual(data['instruction_count'],3 if kwargs.get('ui_call') else 2)
            self.assertEqual(data['methods'][0]['instructions'][-1][1],'ret')
            if kwargs.get('duplicate_assembly'):
                self.assertEqual(data['assembly_rows'],2)
                self.assertTrue(data['limitations'])
            if kwargs.get('ui_call'):
                self.assertIn('UnknownSmokeMethod',data['calls'][0]['target'])
        self.sample.write_bytes(native_header_fixture())
        with self.assertRaises(ValueError):
            disassemble(self.sample)
