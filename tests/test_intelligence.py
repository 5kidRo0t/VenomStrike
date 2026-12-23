# SPDX-License-Identifier: GPL-3.0-or-later
"""Routing, reports and risk-policy regression tests using inert fixtures."""
import hashlib
import json
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import patch

from modules import analyzer_registry, scoring_engine
from modules.analyzers import intelligence as intel
from modules.analyzers import capa, managed_static
from tests.test_managed_static import cil_report
from modules.update_tools import managed_metadata_fixture
from tests.test_capa import fixture

def details_for(tool, model='Win32', score=.99):
    return {
        'ember': {'model':model,'model_sha256':intel.MODEL_HASHES[model],
                  'source_revision':intel.SOURCE,'feature_version':3,'feature_count':2568,
                  'score':score,'lightgbm_version':'4.7.0'},
        'die':{'findings':[{'type':'Compiler','name':'Example','version':'1','info':''}],'finding_count':1},
        'lief':{'sections':[{'name':'.example','flags':['MEM_EXECUTE','MEM_WRITE']}],
                'section_count':1,'import_library_count':0,'overlay_size':0,'entrypoint':4096,
                'dll_flags':[],'has_signatures':False,'has_tls':False,'has_resources':False,'has_relocations':False},
        'authenticode':{'verification':'unsigned','certificate_table_size':0},
        'dotnet':{'table_counts':dict.fromkeys(('Assembly','AssemblyRef','TypeDef','TypeRef','MethodDef','MemberRef','ImplMap','ManifestResource','ModuleRef'),1),
                  'assembly':['Example'],'references':[],'native_modules':[],'pinvoke_names':[],'resources':[],
                  'metadata_version':'v4.0.30319'},
    }[tool]

def report(tool, sha, model='Win32', score=.99):
    return json.dumps({'schema':1,'tool':tool,'sha256':sha,'version':'1',
                       'details':details_for(tool,model,score)}).encode()

class IntelTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.sample = self.root/'inert.bin'
        self.sample.write_bytes(b'harmless fixture')
        self.sha=hashlib.sha256(self.sample.read_bytes()).hexdigest()

    def test_routing(self):
        for pe, expected in (
                ({'clr':'none','architecture':'x86'},'Win32'),({'clr':'none','architecture':'x64'},'Win64'),
                ({'clr':'il_only','architecture':'x86'},'Dot_Net'),({'clr':'mixed_or_native','architecture':'x64'},'Dot_Net'),
                ({'clr':'unknown','architecture':'x86'},'PE'),({'clr':'none','architecture':'ARM64'},'PE'),({},'PE')):
            self.assertEqual(intel.select_model(pe),expected)

    def test_projection_and_provenance(self):
        for key in intel.LABELS:
            result = intel.parse_report(report(key,self.sha),key,self.sha,'Win32' if key=='ember' else None)
            self.assertEqual(result['tool'],key)
            self.assertEqual(result['sha256'],self.sha)
        value=json.loads(report('ember',self.sha))
        value['details']['model_sha256']='0'*64
        with self.assertRaises(ValueError):
            intel.parse_report(json.dumps(value).encode(),'ember',self.sha,'Win32')
        with self.assertRaises(ValueError):
            intel.parse_report(report('ember',self.sha),'ember','0'*64,'Win32')
        with self.assertRaises(ValueError):
            intel.parse_report(report('ember',self.sha),'ember',self.sha,'Win64')
        with self.assertRaises(ValueError):
            intel.parse_report(report('ember',self.sha,score=1.5),'ember',self.sha,'Win32')

    def test_registry_independent_stages_and_delete(self):
        for clr, model, expected in [('none','Win32',False),('il_only','Dot_Net',True),('mixed_or_native','Dot_Net',True)]:
            with self.subTest(clr=clr):
                meta={'sha256':self.sha,'pe':{'clr':clr,'architecture':'x86'}}
                images={'static':{'id':clr}}
                called=[]
                def mock_run(image,sample,command,**kwargs):
                    tool=command[2]
                    called.append(tool)
                    if tool=='ember':
                        self.assertEqual(command[-1], model)
                    self.assertEqual(kwargs['memory_mb'],intel.MEMORY_MB)
                    return subprocess.CompletedProcess(command,0,report(tool,self.sha,model),b'')
                def mock_managed(image,sample,command,**kwargs):
                    tool='cil' if command[1]=='/opt/inspect_cil.py' else 'ilspy'
                    called.append(tool)
                    raw=cil_report(self.sha) if tool=='cil' else b'class C {}'
                    return subprocess.CompletedProcess(command,0,raw,b'')
                caparaw=json.dumps(fixture(self.sha)).encode()
                with patch.object(capa,'run_isolated',return_value=subprocess.CompletedProcess([],0,caparaw,b'')), patch.object(intel,'run_isolated',side_effect=mock_run), patch.object(managed_static,'run_isolated',side_effect=mock_managed):
                    self.assertTrue(analyzer_registry.run_structured(self.sample,self.root,meta,images,lambda:None))
                    self.assertEqual('dotnet' in called,expected)
                    self.assertEqual('cil' in called,expected)
                    self.assertEqual('ilspy' in called,expected)
                    self.assertEqual(meta['dotnet_status'],'completed' if expected else 'not_applicable')
                    before=meta['ember_summary'].copy()
                    self.assertFalse((self.root/'ember.json').exists())
                    called.clear()
                    self.assertTrue(analyzer_registry.run_structured(self.sample,self.root,meta,images,lambda:None))
                    self.assertEqual(called,[])
                    self.assertEqual(before,meta['ember_summary'])
                    self.assertFalse((self.root/'ember.json').exists())
                self.assertEqual(scoring_engine.local_score(meta)['verdict'],'suspicious')

    def test_timeout_does_not_replace_previous_result(self):
        successful=subprocess.CompletedProcess([],0,report('ember',self.sha),b'')
        pe={'clr':'none','architecture':'x86'}
        with patch.object(intel,'run_isolated',return_value=successful):
            status, summary, msg=intel.scan('ember',self.sample,self.root,self.sha,pe)
        self.assertEqual(status,'completed')
        with patch.object(intel,'run_isolated',side_effect=subprocess.TimeoutExpired('fixture',120)):
            status,summary,msg=intel.scan('ember',self.sample,self.root,self.sha,pe)
        self.assertEqual(status,'timeout')
        self.assertIsNone(summary)
        self.assertFalse((self.root/'ember.json').exists())

    def test_score_model_and_capabilities_correlation_without_cape_priority(self):
        summary=intel.parse_report(report('ember',self.sha),'ember',self.sha,'Win32')
        data={'sha256':self.sha,'pe':{'clr':'none','architecture':'x86'},'ember_status':'completed','ember_summary':summary,
              'capa_status':'completed','capa_summary':{'schema':1,'sha256':self.sha,'capabilities':[
               {'category':name} for name in ('anti-analysis','data-manipulation','load-code')]}}
        risk=scoring_engine.local_score(data)
        self.assertEqual(risk['score'],8.0)
        self.assertEqual(risk['verdict'],'malicious')
        data['clamav']={'status':'undetected'}
        self.assertEqual(scoring_engine.local_score(data)['score'],8.0)
        data['cape_status']='reported'
        data['cape_summary']={'detections':{'malscore':0,'malstatus':'unknown'}}
        self.assertEqual(scoring_engine.assessment(data)['score'],8.0)
        self.assertEqual(scoring_engine.assessment(data)['source'],'VenomStrike')
        data['cape_status']='not_requested'
        data['ember_status']='failed'
        self.assertEqual(scoring_engine.local_score(data)['score'],2.0)
        data['capa_status']='failed'
        self.assertEqual(scoring_engine.local_score(data)['score'],0)
        self.assertEqual(scoring_engine.local_score(data)['verdict'],'unknown')

    def test_partial_capa_correlations_and_score_threshold(self):
        summary=intel.parse_report(report('ember',self.sha,'Dot_Net',1.0),'ember',self.sha,'Dot_Net')
        sample={'sha256':self.sha,'pe':{'clr':'il_only','architecture':'x86',
                  'sections':[{'entropy':7.8,'raw_size':8000}]},
                'ember_status':'completed','ember_summary':summary,
                'capa_status':'partial','capa_summary':{'schema':1,'sha256':self.sha,
                 'capabilities':[{'category':'anti-analysis'},{'category':'load-code'}]}}
        risk=scoring_engine.local_score(sample)
        self.assertEqual((risk['score'],risk['verdict']),(7.0,'malicious'))
        self.assertIn('capa inferred static capabilities (partial)',risk['coverage'])
        sample['cape_status']='reported'
        sample['cape_summary']={'detections':{'malscore':0,'malstatus':'unknown'}}
        self.assertEqual(scoring_engine.assessment(sample)['verdict'],'malicious')

    def test_managed_fixture_is_not_executable_program(self):
        from containers.inspect_pe import inspect_pe
        self.sample.write_bytes(managed_metadata_fixture())
        self.assertEqual(inspect_pe(self.sample)['clr'],'il_only')
