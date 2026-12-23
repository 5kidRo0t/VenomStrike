# SPDX-License-Identifier: GPL-3.0-or-later
"""Regression tests for the unified score, with inert synthetic reports only."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from modules.scoring_engine import assessment, local_score, emulation_scoring_summary
from modules.risk_sources import cape_execution, text_evidence
from modules.cape_parser import parse_report
from modules.analyzers import intelligence as intel
from modules import sample_repository

SHA = 'a' * 64
NAME = 'fixture.dll'

def cape_report(failure=True, unrelated=False):
    name = 'dependency.dll' if unrelated else NAME
    call = {'api':'LdrLoadDll','status':not failure,
            'return':'0xffffffffc000007b' if failure else '0x00000000',
            'arguments':[{'name':'FileName','value':'C:\\Temp\\'+name}]}
    return {'target':{'file':{'sha256':SHA,'name':NAME,'type':'PE32+ executable (DLL)','yara':[],'clamav':[]}},
            'info':{'package':'dll','route':'none','timeout':False},
            'behavior':{'processes':[{'process_name':'rundll32.exe','calls':[call]}]},
            'malscore':1.2,'malstatus':'Clean','signatures':[]}

def emu_report():
    return {'sha256':SHA,'runs':[{'events':[{'event':'api','api_name':'kernel32.'+api}
        for api in ('FindResourceA','LoadResource','LockResource','HeapAlloc','GetTickCount',
                    'GetSystemMetrics','GetUserNameW')]}]}

def sample(report=None):
    value={'sha256':SHA,'pe':{'architecture':'x64','clr':'none','type':'DLL'},
           'clamav':{'status':'undetected'},'yara_status':'COMPLETED'}
    if report:
        value.update(cape_status='reported',cape_summary=parse_report(report))
    return value

def with_local_evidence(value):
    value.update(capa_status='completed',capa_summary={'schema':1,'sha256':SHA,
        'capabilities':[{'category':c,'scope':'function'} for c in ('anti-analysis','data-manipulation','load-code')]},
        speakeasy_status='partial',speakeasy_summary={'scoring':emulation_scoring_summary(emu_report())},
        hextopsy={'floss':'COMPLETED','strings':'COMPLETED'})
    text = 'Fresh NTDLL found\nFailed to load embedded payload\nThreadpool execution failed\n'
    value['text_scoring']={tool:{**text_evidence(text),'sha256':SHA} for tool in ('floss','strings')}
    return value

class UnifiedRiskTests(unittest.TestCase):
    def test_failed_load_low_cape_does_not_hide_local_indicators(self):
        value=with_local_evidence(sample(cape_report()))
        risk=assessment(value)
        self.assertEqual((risk['source'],risk['score'],risk['verdict']),('VenomStrike',4.3,'suspicious'))
        self.assertEqual(risk['cape']['execution'],'load_failed')
        self.assertEqual(risk['cape']['score'],1.2)
        self.assertEqual(risk['coverage_level'],'limited')
        self.assertIn('0xC000007B',risk['cape']['load_errors'])
        self.assertEqual(risk['score'],local_score(value)['score'])
        self.assertTrue(any(row['corroboration'] for row in risk['evidence']))

    def test_unrelated_failure_not_target_and_success_overrides_failure(self):
        self.assertEqual(cape_execution(cape_report(unrelated=True))['state'],'unconfirmed')
        success=cape_report(failure=False)
        self.assertEqual(cape_execution(success)['state'],'loaded')
        success['behavior']['processes'][0]['calls'] += cape_report()['behavior']['processes'][0]['calls']
        self.assertEqual(cape_execution(success)['state'],'loaded')

    def test_report_only_not_observation_and_no_clean(self):
        report=cape_report()
        report['behavior']['processes']=[]
        report['malscore']=10
        report['malstatus']='Malicious'
        value=sample(report)
        self.assertEqual(assessment(value)['score'],0)
        self.assertEqual(assessment(value)['verdict'],'unknown')
        self.assertEqual(assessment(value)['cape']['execution'],'no_activity')

    def test_cape_aggregate_contributes_only_when_target_loaded(self):
        report=cape_report(failure=False)
        report['malscore']=10
        risk=assessment(sample(report))
        self.assertEqual((risk['score'],risk['verdict']),(4.0,'suspicious'))
        report['malscore']=0
        self.assertEqual(assessment(sample(report))['score'],0)

    def test_detection_and_behavior_deduplicate_across_tools(self):
        report=cape_report(failure=False)
        report['target']['file']['clamav']=['Example.Signature']
        report['target']['file']['yara']=[{'name':'same_rule'}]
        sig={'name':'injection_example','categories':['injection'],'severity':3,'confidence':100,'weight':1}
        report['signatures']=[sig]*20
        report['malscore']=9.5
        value=sample(report)
        value.update(clamav={'status':'detected'},yara_matches=['same_rule /input/sample.exe'],
                     speakeasy_status='partial',speakeasy_summary={'scoring':{'version':2,
                      'sha256':SHA,'observed_api_events':True,'signals':['remote_memory_activity','process_memory_read']}})
        risk=assessment(value)
        self.assertEqual(risk['score'],10)
        self.assertEqual(len(risk['evidence']),2)
        self.assertEqual(risk['evidence'][0]['points'],8)
        self.assertEqual(risk['evidence'][1]['points'],2)
        self.assertEqual(risk['evidence'][1]['candidate_points'],3)

    def test_generic_signatures_and_overlay_not_malicious(self):
        report=cape_report(failure=False)
        report['signatures']=[{'name':name,'severity':2,'confidence':100,'weight':1,'categories':[category]}
            for name,category in [('overlay','obfuscation'),('contains_pe_overlay','static'),('invalid_authenticode_signature','static'),
            ('privilege_elevation_check','privilege_escalation')]]*30
        self.assertEqual(assessment(sample(report))['score'],0)

    def test_artifact_counts_not_scored_but_named_payload_match_is(self):
        report=cape_report(failure=False)
        report['CAPE']={'payloads':[{'sha256':'b'*64}]*100}
        self.assertEqual(assessment(sample(report))['score'],0)
        report['CAPE']['payloads'][0]['cape_yara']=[{'name':'example'}]
        self.assertEqual(assessment(sample(report))['score'],4)

    def test_file_scope_string_not_code_evidence(self):
        value=sample()
        value.update(capa_status='completed',capa_summary={'schema':1,'sha256':SHA,'capabilities':[
            {'category':'anti-analysis','scope':'file'},{'category':'data-manipulation','scope':'function'},
            {'category':'load-code','scope':'function'}]})
        self.assertEqual(assessment(value)['score'],0)

    def test_single_diagnostic_or_stderr_not_scored(self):
        value=sample()
        value.update(hextopsy={'floss':'COMPLETED'},text_scoring={'floss':{
            **text_evidence('Failed to load embedded payload\n--- STDERR ---\nFresh NTDLL\nThreadpool execution failed'), 'sha256':SHA}})
        self.assertEqual(assessment(value)['score'],0)
        self.assertEqual(text_evidence('ordinary text')['signals'],[])

    def test_untrusted_or_stale_projections_do_not_score(self):
        value=with_local_evidence(sample(cape_report(failure=False)))
        value['capa_summary']['sha256']='b'*64
        value['speakeasy_summary']['scoring']['sha256']='b'*64
        for projected in value['text_scoring'].values():
            projected['sha256']='b'*64
        self.assertEqual(assessment(value)['score'],0)
        value['cape_summary']['file_information']['sha256']='b'*64
        self.assertIsNone(assessment(value)['cape'])

    def test_ember_valid_model_remains_visible_and_capped(self):
        value=with_local_evidence(sample(cape_report()))
        value.update(ember_status='completed',ember_summary={'schema':1,'sha256':SHA,'model':'Win64',
            'model_sha256':intel.MODEL_HASHES['Win64'],'source_revision':intel.SOURCE,'feature_version':3,'score':.99})
        self.assertEqual(assessment(value)['score'],10)
        self.assertEqual(assessment(value)['ember']['score'],.99)
        value['ember_summary']['model_sha256']='bad'
        risk=assessment(value)
        self.assertEqual(risk['score'],4.3)
        self.assertIsNone(risk['ember'])

    def test_legacy_projection_cache_and_retention(self):
        from modules.sample_view import retain_projection
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            directory=root/SHA
            directory.mkdir()
            value=with_local_evidence(sample(cape_report()))
            value['cape_summary'].pop('scoring')
            value.pop('text_scoring')
            value['speakeasy_summary']={'scoring':{'version':1,'observed_api_events':True,'signals':[]}}
            (directory/'metadata.json').write_text(json.dumps(value))
            (directory/'cape.json').write_text(json.dumps(cape_report()))
            (directory/'speakeasy.json').write_text(json.dumps(emu_report()))
            for tool in ('floss','strings'):
                (directory/(tool+'.txt')).write_text('Fresh NTDLL\nFailed to load embedded payload\nThreadpool execution failed')
            with patch.object(sample_repository,'MALWARE_DIR',root):
                first=assessment(sample_repository.get_sample(SHA))
                self.assertEqual(first['score'],4.3)
                for fname in ('cape.json','speakeasy.json','floss.txt','strings.txt'):
                    self.assertTrue((directory/(fname+'.risk.json')).is_file())
                second=assessment(sample_repository.get_sample(SHA))
                self.assertEqual(first,second)
                retain_projection(directory,'cape.json',cape_execution,cache_suffix='.risk.json',projection_version=1)
                (directory/'cape.json').unlink()
                self.assertEqual(assessment(sample_repository.get_sample(SHA))['cape']['execution'],'load_failed')

if __name__ == '__main__':
    unittest.main()
