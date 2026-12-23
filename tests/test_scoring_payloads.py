# SPDX-License-Identifier: GPL-3.0-or-later
"""Scoring and artifact tests with synthetic metadata and inert text files."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import venomstrike
from modules import sample_repository, artifact_manager
from modules.scoring_engine import assessment, local_score, emulation_scoring_summary
from modules.speakeasy_parser import parse_report
from modules.sample_view import build_view
from modules.archive_manager import verify_archive
from tests.payload_fixtures import simulated_bundle


def record_for(raw, name='fixture'):
    return {'sha256':hashlib.sha256(raw).hexdigest(),
            'sha512':hashlib.sha512(raw).hexdigest(),
            'name':name, 'size':len(raw)}


class LocalScoringTests(unittest.TestCase):
    def test_unavailable_not_zero(self):
        risk = assessment({'clamav':{'status':'error'},'yara_status':'PARTIAL',
                           'yara_matches':['ERROR [rule.yar]: invalid rule']})
        self.assertIsNone(risk['score'])
        self.assertEqual(risk['verdict'],'unknown')

    def test_negative_scan_unknown_not_clean(self):
        risk = assessment({'clamav':{'status':'undetected'}, 'yara_status':'COMPLETED'})
        self.assertEqual(risk['score'], 0.0)
        self.assertEqual(risk['source'],'VenomStrike')
        self.assertEqual(risk['verdict'],'unknown')

    def test_signature_duplicates_not_inflated(self):
        sample = {'clamav':{'status':'detected','signatures':['SyntheticDetection']*100},
                  'yara_status':'COMPLETED','yara_matches':['one /input/sample.exe','one /input/sample.exe',
                                                           'two /input/sample.exe']}
        risk = assessment(sample)
        self.assertEqual(risk['score'],8.0)
        self.assertEqual(risk['verdict'],'malicious')

    def test_yara_errors_and_partial_not_counted_as_matches(self):
        sample = {'yara_status':'PARTIAL','yara_matches':['ERROR [broken.yar]: bad output\nfake /input/sample.exe',
                                                        'valid_rule /input/sample.exe','valid_rule /input/sample.exe']}
        self.assertEqual(local_score(sample)['score'],4.0)
        self.assertEqual(local_score(sample)['verdict'],'suspicious')

    def test_section_entropy_weak_only(self):
        risk = assessment({'pe':{'sections':[{'entropy':7.9,'raw_size':8000}]*10}})
        self.assertEqual(risk['score'],0.5)
        self.assertEqual(risk['verdict'],'unknown')

    def test_valid_cape_zero_cannot_override_local_detection(self):
        sample = {'cape_status':'reported','cape_summary':{'detections':{'malscore':0,'malstatus':'clean'}},
                  'clamav':{'status':'detected'}}
        risk = assessment(sample)
        self.assertEqual((risk['source'],risk['score']),('VenomStrike',8.0))
        self.assertEqual(risk['verdict'],'malicious')

    def test_invalid_missing_or_stale_cape_uses_local(self):
        for value in (None, float('nan'), float('inf'), -1, 11, True, '7.5'):
            with self.subTest(value=value):
                risk = assessment({'cape_status':'reported','cape_summary':{'detections':{'malscore':value}},
                                   'clamav':{'status':'detected'}})
                self.assertEqual((risk['source'],risk['score']),('VenomStrike',8.0))
        risk = assessment({'cape_status':'failed','cape_summary':{'detections':{'malscore':10}},
                           'clamav':{'status':'undetected'}})
        self.assertEqual(risk['score'],0.0)

    def test_emulation_metadata_and_correlation(self):
        report = {'runs':[{'events':[{'event':'api','api_name':name} for name in
                                     ['kernel32.VirtualAllocEx','kernel32.WriteProcessMemory','kernel32.CreateRemoteThread']]}]}
        _, summary = parse_report(json.dumps(report).encode())
        risk = assessment({'speakeasy_status':'reported','speakeasy_summary':summary})
        self.assertEqual(risk['score'],2.5)
        self.assertEqual(risk['verdict'],'unknown')
        split = {'runs':[{'events':[{'event':'api','api_name':name}]} for name in
                         ['VirtualAllocEx','WriteProcessMemory','CreateRemoteThread']]}
        self.assertEqual(emulation_scoring_summary(split)['signals'],[])

    def test_score_cap_and_emulation_failure(self):
        summary = {'scoring':{'version':1,'observed_api_events':True,
                              'signals':['remote_memory_activity','service_configuration','process_memory_read']}}
        sample = {'clamav':{'status':'detected'},'speakeasy_status':'reported','speakeasy_summary':summary}
        self.assertEqual(assessment(sample)['score'],10.0)
        sample['speakeasy_status'] = 'failed'
        self.assertEqual(assessment(sample)['score'],8.0)


class PayloadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = self.root/'output'
        self.output.mkdir()
        self.dropped = record_for(b'harmless deposited data')
        self.payload = record_for(b'harmless payload fixture')
        self.entries = [('CAPE/'+self.payload['sha256'], b'harmless payload fixture'),
                        ('CAPE/'+self.dropped['sha256'], b'harmless deposited data')]

    def preserve(self,report):
        with patch.object(artifact_manager,'open_payload_bundle',
                          side_effect=simulated_bundle(self.entries)) as bundle:
            result = artifact_manager.preserve_artifacts(report,1,self.output)
            self.bundle_calls = bundle.call_count
            return result

    def test_payload_only_and_deduplication(self):
        result = self.preserve({'dropped':[self.dropped,self.payload],
                                'CAPE':{'payloads':[self.payload,self.payload]}})
        digest = self.payload['sha256']
        self.assertEqual(list(result),[digest])
        self.assertEqual(result[digest]['kind'],'payload')
        verify_archive(self.output/'artifacts'/(digest+'.zip'),digest,self.payload['sha512'],self.payload['size'])
        self.assertFalse((self.output/'artifacts'/(self.dropped['sha256']+'.zip')).exists())

    def test_no_payload_no_directory(self):
        self.assertEqual(self.preserve({'dropped':[self.dropped]}),{})
        self.assertFalse((self.output/'artifacts').exists())
        self.assertEqual(self.bundle_calls,0)

    def test_limit_is_deliberate_skip(self):
        with patch.object(artifact_manager,'MAX_FILE',1):
            result = self.preserve({'CAPE':{'payloads':[self.payload]}})
        self.assertEqual(result[self.payload['sha256']]['status'],'skipped')
        self.assertEqual(self.bundle_calls,0)

    def test_missing_payload_is_unavailable_not_skip(self):
        self.entries = [('CAPE/'+self.dropped['sha256'], b'harmless deposited data')]
        result = self.preserve({'CAPE':{'payloads':[self.payload]}})
        self.assertEqual(result[self.payload['sha256']]['status'],'unavailable')

    def test_deduplicated_payload_omitted_from_bundle_is_retained(self):
        digest = self.payload['sha256']
        self.entries = []
        result = self.preserve({'dropped':[self.payload],'CAPE':{'payloads':[self.payload]}})
        self.assertEqual(result[digest]['status'],'unavailable')
        self.assertIn('absent',result[digest]['reason'])

    def test_reuses_previously_verified_archive_without_api(self):
        report = {'CAPE':{'payloads':[self.payload]}}
        self.assertEqual(self.preserve(report)[self.payload['sha256']]['status'],'verified')
        self.assertEqual(self.bundle_calls,1)
        self.assertEqual(self.preserve(report)[self.payload['sha256']]['status'],'verified')
        self.assertEqual(self.bundle_calls,0)


class WebIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.repo = root/'Malware_Info'
        self.repo.mkdir()
        self.sample = record_for(b'harmless sample','fixture.exe')
        self.sample.update(filename='fixture.exe',clamav={'status':'undetected'},yara_status='COMPLETED',
                           yara_matches=[],speakeasy_status='reported')
        self.directory = self.repo/self.sample['sha256']
        self.directory.mkdir()
        self.path = self.directory/'metadata.json'
        self.payload = record_for(b'inert payload data','payload.bin')
        self.dropped = record_for(b'inert dropped data','other.txt')
        emu = {'runs':[{'api_call_count':3,'events':[{'event':'api','api_name':'example'}]}]}
        (self.directory/'speakeasy.json').write_text(json.dumps(emu),encoding='utf-8')
        self.report = {'CAPE':{'payloads':[self.payload]},'dropped':[self.dropped]}
        (self.directory/'cape.json').write_text(json.dumps(self.report),encoding='utf-8')
        with patch.object(artifact_manager,'open_payload_bundle',
                          simulated_bundle([('CAPE/'+self.payload['sha256'], b'inert payload data')])):
            self.sample['artifact_archives'] = artifact_manager.preserve_artifacts(self.report,1,self.directory)
        self.sample['cape_status'] = 'reported'
        self.sample['cape_summary'] = {'detections':{}}
        self.save()
        for obj,attr in [(venomstrike,'malware_info'),(sample_repository,'MALWARE_DIR')]:
            p = patch.object(obj,attr,self.repo)
            p.start(); self.addCleanup(p.stop)
        self.client = venomstrike.app.test_client()
        self.base = 'http://127.0.0.1:8080'
        self.url = f"/sample/{self.sample['sha256']}"

    def save(self):
        self.path.write_text(json.dumps(self.sample),encoding='utf-8')

    def test_dashboard_and_detail_same_fallback_and_emu_position(self):
        self.sample['clamav'] = {'status':'detected','signatures':['Fixture']}
        self.save()
        table = sample_repository.get_dashboard_samples()
        self.assertEqual((table[0]['score'],table[0]['score_source']),(8.0,'VenomStrike'))
        page = self.client.get(self.url,base_url=self.base)
        self.assertEqual(page.status_code,200)
        self.assertIn(b'Risk score details',page.data)
        self.assertIn(b'8.0',page.data)
        self.assertLess(page.data.index(b'<h2>Emulated execution'),page.data.index(b'<h2>Behavioral signatures'))
        self.assertIn(b'Metadata only',page.data)
        self.assertIn(b'Download ZIP',page.data)
        self.assertTrue((self.directory/'speakeasy.json.view.json').is_file())

    def test_payload_download_exact_zip_only(self):
        path = self.directory/'artifacts'/(self.payload['sha256']+'.zip')
        url = self.url+'/artifact/'+self.payload['sha256']
        response = self.client.post(url,base_url=self.base,data={'csrf_token':venomstrike.csrf_token},buffered=True)
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.data,path.read_bytes())
        self.assertIn('attachment',response.headers['Content-Disposition'])
        response.close()
        self.assertEqual(self.client.get(url,base_url=self.base).status_code,405)
        self.assertEqual(self.client.post(url,base_url=self.base,data={'csrf_token':'bad'}).status_code,403)
        # Even old verified metadata for dropped files does not authorize them.
        self.sample['artifact_archives'][self.dropped['sha256']] = {'status':'verified'}
        self.save()
        other_url = self.url+'/artifact/'+self.dropped['sha256']
        self.assertEqual(self.client.post(other_url,base_url=self.base,data={'csrf_token':venomstrike.csrf_token}).status_code,404)

    def test_raw_cape_score_in_ui_not_preferred(self):
        self.sample['cape_summary']['detections'] = {'malscore':6.2,'malstatus':'suspicious'}
        self.save()
        page = self.client.get(self.url,base_url=self.base)
        self.assertEqual(page.status_code,200)
        self.assertIn(b'6.2',page.data)
        self.assertIn(b'Risk score details',page.data)
        self.assertIn(b'CAPE raw score',page.data)
        self.assertEqual(sample_repository.get_dashboard_samples()[0]['score'],0.0)


if __name__ == '__main__':
    unittest.main()
