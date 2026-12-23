# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic capa reports; no malicious sample execution."""
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from modules.analyzers import capa
from modules.analyzer_registry import run_structured
from modules import analyzer_registry
from modules.analysis_progress import stage_plan
from modules.container_manager import ContainerCleanupError, ContainerError
from modules.scoring_engine import assessment


def fixture(sha256, name='Synthetic capability', *, limitation=False):
    report = {'meta': {'version': capa.ENGINE, 'flavor': 'static', 'sample': {'sha256': sha256},
                       'analysis': {'format': 'pe', 'arch': 'i386', 'extractor': 'VivisectFeatureExtractor'}},
              'rules': {name: {'meta': {'name': name, 'namespace': 'host-interaction/file-system',
                                         'scopes': {'static': 'function'}, 'lib': False,
                                         'attack': [{'id': 'T1083', 'tactic': 'Discovery', 'technique': 'File and Directory Discovery'}],
                                         'mbc': [{'id': 'C0051', 'objective': 'File System', 'behavior':'Read File'}]},
                               'matches': [[{'type':'absolute','value':0x401000}, {'success': True}],
                                           [{'type':'absolute','value':0x401020}, {'success': True}]]}}}
    if limitation:
        report['rules']['Synthetic limitation'] = {'meta': {'name': 'Synthetic limitation', 'namespace': 'internal/limitation/static', 'lib': True}, 'matches': [[{'type':'no address'}, {'success':True}]]}
    return report


class CapaTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        # These tests intentionally isolate capa's registry lifecycle. Other
        # analyzers are exercised independently in test_intelligence.
        mock = patch.object(analyzer_registry,'STRUCTURED_ANALYZERS',analyzer_registry.STRUCTURED_ANALYZERS[:1])
        mock.start()
        self.addCleanup(mock.stop)
        self.root = Path(tmp.name)
        self.sample = self.root / 'inert.txt'
        self.sample.write_bytes(b'harmless')
        self.digest = hashlib.sha256(self.sample.read_bytes()).hexdigest()
        self.raw = json.dumps(fixture(self.digest)).encode()

    def run_result(self, raw=None, code=0, stderr=b''):
        return subprocess.CompletedProcess([], code, self.raw if raw is None else raw, stderr)

    def test_projection_real_schema_and_dedup(self):
        report = fixture(self.digest, limitation=True)
        item = next(iter(report['rules'].values()))
        report['rules']['Second'] = {**item, 'meta': {**item['meta'], 'name':'Second'}}
        report['rules']['Library'] = {**item, 'meta': {**item['meta'], 'lib':True}}
        result = capa.project_report(report, self.digest)
        self.assertEqual(result['count'], 2)
        self.assertEqual(result['attack_count'], 1)
        self.assertEqual(result['mbc_count'], 1)
        self.assertEqual(result['limitation_count'], 1)
        self.assertEqual(result['capabilities'][0]['locations'], ['VA 0x401000','VA 0x401020'])
        self.assertEqual(result['groups'][0]['count'],2)
        self.assertNotIn('Library', str(result))

    def test_dotnet_location(self):
        report = fixture(self.digest)
        report['meta']['analysis']['format'] = 'dotnet'
        next(iter(report['rules'].values()))['matches'][0][0] = {'type':'dn token offset', 'value':[0x06000001,0x10]}
        result = capa.project_report(report, self.digest)
        self.assertEqual(result['format'],'dotnet')
        self.assertIn('CIL token 0x6000001 + 0x10',result['capabilities'][0]['locations'])

    def test_invalid_or_wrong_sample_not_written(self):
        for raw in (b'{invalid', b'{}', json.dumps(fixture('0'*64)).encode()):
            with patch.object(capa, 'run_isolated', return_value=self.run_result(raw)):
                status, summary, reason = capa.scan(self.sample,self.root,self.digest)
                self.assertEqual(status,'failed')
                self.assertIsNone(summary)
                self.assertTrue(reason)
                self.assertFalse((self.root/capa.REPORT).exists())

    def test_success_preserves_exact_raw_and_limits(self):
        with patch.object(capa, 'run_isolated', return_value=self.run_result()) as run:
            status, summary, reason = capa.scan(self.sample,self.root,self.digest)
        self.assertEqual(status,'completed')
        self.assertEqual(summary['count'],1)
        self.assertEqual((self.root/capa.REPORT).read_bytes(),self.raw)
        self.assertEqual(run.call_args.kwargs['memory_mb'], 2048)
        self.assertEqual(run.call_args.kwargs['timeout'], 300)
        self.assertTrue(run.call_args.kwargs['raw'])
        self.assertIn('CAPA_LOAD_VIV_WORKSPACE=0', run.call_args.args[2])

    def test_partial_and_no_matches_distinguished(self):
        report = fixture(self.digest, limitation=True)
        with patch.object(capa,'run_isolated',return_value=self.run_result(json.dumps(report).encode())):
            self.assertEqual(capa.scan(self.sample,self.root,self.digest)[0],'partial')
        report['rules'] = {}
        with patch.object(capa,'run_isolated',return_value=self.run_result(json.dumps(report).encode())):
            status, summary, _ = capa.scan(self.sample,self.root,self.digest)
            self.assertEqual(status,'completed')
            self.assertEqual(summary['count'],0)

    def test_timeout_limit_and_nonzero_are_not_false_negatives(self):
        for exc, expect in [(subprocess.TimeoutExpired('fixture',300),'timeout'),(ContainerError('Container output limit exceeded.'),'output_limit')]:
            with patch.object(capa,'run_isolated',side_effect=exc):
                self.assertEqual(capa.scan(self.sample,self.root,self.digest)[:2],(expect,None))
        with patch.object(capa,'run_isolated',return_value=self.run_result(code=17,stderr=b'unsupported architecture')):
            self.assertEqual(capa.scan(self.sample,self.root,self.digest)[:2],('unsupported',None))
        with patch.object(capa,'run_isolated',side_effect=ContainerCleanupError('unsafe')):
            with self.assertRaises(ContainerCleanupError):
                capa.scan(self.sample,self.root,self.digest)

    def test_bounds_and_priority(self):
        report = fixture(self.digest)
        item = next(iter(report['rules'].values()))
        for i in range(160):
            name = f'Rule {i}'
            report['rules'][name] = {**item, 'meta': {**item['meta'],'name':name,'attack':[],'mbc':[]}}
        proj = capa.project_report(report,self.digest)
        self.assertEqual(proj['count'],161)
        self.assertEqual(len(proj['capabilities']),capa.MAX_CAPABILITIES)
        self.assertEqual(proj['capabilities'][0]['name'],'Synthetic capability')

    def test_registry_keeps_summary_after_raw_delete_and_refreshes_new_image(self):
        meta = {'sha256':self.digest, 'cape_summary':{'detections':{'malscore':7.5}}, 'cape_status':'reported'}
        images = {'static': {'id':'a','versions':{}}}
        save = lambda: (self.root/'metadata.json').write_text(json.dumps(meta))
        with patch.object(capa,'run_isolated',return_value=self.run_result()) as run:
            self.assertTrue(run_structured(self.sample,self.root,meta,images,save))
            saved_summary = meta['capa_summary']
            original_risk = assessment(meta)
            (self.root/capa.REPORT).unlink()
            self.assertTrue(run_structured(self.sample,self.root,meta,images,save))
            self.assertEqual(run.call_count,1)
            self.assertEqual(meta['capa_summary'],saved_summary)
            self.assertFalse((self.root/capa.REPORT).exists())
            self.assertEqual(assessment(meta),original_risk)
            images = {'static': {'id':'b','versions':{}}}
            self.assertTrue(run_structured(self.sample,self.root,meta,images,save))
            self.assertEqual(run.call_count,2)

    def test_registry_keeps_old_report_on_failure(self):
        meta = {'sha256':self.digest}
        images = {'static':{'id':'a'}}
        with patch.object(capa,'run_isolated',return_value=self.run_result()):
            self.assertTrue(run_structured(self.sample,self.root,meta,images,lambda:None))
        with patch.object(capa,'run_isolated',side_effect=subprocess.TimeoutExpired('fixture',300)):
            self.assertFalse(run_structured(self.sample,self.root,meta,{'static':{'id':'b'}},lambda:None))
        self.assertEqual(meta['capa_status'],'timeout')
        self.assertEqual(meta['capa_summary']['count'],1)
        self.assertEqual((self.root/capa.REPORT).read_bytes(),self.raw)

    def test_all_modes_include_capa(self):
        for mode in ('static','speakeasy','cape','full'):
            self.assertIn('capa',[stage[0] for stage in stage_plan(mode)])


if __name__ == '__main__':
    unittest.main()
