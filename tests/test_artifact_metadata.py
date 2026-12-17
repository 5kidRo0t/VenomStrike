# SPDX-License-Identifier: GPL-3.0-or-later
"""Artifact presentation tests; no sample execution or live CAPE requests."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import venomstrike
from modules import sample_repository, artifact_manager
from modules.sample_view import artifacts, project_cape, read_projection, CAPE_VERSION
from tests.payload_fixtures import simulated_bundle


def record(raw):
    return {'sha256':hashlib.sha256(raw).hexdigest(),
            'sha512':hashlib.sha512(raw).hexdigest(), 'size':len(raw)}


class ArtifactMetadataTests(unittest.TestCase):
    def setUp(self):
        self.payload = record(b'harmless metadata fixture')
        self.payload['name'] = self.payload['sha256']
        self.payload['type'] = 'PE32 executable (DLL) Intel 80386, for MS Windows'
        self.payload['cape_type'] = 'Unpacked PE Image: 32-bit DLL'

    def project(self):
        return artifacts({'CAPE':{'payloads':[self.payload]}})[0]

    def test_hash_storage_name_is_not_repeated(self):
        p = self.project()
        self.assertEqual(p['names'], [])
        self.assertEqual(p['sha256'],self.payload['sha256'])
        self.assertEqual(p['type'],self.payload['type'])
        self.assertEqual(p['classification'],self.payload['cape_type'])

    def test_pe_export_name_and_distinct_original_filename(self):
        self.payload['pe'] = {'exported_dll_name': 'fixture-export.dll',
                              'versioninfo': [{'name':'OriginalFilename','value':'fixture-original.dll'}]}
        p = self.project()
        self.assertEqual(p['names'],['fixture-export.dll'])
        self.assertEqual(p['name_source'],'PE export name')
        self.assertEqual(p['alternative_name'],'fixture-original.dll')

    def test_pe_name_is_not_repeated_with_case_difference(self):
        self.payload['pe'] = {'exported_dll_name':'FIXTURE.dll',
                              'versioninfo':[{'name':'OriginalFilename','value':'fixture.DLL'}]}
        self.assertEqual(self.project()['alternative_name'],'')

    def test_pe_versioninfo_fallback_supports_dict(self):
        self.payload['pe'] = {'versioninfo':{'OriginalFilename':'fixture.exe'}}
        p = self.project()
        self.assertEqual(p['names'],['fixture.exe'])
        self.assertEqual(p['name_source'],'PE original filename')

    def test_explicit_reported_name_takes_precedence(self):
        self.payload['name'] = [self.payload['sha256'].upper()+'.bin',
                                 'C:\\sandbox\\example.dll','example.dll']
        self.payload['pe'] = {'exported_dll_name':'other.dll'}
        p = self.project()
        self.assertEqual(p['names'],['example.dll'])
        self.assertEqual(p['name_source'],'')

    def test_same_digest_dropped_name_is_safe_fallback(self):
        dropped = dict(self.payload, name=['C:\\sandbox\\matched.dll'])
        wrong = dict(record(b'different inert file'),name='unrelated.exe')
        report = {'dropped':[wrong,dropped],'CAPE':{'payloads':[self.payload]}}
        p = artifacts(report)[-1]
        self.assertEqual(p['names'],['matched.dll'])
        self.assertEqual(p['name_source'],'Matching dropped file')

    def test_process_or_module_path_is_not_payload_name(self):
        self.payload.update(module_path='C:\\Windows\\parent.exe',
                            process_name='parent.exe',
                            guest_paths='C:\\Windows\\parent.exe')
        self.assertEqual(self.project()['names'],[])

    def test_type_alias_and_equal_classification(self):
        self.payload.pop('type')
        self.payload['file_type']='PDF document'
        self.payload['cape_type']='PDF document'
        p=self.project()
        self.assertEqual(p['type'],'PDF document')
        self.assertEqual(p['classification'],'')

    def test_old_cape_projection_is_regenerated_without_reanalysis(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            report=directory/'cape.json'
            report.write_text(json.dumps({'CAPE':{'payloads':[self.payload]}}))
            original=report.read_bytes()
            info=report.stat()
            cache=directory/'cape.json.view.json'
            cache.write_text(json.dumps({'identity':[2,info.st_size,info.st_mtime_ns],
                                        'data':{'artifacts':[{'names':[self.payload['sha256']]}]}}))
            data=read_projection(directory,'cape.json',project_cape,[])
            self.assertEqual(data['artifacts'][0]['names'],[])
            self.assertEqual(json.loads(cache.read_text())['identity'][0],CAPE_VERSION)
            self.assertEqual(report.read_bytes(),original)


class ArtifactPageTests(unittest.TestCase):
    def test_artifact_row_shows_type_and_full_sha_once_and_keeps_download(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo=Path(tmp)/'Malware_Info'
            repo.mkdir()
            sample=record(b'harmless source fixture')
            sample.update(filename='harmless-source.exe',clamav={'status':'undetected'},
                          yara_status='COMPLETED',cape_status='reported')
            directory=repo/sample['sha256']
            directory.mkdir()
            payload=record(b'harmless payload fixture')
            digest=payload['sha256']
            payload.update(name=digest, type='PE32 executable (DLL)',
                           cape_type='Unpacked PE Image: 32-bit DLL',
                           pe={'exported_dll_name':'fixture.dll'})
            unnamed=record(b'harmless unnamed fixture')
            unnamed.update(name=unnamed['sha256'],type='data')
            report={'CAPE':{'payloads':[payload,unnamed]}}
            (directory/'cape.json').write_text(json.dumps(report))
            with patch.object(artifact_manager,'open_payload_bundle',
                              simulated_bundle([('CAPE/'+digest,b'harmless payload fixture')])):
                sample['artifact_archives']=artifact_manager.preserve_artifacts(report,1,directory)
            (directory/'metadata.json').write_text(json.dumps(sample))
            with patch.object(venomstrike,'malware_info',repo), patch.object(sample_repository,'MALWARE_DIR',repo):
                response=venomstrike.app.test_client().get('/sample/'+sample['sha256'],base_url='http://127.0.0.1:8080')
            self.assertEqual(response.status_code,200)
            html=response.get_data(as_text=True)
            self.assertIn('fixture.dll',html)
            self.assertIn('PE export name',html)
            self.assertIn('PE32 executable (DLL)',html)
            self.assertIn('Unpacked PE Image: 32-bit DLL',html)
            self.assertEqual(html.count('<code class="artifact-hash">'+digest+'</code>'),1)
            self.assertNotIn('<strong class="artifact-name">'+digest,html)
            self.assertIn('Name not reported',html)
            self.assertIn('Download ZIP',html)
            self.assertIn('/artifact/'+digest,html)


if __name__ == '__main__':
    unittest.main()
