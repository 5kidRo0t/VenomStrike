# SPDX-License-Identifier: GPL-3.0-or-later
"""Mocked CAPE API and encrypted ZIP fixtures; never contacts a live sandbox."""
import hashlib
import io
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from modules import artifact_manager, cape_api
from modules.archive_manager import verify_archive
from modules.cancellation import AnalysisCancelled, cancellation_scope
from tests.payload_fixtures import bundle_bytes


def record(raw):
    return {'sha256': hashlib.sha256(raw).hexdigest(),
            'sha512': hashlib.sha512(raw).hexdigest(), 'size': len(raw)}


class CAPEPayloadAPITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name)
        self.first = record(b'harmless alpha')
        self.second = record(b'harmless beta')
        self.extra = record(b'harmless ignored file')
        self.report = {'CAPE': {'payloads': [self.first, self.second]},
                       'dropped': [self.extra]}
        self.zip = bundle_bytes([('CAPE/'+self.first['sha256'], b'harmless alpha'),
                                 ('CAPE/'+self.second['sha256'], b'harmless beta'),
                                 ('CAPE/'+self.extra['sha256'], b'harmless ignored file')])
        self.client = MagicMock()
        self.response = MagicMock(status_code=200)
        self.response.__enter__.return_value = self.response
        self.client.__enter__.return_value = self.client
        self.client.get.return_value = self.response
        self.response.headers = {'Content-Type': 'application/zip',
                                 'Content-Length': str(len(self.zip))}
        self.response.iter_content.return_value = [self.zip[:100], self.zip[100:]]
        self.session_patch = patch.object(cape_api.requests, 'Session', return_value=self.client)
        self.session = self.session_patch.start()
        self.addCleanup(self.session_patch.stop)

    def preserve(self):
        return artifact_manager.preserve_artifacts(self.report, 2, self.output)

    def assert_unavailable(self, manifest):
        self.assertEqual(len(manifest),2)
        self.assertTrue(all(v['status']=='unavailable' for v in manifest.values()))
        self.assertEqual(list((self.output/'artifacts').iterdir()), [])

    def test_one_loopback_request_and_only_verified_payloads(self):
        with patch.object(cape_api, 'CAPE_API_TOKEN', 'synthetic-not-a-real-token'):
            manifest = self.preserve()
        self.assertTrue(all(v['status']=='verified' for v in manifest.values()))
        self.assertEqual(self.session.call_count,1)
        self.client.get.assert_called_once()
        args, kwargs = self.client.get.call_args
        self.assertEqual(args[0], cape_api.CAPE_API_URL+'/tasks/get/payloadfiles/2/')
        self.assertFalse(kwargs['allow_redirects'])
        self.assertTrue(kwargs['stream'])
        self.assertFalse(self.client.trust_env)
        self.assertEqual(kwargs['headers']['Authorization'], 'Token synthetic-not-a-real-token')
        for r in (self.first,self.second):
            verify_archive(self.output/'artifacts'/(r['sha256']+'.zip'),
                           r['sha256'],r['sha512'],r['size'])
        self.assertEqual(len(list((self.output/'artifacts').iterdir())),2)
        self.assertFalse((self.output/'artifacts'/(self.extra['sha256']+'.zip')).exists())

    def test_unauthenticated_local_install_does_not_send_token(self):
        with patch.object(cape_api, 'CAPE_API_TOKEN', None):
            self.preserve()
        self.assertNotIn('Authorization', self.client.get.call_args.kwargs['headers'])

    def test_rejects_nonlocal_endpoint(self):
        with patch.object(cape_api, 'CAPE_API_URL', 'https://example.invalid/apiv2'):
            self.assert_unavailable(self.preserve())
        self.session.assert_not_called()

    def test_rate_limit_failure_attempted_once(self):
        self.response.status_code=429
        manifest = self.preserve()
        self.assert_unavailable(manifest)
        self.assertIn('HTTP 429',manifest[self.first['sha256']]['reason'])
        self.client.get.assert_called_once()
        self.response.iter_content.assert_not_called()

    def test_redirect_is_not_followed(self):
        self.response.status_code=302
        self.assert_unavailable(self.preserve())
        self.assertFalse(self.client.get.call_args.kwargs['allow_redirects'])

    def test_json_error_is_not_treated_as_zip(self):
        self.response.headers={'Content-Type':'application/json'}
        self.assert_unavailable(self.preserve())
        self.response.iter_content.assert_not_called()

    def test_declared_size_limit_before_body(self):
        with patch.object(artifact_manager,'MAX_BUNDLE',1):
            self.assert_unavailable(self.preserve())
        self.response.iter_content.assert_not_called()

    def test_actual_size_limit_without_content_length(self):
        self.response.headers={'Content-Type':'application/zip'}
        with patch.object(artifact_manager,'MAX_BUNDLE',100):
            self.assert_unavailable(self.preserve())

    def test_member_count_limit(self):
        with patch.object(artifact_manager,'MAX_BUNDLE_ENTRIES',1):
            self.assert_unavailable(self.preserve())

    def test_central_directory_size_limit(self):
        with patch.object(artifact_manager,'MAX_BUNDLE_DIRECTORY',1):
            self.assert_unavailable(self.preserve())

    def test_incomplete_stream(self):
        self.response.headers['Content-Length']=str(len(self.zip)+1)
        self.assert_unavailable(self.preserve())

    def test_transport_timeout_is_unavailable(self):
        self.client.get.side_effect=requests.exceptions.Timeout()
        self.assert_unavailable(self.preserve())
        self.client.get.assert_called_once()

    def set_body(self, body):
        self.response.headers['Content-Length']=str(len(body))
        self.response.iter_content.return_value=[body]

    def test_wrong_password_does_not_leave_archives(self):
        self.set_body(bundle_bytes([('CAPE/'+self.first['sha256'], b'harmless alpha'),
                                    ('CAPE/'+self.second['sha256'], b'harmless beta')],
                                   password=b'wrong-fixture-password'))
        self.assert_unavailable(self.preserve())

    def test_unencrypted_zip_rejected(self):
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,'w') as archive:
            archive.writestr('CAPE/'+self.first['sha256'],b'harmless alpha')
        self.set_body(stream.getvalue())
        self.assert_unavailable(self.preserve())

    def test_malformed_zip_rejected(self):
        self.set_body(b'inert-not-a-zip')
        self.assert_unavailable(self.preserve())

    def test_wrong_digest_does_not_publish_archive(self):
        self.set_body(bundle_bytes([('CAPE/'+self.first['sha256'], b'harmless omega'),
                                    ('CAPE/'+self.second['sha256'], b'harmless beta')]))
        manifest=self.preserve()
        self.assertEqual(manifest[self.first['sha256']]['status'],'unavailable')
        self.assertIn('digest mismatch',manifest[self.first['sha256']]['reason'])
        self.assertEqual(manifest[self.second['sha256']]['status'],'verified')
        self.assertEqual(len(list((self.output/'artifacts').iterdir())),1)

    def test_duplicate_digest_paths_rejected(self):
        self.set_body(bundle_bytes([('CAPE/'+self.first['sha256'], b'harmless alpha'),
                                    (self.first['sha256'], b'harmless alpha'),
                                    ('CAPE/'+self.second['sha256'], b'harmless beta')]))
        self.assert_unavailable(self.preserve())

    def test_traversal_name_is_not_a_payload_path(self):
        self.set_body(bundle_bytes([('../'+self.first['sha256'], b'harmless alpha'),
                                    ('CAPE/'+self.second['sha256'], b'harmless beta')]))
        manifest=self.preserve()
        self.assertEqual(manifest[self.first['sha256']]['status'],'unavailable')
        self.assertEqual(manifest[self.second['sha256']]['status'],'verified')
        self.assertEqual(list(self.output.iterdir()),[self.output/'artifacts'])

    def test_cancel_during_stream_does_not_leave_files(self):
        event=threading.Event()
        def interrupted():
            yield self.zip[:100]
            event.set()
            yield self.zip[100:]
        self.response.iter_content.return_value=interrupted()
        with cancellation_scope(event):
            with self.assertRaises(AnalysisCancelled):
                self.preserve()
        self.assertEqual(list((self.output/'artifacts').iterdir()),[])

    def test_retry_after_transport_failure(self):
        self.response.status_code=503
        self.assert_unavailable(self.preserve())
        self.response.status_code=200
        self.assertTrue(all(v['status']=='verified' for v in self.preserve().values()))
        self.assertEqual(self.client.get.call_count,2)


class CAPECleanupIntegrationTests(unittest.TestCase):
    def test_failed_bundle_retained_then_successful_retry_can_clean(self):
        import json
        from contextlib import contextmanager, ExitStack
        import venomstrike
        from modules import sample_repository

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sample = root/'harmless.txt'
            sample.write_bytes(b'harmless analysis fixture')
            digest = record(sample.read_bytes())['sha256']
            repository = root/'Malware_Info'
            repository.mkdir()
            metadata_path = repository/digest/'metadata.json'
            payload = record(b'harmless archived test evidence')
            fake_report = {'info': {'id': 2},
                           'target': {'file': {'sha256': digest}},
                           'CAPE': {'payloads': [payload]}}
            cleanup = MagicMock()

            @contextmanager
            def fake_session():
                yield cleanup

            def check_saved():
                saved = json.loads(metadata_path.read_text())
                self.assertEqual(saved['cape_evidence_status'], 'verified')
                self.assertEqual(saved['artifact_archives'][payload['sha256']]['status'], 'verified')
                verify_archive(metadata_path.parent/'artifacts'/(payload['sha256']+'.zip'),
                               payload['sha256'], payload['sha512'], payload['size'])
            cleanup.side_effect = check_saved
            response = MagicMock(status_code=503)
            response.__enter__.return_value = response
            client = MagicMock()
            client.__enter__.return_value = client
            client.get.return_value = response
            with ExitStack() as stack:
                def mock(obj, name, **kwargs):
                    return stack.enter_context(patch.object(obj, name, **kwargs))

                mock(venomstrike, 'malware_info', new=repository)
                mock(sample_repository, 'MALWARE_DIR', new=repository)
                mock(venomstrike.session, 'authorize')
                mock(venomstrike, 'check_image_availability', return_value=(True,'fixture'))
                mock(venomstrike, 'inspect_pe', return_value={'architecture': 'x86'})
                mock(venomstrike, 'register_hashes')
                mock(venomstrike, 'scan_clamav', return_value={'status':'undetected'})
                mock(venomstrike, 'analyze_with_hextopsy',
                     return_value={tool:'COMPLETED' for tool in venomstrike.TOOLS})
                mock(venomstrike, 'scan_with_yara_binary', return_value=([], 'COMPLETED'))
                mock(venomstrike, 'cape_session', new=fake_session)
                mock(venomstrike, 'find_existing_analysis', return_value=2)
                submit = mock(venomstrike, 'submit_to_cape',
                              side_effect=AssertionError('no sample submission allowed'))
                mock(venomstrike, 'get_report', return_value=fake_report)
                mock(venomstrike, 'process_report', return_value={})
                mock(cape_api.requests, 'Session', return_value=client)

                result = venomstrike.analyze_sample(sample, use_cape=True)
                self.assertEqual(result['cape_cleanup_status'], 'retained')
                self.assertEqual(result['cape_evidence_status'], 'partial')
                cleanup.assert_not_called()
                self.assertEqual(json.loads(metadata_path.read_text())['cape_cleanup_status'],'retained')

                body = bundle_bytes([('CAPE/'+payload['sha256'], b'harmless archived test evidence')])
                response.status_code=200
                response.headers={'Content-Type':'application/zip','Content-Length':str(len(body))}
                response.iter_content.return_value=[body]
                result = venomstrike.analyze_sample(sample, use_cape=True)
                self.assertEqual(result['cape_cleanup_status'], 'completed')
                self.assertEqual(result['cape_evidence_status'], 'verified')
                cleanup.assert_called_once()
                submit.assert_not_called()
                self.assertEqual(client.get.call_count,2)


if __name__ == '__main__':
    unittest.main()
