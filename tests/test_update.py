# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests use harmless strings and simulated workers; never execute samples."""
import hashlib
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from modules.cancellation import checkpoint, wait
from modules.queue_manager import AnalysisQueue
from modules import container_manager, artifact_manager
from modules.container_manager import ContainerCleanupError
from modules.sample_view import project_emulation, project_cape
from modules.archive_manager import verify_archive
from tests.payload_fixtures import simulated_bundle

def until(predicate, timeout=4):
    stop = time.monotonic() + timeout
    while time.monotonic() < stop:
        if predicate():
            return
        time.sleep(.025)
    raise AssertionError('Condition not reached')

class QueueTests(unittest.TestCase):
    def test_pending_and_active_cancellation(self):
        started = threading.Event()
        stopped = threading.Event()
        def analyze(sample, **kwargs):
            started.set()
            try:
                while True:
                    wait(.1)
            finally:
                stopped.set()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); source = root/'harmless.txt'; source.write_text('test fixture')
            queue = AnalysisQueue(root/'queue',analyze)
            try:
                a = queue.enqueue(source,'first.txt','static')
                self.assertTrue(started.wait(2))
                b = queue.enqueue(source,'second.txt','static')
                self.assertEqual(queue.cancel(b),'cancelled')
                self.assertFalse((queue.pending/b).exists())
                self.assertEqual(queue.cancel(a),'cancelling')
                self.assertTrue(stopped.wait(2))
                until(lambda: queue.jobs()[0]['status']=='cancelled')
                self.assertFalse((queue.pending/a).exists())
                self.assertIsNotNone(queue.jobs()[0]['created_at'])
                queue.remove_job(a)
                self.assertEqual([j['id'] for j in queue.jobs()],[b])
            finally:
                queue.close()

    def test_cleanup_failure_blocks_next_job(self):
        started = threading.Event(); release = threading.Event()
        def analyze(sample, **kwargs):
            started.set(); release.wait(2)
            raise ContainerCleanupError('cleanup unconfirmed')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); source=root/'fixture';source.write_text('harmless')
            queue=AnalysisQueue(root/'queue',analyze)
            try:
                a=queue.enqueue(source,'a','static')
                self.assertTrue(started.wait(2))
                b=queue.enqueue(source,'b','static')
                release.set()
                until(lambda: queue.jobs()[0]['status']=='failed')
                self.assertEqual(queue.jobs()[1]['status'],'pending')
                self.assertTrue((queue.pending/a).exists())
            finally:
                release.set();queue.close()

class RecoveryTests(unittest.TestCase):
    def test_recover_only_tracked_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); tracked=root/('venomstrike-'+ 'a'*32);tracked.mkdir()
            other=root/'unrelated';other.mkdir()
            with patch.object(container_manager,'RUNTIME',root), patch.object(container_manager.shutil,'which',return_value='/usr/bin/podman'), patch.object(container_manager,'_remove_container') as remove:
                container_manager.recover_containers()
                remove.assert_called_once_with('/usr/bin/podman',tracked.name)
            self.assertFalse(tracked.exists());self.assertTrue(other.exists())

class ArtifactTests(unittest.TestCase):
    def test_verified_encrypted_artifact(self):
        raw=b'harmless synthetic evidence'
        digest=hashlib.sha256(raw).hexdigest(); hash512=hashlib.sha512(raw).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); output=root/'output';output.mkdir()
            report={'CAPE':{'payloads':[{'sha256':digest,'sha512':hash512,'size':len(raw),'path':'/ignored'}]}}
            with patch.object(artifact_manager,'open_payload_bundle',
                              simulated_bundle([('CAPE/'+digest, raw)])):
                manifest=artifact_manager.preserve_artifacts(report,1,output)
            self.assertEqual(manifest[digest]['status'],'verified')
            verify_archive(output/'artifacts'/(digest+'.zip'),digest,hash512,len(raw))

    def test_artifact_symlink_refused(self):
        raw=b'harmless fixture'
        digest=hashlib.sha256(raw).hexdigest(); hash512=hashlib.sha512(raw).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            import stat
            from pyzipper.zipfile_aes import AESZipInfo
            root=Path(tmp); output=root/'output';output.mkdir()
            entry=AESZipInfo('CAPE/'+digest)
            entry.create_system=3
            entry.external_attr=(stat.S_IFLNK|0o777)<<16
            with patch.object(artifact_manager,'open_payload_bundle',
                              simulated_bundle([(entry, raw)])):
                manifest=artifact_manager.preserve_artifacts({'CAPE':{'payloads':[{'sha256':digest,'sha512':hash512,'size':len(raw)}]}},1,output)
            self.assertEqual(manifest[digest]['status'],'unavailable')

class ProjectionTests(unittest.TestCase):
    def test_emulation_run_errors_are_visible(self):
        data=project_emulation({'emulation_total_runtime':60.2,'runs':[{'api_call_count':5,'instruction_count':20,
            'error':{'type':'per_run_time_limit'},'events':[{'event':'api','api_name':'example'}]}]})
        self.assertEqual(data['api_calls'],5)
        self.assertEqual(data['errors'],{'per_run_time_limit':1})
        self.assertEqual(data['top_api'],[('example',1)])

    def test_report_view_drops_untrusted_paths(self):
        data=project_cape({'dropped':[{'sha256':'a'*64,'size':3,'name':['fixture'],'path':'/etc/passwd'}]})
        self.assertNotIn('path',data['artifacts'][0])

if __name__ == '__main__':
    unittest.main()
