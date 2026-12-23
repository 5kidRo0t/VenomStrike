# SPDX-License-Identifier: GPL-3.0-or-later
"""Individual report deletion; fixtures contain no executable content."""
import hashlib
import json
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import venomstrike
from modules import sample_repository
from modules.archive_manager import archive_sample
from modules.report_storage import LARGE_FILE_BYTES


class ReportStorageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / "Malware_Info"
        raw = self.root / "harmless.txt"
        payload = b"Harmless test fixture"
        raw.write_bytes(payload)
        self.sha256 = hashlib.sha256(payload).hexdigest()
        sha512 = hashlib.sha512(payload).hexdigest()
        self.archive = archive_sample(raw, self.repo, self.sha256, sha512)
        self.folder = self.archive.parent
        self.metadata = {
            "sha256": self.sha256, "sha512": sha512, "filename": raw.name,
            "size": len(payload), "static_status": "completed",
            "hextopsy": {"binwalk": "COMPLETED"}, "cape_status": "reported",
            "cape_summary": {"detections": {"malscore": 7.5, "families": ["Fixture"]}},
            "speakeasy_status": "reported",
            "archive": {"filename": self.archive.name, "encryption": "AES-256",
                        "status": "verified"},
        }
        self.meta = self.folder / "metadata.json"
        self.meta.write_text(json.dumps(self.metadata))
        self.index = self.root / "SHA256.txt"
        self.index.write_text(self.sha256 + "\n")
        self.jobs = []
        self.queue = SimpleNamespace(guard=threading.Lock(), blocked=None,
                                     jobs=lambda: self.jobs)
        for obj, attr, value in [
            (venomstrike, "malware_info", self.repo),
            (sample_repository, "MALWARE_DIR", self.repo),
            (venomstrike, "analysis_queue", self.queue),
            (venomstrike, "sha256_file", self.index),
        ]:
            p = patch.object(obj, attr, value)
            p.start()
            self.addCleanup(p.stop)
        self.client = venomstrike.app.test_client()
        self.base = "http://127.0.0.1:8080"
        self.url = "/sample/" + self.sha256

    def get(self, suffix=""):
        return self.client.get(self.url + suffix, base_url=self.base)

    def delete(self, key, *, token=None, confirmed="yes", base=None, environ=None):
        return self.client.post(self.url + "/stored-file/" + key + "/delete",
                                base_url=base or self.base, environ_overrides=environ or {},
                                data={"csrf_token": venomstrike.csrf_token if token is None else token,
                                      "confirmed": confirmed})

    def test_strict_threshold_in_sample_and_reader(self):
        for name, size in (("binwalk.txt", LARGE_FILE_BYTES),
                           ("pecheck.txt", LARGE_FILE_BYTES + 1)):
            with (self.folder / name).open("wb") as stream:
                stream.truncate(size)
        page = self.get()
        self.assertEqual(page.status_code, 200)
        self.assertNotIn(b'class="large-file-name">Binwalk', page.data)
        self.assertIn(b'class="large-file-name">PECheck', page.data)
        self.assertIn(b"5,000,001 bytes", page.data)
        self.assertIn(b"Over 5 MB", page.data)
        self.assertIn(b'aria-label="Delete binwalk.txt"', page.data)
        self.assertIn(b'aria-label="Delete pecheck.txt"', page.data)
        self.assertIn(b'<h1 class="large-file-name">pecheck.txt</h1>', self.get("/report/pecheck").data)
        self.assertNotIn(b'<h1 class="large-file-name">binwalk.txt</h1>', self.get("/report/binwalk").data)

    def test_every_report_can_be_deleted_without_removing_metadata(self):
        original_metadata = self.meta.read_bytes()
        original_index = self.index.read_bytes()
        original_zip = self.archive.read_bytes()
        for key, name in venomstrike.REPORT_FILES.items():
            (self.folder / name).write_text("{}")
        for key, name in venomstrike.REPORT_FILES.items():
            self.assertIn(('aria-label="Delete ' + name + '"').encode(), self.get().data)
            response = self.delete(key)
            self.assertEqual(response.status_code, 303, key)
            self.assertFalse((self.folder / name).exists())
            self.assertEqual(self.get("/report/" + key).status_code, 404)
            self.assertEqual(self.meta.read_bytes(), original_metadata)
            self.assertEqual(self.index.read_bytes(), original_index)
            self.assertEqual(self.archive.read_bytes(), original_zip)
            self.assertEqual(self.get().status_code, 200)
        self.assertEqual(self.delete("binwalk").status_code, 404)

    def test_capa_large_report_download_and_delete_retains_capabilities(self):
        from modules.analyzers import capa
        from tests.test_capa import fixture
        report = fixture(self.sha256, '<script>synthetic capa</script>')
        report['padding'] = 'x' * LARGE_FILE_BYTES
        raw = json.dumps(report).encode()
        self.metadata['capa_summary'] = capa.parse_report(raw,self.sha256)
        self.metadata['capa_status'] = 'completed'
        self.meta.write_text(json.dumps(self.metadata))
        before = self.meta.read_bytes()
        (self.folder/'capa.json').write_bytes(raw)
        page = self.get()
        self.assertEqual(page.status_code,200)
        self.assertIn(b'Over 5 MB',page.data)
        self.assertIn(b'aria-label="Delete capa.json"',page.data)
        self.assertIn(b'&lt;script&gt;synthetic capa&lt;/script&gt;',page.data)
        self.assertNotIn(b'<script>synthetic capa</script>',page.data)
        self.assertIn(b'T1083',page.data)
        self.assertIn(b'7.5/10',page.data.replace(b'<small>',b'').replace(b'</small>',b''))
        url = self.url + '/report/capa/download'
        response = self.client.post(url,base_url=self.base,data={'csrf_token':venomstrike.csrf_token})
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.data,raw)
        self.assertIn('attachment',response.headers['Content-Disposition'])
        response.close()
        self.assertEqual(self.client.post(url,base_url=self.base,data={'csrf_token':'bad'}).status_code,403)
        self.assertEqual(self.delete('capa').status_code,303)
        self.assertEqual(self.meta.read_bytes(),before)
        self.assertFalse((self.folder/'capa.json').exists())
        after=self.get()
        self.assertIn(b'&lt;script&gt;synthetic capa&lt;/script&gt;',after.data)
        self.assertIn(b'T1083',after.data)
        self.assertIn(b'compact capability summary retained',after.data)
        self.assertNotIn(b'aria-label="Delete capa.json"',after.data)
        self.assertEqual(self.client.post(url,base_url=self.base,data={'csrf_token':venomstrike.csrf_token}).status_code,404)
        (self.folder/'capa.json').symlink_to(self.meta)
        self.assertEqual(self.client.post(url,base_url=self.base,data={'csrf_token':venomstrike.csrf_token}).status_code,404)
        self.assertEqual(self.get('/report/capa').status_code,404)
        self.assertEqual(self.delete('capa').status_code,404)

    def test_model_score_visible_but_raw_internal_reports_hidden_and_retained(self):
        from modules.analyzers import intelligence as intel
        from tests.test_intelligence import report
        self.metadata['pe'] = {'clr':'il_only','architecture':'x86'}
        raw = {}
        for key in intel.LABELS:
            raw[key] = report(key,self.sha256,'Dot_Net')
            self.metadata[key+'_status'] = 'completed'
            self.metadata[key+'_summary'] = intel.parse_report(raw[key],key,self.sha256,
                'Dot_Net' if key == 'ember' else None)
            (self.folder/(key+'.json')).write_bytes(raw[key])
        self.meta.write_text(json.dumps(self.metadata))
        before=self.meta.read_bytes()
        page=self.get()
        self.assertEqual(page.status_code,200)
        for label in (b'Compiler',b'Example',b'CLR metadata',b'dnfile',b'0.9900',b'Model provenance'):
            self.assertIn(label,page.data)
        for label in (b'PE intelligence',b'LIEF',b'osslsigncode',b'aria-label="Delete die.json"'):
            self.assertNotIn(label,page.data)
        for key in intel.LABELS:
            url=self.url+'/report/'+key+'/download'
            self.assertEqual(self.get('/report/'+key).status_code,404)
            self.assertEqual(self.client.post(url,base_url=self.base,data={'csrf_token':venomstrike.csrf_token}).status_code,404)
            self.assertEqual(self.delete(key).status_code,404)
            self.assertEqual((self.folder/(key+'.json')).read_bytes(),raw[key])
            self.assertEqual(self.meta.read_bytes(),before)

    def test_managed_static_reports_and_summary_retention(self):
        from modules.analyzers import managed_static as managed
        from tests.test_managed_static import cil_report
        self.metadata['pe']={'clr':'il_only','architecture':'x86'}
        self.metadata['dotnet_status']='completed'
        self.metadata['dotnet_summary']={'sha256':self.sha256,'schema':1,'table_counts':{'Assembly':2}}
        record=json.loads(cil_report(self.sha256,malformed=True))
        record['padding']='x'*LARGE_FILE_BYTES
        raw=json.dumps(record).encode()
        self.metadata['cil_status']='partial'
        self.metadata['cil_summary']=managed.parse_cil(raw,self.sha256)
        self.metadata['ilspy_status']='completed'
        code=b'// <script>synthetic</script>\nclass C {}'
        self.metadata['ilspy_summary']=managed.parse_ilspy(code,self.sha256)
        (self.folder/'cil.json').write_bytes(raw)
        (self.folder/'ilspy.txt').write_bytes(code)
        self.meta.write_text(json.dumps(self.metadata))
        before=self.meta.read_bytes()
        page=self.get()
        for label in (b'Managed static analysis',b'CIL instructions decoded',b'C# decompilation',b'Assembly table contains 2 rows',b'Over 5 MB'):
            self.assertIn(label,page.data)
        self.assertNotIn(b'Managed emulation',page.data)
        source=self.get('/report/ilspy')
        self.assertIn(b'&lt;script&gt;synthetic&lt;/script&gt;',source.data)
        for key,name,expected in (('cil','cil.json',raw),('ilspy','ilspy.txt',code)):
            response=self.client.post(self.url+'/report/'+key+'/download',base_url=self.base,
                data={'csrf_token':venomstrike.csrf_token})
            self.assertEqual(response.status_code,200)
            self.assertEqual(response.data,expected)
            response.close()
            self.assertEqual(self.delete(key).status_code,303)
            self.assertEqual(self.meta.read_bytes(),before)
            self.assertFalse((self.folder/name).exists())
        self.assertIn(b'CIL instructions decoded',self.get().data)

    def test_zip_removal_keeps_report_and_hashes(self):
        report = self.folder / "binwalk.txt"
        report.write_text("harmless")
        original_metadata = self.meta.read_bytes()
        self.assertIn(b'Original sample ZIP', self.get().data)
        self.assertEqual(self.delete("sample_zip").status_code, 303)
        self.assertFalse(self.archive.exists())
        self.assertEqual(report.read_text(), "harmless")
        self.assertEqual(self.meta.read_bytes(), original_metadata)
        self.assertEqual(self.index.read_text(), self.sha256 + "\n")
        self.assertEqual(self.get().status_code, 200)
        self.assertIn(b'disabled title="Verified sample archive unavailable"', self.get().data)
        self.assertEqual(self.client.post(self.url + "/download", base_url=self.base,
            data={"csrf_token": venomstrike.csrf_token}).status_code, 404)

    def test_dynamic_projection_and_payload_link_survive_deletion(self):
        digest = hashlib.sha256(b"harmless extracted payload").hexdigest()
        self.metadata["artifact_archives"] = {digest: {"kind": "payload", "status": "verified"}}
        self.meta.write_text(json.dumps(self.metadata))
        artifacts = self.folder / "artifacts"
        artifacts.mkdir()
        (artifacts / (digest + ".zip")).write_bytes(b"fixture")
        (self.folder / "cape.json").write_text(json.dumps({
            "behavior": {"summary": {"read_files": ["fixture.txt"]},
                         "processes": [{"process_name": "fixture-process", "process_id": 1}]},
            "CAPE": {"payloads": [{"sha256": digest, "name": "fixture.dll"}]},
        }))
        self.assertEqual(self.delete("dynamic").status_code, 303)
        page = self.get()
        self.assertIn(b"fixture-process", page.data)
        self.assertIn(b"fixture.dll", page.data)
        self.assertIn(("/artifact/" + digest).encode(), page.data)
        self.assertNotIn(b'aria-label="Delete cape.json"', page.data)
        self.assertIn(b"Fixture", page.data)
        self.assertTrue((artifacts / (digest + ".zip")).is_file())

    def payload_fixture(self, size, kind="payload", legacy=False):
        digest = hashlib.sha256(f"harmless {size}".encode()).hexdigest()
        records = self.metadata.setdefault("artifact_archives", {})
        records[digest] = {"status": "verified", "size": size}
        if not legacy:
            records[digest]["kind"] = kind
        self.meta.write_text(json.dumps(self.metadata))
        artifacts = self.folder / "artifacts"
        artifacts.mkdir(exist_ok=True)
        archive = artifacts / (digest + ".zip")
        with archive.open("wb") as stream:
            stream.truncate(size)
        report = self.folder / "cape.json"
        data = json.loads(report.read_text()) if report.exists() else {"CAPE":{"payloads":[]}, "dropped":[]}
        records = data["CAPE"]["payloads"] if kind == "payload" else data["dropped"]
        records.append({"sha256":digest, "name":"fixture.dll", "size":size})
        report.write_text(json.dumps(data))
        return digest, archive

    def test_payload_zip_deletion_preserves_metadata_and_other_files(self):
        small, small_zip = self.payload_fixture(LARGE_FILE_BYTES)
        large, large_zip = self.payload_fixture(LARGE_FILE_BYTES + 1, legacy=True)
        page = self.get()
        self.assertIn(b"5,000,001 bytes", page.data)
        self.assertEqual(page.data.count(b"Over 5 MB"), 1)
        self.assertIn(("payload-" + small).encode(), page.data)
        self.assertIn(("payload-" + large).encode(), page.data)
        self.assertEqual(self.delete("dynamic").status_code, 303)
        self.assertEqual(self.delete("payload-" + large).status_code, 303)
        self.assertFalse(large_zip.exists())
        self.assertTrue(small_zip.exists())
        self.assertTrue(self.archive.exists())
        self.assertEqual(self.index.read_text(), self.sha256 + "\n")
        meta = json.loads(self.meta.read_text())
        self.assertEqual(meta["artifact_archives"][large]["status"], "deleted")
        self.assertEqual(meta["artifact_archives"][large]["deleted_zip_size"], LARGE_FILE_BYTES + 1)
        self.assertEqual(meta["cape_summary"], self.metadata["cape_summary"])
        self.assertIn("Deleted · metadata retained".encode(), self.get().data)
        self.assertIn(large.encode(), self.get().data)
        self.assertEqual(self.client.post(self.url + "/artifact/" + large, base_url=self.base,
            data={"csrf_token": venomstrike.csrf_token}).status_code, 404)
        self.assertEqual(self.delete("payload-" + large).status_code, 404)

    def test_payload_security_and_dropped_file(self):
        digest, archive = self.payload_fixture(123)
        dropped, dropped_zip = self.payload_fixture(124, kind="dropped")
        key = "payload-" + digest
        self.assertEqual(self.delete(key, token="wrong").status_code, 403)
        self.assertEqual(self.delete(key, confirmed="no").status_code, 400)
        self.assertEqual(self.delete("payload-" + dropped).status_code, 404)
        self.assertTrue(dropped_zip.exists())
        self.jobs.append({"sha256": self.sha256, "status": "running"})
        self.assertEqual(self.delete(key).status_code, 409)
        self.jobs.clear()
        archive.unlink()
        archive.symlink_to(self.archive)
        self.assertEqual(self.delete(key).status_code, 404)
        self.assertTrue(archive.is_symlink())
        self.assertTrue(self.archive.exists())

    def test_large_zip_warning_and_deletion(self):
        with self.archive.open("ab") as stream:
            stream.truncate(LARGE_FILE_BYTES + 1)
        page = self.get()
        self.assertIn(b'class="large-file-name">Original sample ZIP', page.data)
        self.assertIn(b"5,000,001 bytes", page.data)
        self.assertIn(b"Over 5 MB", page.data)
        self.assertEqual(self.delete("sample_zip").status_code, 303)
        self.assertTrue(self.meta.is_file())

    def test_emulation_projection_remains_after_deletion(self):
        (self.folder / "speakeasy.json").write_text(json.dumps({
            "runs": [{"api_call_count": 123, "instruction_count": 456}]
        }))
        self.assertEqual(self.delete("emulation").status_code, 303)
        page = self.get()
        self.assertIn(b"<strong>123</strong>", page.data)
        self.assertIn(b"<strong>456</strong>", page.data)
        self.assertEqual(self.get("/report/emulation").status_code, 404)

    def test_stale_emulation_file_deletable_without_exposing_old_report(self):
        self.metadata["speakeasy_status"] = "unsupported"
        self.meta.write_text(json.dumps(self.metadata))
        (self.folder / "speakeasy.json").write_text("{}")
        page = self.get()
        self.assertIn(b'aria-label="Delete speakeasy.json"', page.data)
        self.assertNotIn(b'Full emulation report', page.data)
        self.assertEqual(self.get("/report/emulation").status_code, 404)
        self.assertEqual(self.delete("emulation").status_code, 303)

    def test_security_and_queue_checks(self):
        report = self.folder / "binwalk.txt"
        report.write_text("harmless")
        for result, status in (
            (self.delete("binwalk", token="bad"), 403),
            (self.delete("binwalk", confirmed="no"), 400),
            (self.delete("binwalk", base="http://example.test:8080"), 403),
            (self.delete("binwalk", environ={"REMOTE_ADDR": "192.0.2.1"}), 403),
            (self.delete("metadata.json"), 404),
            (self.delete("..%2fmetadata.json"), 404),
            (self.get("/stored-file/binwalk/delete"), 405),
        ):
            self.assertEqual(result.status_code, status)
        self.assertTrue(report.is_file())
        for status in ("pending", "running", "cancelling"):
            self.jobs[:] = [{"sha256": self.sha256, "status": status}]
            self.assertEqual(self.delete("binwalk").status_code, 409)
            self.assertIn(b'aria-label="Delete binwalk.txt" disabled', self.get().data)
        self.jobs[:] = [{"sha256": "a" * 64, "status": "running"}]
        self.assertEqual(self.delete("binwalk").status_code, 303)
        self.assertTrue(self.meta.is_file())

    def test_symlinks_are_never_deleted_or_followed(self):
        outside = self.root / "outside.txt"
        outside.write_text("must remain")
        report = self.folder / "binwalk.txt"
        report.symlink_to(outside)
        self.assertNotIn(b'aria-label="Delete binwalk.txt"', self.get().data)
        self.assertEqual(self.delete("binwalk").status_code, 404)
        self.assertTrue(report.is_symlink())
        self.assertEqual(outside.read_text(), "must remain")
        self.archive.unlink()
        self.archive.symlink_to(outside)
        self.assertEqual(self.delete("sample_zip").status_code, 404)
        self.assertTrue(self.archive.is_symlink())


if __name__ == "__main__":
    unittest.main()
