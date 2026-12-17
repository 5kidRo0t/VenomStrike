# SPDX-License-Identifier: GPL-3.0-or-later
"""Original ZIP retrieval tests. All archives contain only harmless text."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import venomstrike
from modules import sample_repository
from modules.archive_manager import archive_sample


class SampleDownloadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        repo = root / "Malware_Info"
        raw = root / "fixture.txt"
        payload = b"Harmless VenomStrike download test fixture.\n"
        raw.write_bytes(payload)
        self.sha256 = hashlib.sha256(payload).hexdigest()
        self.sha512 = hashlib.sha512(payload).hexdigest()
        self.archive = archive_sample(raw, repo, self.sha256, self.sha512)
        self.metadata_path = self.archive.parent / "metadata.json"
        self.metadata = {
            "sha256": self.sha256, "sha512": self.sha512,
            "filename": raw.name, "size": len(payload),
            "archive": {"filename": self.archive.name, "encryption": "AES-256",
                        "status": "verified"}
        }
        self.metadata_path.write_text(json.dumps(self.metadata), encoding="utf-8")
        for obj, attr in [(venomstrike, "malware_info"), (sample_repository, "MALWARE_DIR")]:
            p = patch.object(obj, attr, repo)
            p.start()
            self.addCleanup(p.stop)
        self.client = venomstrike.app.test_client()
        self.base = "http://127.0.0.1:8080"
        self.route = f"/sample/{self.sha256}/download"

    def post(self, token=None, url=None, base=None):
        return self.client.post(url or self.route, base_url=base or self.base,
                                data={"csrf_token": venomstrike.csrf_token if token is None else token},
                                buffered=True)

    def test_exact_encrypted_bytes_and_original_preserved(self):
        expected = self.archive.read_bytes()
        response = self.post()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, expected)
        self.assertEqual(self.archive.read_bytes(), expected)
        self.assertIn("attachment", response.headers["Content-Disposition"])
        self.assertIn(self.archive.name, response.headers["Content-Disposition"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["Content-Type"], "application/zip")
        response.close()

    def test_missing_archive(self):
        self.archive.unlink()
        self.assertEqual(self.post().status_code, 404)
        page = self.client.get(f"/sample/{self.sha256}", base_url=self.base)
        self.assertIn(b'disabled title="Verified sample archive unavailable"', page.data)

    def test_present_archive_button(self):
        page = self.client.get(f"/sample/{self.sha256}", base_url=self.base)
        self.assertEqual(page.status_code, 200)
        self.assertIn(self.route.encode(), page.data)
        self.assertIn(b'Download ZIP', page.data)

    def test_invalid_token_and_host(self):
        self.assertEqual(self.post(token="bad").status_code, 403)
        self.assertEqual(self.post(base="http://example.test:8080").status_code, 403)
        self.assertEqual(self.client.get(self.route, base_url=self.base).status_code, 405)

    def test_symlink_refused(self):
        outside = self.archive.parent.parent / "test-outside.zip"
        outside.write_bytes(self.archive.read_bytes())
        self.archive.unlink()
        self.archive.symlink_to(outside)
        self.assertEqual(self.post().status_code, 404)

    def test_unverified_metadata_cannot_select_another_file(self):
        self.metadata["archive"]["filename"] = "../other.zip"
        self.metadata_path.write_text(json.dumps(self.metadata))
        self.assertEqual(self.post().status_code, 404)
        self.assertEqual(self.post(url="/sample/not-a-hash/download").status_code, 404)


if __name__ == "__main__":
    unittest.main()
