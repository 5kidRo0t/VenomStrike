# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage tracking, queue migration and local progress endpoint using inert data."""
import hashlib
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import venomstrike
from modules.analysis_progress import dashboard_progress, progress_scope, report_stage, stage_plan
from modules.queue_manager import AnalysisQueue


class ProgressTests(unittest.TestCase):
    def test_modes_report_monotonic_actual_stages(self):
        for mode in ("static", "speakeasy", "emulation", "cape", "full"):
            updates = []
            with progress_scope(mode, lambda percent, stage: updates.append((percent, stage))):
                for key, _, _ in stage_plan(mode):
                    report_stage(key)
                    report_stage(key, fraction=1)
            values = [value for value, _ in updates]
            self.assertEqual(values, sorted(values))
            self.assertEqual(values[0], 0)
            self.assertEqual(values[-1], 99)
            self.assertEqual("Native PE emulation (when applicable)" in [label for _, label in updates],
                             mode in ("speakeasy", "emulation", "full"))
            self.assertEqual(any(key == "cape_wait" for key, _, _ in stage_plan(mode)), mode in ("cape", "full"))
        report_stage("yara")  # outside the worker is intentionally a no-op

    def test_terminal_revision_changes_even_between_polls(self):
        job = {"id":"a","filename":"inert.txt","mode":"static","status":"pending"}
        before = dashboard_progress([job])
        job.update(status="running", progress=45)
        running = dashboard_progress([job])
        self.assertEqual(before["revision"], running["revision"])
        self.assertEqual(running["job"]["progress"], 45)
        job.update(status="completed", progress=100)
        done = dashboard_progress([job])
        self.assertNotEqual(before["revision"], done["revision"])
        self.assertIsNone(done["job"])
        self.assertEqual(done["last_terminal"]["progress"], 100)

    def test_worker_updates_and_migrates_existing_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = sqlite3.connect(root / "queue.db")
            db.execute("CREATE TABLE jobs (seq INTEGER PRIMARY KEY, id TEXT UNIQUE, filename TEXT, mode TEXT, status TEXT, sha256 TEXT, error TEXT)")
            db.execute("INSERT INTO jobs(id,filename,mode,status) VALUES('old','old','static','completed')")
            db.commit()
            db.close()
            reached, release = threading.Event(), threading.Event()
            source = root / "safe.txt"
            source.write_bytes(b"inert fixture")
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            def analyze(path, **kwargs):
                report_stage("floss")
                reached.set()
                if not release.wait(5):
                    raise RuntimeError("test timed out")
                report_stage("yara")
                return {"static_status": "completed", "sha256": digest}
            queue = AnalysisQueue(root, analyze)
            try:
                self.assertEqual(queue.jobs()[0]["progress"], 100)
                job_id = queue.enqueue(source, source.name, "static")
                self.assertTrue(reached.wait(5))
                running = queue.jobs()[-1]
                self.assertEqual(running["id"], job_id)
                self.assertEqual(running["stage"], "FLOSS")
                self.assertTrue(0 < running["progress"] < 100)
                release.set()
                deadline = time.monotonic() + 5
                while queue.jobs()[-1]["status"] == "running" and time.monotonic() < deadline:
                    time.sleep(.02)
                self.assertEqual(queue.jobs()[-1]["status"], "completed")
                self.assertEqual(queue.jobs()[-1]["progress"], 100)
            finally:
                release.set()
                queue.close()

    def test_failed_verification_never_reaches_100(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "safe.txt"
            source.write_bytes(b"inert fixture")
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            def analyze(path, **kwargs):
                report_stage("yara", fraction=1)
                return {"static_status": "completed", "sha256": digest}
            def reject_archive(path):
                raise ValueError("fixture verification failure")
            queue = AnalysisQueue(root, analyze, verify_archive=reject_archive)
            try:
                queue.enqueue(source, source.name, "static")
                deadline = time.monotonic() + 5
                while queue.jobs()[-1]["status"] in ("pending", "running") and time.monotonic() < deadline:
                    time.sleep(.02)
                job = queue.jobs()[-1]
                self.assertEqual(job["status"], "failed")
                self.assertLess(job["progress"], 100)
            finally:
                queue.close()

    def test_dashboard_endpoint_and_ring(self):
        job = {"id":"a","seq":1,"filename":"inert.txt","mode":"static","status":"running",
               "progress":37,"stage":"Binwalk","sha256":"a"*64,"error":None}
        queue = SimpleNamespace(jobs=lambda:[job], blocked=None)
        client = venomstrike.app.test_client()
        base = "http://127.0.0.1:8080"
        headers = {"X-CSRF-Token":venomstrike.csrf_token}
        with patch.object(venomstrike, "analysis_queue", queue), \
                patch.object(venomstrike, "get_dashboard_samples", return_value=[]), \
                patch.object(venomstrike, "check_cape_availability", return_value=(False,"")), \
                patch.object(venomstrike, "check_speakeasy_availability", return_value=(False,"")):
            page = client.get("/", base_url=base)
            self.assertIn(b'aria-valuenow="37"', page.data)
            self.assertIn(b'Binwalk', page.data)
            self.assertIn(b'data-open="no"', page.data)
            response = client.get("/analysis-progress", base_url=base, headers=headers)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json["job"]["progress"], 37)
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertEqual(client.get("/analysis-progress", base_url=base).status_code, 403)
            self.assertEqual(client.get("/analysis-progress", base_url=base, headers=headers,
                environ_overrides={"REMOTE_ADDR":"192.0.2.1"}).status_code, 403)
