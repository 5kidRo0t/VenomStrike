# SPDX-License-Identifier: GPL-3.0-or-later
"""Shutdown tests use temporary queues and harmless fixtures only."""
import os
import signal
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import venomstrike
from modules.queue_manager import AnalysisQueue, ShutdownConflict
from modules.shutdown_gate import ShutdownGate
from werkzeug.test import EnvironBuilder
from werkzeug.wrappers import Response

BASE = "http://127.0.0.1:8080"


class ShutdownTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "fixture.txt"
        self.source.write_text("Harmless shutdown fixture.")
        self.started = threading.Event()
        self.release = threading.Event()

        def analyze(sample, **kwargs):
            self.started.set()
            self.release.wait(5)
            return {"static_status": "completed", "sha256": None}

        self.queue = AnalysisQueue(self.root / "Queue", analyze)
        self.addCleanup(self.close_queue)
        gate = ShutdownGate(venomstrike.shutdown_gate.app)
        for obj, attr, value in [
            (venomstrike, "analysis_queue", self.queue),
            (venomstrike, "shutdown_gate", gate),
            (venomstrike.app, "wsgi_app", gate),
        ]:
            patcher = patch.object(obj, attr, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.gate = gate
        self.client = venomstrike.app.test_client()
        signal_patcher = patch.object(venomstrike.os, "kill")
        self.signal = signal_patcher.start()
        self.addCleanup(signal_patcher.stop)

    def close_queue(self):
        self.release.set()
        self.queue.close()

    def post(self, *, token=None, confirm="yes", base=BASE, remote="127.0.0.1",
             origin=None, buffered=True):
        headers = {} if origin is None else {"Origin": origin}
        return self.client.post(
            "/shutdown", base_url=base, buffered=buffered, headers=headers,
            environ_overrides={"REMOTE_ADDR": remote},
            data={"csrf_token": venomstrike.csrf_token if token is None else token,
                  "confirmed": confirm},
        )

    def test_idle_shutdown_acknowledged_before_signal_and_seals_queue(self):
        response = self.post(buffered=False)
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.get_json()["status"], "shutting_down")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertTrue(self.queue.stop.is_set())
        self.signal.assert_not_called()
        self.assertEqual(self.client.get("/health", base_url=BASE).json, {"status": "shutting_down"})
        with self.assertRaises(RuntimeError):
            self.queue.enqueue(self.source, "fixture.txt", "static")
        self.assertEqual(self.client.post("/submit", base_url=BASE).status_code, 503)
        self.assertEqual(self.post().status_code, 409)
        response.close()
        self.signal.assert_called_once_with(os.getpid(), signal.SIGTERM)
        response.close()
        self.signal.assert_called_once()

    def test_non_post_and_invalid_credentials_are_rejected(self):
        self.assertEqual(self.client.get("/shutdown", base_url=BASE).status_code, 405)
        for kwargs in (
            {"token": ""}, {"token": "wrong"}, {"token": "ñ"},
            {"base": "http://example.test:8080"}, {"remote": "192.0.2.1"},
            {"origin": "http://example.test"}, {"origin": "null"},
        ):
            with self.subTest(kwargs=kwargs):
                self.assertEqual(self.post(**kwargs).status_code, 403)
        self.assertEqual(self.post(confirm="no").status_code, 400)
        self.assertFalse(self.queue.stop.is_set())
        self.signal.assert_not_called()

    def test_root_cannot_request_shutdown(self):
        with patch.object(venomstrike.os, "geteuid", return_value=0):
            self.assertEqual(self.post().status_code, 403)
        self.signal.assert_not_called()

    def test_unavailable_queue_rejected(self):
        with patch.object(venomstrike, "analysis_queue", None):
            self.assertEqual(self.post().status_code, 503)
        self.signal.assert_not_called()

    def test_running_and_pending_jobs_are_preserved(self):
        first = self.queue.enqueue(self.source, "first.txt", "static")
        self.assertTrue(self.started.wait(2))
        second = self.queue.enqueue(self.source, "second.txt", "static")
        self.assertEqual(self.post().status_code, 409)
        self.assertFalse(self.queue.stop.is_set())
        rows = {job["id"]: job["status"] for job in self.queue.jobs()}
        self.assertEqual(rows, {first: "running", second: "pending"})
        self.assertTrue((self.queue.pending / first / "first.txt").is_file())
        self.assertTrue((self.queue.pending / second / "second.txt").is_file())
        self.signal.assert_not_called()

    def test_cleanup_conflict_prevents_shutdown(self):
        with self.queue.guard:
            self.queue.blocked = "Container cleanup unconfirmed."
        self.assertEqual(self.post().status_code, 409)
        self.assertFalse(self.queue.stop.is_set())
        self.signal.assert_not_called()

    def test_empty_queue_after_completion_allows_shutdown(self):
        self.release.set()
        job_id = self.queue.enqueue(self.source, "fixture.txt", "static")
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if self.queue.jobs()[0]["status"] == "completed":
                break
            time.sleep(.02)
        self.assertEqual(self.queue.jobs()[0]["status"], "completed")
        response = self.post()
        self.assertEqual(response.status_code, 202)
        response.close()
        self.assertEqual(self.queue.jobs()[0]["id"], job_id)
        self.assertEqual(self.queue.jobs()[0]["status"], "completed")

    def test_dashboard_contains_shutdown_control(self):
        with patch.object(venomstrike, "get_dashboard_samples", return_value=[]), \
             patch.object(venomstrike, "check_cape_availability", return_value=(False, "Unavailable")), \
             patch.object(venomstrike, "check_speakeasy_availability", return_value=(False, "Unavailable")):
            response = self.client.get("/", base_url=BASE)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'id="open-shutdown"', response.data)
        self.assertIn(b'action="/shutdown"', response.data)
        self.assertIn(b'id="shutdown-dialog"', response.data)


class IdleQueueGateTests(unittest.TestCase):
    def test_pending_job_prevents_shutdown_even_when_worker_has_not_started_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "safe.txt"
            source.write_text("Harmless")
            # Pause the worker, exercising a true pending-only queue.
            with patch.object(AnalysisQueue, "run", lambda self: self.stop.wait()):
                queue = AnalysisQueue(root / "Queue", lambda *a, **k: None)
            try:
                job = queue.enqueue(source, "safe.txt", "static")
                with self.assertRaises(ShutdownConflict):
                    queue.begin_shutdown_if_idle()
                self.assertFalse(queue.stop.is_set())
                self.assertEqual(queue.jobs()[0]["status"], "pending")
                queue.cancel(job)
                queue.begin_shutdown_if_idle()
                self.assertTrue(queue.stop.is_set())
            finally:
                queue.close()

    def test_streaming_post_blocks_shutdown_until_response_closes(self):
        class Queue:
            sealed = False

            def begin_shutdown_if_idle(self):
                self.sealed = True

        queue = Queue()

        def app(environ, start_response):
            return Response([b"first", b"second"])(environ, start_response)

        gate = ShutdownGate(app)
        environ = EnvironBuilder(path="/sample/test/download", method="POST").get_environ()
        status = []
        response = gate(environ, lambda s, h: status.append(s))
        self.assertEqual(next(response), b"first")
        with self.assertRaises(ShutdownConflict):
            gate.begin(queue)
        self.assertFalse(queue.sealed)
        response.close()
        response.close()  # Closing twice must not corrupt the admission count.
        gate.begin(queue)
        self.assertTrue(queue.sealed)
        blocked = gate(environ, lambda s, h: status.append(s))
        self.assertEqual(status[-1], "503 SERVICE UNAVAILABLE")
        blocked.close()

    def test_gate_releases_operation_if_wsgi_app_raises(self):
        def app(environ, start_response):
            raise RuntimeError("Simulated failure")

        gate = ShutdownGate(app)
        environ = EnvironBuilder(path="/delete", method="POST").get_environ()
        with self.assertRaises(RuntimeError):
            gate(environ, lambda *args: None)

        class Queue:
            def begin_shutdown_if_idle(self):
                pass

        gate.begin(Queue())
        self.assertTrue(gate.requested)


if __name__ == "__main__":
    unittest.main()
