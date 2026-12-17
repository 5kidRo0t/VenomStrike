# SPDX-License-Identifier: GPL-3.0-or-later
"""Serialize admission of HTTP mutations/downloads against an idle shutdown."""
from threading import Lock

from werkzeug.wrappers import Response
from werkzeug.wsgi import ClosingIterator

from .queue_manager import ShutdownConflict


class ShutdownGate:
    """Track non-read-only requests until their WSGI response is closed.

    In particular, a streaming ZIP download remains active until the response
    closes, not merely until its Flask view returns. Shutdown is not counted
    as an active operation; its own admission is checked by begin().
    """

    def __init__(self, app):
        self.app = app
        self._lock = Lock()
        self._active = 0
        self._requested = False
        self._signal_sent = False

    @property
    def requested(self):
        with self._lock:
            return self._requested

    def begin(self, queue):
        with self._lock:
            if self._requested:
                raise ShutdownConflict("Shutdown is already in progress.")
            if self._active:
                raise ShutdownConflict(
                    "Another operation is in progress. Wait for it to finish and try again."
                )
            # This atomically checks the worker/queue and prevents further
            # enqueues while the HTTP gate also remains locked.
            queue.begin_shutdown_if_idle()
            self._requested = True

    def claim_signal(self):
        """Only one SIGTERM may be sent, even if a response closes twice."""
        with self._lock:
            if not self._requested or self._signal_sent:
                return False
            self._signal_sent = True
            return True

    def __call__(self, environ, start_response):
        method = environ.get("REQUEST_METHOD", "")
        if method in ("GET", "HEAD", "OPTIONS") or (
            method == "POST" and environ.get("PATH_INFO") == "/shutdown"
        ):
            return self.app(environ, start_response)

        with self._lock:
            if self._requested:
                return Response("VenomStrike is shutting down.", status=503)(
                    environ, start_response
                )
            self._active += 1

        released = False

        def release():
            nonlocal released
            with self._lock:
                if not released:
                    self._active -= 1
                    released = True

        try:
            iterable = self.app(environ, start_response)
            return ClosingIterator(iterable, release)
        except BaseException:
            release()
            raise
