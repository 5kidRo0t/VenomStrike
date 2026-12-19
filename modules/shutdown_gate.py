# SPDX-License-Identifier: GPL-3.0-or-later
"""Track HTTP operations through completion, errors and disconnects."""
from threading import Condition, Lock

from werkzeug.serving import WSGIRequestHandler
from werkzeug.wrappers import Response

from .queue_manager import ShutdownConflict


class OperationIterator:
    """Close the underlying response and release admission exactly once."""

    def __init__(self, iterable, release, *, close_on_exhaustion=True):
        self.iterable = iterable
        self.iterator = iter(iterable)
        self.release = release
        self.closed = False
        self.close_on_exhaustion = close_on_exhaustion

    def __iter__(self):
        return self

    def __next__(self):
        if self.closed:
            raise StopIteration
        try:
            return next(self.iterator)
        except StopIteration:
            if self.close_on_exhaustion:
                self.close()
            raise
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            close = getattr(self.iterable, 'close', None)
            if close is not None:
                close()
        finally:
            self.release()


class ShutdownRequestHandler(WSGIRequestHandler):
    """Ensure cleanup even when the development server's socket handling fails."""

    def setup(self):
        super().setup()
        # Socket inactivity, not analysis duration. Abandoned HTTP uploads or
        # downloads must not hold shutdown indefinitely.
        self.connection.settimeout(30)

    def run_wsgi(self):
        try:
            super().run_wsgi()
        finally:
            # Werkzeug normally closes the WSGI iterator. Also finalize it if
            # reading the remaining socket data failed before that close.
            environ = getattr(self, 'environ', None)
            if environ is not None:
                finalize = environ.pop('venomstrike.finalize_response', None)
                if finalize is not None:
                    finalize()


class ShutdownGate:
    def __init__(self, app):
        self.app = app
        self._lock = Lock()
        self._idle = Condition(self._lock)
        self._active = 0
        self._requested = False
        self._signal_sent = False

    @property
    def requested(self):
        with self._lock:
            return self._requested

    def begin(self, queue, *, interrupt=False):
        with self._lock:
            if self._requested:
                raise ShutdownConflict("Shutdown is already in progress.")
            if interrupt:
                # The queue is sealed; running analysis is cancelled through
                # its existing checkpoints. Pending jobs and unverified raw
                # files are kept. Existing HTTP operations finish separately.
                queue.begin_shutdown_interrupting()
            else:
                if self._active:
                    raise ShutdownConflict(
                        "Another operation is in progress. Wait for it to finish and try again."
                    )
                queue.begin_shutdown_if_idle()
            self._requested = True

    def seal(self):
        """Stop admitting new mutations, including when SIGTERM comes from CLI."""
        with self._lock:
            self._requested = True

    def wait_idle(self):
        with self._idle:
            self._idle.wait_for(lambda: self._active == 0)

    def claim_signal(self):
        with self._lock:
            if not self._requested or self._signal_sent:
                return False
            self._signal_sent = True
            return True

    def __call__(self, environ, start_response):
        method = environ.get("REQUEST_METHOD", "")
        shutdown = method == "POST" and environ.get("PATH_INFO") == "/shutdown"
        if method in ("GET", "HEAD", "OPTIONS"):
            return self.app(environ, start_response)

        if not shutdown:
            with self._lock:
                if self._requested:
                    return Response("VenomStrike is shutting down.", status=503)(
                        environ, start_response
                    )
                self._active += 1

        released = False

        def release():
            nonlocal released
            with self._idle:
                if not released:
                    if not shutdown:
                        self._active -= 1
                        self._idle.notify_all()
                    released = True

        try:
            iterable = self.app(environ, start_response)
            operation = OperationIterator(iterable, release, close_on_exhaustion=not shutdown)
            # Used by ShutdownRequestHandler only if the server failed to
            # close the response itself.
            environ['venomstrike.finalize_response'] = operation.close
            return operation
        except BaseException:
            release()
            raise
