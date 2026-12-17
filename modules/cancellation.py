# SPDX-License-Identifier: GPL-3.0-or-later
"""Cooperative cancellation, scoped to the analysis worker thread."""
from contextlib import contextmanager
from threading import local

class AnalysisCancelled(Exception):
    pass

_state = local()

@contextmanager
def cancellation_scope(event):
    old = getattr(_state, 'event', None)
    _state.event = event
    try:
        yield
    finally:
        _state.event = old

def checkpoint():
    event = getattr(_state, 'event', None)
    if event is not None and event.is_set():
        raise AnalysisCancelled('Analysis cancelled.')

def wait(seconds):
    import time
    event = getattr(_state, 'event', None)
    if event is None:
        time.sleep(seconds)
    elif event.wait(seconds):
        checkpoint()
