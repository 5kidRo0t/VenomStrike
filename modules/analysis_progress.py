# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage-based progress; never infer completion from elapsed wall-clock time."""
import hashlib
import json
from contextlib import contextmanager
from contextvars import ContextVar

# Weights describe the share of the workflow, not a time estimate.
STATIC_STAGES = (
    ("prepare", 5, "Preparing sample"),
    ("clamav", 5, "ClamAV scan"),
    ("binwalk", 5, "Binwalk"),
    ("pecheck", 5, "PECheck"),
    ("peframe", 5, "PEframe"),
    ("exiftool", 5, "ExifTool"),
    ("floss", 5, "FLOSS"),
    ("strings", 5, "Strings"),
    ("yara", 10, "YARA scan"),
    ("capa", 15, "capa capabilities"),
    ("ember", 8, "EMBER2024 classifier"),
    ("die", 4, "Detect It Easy"),
    ("dotnet", 4, ".NET metadata (when applicable)"),
    ("cil", 5, "CIL disassembly (when applicable)"),
    ("ilspy", 5, "C# decompilation (when applicable)"),
)
CAPE_STAGES = (
    ("cape_start", 3, "Starting CAPE sandbox"),
    ("cape_wait", 22, "Waiting for CAPE analysis"),
    ("cape_report", 4, "Collecting CAPE report"),
    ("cape_payloads", 6, "Archiving extracted payloads"),
    ("cape_cleanup", 3, "Finalizing CAPE and checking cleanup"),
)
FINAL_STAGE = ("finalize", 3, "Verifying archive and finalizing")
_current = ContextVar("analysis_progress", default=None)


def stage_plan(mode):
    stages = STATIC_STAGES
    if mode in ("speakeasy", "emulation", "full"):
        stages += (("speakeasy", 15, "Native PE emulation (when applicable)"),)
    if mode in ("cape", "full"):
        stages += CAPE_STAGES
    return stages + (FINAL_STAGE,)


@contextmanager
def progress_scope(mode, callback):
    """Report only from the current worker; direct/test calls remain independent."""
    token = _current.set((stage_plan(mode), callback))
    try:
        yield
    finally:
        _current.reset(token)


def report_stage(key, detail=None, fraction=0):
    state = _current.get()
    if state is None:
        return
    stages, callback = state
    total = sum(weight for _, weight, _ in stages)
    before = 0
    for name, weight, label in stages:
        if name == key:
            # 100% is reserved for the queue's terminal database update.
            percent = min(99, int(100 * (before + weight * max(0, min(1, fraction))) / total))
            callback(percent, detail or label)
            return
        before += weight


def dashboard_progress(jobs):
    """One consistent snapshot of active state and terminal job changes."""
    active = [job for job in jobs if job["status"] in ("running", "cancelling")]
    pending = [job for job in jobs if job["status"] == "pending"]
    job = next(iter(active or pending), None)
    terminal_jobs = [job for job in jobs
                     if job["status"] not in ("pending", "running", "cancelling")]
    terminal = [(job["id"], job["status"]) for job in terminal_jobs]
    latest = terminal_jobs[-1] if terminal_jobs else None
    return {
        "revision": hashlib.sha256(json.dumps(terminal).encode("utf-8")).hexdigest(),
        "active_count": len(active) + len(pending),
        "pending_count": len(pending),
        "last_terminal": ({"id": latest["id"], "filename": latest["filename"],
                           "status": latest["status"], "seq": latest.get("seq", 0),
                           "progress": latest.get("progress", 0)}
                          if latest else None),
        "job": ({"id": job["id"], "filename": job["filename"], "mode": job["mode"],
                 "status": job["status"], "progress": job.get("progress", 0),
                 "stage": job.get("stage", "")} if job else None),
    }
