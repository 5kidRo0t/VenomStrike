# SPDX-License-Identifier: GPL-3.0-or-later
import os
import hashlib
import sqlite3
import threading
import uuid
import fcntl
import shutil
import re
from pathlib import Path
from datetime import datetime, timezone
from contextlib import closing, contextmanager
from .analysis_progress import progress_scope, report_stage
from .cancellation import AnalysisCancelled, cancellation_scope
from .container_manager import ContainerCleanupError

ACTIVE = ('pending', 'running', 'cancelling')


class ShutdownConflict(RuntimeError):
    """The queue cannot yet be safely shut down from the dashboard."""


class AnalysisQueue:
    def __init__(self, root, analyze, verify_archive=None, recover=None):
        self.root = Path(root)
        self.pending = self.root / 'pending'
        self.uploads = self.root / 'uploads'
        self.analyze = analyze
        self.verify_archive = verify_archive
        self.stop = threading.Event()
        self.wake = threading.Event()
        self.guard = threading.Lock()
        self.current_id = None
        self.current_cancel = None
        self.blocked = None
        for path in (self.root, self.pending, self.uploads):
            path.mkdir(mode=0o700, exist_ok=True)
            if path.is_symlink() or not path.is_dir() or path.stat().st_uid != os.getuid():
                raise RuntimeError('Unsafe queue directory')
            path.chmod(0o700)
        self.lock = (self.root / 'worker.lock').open('a')
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.db = self.root / 'queue.db'
            if self.db.is_symlink():
                raise RuntimeError('Unsafe queue database')
            if recover:
                recover()
            self.cleanup_uploads()
            with closing(self.connect()) as db, db:
                db.execute('CREATE TABLE IF NOT EXISTS jobs (seq INTEGER PRIMARY KEY, id TEXT UNIQUE, filename TEXT, mode TEXT, status TEXT, sha256 TEXT, error TEXT, created_at TEXT)')
                if 'created_at' not in {row[1] for row in db.execute('PRAGMA table_info(jobs)')}:
                    db.execute('ALTER TABLE jobs ADD COLUMN created_at TEXT')
                columns = {row[1] for row in db.execute('PRAGMA table_info(jobs)')}
                if 'progress' not in columns:
                    db.execute('ALTER TABLE jobs ADD COLUMN progress INTEGER NOT NULL DEFAULT 0')
                    db.execute("UPDATE jobs SET progress=100 WHERE status IN ('completed','partial')")
                if 'stage' not in columns:
                    db.execute("ALTER TABLE jobs ADD COLUMN stage TEXT NOT NULL DEFAULT ''")
                # Never silently restart an analysis after an abnormal termination.
                db.execute("UPDATE jobs SET status='interrupted',error='Previous session ended unexpectedly; raw copy retained.' WHERE status IN ('running','cancelling')")
            self.db.chmod(0o600)
        except BaseException:
            self.lock.close()
            raise
        self.thread = threading.Thread(target=self.run, name='analysis-worker')
        self.thread.start()

    def cleanup_uploads(self):
        # Only the private staging tree owned by this project, never /tmp or
        # the pending queue (which may hold the only unarchived raw copy).
        if self.uploads.is_symlink() or not self.uploads.is_dir() or self.uploads.stat().st_uid != os.getuid():
            raise RuntimeError('Unsafe upload staging directory.')
        for folder in self.uploads.iterdir():
            if not re.fullmatch(r'upload-[0-9a-f]{32}', folder.name):
                continue
            if folder.is_symlink() or not folder.is_dir() or folder.stat().st_uid != os.getuid():
                raise RuntimeError('Unsafe upload staging record.')
            shutil.rmtree(folder)

    @contextmanager
    def upload_workspace(self):
        folder = self.uploads / ('upload-' + uuid.uuid4().hex)
        folder.mkdir(mode=0o700)
        try:
            yield folder
        finally:
            shutil.rmtree(folder)

    def connect(self):
        db = sqlite3.connect(self.db, timeout=30)
        db.row_factory = sqlite3.Row
        return db

    def enqueue(self, source, filename, mode):
        if not filename or Path(filename).name != filename or filename in ('.','..'):
            raise ValueError('Invalid filename')
        with self.guard:
            if self.stop.is_set() or self.blocked:
                raise RuntimeError(self.blocked or 'Queue is shutting down')
            job = uuid.uuid4().hex
            folder = self.pending / job
            folder.mkdir(mode=0o700)
            target = folder / filename
            try:
                with target.open('xb') as out, open(source, 'rb') as inp:
                    shutil.copyfileobj(inp, out)
                    out.flush()
                    os.fsync(out.fileno())
                target.chmod(0o600)
                with closing(self.connect()) as db, db:
                    with target.open('rb') as stream:
                        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
                    db.execute('INSERT INTO jobs(id,filename,mode,status,sha256,created_at) VALUES(?,?,?,?,?,?)',
                               (job, filename, mode, 'pending', digest, datetime.now(timezone.utc).isoformat()))
            except Exception:
                shutil.rmtree(folder)
                raise
            self.wake.set()
            return job

    def jobs(self):
        with closing(self.connect()) as db:
            return [dict(row) for row in db.execute('SELECT * FROM jobs ORDER BY seq')]

    def _remove_raw(self, job):
        if not re.fullmatch(r'[0-9a-f]{32}', job):
            raise ValueError('Invalid job ID')
        folder = self.pending / job
        if folder.is_symlink() or (folder.exists() and
                (not folder.is_dir() or folder.stat().st_uid != os.getuid())):
            raise OSError('Unsafe pending directory')
        if folder.exists():
            shutil.rmtree(folder)

    def cancel(self, job):
        with self.guard, closing(self.connect()) as db, db:
            row = db.execute('SELECT status FROM jobs WHERE id=?', (job,)).fetchone()
            if row is None:
                raise ValueError('Job not found')
            if row['status'] == 'pending':
                self._remove_raw(job)
                db.execute("UPDATE jobs SET status='cancelled',error=NULL WHERE id=?", (job,))
                return 'cancelled'
            if row['status'] in ('running', 'cancelling') and self.current_id == job:
                self.current_cancel.set()
                db.execute("UPDATE jobs SET status='cancelling' WHERE id=?", (job,))
                return 'cancelling'
            raise ValueError('Job is no longer active')

    def remove_job(self, job):
        with self.guard, closing(self.connect()) as db, db:
            row = db.execute('SELECT status FROM jobs WHERE id=?', (job,)).fetchone()
            if self.blocked:
                raise ValueError('Cleanup unconfirmed; resolve it before removing queue entries.')
            if not row or row['status'] in ACTIVE:
                raise ValueError('Cancel the active job before removing it.')
            self._remove_raw(job)
            db.execute('DELETE FROM jobs WHERE id=?', (job,))

    def _record_progress(self, job_id, percent, stage):
        with closing(self.connect()) as db, db:
            db.execute("""UPDATE jobs SET progress=?,stage=?
                          WHERE id=? AND status='running' AND progress<=?
                          AND (progress<>? OR stage<>?)""",
                       (percent, stage, job_id, percent, percent, stage))

    def run(self):
        while not self.stop.is_set():
            with self.guard, closing(self.connect()) as db, db:
                row = None if self.blocked or self.stop.is_set() else db.execute(
                    "SELECT * FROM jobs WHERE status='pending' ORDER BY seq LIMIT 1").fetchone()
                if row:
                    self.current_id = row['id']
                    self.current_cancel = threading.Event()
                    db.execute("UPDATE jobs SET status='running',progress=0,stage='Preparing sample' WHERE id=?", (row['id'],))
            if not row:
                self.wake.wait(1)
                self.wake.clear()
                continue
            folder = self.pending / row['id']
            status, digest, error = 'failed', row['sha256'], None
            verified = False
            try:
                with cancellation_scope(self.current_cancel), progress_scope(
                        row['mode'], lambda percent, stage: self._record_progress(row['id'], percent, stage)):
                    result = self.analyze(folder / row['filename'], use_cape=row['mode'] in ('cape','full'),
                                          use_speakeasy=row['mode'] in ('speakeasy','emulation','full'), created_at=row['created_at'])
                    complete = result['static_status']=='completed' and (row['mode'] not in ('cape','full') or
                        (result['cape_status']=='reported' and result.get('cape_cleanup_status')=='completed'))
                    complete = complete and (row['mode'] not in ('speakeasy','emulation','full') or result.get('emulation_status',result.get('speakeasy_status')) in ('reported','not_applicable'))
                    status = 'completed' if complete else 'partial'
                    digest = result['sha256']
                    error = '; '.join(str(e) for e in (*(result.get(f'{key}_error') for key in ('capa','ember','die','dotnet','cil','ilspy')), result.get('cape_error') if row['mode'] in ('cape','full') else None,
                            result.get('speakeasy_error') if row['mode'] in ('speakeasy','emulation','full') else None) if e) or None
                    report_stage("finalize")
            except AnalysisCancelled:
                status = 'cancelled'
            except ContainerCleanupError as exc:
                self.blocked = error = str(exc)
            except Exception as exc:
                error = str(exc)
            # Archive verification is unnecessary when explicitly discarding an unstarted/cancelled raw upload.
            if status != 'cancelled' and not self.blocked and self.verify_archive is not None:
                try:
                    archived_digest = self.verify_archive(folder / row['filename'])
                    if digest is not None and digest != archived_digest:
                        raise ValueError('Queue archive digest mismatch')
                    digest = archived_digest
                    verified = True
                except Exception as exc:
                    status = 'failed'
                    error = f'{error + "; " if error else ""}Archive verification failed: {exc}'
            with self.guard:
                if self.current_cancel.is_set() and status in ('completed','partial'):
                    status = 'cancelled'
                if self.stop.is_set() and status == 'cancelled':
                    status = 'interrupted'
                    error = 'Application closed; raw copy retained unless a verified archive exists.'
                if verified or status == 'cancelled':
                    try:
                        self._remove_raw(row['id'])
                    except OSError as exc:
                        status = 'failed'
                        error = f'{error + "; " if error else ""}Raw copy cleanup failed: {exc}'
                with closing(self.connect()) as db, db:
                    db.execute('''UPDATE jobs SET status=?,sha256=?,error=?,
                                  progress=CASE WHEN ? IN ('completed','partial') THEN 100 ELSE progress END,
                                  stage=? WHERE id=?''',
                               (status,digest,error,status,status.capitalize(),row['id']))
                self.current_id = self.current_cancel = None

    def begin_shutdown_if_idle(self):
        """Check idleness and seal the queue in one critical section."""
        with self.guard:
            if self.stop.is_set():
                raise ShutdownConflict('Shutdown is already in progress.')
            if self.blocked:
                raise ShutdownConflict(
                    'Container cleanup is unconfirmed. Resolve the queue error before shutting down.'
                )
            if self.current_id is not None:
                raise ShutdownConflict(
                    'An analysis is in progress or still cleaning up. Wait for it to finish.'
                )
            with closing(self.connect()) as db:
                if db.execute(
                    "SELECT 1 FROM jobs WHERE status IN ('pending','running','cancelling') LIMIT 1"
                ).fetchone():
                    raise ShutdownConflict(
                        'There are active or pending analyses. Finish or cancel them before shutting down.'
                    )
            # enqueue() and the worker both honor this flag under the same lock.
            self.stop.set()
            self.wake.set()

    def begin_shutdown_interrupting(self):
        """Stop dequeuing and cooperatively interrupt the current analysis."""
        with self.guard:
            self.stop.set()
            if self.current_cancel is not None:
                self.current_cancel.set()
            self.wake.set()

    def close(self, recover=None):
        self.begin_shutdown_interrupting()
        self.thread.join()
        try:
            # Still hold worker.lock: no other app instance may launch a
            # container or upload while its tracked remnants are cleaned.
            if recover:
                recover()
            self.cleanup_uploads()
        finally:
            self.lock.close()
