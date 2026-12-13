# SPDX-License-Identifier: GPL-3.0-or-later
import os
import hashlib
import sqlite3
import threading
import uuid
import fcntl
import shutil
from pathlib import Path
from contextlib import closing

class AnalysisQueue:
    def __init__(self, root, analyze, verify_archive=None):
        self.root = Path(root)
        self.pending = self.root / 'pending'
        self.analyze = analyze
        self.verify_archive = verify_archive
        self.stop = threading.Event()
        self.wake = threading.Event()
        self.guard = threading.Lock()
        for path in (self.root, self.pending):
            path.mkdir(mode=0o700, exist_ok=True)
            if path.is_symlink() or not path.is_dir() or path.stat().st_uid != os.getuid():
                raise RuntimeError('Unsafe queue directory')
            path.chmod(0o700)
        self.lock = (self.root / 'worker.lock').open('a')
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.db = self.root / 'queue.db'
        if self.db.is_symlink():
            raise RuntimeError('Unsafe queue database')
        with closing(self.connect()) as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS jobs (seq INTEGER PRIMARY KEY, id TEXT UNIQUE, filename TEXT, mode TEXT, status TEXT, sha256 TEXT, error TEXT)')
            db.execute("UPDATE jobs SET status='pending' WHERE status='running'")
        self.db.chmod(0o600)
        self.thread = threading.Thread(target=self.run, name='analysis-worker')
        self.thread.start()

    def connect(self):
        db = sqlite3.connect(self.db, timeout=30)
        db.row_factory = sqlite3.Row
        return db

    def enqueue(self, source, filename, mode):
        with self.guard:
            if self.stop.is_set():
                raise RuntimeError('Queue is shutting down')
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
                    db.execute('INSERT INTO jobs(id,filename,mode,status,sha256) VALUES(?,?,?,?,?)', (job, filename, mode, 'pending', digest))
            except Exception:
                shutil.rmtree(folder)
                raise
            self.wake.set()
            return job

    def jobs(self):
        with closing(self.connect()) as db:
            return [dict(row) for row in db.execute('SELECT * FROM jobs ORDER BY seq')]

    def run(self):
        while not self.stop.is_set():
            with self.guard, closing(self.connect()) as db, db:
                row = db.execute("SELECT * FROM jobs WHERE status='pending' ORDER BY seq LIMIT 1").fetchone()
                if row:
                    db.execute("UPDATE jobs SET status='running' WHERE id=?", (row['id'],))
            if not row:
                self.wake.wait(1)
                self.wake.clear()
                continue
            folder = self.pending / row['id']
            try:
                result = self.analyze(folder / row['filename'], use_cape=row['mode'] in ('cape','full'), use_speakeasy=row['mode'] in ('speakeasy','full'))
                complete = result['static_status']=='completed' and (row['mode'] not in ('cape','full') or (result['cape_status']=='reported' and result.get('cape_cleanup_status')=='completed'))
                complete = complete and (row['mode'] not in ('speakeasy','full') or result.get('speakeasy_status') == 'reported')
                status = 'completed' if complete else 'partial'
                digest = result['sha256']
                error = '; '.join(str(e) for e in (result.get('cape_error') if row['mode'] in ('cape','full') else None, result.get('speakeasy_error') if row['mode'] in ('speakeasy','full') else None) if e) or None
            except Exception as exc:
                status, digest, error = 'failed', row['sha256'], str(exc)
            verified = False
            if self.verify_archive is not None:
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
                if verified:
                    try:
                        shutil.rmtree(folder)
                    except OSError as exc:
                        error = f'{error + "; " if error else ""}Raw copy cleanup failed: {exc}'
                with closing(self.connect()) as db, db:
                    db.execute('UPDATE jobs SET status=?,sha256=?,error=? WHERE id=?', (status,digest,error,row['id']))

    def close(self):
        with self.guard:
            self.stop.set()
            self.wake.set()
        self.thread.join()
        self.lock.close()
