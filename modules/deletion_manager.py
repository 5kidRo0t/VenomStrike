# SPDX-License-Identifier: GPL-3.0-or-later
"""Remove whole local sample records, never arbitrary user-supplied paths."""
import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from contextlib import closing

class DeletionConflict(RuntimeError):
    pass

def digest_ok(value, length):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{%d}" % length, value) is not None

def safe_dir(path):
    if path.is_symlink() or not path.is_dir() or path.stat().st_uid != os.getuid():
        raise ValueError("Unsafe storage directory")

def remove_hashes(path, values):
    if path.is_symlink():
        raise ValueError("Unsafe hash index")
    if not path.exists():
        return
    lines = path.read_text(encoding="utf-8").splitlines()
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.writelines(line + "\n" for line in lines if line.strip() not in values)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)

def delete_samples(queue, root, index256, index512, requested):
    targets = set(requested)
    if not targets or any(not digest_ok(x, 64) for x in targets):
        raise ValueError("Invalid sample selection")
    root = Path(root)
    with queue.guard, closing(queue.connect()) as db:
        safe_dir(root)
        rows = list(db.execute("SELECT * FROM jobs"))
        matching = []
        hashes512 = set()
        found = set()
        for row in rows:
            digest = row["sha256"]
            if not digest_ok(row["id"], 32):
                raise ValueError("Invalid queue record")
            folder = queue.pending / row["id"]
            if folder.exists() or folder.is_symlink():
                safe_dir(folder)
                if Path(row["filename"]).name != row["filename"]:
                    raise ValueError("Invalid queue filename")
                raw = folder / row["filename"]
                if raw.is_symlink():
                    raise ValueError("Unsafe queue file")
                if raw.is_file() and (not digest or digest in targets):
                    with raw.open("rb") as stream:
                        actual = hashlib.file_digest(stream, "sha256").hexdigest()
                    if digest and digest != actual:
                        raise ValueError("Queue digest mismatch")
                    digest = actual
                    if digest in targets:
                        with raw.open("rb") as stream:
                            hashes512.add(hashlib.file_digest(stream, "sha512").hexdigest())
            if digest in targets:
                if row["status"] in ("pending", "running", "cancelling"):
                    raise DeletionConflict("A selected sample is pending or running.")
                matching.append((row["id"], folder))
                found.add(digest)
        for digest in targets:
            folder = root / digest
            if folder.exists() or folder.is_symlink():
                safe_dir(folder)
                meta = folder / "metadata.json"
                if meta.is_symlink():
                    raise ValueError("Unsafe metadata")
                if meta.is_file():
                    data = json.loads(meta.read_text(encoding="utf-8"))
                    if data.get("sha256") != digest or not digest_ok(data.get("sha512"), 128):
                        raise ValueError("Invalid stored metadata")
                    hashes512.add(data["sha512"])
                elif (folder / (digest + ".zip")).exists():
                    raise DeletionConflict("Missing metadata; cannot verify SHA512 index removal.")
                found.add(digest)
        if found != targets:
            raise ValueError("Selected sample not found")
        for path in (index256, index512):
            if path.is_symlink() or (path.exists() and not path.is_file()):
                raise ValueError("Unsafe hash index")
        # Remove indexes first, while metadata still exists for a retry.
        remove_hashes(index256, targets)
        remove_hashes(index512, hashes512)
        for _, folder in matching:
            if folder.exists():
                shutil.rmtree(folder)
        for digest in targets:
            folder = root / digest
            if folder.exists():
                shutil.rmtree(folder)
        with db:
            db.executemany("DELETE FROM jobs WHERE id=?", [(job,) for job, _ in matching])
        return len(targets)
