# SPDX-License-Identifier: GPL-3.0-or-later
"""Inventory and remove only explicitly supported local analysis files."""
import os
import re
import stat
from contextlib import contextmanager
from pathlib import Path

LARGE_FILE_BYTES = 5_000_000  # 5 MB (decimal)


@contextmanager
def sample_directory(root, sha256):
    if not isinstance(sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", sha256):
        raise FileNotFoundError("Invalid sample ID")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root_fd = os.open(root, flags)
    try:
        folder_fd = os.open(sha256, flags, dir_fd=root_fd)
        try:
            if any(os.fstat(fd).st_uid != os.getuid() for fd in (root_fd, folder_fd)):
                raise PermissionError("Unsafe sample directory")
            yield folder_fd
        finally:
            os.close(folder_fd)
    finally:
        os.close(root_fd)


def regular_file(fd, filename):
    # All callers use filenames from the fixed report map, or the validated hash.
    if Path(filename).name != filename or filename in (".", ".."):
        raise ValueError("Invalid report filename")
    info = os.stat(filename, dir_fd=fd, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
        raise PermissionError("Unsafe report file")
    return info


def inventory(root, sha256, filenames):
    result = {}
    try:
        with sample_directory(root, sha256) as fd:
            for key, filename in filenames.items():
                try:
                    info = regular_file(fd, filename)
                except OSError:
                    continue
                result[key] = {"filename": filename, "size": info.st_size,
                               "large": info.st_size > LARGE_FILE_BYTES}
    except OSError:
        pass
    return result


def unlink_file(root, sha256, filename, before_delete=None):
    """Unlink one allowed regular file without following symlinks."""
    with sample_directory(root, sha256) as fd:
        info = regular_file(fd, filename)
        if before_delete is not None:
            before_delete()
        current = regular_file(fd, filename)
        if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns) != (
                current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns):
            raise OSError("File changed during deletion")
        os.unlink(filename, dir_fd=fd)
        return info.st_size


@contextmanager
def payload_directory(root, sha256):
    with sample_directory(root, sha256) as parent:
        fd = os.open("artifacts", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            if os.fstat(fd).st_uid != os.getuid():
                raise PermissionError("Unsafe payload directory")
            yield fd
        finally:
            os.close(fd)


def payload_filename(digest):
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise FileNotFoundError("Invalid payload ID")
    return digest + ".zip"


def payload_info(root, sha256, digest):
    try:
        filename = payload_filename(digest)
        with payload_directory(root, sha256) as fd:
            info = regular_file(fd, filename)
            if info.st_size > 0:
                return {"filename": filename, "size": info.st_size,
                        "large": info.st_size > LARGE_FILE_BYTES}
    except OSError:
        pass
    return None


def unlink_payload(root, sha256, digest):
    """Remove only a hash-named regular archive from the owned artifacts folder."""
    filename = payload_filename(digest)
    with payload_directory(root, sha256) as fd:
        info = regular_file(fd, filename)
        current = regular_file(fd, filename)
        if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns) != (
                current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns):
            raise OSError("Payload changed during deletion")
        os.unlink(filename, dir_fd=fd)
        return info.st_size


def open_report_file(root, sha256, filename):
    """Open a fixed report as a verified regular file, without following symlinks."""
    with sample_directory(root, sha256) as parent:
        info = regular_file(parent, filename)
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            current = os.fstat(fd)
            if (not stat.S_ISREG(current.st_mode) or current.st_uid != os.getuid()
                    or (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino)):
                raise PermissionError("Unsafe report file")
            return os.fdopen(fd, 'rb'), current.st_size
        except BaseException:
            os.close(fd)
            raise
