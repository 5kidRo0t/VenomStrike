# SPDX-License-Identifier: GPL-3.0-or-later
"""Local, password-protected sample storage."""
import hashlib
import os
import re
import stat
import tempfile
from pathlib import Path

PASSWORD = b'infected'


def private_directory(path):
    path = Path(path)
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise RuntimeError('Unsafe sample archive directory')
    path.chmod(0o700)
    return path


def verify_archive(path, sha256, sha512, size):
    import pyzipper
    path = Path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
        raise RuntimeError('Unsafe sample archive file')
    with pyzipper.AESZipFile(path) as archive:
        entries = archive.infolist()
        if len(entries) != 1:
            raise ValueError('Expected exactly one archived sample')
        entry = entries[0]
        if (entry.is_dir() or not entry.flag_bits & 1 or
                getattr(entry, 'wz_aes_strength', None) != 3 or entry.file_size != size):
            raise ValueError('Invalid encrypted sample archive')
        h256, h512 = hashlib.sha256(), hashlib.sha512()
        count = 0
        with archive.open(entry, pwd=PASSWORD) as stream:
            while block := stream.read(1024 * 1024):
                count += len(block)
                if count > size:
                    raise ValueError('Archive size mismatch')
                h256.update(block)
                h512.update(block)
        if count != size or h256.hexdigest() != sha256 or h512.hexdigest() != sha512:
            raise ValueError('Archived sample hash mismatch')
    path.chmod(0o600)


def archive_sample(sample, root, sha256, sha512):
    import pyzipper
    sample = Path(sample)
    if not re.fullmatch(r'[0-9a-f]{64}', sha256) or not re.fullmatch(r'[0-9a-f]{128}', sha512):
        raise ValueError('Invalid sample digest')
    root = private_directory(root)
    folder = private_directory(root / sha256)
    destination = folder / (sha256 + '.zip')
    size = sample.stat().st_size
    if destination.exists() or destination.is_symlink():
        verify_archive(destination, sha256, sha512, size)
        return destination
    fd, name = tempfile.mkstemp(prefix='.archive-', suffix='.tmp', dir=folder)
    os.close(fd)
    temporary = Path(name)
    try:
        with pyzipper.AESZipFile(temporary, 'w', compression=pyzipper.ZIP_DEFLATED,
                                encryption=pyzipper.WZ_AES) as archive:
            archive.setpassword(PASSWORD)
            archive.setencryption(pyzipper.WZ_AES, nbits=256)
            archive.write(sample, arcname=sample.name)
        verify_archive(temporary, sha256, sha512, size)
        with temporary.open('rb') as stream:
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
        for directory in (folder, root, root.parent):
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        return destination
    finally:
        temporary.unlink(missing_ok=True)
