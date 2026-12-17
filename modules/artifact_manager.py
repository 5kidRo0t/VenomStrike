# SPDX-License-Identifier: GPL-3.0-or-later
"""Preserve only CAPE-classified payloads as verified encrypted archives.

CAPE supplies an encrypted task bundle through its existing loopback API.
Untrusted archive names are never used as filesystem paths: only report-
listed SHA256 identifiers are accepted and plaintext is streamed in memory
directly into verified AES-256 archives.
"""
import os
import re
import stat
import hashlib
import tempfile
import struct
import zlib
from contextlib import ExitStack
from pathlib import Path
from .archive_manager import private_directory, verify_archive, PASSWORD
from .cape_api import open_payload_bundle, CapeAPIError
from .sample_view import mapping, items
from .cancellation import checkpoint

MAX_FILE = 100 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024
MAX_FILES = 1000
# The API returns one task ZIP. Bound the compressed transport as well as
# the selected members' total uncompressed bytes.
MAX_BUNDLE = MAX_TOTAL + 16 * 1024 * 1024
MAX_BUNDLE_ENTRIES = 2000
MAX_BUNDLE_DIRECTORY = 8 * 1024 * 1024


def _check_bundle_directory(stream):
    """Bound ZIP central-directory parsing before constructing AESZipFile."""
    stream.seek(0, os.SEEK_END)
    size = stream.tell()
    tail_size = min(size, 22 + 65535)
    stream.seek(size - tail_size)
    tail = stream.read(tail_size)
    index = tail.rfind(b'PK\x05\x06')
    if index < 0 or len(tail) - index < 22:
        raise ValueError('Invalid CAPE ZIP end record')
    _, disk, directory_disk, local_count, count, directory_size, offset, comment = (
        struct.unpack_from('<4s4H2LH', tail, index)
    )
    if disk or directory_disk or local_count != count or count == 0xffff:
        raise ValueError('Unsupported CAPE ZIP directory format')
    if count > MAX_BUNDLE_ENTRIES or directory_size > MAX_BUNDLE_DIRECTORY:
        raise ValueError('CAPE ZIP directory exceeds safety limits')
    end_offset = size - tail_size + index
    if index + 22 + comment != len(tail) or offset + directory_size != end_offset:
        raise ValueError('Invalid CAPE ZIP directory boundaries')
    stream.seek(0)



def _payload_members(archive):
    """Index only exact SHA256 member names; do not extract anything."""
    entries = archive.infolist()
    if len(entries) > MAX_BUNDLE_ENTRIES:
        raise ValueError('CAPE bundle contains too many entries')
    result = {}
    for entry in entries:
        checkpoint()
        if entry.is_dir():
            continue
        if not entry.flag_bits & 1:
            raise ValueError('CAPE bundle contains an unencrypted file')
        match = re.fullmatch(r'(?:CAPE/)?([a-f0-9]{64})', entry.filename)
        if not match:
            continue
        digest = match.group(1)
        mode = stat.S_IFMT(entry.external_attr >> 16)
        if mode not in (0, stat.S_IFREG):
            raise ValueError('CAPE bundle contains a non-regular payload member')
        if digest in result:
            raise ValueError('CAPE bundle contains ambiguous payload names')
        result[digest] = entry
    return result


def _save_payload(source, entry, destination, digest, expected512, size):
    import pyzipper
    if entry.file_size != size:
        raise ValueError('Evidence size mismatch')
    fd, name = tempfile.mkstemp(prefix='.artifact-', dir=destination.parent)
    os.close(fd)
    tmp = Path(name)
    h256, h512, count = hashlib.sha256(), hashlib.sha512(), 0
    try:
        # Never call extract/extractall or create a plaintext temporary file.
        with source.open(entry, pwd=PASSWORD) as src:
            with pyzipper.AESZipFile(tmp, 'w', compression=pyzipper.ZIP_DEFLATED,
                                    encryption=pyzipper.WZ_AES) as archive:
                archive.setpassword(PASSWORD)
                archive.setencryption(pyzipper.WZ_AES, nbits=256)
                with archive.open(digest + '.bin', 'w') as dst:
                    while block := src.read(1024 * 1024):
                        checkpoint()
                        count += len(block)
                        if count > size:
                            raise ValueError('Evidence size mismatch')
                        h256.update(block)
                        h512.update(block)
                        dst.write(block)
        if count != size or h256.hexdigest() != digest or h512.hexdigest() != expected512:
            raise ValueError('Evidence digest mismatch')
        checkpoint()
        verify_archive(tmp, digest, expected512, size)
        checkpoint()
        with tmp.open('rb') as stream:
            os.fsync(stream.fileno())
        os.replace(tmp, destination)
        dirfd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        tmp.unlink(missing_ok=True)


def preserve_artifacts(report, task_id, output):
    import pyzipper
    if type(task_id) is not int or task_id <= 0:
        raise ValueError('Invalid CAPE task ID')
    records = items(mapping(report.get('CAPE')).get('payloads'))
    if not records:
        return {}
    destination = private_directory(Path(output) / 'artifacts')
    manifest = {}
    total = 0
    verified_count = 0
    bundle_attempted = False
    bundle_error = None
    source = None
    members = {}
    # Some CAPE versions deduplicate a payload against a dropped file.
    # If omitted from the payload bundle, retain CAPE rather than collecting
    # ordinary dropped files or trying to bypass the protected filesystem.
    archive_errors = (OSError, ValueError, RuntimeError, EOFError, NotImplementedError,
                      pyzipper.BadZipFile, struct.error, zlib.error)
    bundle_errors = (CapeAPIError,) + archive_errors
    with ExitStack() as stack:
        for record in records:
            checkpoint()
            if not isinstance(record, dict):
                manifest[f'invalid-{len(manifest)}'] = {
                    'kind': 'payload', 'status': 'unavailable', 'reason': 'Invalid payload record'}
                continue
            digest = record.get('sha256')
            if not isinstance(digest, str) or not re.fullmatch(r'[a-f0-9]{64}', digest):
                manifest[f'invalid-{len(manifest)}'] = {
                    'kind': 'payload', 'status': 'unavailable', 'reason': 'Invalid digest'}
                continue
            if digest in manifest:
                continue
            size = record.get('size')
            expected512 = record.get('sha512')
            try:
                if type(size) is not int or size < 0:
                    raise ValueError('Invalid payload size')
                if size > MAX_FILE or total + size > MAX_TOTAL or verified_count >= MAX_FILES:
                    manifest[digest] = {'kind': 'payload', 'status': 'skipped', 'size': size,
                                        'reason': 'Payload preservation limit exceeded'}
                    continue
                if not isinstance(expected512, str) or not re.fullmatch(r'[0-9a-f]{128}', expected512):
                    raise ValueError('Missing SHA512')
                path = destination / (digest + '.zip')
                if path.exists() or path.is_symlink():
                    verify_archive(path, digest, expected512, size)
                else:
                    # At most one request per analysis, only if a verified
                    # local archive is missing and the record fits the limits.
                    if not bundle_attempted:
                        bundle_attempted = True
                        try:
                            spool = stack.enter_context(open_payload_bundle(task_id, destination, MAX_BUNDLE))
                            _check_bundle_directory(spool)
                            source = stack.enter_context(pyzipper.AESZipFile(spool, 'r'))
                            members = _payload_members(source)
                        except bundle_errors as error:
                            bundle_error = f'CAPE payload bundle unavailable: {str(error)[:160]}'
                    if bundle_error:
                        raise ValueError(bundle_error)
                    entry = members.get(digest)
                    if entry is None:
                        raise ValueError('Reported payload is absent from the CAPE payload ZIP')
                    _save_payload(source, entry, path, digest, expected512, size)
                manifest[digest] = {'kind': 'payload', 'status': 'verified', 'size': size}
                total += size
                verified_count += 1
            except archive_errors as error:
                manifest[digest] = {'kind': 'payload', 'status': 'unavailable',
                                    'reason': str(error)[:250]}
    return manifest
