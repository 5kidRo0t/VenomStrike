# SPDX-License-Identifier: GPL-3.0-or-later
"""Encrypted bundles containing only harmless test bytes."""
import io
from contextlib import contextmanager

import pyzipper

from modules.archive_manager import PASSWORD


def bundle_bytes(entries, *, password=PASSWORD):
    buffer = io.BytesIO()
    with pyzipper.AESZipFile(buffer, 'w', compression=pyzipper.ZIP_DEFLATED,
                            encryption=pyzipper.WZ_AES) as archive:
        archive.setpassword(password)
        archive.setencryption(pyzipper.WZ_AES, nbits=256)
        for name, raw in entries:
            archive.writestr(name, raw)
    return buffer.getvalue()


def simulated_bundle(entries, *, password=PASSWORD):
    @contextmanager
    def open_bundle(task_id, directory, max_bytes):
        with io.BytesIO(bundle_bytes(entries, password=password)) as stream:
            yield stream
    return open_bundle
