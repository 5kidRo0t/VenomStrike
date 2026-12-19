# SPDX-License-Identifier: GPL-3.0-or-later
"""Project-local, atomic selection of an already tested image generation."""
import json
import os
import re
import stat
import tempfile
from pathlib import Path

STATE = Path(__file__).resolve().parent.parent / 'Queue' / 'engine-images.json'
LOCK_NAME = 'worker.lock'
ROLES = ('static', 'pe', 'clamav', 'speakeasy')
LOGICAL = {role: f'localhost/venomstrike-{role}:latest' for role in ROLES}
ID = re.compile(r'(?:sha256:)?[0-9a-f]{64}')


def validate_generation(generation):
    if not isinstance(generation, dict) or set(generation) != {'created_at', 'images'}:
        raise ValueError('Invalid engine generation.')
    images = generation['images']
    if (not isinstance(generation['created_at'], str) or len(generation['created_at']) > 100 or not generation['created_at'].isprintable()) or not isinstance(images, dict) or set(images) != set(ROLES):
        raise ValueError('Invalid engine image set.')
    for role, record in images.items():
        if not isinstance(record, dict) or set(record) != {'id', 'tag', 'versions'}:
            raise ValueError('Invalid engine image record.')
        if not isinstance(record['id'], str) or not ID.fullmatch(record['id']):
            raise ValueError('Invalid engine image ID.')
        if not isinstance(record['tag'], str) or not re.fullmatch(
                rf'{re.escape(LOGICAL[role].rsplit(":", 1)[0])}:(?:{re.escape(LOGICAL[role].rsplit(":", 1)[1])}|gen-[0-9a-f]{{32}})', record['tag']):
            raise ValueError('Invalid engine image tag.')
        versions = record['versions']
        if (not isinstance(versions, dict) or len(versions) > 40 or
                any(not isinstance(k, str) or not isinstance(v, str) or
                    len(k) > 100 or len(v) > 500 or not k.isprintable() or not v.isprintable() for k, v in versions.items())):
            raise ValueError('Invalid engine version inventory.')
    return generation


def check_directory(create=False):
    root = STATE.parent
    if create:
        root.mkdir(mode=0o700, exist_ok=True)
    if root.is_symlink() or (root.exists() and
            (not root.is_dir() or root.stat().st_uid != os.getuid())):
        raise ValueError('Unsafe engine state directory.')
    if create:
        root.chmod(0o700)


def read_state():
    check_directory()
    try:
        fd = os.open(STATE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None  # Existing installations may still use the legacy tags.
    with os.fdopen(fd, 'r', encoding='utf-8') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_size > 128*1024:
            raise ValueError('Unsafe engine image state file.')
        state = json.load(stream)
    if not isinstance(state, dict) or set(state) != {'schema', 'active', 'previous'} or state['schema'] != 1:
        raise ValueError('Invalid engine image state.')
    validate_generation(state['active'])
    if state['previous'] is not None:
        validate_generation(state['previous'])
    return state


def write_state(active, previous):
    check_directory(create=True)
    validate_generation(active)
    if previous is not None:
        validate_generation(previous)
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=STATE.parent,
                                     prefix='.engine-images-', delete=False) as stream:
        tmp = Path(stream.name)
        try:
            json.dump({'schema': 1, 'active': active, 'previous': previous}, stream, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            os.replace(tmp, STATE)  # the entire image set becomes active together
        finally:
            tmp.unlink(missing_ok=True)
    fd = os.open(STATE.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def resolve_image(image):
    role = next((role for role, logical in LOGICAL.items() if logical == image), None)
    if role is None:
        return image
    state = read_state()
    return state['active']['images'][role]['id'] if state else image


def active_images():
    state = read_state()
    return state['active']['images'] if state else {}



def prepare_metadata(metadata, images):
    """Invalidate only cached phases that were produced by a different image."""
    if not images:
        return
    used = metadata.get('analysis_engines')
    if not isinstance(used, dict):
        used = {}
        metadata['analysis_engines'] = used
    for role, status, extra in (
        ('static', 'static_status', ('hextopsy',)),
        ('pe', 'yara_status', ('yara_matches',)),
    ):
        old = used.get(role)
        if not isinstance(old, dict) or old.get('id') != images[role]['id']:
            metadata[status] = 'pending'
            metadata['static_status'] = 'pending'
            used.pop(role, None)
            for key in extra:
                metadata.pop(key, None)
    # Inspection is performed anew on every submission, independently of YARA.
    used['pe_inspector'] = images['pe']
