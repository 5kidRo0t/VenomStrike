# SPDX-License-Identifier: GPL-3.0-or-later
"""Build-time only: download the official binary-classification model texts."""
import hashlib
import json
from pathlib import Path
import urllib.request

root = Path('/opt/ember-models')
root.mkdir(exist_ok=True)
manifest = json.loads(Path('/opt/ember_models.json').read_text())
for name, expected in manifest.items():
    filename = f'EMBER2024_{name}.model'
    url = f'https://huggingface.co/joyce8/EMBER2024-benchmark-models/resolve/main/{filename}'
    with urllib.request.urlopen(url, timeout=120) as response:
        data = response.read(8 * 1024 * 1024 + 1)
    if len(data) > 8 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != expected:
        raise RuntimeError(f'Model integrity verification failed: {filename}')
    (root / filename).write_bytes(data)
