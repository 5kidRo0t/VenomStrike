# SPDX-License-Identifier: GPL-3.0-or-later
"""Isolated PE intelligence adapters. No sample execution or network access."""
import argparse
import hashlib
import importlib.metadata as md
import json
import math
import os
from pathlib import Path
import subprocess
import sys

for env in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS', 'NUMEXPR_NUM_THREADS','POLARS_MAX_THREADS','RAYON_NUM_THREADS'):
    os.environ[env] = '1'
os.environ.update(MPLCONFIGDIR='/tmp/matplotlib', HF_HUB_OFFLINE='1', HF_HUB_DISABLE_TELEMETRY='1')
ROOT = Path(__file__).resolve().parent
MODELS = ROOT / 'ember-models'
MANIFEST = ROOT / 'ember_models.json'
SOURCE = '0ef753e81d98bf209f71b03cd331dfc190b5b54d'

def text(value, limit=400):
    return str(value or '')[:limit]

def ember(path, model):
    import lightgbm
    import thrember
    import numpy as np
    expected = json.loads(MANIFEST.read_text())[model]
    model_path = MODELS / f'EMBER2024_{model}.model'
    digest = hashlib.sha256(model_path.read_bytes()).hexdigest()
    if digest != expected:
        raise ValueError('EMBER model integrity mismatch')
    booster = lightgbm.Booster(model_file=str(model_path))
    extractor = thrember.PEFeatureExtractor()
    vector = extractor.feature_vector(path.read_bytes())
    if len(vector) != booster.num_feature() or not np.isfinite(vector).all():
        raise ValueError('EMBER feature vector does not match model')
    score = float(booster.predict(vector.reshape(1, -1), num_threads=1)[0])
    if not math.isfinite(score) or not 0 <= score <= 1:
        raise ValueError('Invalid EMBER model output')
    return md.version('thrember'), {'model':model, 'model_sha256':digest, 'source_revision':SOURCE,
        'feature_version':3, 'feature_count':len(vector), 'score':score,
        'lightgbm_version':md.version('lightgbm')}

def die_scan(path):
    import die
    raw = json.loads(die.scan_file(str(path), die.ScanFlags.RESULT_AS_JSON, str(die.database_path)))
    if not isinstance(raw, dict) or not isinstance(raw.get('detects'), list):
        raise ValueError('Unexpected DiE scanner output')
    findings = []
    for group in raw['detects']:
        for entry in group.get('values', []):
            findings.append({k:text(entry.get(k)) for k in ('type','name','version','info')})
    return md.version('die-python'), {'findings':findings[:250], 'finding_count':len(findings),
        'native_report':raw}

def dotnet_scan(path):
    import dnfile
    pe = dnfile.dnPE(str(path), clr_lazy_load=True)
    try:
        net = pe.net
        if not net or not net.mdtables or not net.metadata:
            raise ValueError('Managed metadata cannot be parsed')
        tables = net.mdtables
        def rows(name):
            table = getattr(tables,name,None)
            return table.rows if table is not None else []
        counts = {name:len(rows(name)) for name in ('Assembly','AssemblyRef','TypeDef','TypeRef',
            'MethodDef','MemberRef','ImplMap','ManifestResource','ModuleRef','Field','CustomAttribute')}
        def names(table, field, limit):
            return [text(getattr(row,field,'')) for row in rows(table)[:limit]]
        return md.version('dnfile'), {
            'assembly':names('Assembly','Name',20), 'references':names('AssemblyRef','Name',150),
            'types':[text(row.TypeNamespace)+'.'+text(row.TypeName) for row in rows('TypeRef')[:200]],
            'native_modules':names('ModuleRef','Name',100), 'pinvoke_names':names('ImplMap','ImportName',150),
            'resources':names('ManifestResource','Name',100), 'table_counts':counts,
            'metadata_version':text(net.metadata.struct.Version.rstrip(b'\0').decode('utf-8','replace')),
        }
    finally:
        pe.close()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('tool', choices=['ember','die','dotnet'])
    parser.add_argument('path', type=Path)
    parser.add_argument('--model', choices=['Win32','Win64','Dot_Net','PE'])
    args = parser.parse_args()
    if args.tool == 'ember':
        if not args.model:
            parser.error('EMBER requires a model')
        version, details = ember(args.path,args.model)
    else:
        version, details = {'die':die_scan,'dotnet':dotnet_scan}[args.tool](args.path)
    with args.path.open('rb') as stream:
        digest = hashlib.file_digest(stream,'sha256').hexdigest()
    print(json.dumps({'schema':1,'tool':args.tool,'sha256':digest,'version':version,'details':details},allow_nan=False))

if __name__ == '__main__':
    main()
