
import json
import re
from pathlib import Path
from .scoring_engine import assessment, EMULATION_SCHEMA_VERSION as SCORING_VERSION, emulation_scoring_summary
from .risk_sources import cape_execution, text_evidence, TEXT_LIMIT, TEXT_SCHEMA, CAPE_SCHEMA


BASE_DIR = Path(__file__).resolve().parent.parent
MALWARE_DIR = BASE_DIR / "Malware_Info"

SHA256_PATTERN = re.compile(r"[a-f0-9]{64}")


def get_sample(sha256):
    """Read one sample's metadata without accepting arbitrary file paths."""

    if not isinstance(sha256, str) or not SHA256_PATTERN.fullmatch(sha256):
        return None

    directory = MALWARE_DIR / sha256
    metadata_path = directory / "metadata.json"

    if (MALWARE_DIR.is_symlink() or directory.is_symlink()
            or not directory.is_dir() or metadata_path.is_symlink()
            or not metadata_path.is_file()):
        return None

    try:
        with metadata_path.open(encoding="utf-8") as file:
            metadata = json.load(file)

        if isinstance(metadata, dict) and metadata.get("sha256") == sha256:
            hydrate_risk_evidence(metadata, directory)
            return metadata
    except (OSError, ValueError, UnicodeError, RecursionError) as error:
        print(f"[REPOSITORY] {sha256}: {error}")

    return None


def hydrate_risk_evidence(metadata, directory):
    """Upgrade old summaries lazily; cache only bounded compact projections.

    New jobs persist these same projections in metadata. No file is executed,
    no network used, and a missing/deleted raw report does not imply zero risk.
    """
    from .sample_view import read_projection
    digest = metadata.get('sha256')
    summary = _mapping(metadata.get('speakeasy_summary'))
    if metadata.get('speakeasy_status') in ('reported','partial') and _mapping(summary.get('scoring')).get('version') != SCORING_VERSION:
        def emu_project(report):
            if report.get('sha256') and report['sha256'] != digest:
                return {}
            return {**emulation_scoring_summary(report), 'sha256':report.get('sha256')}
        projection = read_projection(directory,'speakeasy.json',emu_project,[],cache_suffix='.risk.json',
                                     projection_version=SCORING_VERSION,max_bytes=64*1024*1024)
        if projection and projection.get('sha256') in (None,digest):
            metadata['speakeasy_summary'] = {**summary,'scoring':projection}
        elif not summary.get('scoring') and not (directory/'speakeasy.json').is_file():
            # Old retained UI projections remain readable; never upgrade their
            # old schema or invent the newer signals.
            from .sample_view import project_emulation
            old = read_projection(directory,'speakeasy.json',project_emulation,[]).get('scoring')
            if isinstance(old,dict):
                metadata['speakeasy_summary'] = {**summary,'scoring':old}
    cape = _mapping(metadata.get('cape_summary'))
    if metadata.get('cape_status') == 'reported' and _mapping(cape.get('scoring')).get('schema') != CAPE_SCHEMA:
        projection = read_projection(directory,'cape.json',cape_execution,[],cache_suffix='.risk.json',
                                     projection_version=CAPE_SCHEMA,max_bytes=64*1024*1024)
        if projection.get('sha256') == digest and digest:
            metadata['cape_summary'] = {**cape,'scoring':projection}
    metadata['text_scoring'] = collect_text_scoring(metadata,directory)
    return metadata

def collect_text_scoring(metadata, directory):
    from .sample_view import read_projection
    digest = metadata.get('sha256')
    previous = _mapping(metadata.get('text_scoring'))
    results = {}
    if not digest:
        return results
    for tool in ('floss','strings'):
        if _mapping(metadata.get('hextopsy')).get(tool) != 'COMPLETED':
            continue
        saved = _mapping(previous.get(tool))
        if saved.get('schema') == TEXT_SCHEMA and saved.get('sha256') == digest:
            results[tool] = saved
            continue
        projection = read_projection(directory,tool+'.txt',
            lambda raw: {**text_evidence(raw),'sha256':digest}, [], cache_suffix='.risk.json',
            projection_version=TEXT_SCHEMA,text_input=True,max_bytes=TEXT_LIMIT)
        if projection.get('sha256') == digest:
            results[tool] = projection
    return results


def get_samples():
    """Retrieve stored sample metadata."""
    if MALWARE_DIR.is_symlink() or not MALWARE_DIR.is_dir():
        return []

    samples = []
    for directory in MALWARE_DIR.iterdir():
        metadata = get_sample(directory.name)
        if metadata is not None:
            samples.append(metadata)
    return samples


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _strings(value):
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def get_sample_verdict(sample):
    """Determine the preliminary sample verdict from the same score policy."""
    return assessment(sample)["verdict"]


def get_dashboard_samples():
    """Prepare sample information for the dashboard."""

    results = []

    for sample in get_samples():

        pe = _mapping(sample.get("pe"))
        detections = _mapping(_mapping(sample.get("cape_summary")).get("detections"))
        clamav = _mapping(sample.get("clamav"))
        risk = assessment(sample)

        results.append({
            "filename": sample.get("filename", "Unknown"),
            "sha256": sample["sha256"],
            "verdict": risk["verdict"],
            "score": risk["score"],
            "score_source": risk["source"],
            "coverage_level": risk["coverage_level"],
            "families": _strings(detections.get("families")),
            "architecture": pe.get("architecture"),
            "format": pe.get("format"),
            "type": pe.get("type"),
            "tags": _strings(sample.get("tags")),
            "date": str(sample.get("created_at") or clamav.get("scan_date") or "")
        })

    results.sort(key=lambda sample: sample["date"], reverse=True)

    return results


def get_statistics(samples=None):
    """Calculate repository statistics."""

    if samples is None:
        samples = get_dashboard_samples()

    stats = {
        "total": len(samples),
        "malicious": 0,
        "suspicious": 0,
        "clean": 0,
        "unknown": 0
    }

    for sample in samples:
        stats[sample["verdict"]] += 1

    return stats
