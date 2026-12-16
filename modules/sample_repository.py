
import json
import re
from pathlib import Path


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
            return metadata
    except (OSError, ValueError, UnicodeError, RecursionError) as error:
        print(f"[REPOSITORY] {sha256}: {error}")

    return None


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
    """Determine the preliminary sample verdict."""

    detections = _mapping(_mapping(sample.get("cape_summary")).get("detections"))
    cape_verdict = str(detections.get("malstatus", "")).lower()
    clamav_status = _mapping(sample.get("clamav")).get("status")

    if cape_verdict == "malicious" or clamav_status == "detected":
        return "malicious"

    if cape_verdict == "suspicious" or sample.get("yara_matches"):
        return "suspicious"

    if cape_verdict == "clean":
        return "clean"

    return "unknown"


def get_dashboard_samples():
    """Prepare sample information for the dashboard."""

    results = []

    for sample in get_samples():

        pe = _mapping(sample.get("pe"))
        detections = _mapping(_mapping(sample.get("cape_summary")).get("detections"))
        clamav = _mapping(sample.get("clamav"))

        results.append({
            "filename": sample.get("filename", "Unknown"),
            "sha256": sample["sha256"],
            "verdict": get_sample_verdict(sample),
            "score": detections.get("malscore") if isinstance(detections.get("malscore"), (int, float)) else None,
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
