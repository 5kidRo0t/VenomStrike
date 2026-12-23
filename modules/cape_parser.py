# VenomStrike - Malware Analysis Platform
# Copyright (c) 2026 5kidRo0t
# SPDX-License-Identifier: GPL-3.0-or-later

import json
from pathlib import Path
from .risk_sources import cape_execution


class CapeParserError(Exception):
    pass


def load_report(report_path):

    report_path = Path(report_path)

    if not report_path.is_file():
        raise CapeParserError("CAPE report not found.")

    try:
        with report_path.open("r", encoding="utf-8") as file:
            report = json.load(file)

    except (OSError, ValueError) as error:
        raise CapeParserError(
            f"Unable to read CAPE report: {error}"
        ) from error

    if not isinstance(report, dict):
        raise CapeParserError("Invalid CAPE report.")

    return report


def as_dict(value):

    return value if isinstance(value, dict) else {}


def as_list(value):

    return value if isinstance(value, list) else []


def extract_file_information(report):

    target = as_dict(report.get("target"))
    file_info = as_dict(target.get("file"))
    pe_info = as_dict(file_info.get("pe"))

    return {
        "filename": file_info.get("name"),
        "size": file_info.get("size"),
        "type": file_info.get("type"),
        "md5": file_info.get("md5"),
        "sha1": file_info.get("sha1"),
        "sha256": file_info.get("sha256"),
        "sha512": file_info.get("sha512"),
        "sha3_384": file_info.get("sha3_384"),
        "crc32": file_info.get("crc32"),
        "ssdeep": file_info.get("ssdeep"),
        "tlsh": file_info.get("tlsh"),
        "imphash": pe_info.get("imphash") or file_info.get("imphash")
    }


def extract_analysis_information(report):

    info = as_dict(report.get("info"))
    machine = as_dict(info.get("machine"))

    return {
        "task_id": info.get("id"),
        "cape_version": info.get("version"),
        "category": info.get("category"),
        "package": info.get("package"),
        "started": info.get("started"),
        "ended": info.get("ended"),
        "duration": info.get("duration"),
        "timeout": info.get("timeout"),
        "machine": machine.get("name"),
        "platform": machine.get("platform"),
        "route": info.get("route")
    }


def extract_detections(report):

    target = as_dict(report.get("target"))
    file_info = as_dict(target.get("file"))

    detections = as_list(report.get("detections"))

    families = sorted({
        detection["family"]
        for detection in detections
        if isinstance(detection, dict)
        and isinstance(detection.get("family"), str)
        and detection["family"]
    })

    return {
        "malstatus": report.get("malstatus"),
        "malscore": report.get("malscore"),
        "families": families,
        "detections": detections,
        "clamav": file_info.get("clamav"),
        "yara": as_list(file_info.get("yara")),
        "cape_yara": as_list(file_info.get("cape_yara"))
    }


def extract_signatures(report):

    signatures = []

    for signature in as_list(report.get("signatures")):

        if not isinstance(signature, dict):
            continue

        signatures.append({
            "name": signature.get("name"),
            "description": signature.get("description"),
            "severity": signature.get("severity"),
            "confidence": signature.get("confidence"),
            "weight": signature.get("weight"),
            "alert": signature.get("alert"),
            "categories": as_list(signature.get("categories")),
            "families": as_list(signature.get("families"))
        })

    return signatures


def extract_statistics(report):

    behavior = as_dict(report.get("behavior"))
    cape = as_dict(report.get("CAPE"))
    network = as_dict(report.get("network"))

    return {
        "signatures": len(as_list(report.get("signatures"))),
        "dropped_files": len(as_list(report.get("dropped"))),
        "payloads": len(as_list(cape.get("payloads"))),
        "configurations": len(as_list(cape.get("configs"))),
        "processes": len(as_list(behavior.get("processes"))),
        "process_dumps": len(as_list(report.get("procmemory"))),
        "ttps": len(as_list(report.get("ttps"))),
        "domains": len(as_list(network.get("domains"))),
        "dns_requests": len(as_list(network.get("dns"))),
        "http_requests": len(as_list(network.get("http"))),
        "tcp_connections": len(as_list(network.get("tcp"))),
        "udp_connections": len(as_list(network.get("udp")))
    }


def parse_report(report):

    if not isinstance(report, dict):
        raise CapeParserError("Invalid CAPE report.")

    return {
        "file_information": extract_file_information(report),
        "analysis_information": extract_analysis_information(report),
        "detections": extract_detections(report),
        "signatures": extract_signatures(report),
        "statistics": extract_statistics(report),
        "scoring": cape_execution(report)
    }


def save_summary(summary, output_dir):

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    summary_path = output_dir / "cape_summary.json"
    temporary_path = output_dir / "cape_summary.json.tmp"

    try:
        with temporary_path.open("w", encoding="utf-8") as file:
            json.dump(
                summary,
                file,
                indent=2,
                ensure_ascii=False
            )

        temporary_path.replace(summary_path)

    except (OSError, ValueError, TypeError) as error:
        raise CapeParserError(
            f"Unable to save CAPE summary: {error}"
        ) from error

    finally:
        temporary_path.unlink(missing_ok=True)

    print(f"[CAPE Parser] Summary saved: {summary_path}")

    return summary_path


def process_report(report_path, output_dir=None):

    report_path = Path(report_path)

    if output_dir is None:
        output_dir = report_path.parent

    report = load_report(report_path)

    summary = parse_report(report)

    save_summary(summary, output_dir)

    return summary
