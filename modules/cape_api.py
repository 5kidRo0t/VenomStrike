# VenomStrike - Malware Analysis Platform
# Copyright (c) 2026 5kidRo0t
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import os
import time
import tempfile
from contextlib import contextmanager
from pathlib import Path

import requests
from .cancellation import checkpoint, wait
from .analysis_progress import report_stage


CAPE_API_URL = "http://127.0.0.1:8000/apiv2"
CAPE_API_TOKEN = os.getenv("CAPE_API_TOKEN")

REQUEST_TIMEOUT = 60
POLL_INTERVAL = 10
ANALYSIS_TIMEOUT = 1800


class CapeAPIError(Exception):
    pass


def api_request(method, endpoint, **kwargs):

    checkpoint()
    url = f"{CAPE_API_URL}/{endpoint.lstrip('/')}"

    headers = {
        "Accept": "application/json"
    }

    if CAPE_API_TOKEN:
        headers["Authorization"] = f"Token {CAPE_API_TOKEN}"

    try:
        response = requests.request(
            method,
            url,
            headers=headers,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
            **kwargs
        )

        response.raise_for_status()

        if not 200 <= response.status_code < 300:
            raise CapeAPIError(
                f"Unexpected HTTP status: {response.status_code}"
            )

        result = response.json()

    except requests.exceptions.RequestException as error:
        raise CapeAPIError(
            f"CAPE API request failed: {error}"
        ) from error

    except ValueError as error:
        raise CapeAPIError(
            "CAPE returned an invalid JSON response"
        ) from error

    if isinstance(result, dict) and result.get("error"):
        raise CapeAPIError(
            f"CAPE API error: {result}"
        )

    return result



@contextmanager
def open_payload_bundle(task_id, directory, max_bytes):
    """Read CAPE's existing local, encrypted task bundle into a private
    temporary file. No redirect, proxy, untrusted URL or report path is used.
    """
    if type(task_id) is not int or task_id <= 0:
        raise CapeAPIError("Invalid CAPE task ID")
    if type(max_bytes) is not int or max_bytes <= 0:
        raise CapeAPIError("Invalid CAPE bundle size limit")
    if CAPE_API_URL != "http://127.0.0.1:8000/apiv2":
        raise CapeAPIError("Payload preservation requires the local CAPE API")

    headers = {"Accept": "*/*", "Accept-Encoding": "identity"}
    if CAPE_API_TOKEN:
        headers["Authorization"] = f"Token {CAPE_API_TOKEN}"
    url = f"{CAPE_API_URL}/tasks/get/payloadfiles/{task_id}/"
    checkpoint()
    # TemporaryFile has no permanent name and is closed on every exit path.
    # Only the encrypted bundle is written here; never its expanded members.
    with tempfile.TemporaryFile(mode="w+b", dir=directory) as spool:
        try:
            with requests.Session() as session:
                session.trust_env = False
                with session.get(url, headers=headers, stream=True,
                                 timeout=(5, REQUEST_TIMEOUT), allow_redirects=False) as response:
                    checkpoint()
                    if response.status_code != 200:
                        raise CapeAPIError(f"CAPE payload API returned HTTP {response.status_code}")
                    content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                    if content_type != "application/zip":
                        raise CapeAPIError("CAPE payload API did not return an encrypted ZIP")
                    encoding = response.headers.get("Content-Encoding", "identity").strip().lower()
                    if encoding not in ("", "identity"):
                        raise CapeAPIError("Unexpected CAPE bundle content encoding")
                    declared = response.headers.get("Content-Length")
                    if declared is not None:
                        if not declared.isascii() or not declared.isdecimal():
                            raise CapeAPIError("Invalid CAPE bundle content length")
                        declared = int(declared)
                        if declared > max_bytes:
                            raise CapeAPIError("CAPE bundle exceeds the download size limit")
                    count = 0
                    deadline = time.monotonic() + 300
                    for block in response.iter_content(chunk_size=1024 * 1024):
                        checkpoint()
                        if time.monotonic() > deadline:
                            raise CapeAPIError("CAPE bundle transfer timed out")
                        if not block:
                            continue
                        count += len(block)
                        if count > max_bytes:
                            raise CapeAPIError("CAPE bundle exceeds the download size limit")
                        spool.write(block)
                    if count == 0 or (declared is not None and count != declared):
                        raise CapeAPIError("Incomplete CAPE payload bundle")
        except requests.exceptions.RequestException as error:
            # Do not log request headers, tokens or response bodies.
            raise CapeAPIError("CAPE payload API communication failed") from error
        checkpoint()
        spool.seek(0)
        yield spool


def check_connection():

    result = api_request(
        "GET",
        "tasks/list/1/"
    )

    return isinstance(result, dict) and "data" in result

def search_tasks_by_sha256(sha256_hash):

    sha256_hash = sha256_hash.strip().lower()

    if (
        len(sha256_hash) != 64
        or any(c not in "0123456789abcdef" for c in sha256_hash)
    ):
        raise CapeAPIError("Invalid SHA256 hash")

    result = api_request(
        "GET",
        f"tasks/search/sha256/{sha256_hash}/"
    )

    if not isinstance(result, dict):
        raise CapeAPIError("Invalid CAPE search response")

    tasks = result.get("data", [])

    if not isinstance(tasks, list):
        raise CapeAPIError("Invalid CAPE task list")

    return tasks


def find_existing_analysis(sha256_hash):

    tasks = search_tasks_by_sha256(sha256_hash)

    completed_tasks = [
        task for task in tasks
        if isinstance(task, dict)
        and task.get("status") == "reported"
        and type(task.get("id")) is int
    ]

    if not completed_tasks:
        return None

    return max(
        completed_tasks,
        key=lambda task: task["id"]
    )["id"]


def get_task_info(task_id):

    return api_request(
        "GET",
        f"tasks/view/{int(task_id)}/"
    )


def get_task_status(task_id):

    result = api_request(
        "GET",
        f"tasks/status/{int(task_id)}/"
    )

    if not isinstance(result, dict):
        raise CapeAPIError("Invalid task status response")

    status = result.get("status")

    if not isinstance(status, str):
        data = result.get("data")

        if isinstance(data, dict):
            status = data.get("status")
        elif isinstance(data, str):
            status = data

    if not isinstance(status, str):
        raise CapeAPIError(
            "Unable to determine CAPE task status"
        )

    return status.strip().lower()


def wait_for_analysis(task_id):

    start_time = time.monotonic()

    while time.monotonic() - start_time < ANALYSIS_TIMEOUT:

        status = get_task_status(task_id)

        print(f"[CAPE] Task {task_id}: {status}")
        # CAPE provides a state, not an actual percentage of its execution.
        labels = {"pending": "CAPE: waiting for sandbox", "running": "CAPE: running sample",
                  "completed": "CAPE: processing results", "reported": "CAPE: report ready"}
        report_stage("cape_wait", labels.get(status, "Waiting for CAPE analysis"))

        if status == "reported":
            return True

        if status.startswith("failed"):
            raise CapeAPIError(
                f"CAPE analysis failed: {status}"
            )

        wait(POLL_INTERVAL)

    raise CapeAPIError(
        f"CAPE task {task_id} exceeded the waiting timeout"
    )


def get_report(task_id):

    report = api_request(
        "GET",
        f"tasks/get/report/{int(task_id)}/json/"
    )

    if not isinstance(report, dict):
        raise CapeAPIError("Invalid CAPE report")

    if "info" not in report or "target" not in report:
        raise CapeAPIError(
            "Incomplete CAPE report"
        )

    return report


def get_iocs(task_id):

    return api_request(
        "GET",
        f"tasks/get/iocs/{int(task_id)}/"
    )


def save_report(task_id, output_dir, *, report=None):

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    if report is None:
        report = get_report(task_id)

    report_path = output_dir / "cape.json"
    temporary_path = output_dir / "cape.json.tmp"

    try:
        with temporary_path.open("w", encoding="utf-8") as file:
            json.dump(
                report,
                file,
                indent=2,
                ensure_ascii=False
            )

        temporary_path.replace(report_path)

    except OSError as error:
        temporary_path.unlink(missing_ok=True)

        raise CapeAPIError(
            f"Unable to save CAPE report: {error}"
        ) from error

    print(f"[CAPE] Report saved: {report_path}")

    return report_path


def collect_analysis(task_id, output_dir):

    wait_for_analysis(task_id)

    return save_report(task_id, output_dir)

def collect_verified_analysis(task_id, sha256_hash, output_dir):

    wait_for_analysis(task_id)

    report = get_report(task_id)

    target = report.get("target", {})
    file_info = target.get("file", {})
    report_sha256 = file_info.get("sha256", "")

    if not isinstance(report_sha256, str) or report_sha256.lower() != sha256_hash.lower():
        raise CapeAPIError(
            "CAPE report SHA256 does not match the sample"
        )

    return save_report(task_id, output_dir, report=report)


def submit_sample(sample_path):
    """Submit a local file to the configured CAPE sandbox, without host execution."""
    sample = Path(sample_path)
    if not sample.is_file():
        raise CapeAPIError("Sample file not found")
    with sample.open("rb") as stream:
        result = api_request("POST", "tasks/create/file/",
                             files={"file": (sample.name, stream, "application/octet-stream")})
    data = result.get("data", {}) if isinstance(result, dict) else {}
    ids = data.get("task_ids", []) if isinstance(data, dict) else []
    if not ids and isinstance(result, dict):
        ids = result.get("task_ids", [])
    if not isinstance(ids, list) or len(ids) != 1 or type(ids[0]) is not int or ids[0] <= 0:
        raise CapeAPIError("CAPE did not return a single valid task ID")
    return ids[0]
