# VenomStrike - Malware scanner
# Copyright (c) 2025 5kidRo0t
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

import os
import sys
import hashlib
import json
import re
import subprocess
import shutil
import time
import signal
import secrets
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from flask import Flask, render_template, request
from werkzeug.utils import secure_filename
from threading import Lock
from modules.cape_api import (
    CapeAPIError,
    check_connection,
    get_report,
    find_existing_analysis,
    submit_sample as submit_to_cape,
    wait_for_analysis
)
from modules.cape_parser import process_report, CapeParserError
from modules.sample_repository import get_dashboard_samples, get_statistics, get_sample, get_samples
from modules.cape_manager import (cape_session, CapeManagerError, session, check_cape_availability)
from modules.queue_manager import AnalysisQueue, ShutdownConflict
from modules.analysis_progress import report_stage, dashboard_progress
from modules.analyzer_registry import STRUCTURED_REPORTS, STRUCTURED_STATUS_KEYS, run_structured
from modules.shutdown_gate import ShutdownGate, ShutdownRequestHandler
from modules.archive_manager import archive_sample, verify_archive
from modules.clamav_scanner import scan_clamav
from modules.container_manager import (check_speakeasy_availability, check_image_availability, run_isolated, ContainerError, STATIC_IMAGE, PE_IMAGE, CLAM_IMAGE, INPUT)
from modules.speakeasy_scanner import scan_speakeasy, check_compatibility
from modules.deletion_manager import delete_samples, DeletionConflict
from flask import abort, redirect, url_for, send_file, make_response
from threading import RLock
from modules.cancellation import checkpoint, AnalysisCancelled
from modules.container_manager import recover_containers, ContainerCleanupError, UnsupportedEmulationError
from modules.engine_state import active_images, prepare_metadata
from modules.sample_view import build_view, read_projection, project_cape, project_emulation, retain_projection
from modules.sample_repository import collect_text_scoring
from modules.risk_sources import cape_execution, text_evidence, CAPE_SCHEMA, TEXT_SCHEMA, TEXT_LIMIT
from modules.scoring_engine import EMULATION_SCHEMA_VERSION, emulation_scoring_summary
from modules.report_storage import inventory, unlink_file, unlink_payload, LARGE_FILE_BYTES, open_report_file
from modules.artifact_manager import preserve_artifacts
from modules.cape_parser import load_report
storage_lock = RLock()


def stop_previous_flask():
    """Stop only listeners belonging to this project's Flask application."""
    ss = shutil.which("ss")
    if ss is None:
        raise CapeManagerError("ss is not available.")

    import re

    result = subprocess.run(
        [ss, "-H", "-ltnp", "sport = :8080"],
        capture_output=True, text=True, check=True
    )
    if not result.stdout.strip():
        return

    pids = set(int(pid) for pid in re.findall(r"pid=(\d+)", result.stdout))
    if not pids:
        raise CapeManagerError("Port 8080 is occupied by an unknown process.")

    project = Path(__file__).resolve().parent
    for pid in pids:
        proc = Path("/proc") / str(pid)
        try:
            args = (proc / "cmdline").read_bytes().split(b"\0")
            args = [os.fsdecode(arg) for arg in args if arg]
            cwd = (proc / "cwd").resolve(strict=True)
            owner = proc.stat().st_uid
        except OSError as error:
            raise CapeManagerError(f"Cannot identify PID {pid}: {error}") from error

        direct = len(args) >= 2 and Path(args[0]).name.startswith("python") and args[1] in ("venomstrike.py", str(project / "venomstrike.py"))
        flask_cli = (args[1:3] == ["-m", "flask"] or (args and Path(args[0]).name == "flask") or (len(args) >= 2 and Path(args[1]).name == "flask")) and "run" in args and ("app" in args or "venomstrike" in args)
        if owner != os.getuid() or cwd != project or not (direct or flask_cli) or pid == os.getpid():
            raise CapeManagerError(f"Port 8080 belongs to an unrecognized process (PID {pid}).")

    for pid in pids:
        print(f"[VenomStrike] Stopping previous Flask process (PID {pid})...")
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass

    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        result = subprocess.run([ss, "-H", "-ltn", "sport = :8080"], capture_output=True, text=True, check=True)
        if not result.stdout.strip():
            return
        time.sleep(0.25)
    raise CapeManagerError("Port 8080 did not become available.")


script = Path(__file__).resolve().parent

hashes_dir = script / "Hashes"
sha256_file = hashes_dir / "SHA256.txt"
sha512_file = hashes_dir / "SHA512.txt"

malware_info = script / "Malware_Info"

yaragen_module = script / "modules" / "yaragen.py"
yara_rules_folder = script / "modules" / "yar_rules"

app = Flask(__name__)
shutdown_gate = ShutdownGate(app.wsgi_app)
app.wsgi_app = shutdown_gate

MAX_SAMPLE_SIZE = 100 * 1024 * 1024

app.config["MAX_CONTENT_LENGTH"] = MAX_SAMPLE_SIZE + 1024 * 1024

analysis_queue = None
csrf_token = secrets.token_urlsafe(32)

@app.context_processor
def inject_token():
    if request.endpoint != 'index':
        return {"csrf_token": csrf_token}
    available, reason = check_cape_availability()
    emu_available, emu_reason = check_speakeasy_availability()
    return {"speakeasy_available": emu_available, "speakeasy_reason": emu_reason,
            "csrf_token": csrf_token, "cape_available": available,
            "cape_availability_reason": reason}



TOOLS = {
    "binwalk": ["binwalk"],
    "pecheck": ["pecheck.py"],
    "peframe": ["peframe"],
    "exiftool": ["exiftool"],
    "floss": ["floss"],
    "strings": ["strings"]
}

REPORTS = {
    "binwalk": "binwalk.txt",
    "pecheck": "pecheck.txt",
    "peframe": "peframe.txt",
    "exiftool": "exif.txt",
    "floss": "floss.txt",
    "strings": "strings.txt"
}

REPORT_FILES = {
    **REPORTS,
    **STRUCTURED_REPORTS,
    # Historical reports remain readable/deletable, but are never generated again.
    "dotscope": "dotscope.json",
    "dotnetutils": "dotnetutils.json",
    "yara": "yara.txt",
    "dynamic": "cape.json",
    "dynamic_summary": "cape_summary.json",
    "emulation": "speakeasy.json",
    "emulation_summary": "speakeasy_summary.json",
}


def stored_file_names(sha256):
    return {**REPORT_FILES, "sample_zip": sha256 + ".zip"}


def sample_is_active(sha256):
    return bool(analysis_queue and any(
        job.get("sha256") == sha256 and job["status"] in ("pending", "running", "cancelling")
        for job in analysis_queue.jobs()))


LIMITS = {
    "binwalk": {"timeout": 120, "max_output_mb": 15},
    "pecheck": {"timeout": 120, "max_output_mb": 15},
    "peframe": {"timeout": 180, "max_output_mb": 15},
    "exiftool": {"timeout": 60, "max_output_mb": 10},
    "floss": {"timeout": 180, "max_output_mb": 25},
    "strings": {"timeout": 60, "max_output_mb": 15}
}


def calculate_hashes(path):
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    md5 = hashlib.md5()

    with open(path, "rb") as f:
        for block in iter(lambda: f.read(4096), b""):
            sha256.update(block)
            sha512.update(block)
            md5.update(block)

    return (
        sha256.hexdigest(),
        sha512.hexdigest(),
        md5.hexdigest()
    )


class InvalidPEError(ValueError):
    pass


def inspect_pe(sample):
    result = run_isolated(PE_IMAGE, sample, ['python3', '/opt/inspect_pe.py', INPUT], timeout=60, max_output=2*1024*1024)
    if result.returncode:
        raise ContainerError('PE inspection failed: ' + result.stderr[:1000])
    try:
        data = json.loads(result.stdout)
    except (ValueError, RecursionError) as exc:
        raise ContainerError("Invalid PE JSON response.") from exc
    if not isinstance(data, dict):
        raise ContainerError('Invalid PE inspection response.')
    if set(data) == {'invalid'} and isinstance(data['invalid'], str):
        raise InvalidPEError('The submitted file is not a valid PE.')
    info = data.get('pe')
    expected = {'architecture','format','type','imphash','timestamp','timestamp_utc','sections','warnings'}
    if not isinstance(info, dict) or set(info) not in (expected, expected | {'clr'}):
        raise ContainerError('Invalid PE metadata.')
    # Older local image/report versions remain compatible, but CLR status is
    # unknown until the updated inspector has actually examined the sample.
    info.setdefault('clr', 'unknown')
    if info['clr'] not in ('none', 'il_only', 'mixed_or_native', 'unknown'):
        raise ContainerError('Invalid PE CLR metadata.')
    if info['format'] not in ('PE32','PE32+') or info['type'] not in ('EXE','DLL','PE') or not isinstance(info['architecture'], str) or not isinstance(info['sections'], list) or not isinstance(info['warnings'], list):
        raise ContainerError('Invalid PE metadata values.')
    def uint32(value):
        return type(value) is int and 0 <= value <= 0xffffffff
    def bounded(value, limit):
        return isinstance(value, str) and len(value) <= limit
    if (set(data) != {'pe'} or not re.fullmatch(r'x86|x64|ARM64|ARM|0x[0-9a-f]{4}', info['architecture'])
        or not uint32(info['timestamp']) or not bounded(info['timestamp_utc'], 64)
        or (info['imphash'] is not None and (not isinstance(info['imphash'], str) or not re.fullmatch(r'[0-9a-f]{32}', info['imphash'])))
        or len(info['sections']) > 65535 or len(info['warnings']) > 10000
        or not all(bounded(w, 16384) for w in info['warnings'])):
        raise ContainerError('Invalid PE metadata values.')
    if info['timestamp_utc'] != datetime.fromtimestamp(info['timestamp'], timezone.utc).isoformat():
        raise ContainerError('Invalid PE timestamp.')
    for section in info['sections']:
        if (not isinstance(section, dict) or set(section) != {'name','virtual_address','virtual_size','raw_size','entropy'}
            or not bounded(section['name'], 8)
            or not all(uint32(section[k]) for k in ('virtual_address','virtual_size','raw_size'))
            or type(section['entropy']) not in (int, float) or not 0 <= section['entropy'] <= 8):
            raise ContainerError('Invalid PE section metadata.')
    return info


def register_hashes(sha256_hash, sha512_hash):
    hashes_dir.mkdir(parents=True, exist_ok=True)
    for hash_file, digest in ((sha256_file, sha256_hash), (sha512_file, sha512_hash)):
        with hash_file.open("a+", encoding="utf-8") as file:
            file.seek(0)
            if digest not in {line.strip() for line in file}:
                file.write(digest + "\n")
    return True


def stop_process(process):
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGTERM)
        else:
            process.terminate()

        process.wait(timeout=3)

    except subprocess.TimeoutExpired:
        if os.name == "posix":
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        else:
            process.kill()

        process.wait()

    except ProcessLookupError:
        pass


def analyze_with_hextopsy(sample, output_dir, previous=None):
    results = dict(previous or {})
    for tool, command in TOOLS.items():
        checkpoint()
        report_stage(tool)
        if results.get(tool) == 'COMPLETED' and (output_dir / REPORTS[tool]).is_file():
            continue
        status, exit_code, stdout_data, stderr_data = 'ERROR', None, '', ''
        try:
            result = run_isolated(STATIC_IMAGE, sample, command + [INPUT],
                timeout=LIMITS[tool]['timeout'], max_output=LIMITS[tool]['max_output_mb']*1024*1024)
            exit_code, stdout_data, stderr_data = result.returncode, result.stdout, result.stderr
            status = 'COMPLETED' if exit_code == 0 else 'ERROR'
        except subprocess.TimeoutExpired:
            status = 'TIMEOUT'
        except ContainerCleanupError:
            raise
        except (ContainerError, OSError) as exc:
            stderr_data = str(exc)
            if 'output limit' in stderr_data:
                status = 'OUTPUT LIMIT'
        with (output_dir / REPORTS[tool]).open('w', encoding='utf-8') as report:
            report.write(stdout_data)
            if stderr_data:
                report.write('\n\n--- STDERR ---\n' + stderr_data)
            report.write(f'\n\n--- STATUS: {status} ---\n--- Exit code: {exit_code} ---\n')
        results[tool] = status
    return results


def generate_yara(sample):
    if not yaragen_module.is_file():
        return False

    try:
        result = subprocess.run(
            [
                sys.executable,
                str(yaragen_module),
                str(sample)
            ],
            capture_output=True,
            text=True,
            timeout=240
        )

        return result.returncode == 0

    except (subprocess.TimeoutExpired, OSError):
        return False


def scan_with_yara_binary(yara_rules_folder, target_file):
    if not yara_rules_folder.is_dir():
        return None, "RULES_FOLDER_NOT_FOUND"

    matches = []
    failed = False

    rule_files = [path for path in yara_rules_folder.iterdir()
                  if path.suffix.lower() in (".yara", ".yar")]
    for index, rule_file in enumerate(rule_files):
        checkpoint()
        report_stage("yara", f"YARA scan ({index}/{len(rule_files)} rule files)", index / len(rule_files))

        try:
            result = run_isolated(PE_IMAGE, target_file, ['yara', '/rules/' + rule_file.name, INPUT], timeout=60, max_output=2*1024*1024, rules=yara_rules_folder)

            if result.returncode == 0 and result.stdout.strip():
                matches.append(result.stdout.strip())

            elif result.returncode != 0:
                failed = True
                matches.append(
                    f"ERROR [{rule_file.name}]: {result.stderr.strip()}"
                )

        except subprocess.TimeoutExpired:
            failed = True
            matches.append(f"TIMEOUT [{rule_file.name}]")

        except ContainerCleanupError:
            raise
        except (OSError, ContainerError) as error:
            failed = True
            matches.append(f"ERROR [{rule_file.name}]: {error}")

    return matches, "PARTIAL" if failed else "COMPLETED"


def save_yara_report(output_dir, matches, status):
    report_file = output_dir / "yara.txt"

    with open(report_file, "w", encoding="utf-8") as report:
        report.write(f"--- YARA STATUS: {status} ---\n\n")

        if matches is None:
            report.write("YARA could not be executed.\n")
        elif matches:
            report.write("\n".join(matches))
            report.write("\n")
        else:
            report.write("No YARA matches found.\n")

def write_json_report(path, data):
    temporary = path.with_suffix(path.suffix + ".tmp")
    try:
        with temporary.open("w", encoding="utf-8") as file:
            json.dump(data, file, indent=2, ensure_ascii=False)
            file.flush()
            os.fsync(file.fileno())
        temporary.replace(path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        temporary.unlink(missing_ok=True)


def collect_cape_report(task_id, output_dir, sha256_hash):
    report = get_report(task_id)
    digest = report.get("target", {}).get("file", {}).get("sha256")
    if not isinstance(digest, str) or digest.lower() != sha256_hash:
        raise CapeAPIError("CAPE report SHA256 does not match the sample")
    report_path = output_dir / "cape.json"
    write_json_report(report_path, report)
    print(f"[CAPE] Report saved: {report_path}")
    return report_path


def analyze_sample(sample_path, use_cape=False, use_speakeasy=False, created_at=None):
    try:
        return _analyze_sample(sample_path, use_cape, use_speakeasy, created_at)
    except AnalysisCancelled:
        # Keep any verified archive and reports already written. Do not mark completed
        # cached stages as cancelled, and never register an unarchived raw sample.
        digest, _, _ = calculate_hashes(sample_path)
        path = malware_info / digest / 'metadata.json'
        with storage_lock:
            data = get_sample(digest)
            if data:
                for key in ('static_status','cape_status','speakeasy_status','emulation_status',*(f'{key}_status' for key in STRUCTURED_STATUS_KEYS)):
                    if data.get(key) in ('pending','running','submitted','failed'):
                        data[key] = 'cancelled'
                if data.get('cape_cleanup_status') == 'pending':
                    data['cape_cleanup_status'] = 'retained'
                write_json_report(path, data)
        raise


def _analyze_sample(sample_path, use_cape=False, use_speakeasy=False, created_at=None):
    checkpoint()
    sample = Path(sample_path).resolve()
    if not sample.is_file():
        raise FileNotFoundError("Sample file not found.")

    # Authorize in the single queue worker before any sample analysis.
    if use_cape:
        report_stage("prepare", "Waiting for CAPE authorization")
        session.authorize()
    report_stage("prepare")

    for image in (STATIC_IMAGE, PE_IMAGE, CLAM_IMAGE):
        checkpoint()
        available, reason = check_image_availability(image)
        if not available:
            raise ContainerError(reason)
    engines = active_images()
    pe_info = inspect_pe(sample)
    sha256_hash, sha512_hash, md5_hash = calculate_hashes(sample)
    output_dir = malware_info / sha256_hash
    with storage_lock:
        archive_path = archive_sample(sample, malware_info, sha256_hash, sha512_hash)
        metadata_path = output_dir / "metadata.json"
        metadata = {
            "sha256": sha256_hash, "sha512": sha512_hash, "md5": md5_hash,
            "filename": sample.name, "size": sample.stat().st_size,
            "created_at": created_at or datetime.now(timezone.utc).isoformat(),
            "static_status": "pending", "cape_status": "pending", "cape_task_id": None
        }
        if metadata_path.is_file():
            with metadata_path.open(encoding="utf-8") as file:
                previous = json.load(file)
            if not isinstance(previous, dict) or previous.get("sha256") != sha256_hash or previous.get("sha512") != sha512_hash:
                raise ValueError("Stored sample metadata does not match both hashes.")
            metadata.update(previous)
        metadata["archive"] = {"filename": archive_path.name, "encryption": "AES-256", "status": "verified"}
        metadata["pe"] = pe_info
        prepare_metadata(metadata, engines)
        metadata.setdefault("speakeasy_status", "not_requested")
        metadata.setdefault("capa_status", "pending")
        if metadata.get("cape_status") == "reported" and not (output_dir / "cape.json").is_file():
            metadata["cape_status"] = "pending"
            metadata.pop("cape_summary", None)
        if metadata.get("cape_status") != "reported" and not use_cape:
            metadata["cape_status"] = "not_requested"
        if metadata.get("static_status") == "completed" and not all((output_dir / name).is_file() for name in (*REPORTS.values(), "yara.txt")):
            metadata["static_status"] = "pending"

        write_json_report(metadata_path, metadata)
        register_hashes(sha256_hash, sha512_hash)

    checkpoint()
    # Refresh the local signature result on every submission, even cached analyses.
    report_stage("clamav")
    metadata["clamav"] = scan_clamav(sample)
    if engines:
        metadata["analysis_engines"]["clamav"] = engines["clamav"]
    write_json_report(metadata_path, metadata)

    if metadata.get("static_status") != "completed":
        try:
            results = analyze_with_hextopsy(sample, output_dir, metadata.get("hextopsy"))
            report_stage("yara")
            if metadata.get("yara_status") == "COMPLETED" and (output_dir / "yara.txt").is_file():
                matches, status = metadata.get("yara_matches", []), "COMPLETED"
            else:
                matches, status = scan_with_yara_binary(yara_rules_folder, sample)
                save_yara_report(output_dir, matches, status)
            metadata["hextopsy"] = results
            # Invalidate text projections when the underlying tool was rerun.
            metadata.pop("text_scoring", None)
            metadata["yara_status"] = status
            metadata["yara_matches"] = matches or []
            if engines:
                metadata["analysis_engines"].update(static=engines["static"], pe=engines["pe"])
            metadata["static_status"] = ("completed" if len(results) == len(TOOLS)
                and all(value == "COMPLETED" for value in results.values())
                and status == "COMPLETED" else "partial")
            write_json_report(metadata_path, metadata)
        except AnalysisCancelled:
            metadata["static_status"] = "cancelled"
            write_json_report(metadata_path, metadata)
            raise
        except Exception:
            metadata["static_status"] = "failed"
            write_json_report(metadata_path, metadata)
            raise

    metadata["text_scoring"] = collect_text_scoring(metadata, output_dir)
    write_json_report(metadata_path, metadata)

    # Structured analyzers are an independent static stage in every mode.
    try:
        structured_complete = run_structured(sample, output_dir, metadata, engines,
                                             lambda: write_json_report(metadata_path, metadata))
    except AnalysisCancelled:
        metadata["static_status"] = "cancelled"
        write_json_report(metadata_path, metadata)
        raise
    except ContainerCleanupError:
        metadata["static_status"] = "failed"
        write_json_report(metadata_path, metadata)
        raise
    if not structured_complete or metadata["clamav"]["status"] not in ("detected", "undetected"):
        metadata["static_status"] = "partial"
        write_json_report(metadata_path, metadata)

    checkpoint()
    if use_speakeasy:
        report_stage("speakeasy")
        metadata["emulation_status"] = "running"
        clr=pe_info.get("clr")
        # Native-only goes to Speakeasy; mixed CLR may exercise the native
        # component as well. Ambiguous CLR is not assumed to be native.
        if clr in ("none","mixed_or_native"):
            metadata["speakeasy_status"] = "running"
            if engines:
                metadata["analysis_engines"].pop("speakeasy", None)
            metadata.pop("speakeasy_error", None)
            metadata.pop("speakeasy_summary", None)
            write_json_report(metadata_path, metadata)
            try:
                check_compatibility(pe_info)
                summary = scan_speakeasy(sample, output_dir, write_json_report)
                if engines:
                    metadata["analysis_engines"]["speakeasy"] = engines["speakeasy"]
                metadata["speakeasy_summary"] = summary
                metadata["speakeasy_status"] = summary["execution_status"]
                if summary["execution_reason"]:
                    metadata["speakeasy_error"] = summary["execution_reason"]
            except (AnalysisCancelled, ContainerCleanupError):
                raise
            except UnsupportedEmulationError as error:
                metadata["speakeasy_status"] = "unsupported"
                metadata["speakeasy_error"] = str(error)
            except Exception as error:
                metadata["speakeasy_status"] = "failed"
                metadata["speakeasy_error"] = str(error)
            write_json_report(metadata_path,metadata)
        else:
            metadata["speakeasy_status"]="not_applicable" if clr=="il_only" else "unsupported"
            metadata.pop("speakeasy_summary",None)
            metadata.pop("speakeasy_error",None)
            if clr!="il_only":
                metadata["speakeasy_error"]="CLR format could not be established; native execution was not attempted."
        metadata["emulation_status"] = metadata["speakeasy_status"]
        write_json_report(metadata_path,metadata)

    checkpoint()
    if not use_cape or (metadata.get("cape_status") == "reported" and metadata.get("cape_cleanup_status") == "completed"):
        write_json_report(metadata_path, metadata)
        return metadata

    try:
        report_stage("cape_start")
        metadata["cape_cleanup_status"] = "pending"
        metadata["cape_evidence_status"] = "pending"
        write_json_report(metadata_path, metadata)
        with cape_session() as request_cleanup:
            task_id = find_existing_analysis(sha256_hash)
            metadata["cape_task_id"] = task_id
            if task_id is None:
                print("[CAPE] Submitting file to local sandbox...")
                task_id = submit_to_cape(sample)
                metadata["cape_task_id"] = task_id
                metadata["cape_status"] = "submitted"
                write_json_report(metadata_path, metadata)
                report_stage("cape_wait")
                wait_for_analysis(task_id)
            report_stage("cape_report")
            report_path = collect_cape_report(task_id, output_dir, sha256_hash)
            metadata["cape_summary"] = process_report(report_path, output_dir)
            checkpoint()
            report_stage("cape_payloads")
            metadata["artifact_archives"] = preserve_artifacts(load_report(report_path), task_id, output_dir)
            preservation_failed = any(entry.get('status') not in ('verified', 'skipped') for entry in metadata["artifact_archives"].values())
            preservation_limited = any(entry.get('status') == 'skipped' for entry in metadata["artifact_archives"].values())
            metadata["cape_evidence_status"] = "partial" if preservation_failed else "limited" if preservation_limited else "verified"
            metadata["cape_status"] = "reported"
            metadata.pop("cape_error", None)
            metadata["cape_cleanup_status"] = "pending"
            write_json_report(metadata_path, metadata)
            with metadata_path.open(encoding="utf-8") as file:
                if json.load(file) != metadata:
                    raise OSError("Saved metadata verification failed")
            unresolved = any(other['sha256'] != sha256_hash and other.get('cape_cleanup_status') in
                             ('retained','pending','failed_or_unconfirmed') and other.get('cape_evidence_status') not in ('verified','limited') for other in get_samples())
            report_stage("cape_cleanup")
            if preservation_failed or unresolved:
                metadata["cape_cleanup_status"] = "retained"
                metadata["cape_error"] = ("Some evidence could not be archived. CAPE data was retained; check the local payload API, archive verification and storage limits." if preservation_failed else "Another sample has unresolved CAPE evidence. Global cleanup was skipped.")
                write_json_report(metadata_path, metadata)
            else:
                checkpoint()
                request_cleanup()
        if not preservation_failed and not unresolved:
            metadata["cape_cleanup_status"] = "completed"
            # The existing global cleaner also removed evidence from earlier
            # fully archived tasks that were explicitly retained for another task.
            with storage_lock:
                for other in get_samples():
                    if other['sha256'] != sha256_hash and other.get('cape_cleanup_status') == 'retained' and other.get('cape_evidence_status') in ('verified','limited'):
                        other['cape_cleanup_status'] = 'completed'
                        other.pop('cape_error', None)
                        write_json_report(malware_info / other['sha256'] / 'metadata.json', other)
    except AnalysisCancelled:
        metadata["cape_status"] = "cancelled"
        metadata["cape_cleanup_status"] = "retained"
        raise
    except CapeManagerError as error:
        metadata["cape_cleanup_status"] = "failed_or_unconfirmed"
        metadata["cape_error"] = str(error)
        raise ContainerCleanupError("CAPE supervisor state not confirmed: " + str(error)) from error
    except (CapeAPIError, CapeParserError, OSError) as error:
        if metadata.get("cape_cleanup_status") == "pending":
            metadata["cape_cleanup_status"] = "failed_or_unconfirmed"
        else:
            metadata["cape_status"] = "failed"
        metadata["cape_error"] = str(error)
        print(f"[CAPE][ERROR] {error}", file=sys.stderr)
    finally:
        write_json_report(metadata_path, metadata)

    return metadata


@app.route("/")
def index():
    jobs = analysis_queue.jobs() if analysis_queue else []
    with storage_lock:
        samples = get_dashboard_samples()
        statistics = get_statistics(samples)
        stored_hashes = {sample["sha256"] for sample in samples}

    # The persistent queue records submission order; use it for recent uploads.
    order = {job["sha256"]: job["seq"] for job in jobs if job.get("sha256")}
    samples.sort(key=lambda sample: order.get(sample["sha256"], -1), reverse=True)

    query = request.args.get("q", "").strip()[:256]
    verdict = request.args.get("verdict", "all")
    if verdict == "clean":
        verdict = "unknown"
    if verdict not in ("all", "malicious", "suspicious", "unknown"):
        verdict = "all"
    if query:
        needle = query.casefold()
        samples = [
            sample for sample in samples
            if needle in " ".join([
                str(sample["filename"]), sample["sha256"],
                *map(str, sample["families"]), *map(str, sample["tags"])
            ]).casefold()
        ]
    if verdict != "all":
        samples = [sample for sample in samples if sample["verdict"] == verdict]
    per_page = request.args.get("per_page", 10, type=int)
    if per_page not in (10, 20, 50):
        per_page = 10
    matched = len(samples)
    pages = max(1, (matched + per_page - 1) // per_page)
    page = max(1, min(pages, request.args.get("page", 1, type=int)))
    start = (page - 1) * per_page

    # Active samples must not be deleted while the worker is using them.
    active = {job["sha256"] for job in jobs
              if job.get("sha256") and job["status"] in ("pending", "running", "cancelling")}
    selected = request.args.get("job")
    return render_template(
        "index.html", jobs=jobs, active_hashes=active, stored_hashes=stored_hashes,
        analysis_progress=dashboard_progress(jobs),
        active_count=sum(job["status"] in ("pending", "running", "cancelling") for job in jobs),
        samples=samples[start:start + per_page], statistics=statistics,
        query=query, verdict=verdict, matched=matched, per_page=per_page,
        page=page, pages=pages, start=start, selected_job=selected,
        message=request.args.get("message"), queue_blocked=analysis_queue.blocked if analysis_queue else None
    )


@app.route("/analysis-progress")
def analysis_progress_status():
    # Keep polling local/read-only and avoid rescanning the repository or CAPE.
    if (request.host != "127.0.0.1:8080" or request.remote_addr != "127.0.0.1"
            or not secrets.compare_digest(request.headers.get("X-CSRF-Token", "").encode("utf-8"),
                                          csrf_token.encode("ascii"))):
        abort(403)
    snapshot = dashboard_progress(analysis_queue.jobs() if analysis_queue else [])
    snapshot["blocked"] = bool(analysis_queue and analysis_queue.blocked)
    response = make_response(snapshot)
    response.headers["Cache-Control"] = "no-store"
    return response


def open_original_archive(sha256, sample):
    """Open only the existing verified ZIP; never extract or move its contents."""
    if not re.fullmatch(r"[a-f0-9]{64}", sha256) or not isinstance(sample, dict):
        raise FileNotFoundError("Sample unavailable")
    archive = sample.get("archive")
    filename = sha256 + ".zip"
    if (sample.get("sha256") != sha256 or not isinstance(archive, dict)
            or archive.get("filename") != filename
            or archive.get("status") != "verified"
            or archive.get("encryption") != "AES-256"):
        raise FileNotFoundError("Verified archive unavailable")

    # Open only fixed path components, relative to directory descriptors.
    # Do not follow symlinks or accept a path originating in a form or report.
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root_fd = os.open(malware_info, directory_flags)
    try:
        folder_fd = os.open(sha256, directory_flags, dir_fd=root_fd)
        try:
            if any(os.fstat(fd).st_uid != os.getuid() for fd in (root_fd, folder_fd)):
                raise PermissionError("Unsafe sample archive directory")
            fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=folder_fd)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or info.st_size <= 0):
                    raise PermissionError("Unsafe sample archive")
                stream = os.fdopen(fd, "rb")
            except BaseException:
                os.close(fd)
                raise
            return stream, info.st_size
        finally:
            os.close(folder_fd)
    finally:
        os.close(root_fd)


@app.route("/sample/<sha256>/download", methods=["POST"])
def download_sample_zip(sha256):
    if (os.geteuid() == 0 or request.host != "127.0.0.1:8080"
            or request.remote_addr != "127.0.0.1"
            or not secrets.compare_digest(request.form.get("csrf_token", "").encode("utf-8"), csrf_token.encode("ascii"))):
        abort(403)

    with storage_lock:
        sample = get_sample(sha256)
        try:
            stream, size = open_original_archive(sha256, sample)
        except OSError:
            abort(404)
        try:
            response = send_file(stream, as_attachment=True,
                                 download_name=sha256 + ".zip",
                                 mimetype="application/zip", conditional=False,
                                 etag=False, max_age=0)
            response.content_length = size
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Cache-Control"] = "no-store"
            response.call_on_close(stream.close)
            return response
        except BaseException:
            stream.close()
            raise


@app.route("/sample/<sha256>")
def sample_detail(sha256):
    with storage_lock:
        result = get_sample(sha256)
        if result is None:
            abort(404)
        directory = malware_info / sha256
        view = build_view(result, directory, REPORT_FILES)
        stored_files = inventory(malware_info, sha256, stored_file_names(sha256))
        can_delete = bool(analysis_queue and not analysis_queue.blocked and not sample_is_active(sha256))
        try:
            archive_stream, _ = open_original_archive(sha256, result)
            archive_stream.close()
            archive_available = True
        except OSError:
            archive_available = False
    return render_template("sample.html", result=result, view=view,
                           archive_available=archive_available, stored_files=stored_files,
                           can_delete=can_delete, message=request.args.get("message"))


@app.route("/sample/<sha256>/report/<report_id>")
def view_report(sha256, report_id):
    filename = REPORT_FILES.get(report_id)
    sample = get_sample(sha256)
    if filename is None or sample is None:
        abort(404)
    if report_id in ("emulation", "emulation_summary") and sample.get("speakeasy_status") not in (None, "reported", "partial"):
        abort(404)
    chunk = 128 * 1024
    try:
        stream, size = open_report_file(malware_info, sha256, filename)
        with stream:
            pages = max(1, (size + chunk - 1) // chunk)
            page = min(pages, max(1, request.args.get('page', 1, type=int)))
            stream.seek((page - 1) * chunk)
            content = stream.read(chunk).decode('utf-8', errors='replace')
    except OSError:
        abort(404)
    response = make_response(render_template('report.html', sha256=sha256, filename=filename,
        report_id=report_id, content=content, page=page, pages=pages, size=size,
        large=size > LARGE_FILE_BYTES,
        can_delete=bool(analysis_queue and not analysis_queue.blocked and not sample_is_active(sha256))))
    response.headers['Content-Security-Policy'] = "default-src 'self'; object-src 'none'; base-uri 'none'"
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response



@app.route("/sample/<sha256>/report/capa/download", methods=["POST"])
def download_capa_report(sha256):
    return download_structured_report(sha256,'capa')


@app.route("/sample/<sha256>/report/<report_id>/download", methods=["POST"])
def download_structured_report(sha256, report_id):
    if report_id not in {*STRUCTURED_REPORTS, "dotscope", "dotnetutils"}:
        abort(404)
    if (os.geteuid() == 0 or request.host != "127.0.0.1:8080"
            or request.remote_addr != "127.0.0.1"
            or not secrets.compare_digest(request.form.get("csrf_token", "").encode("utf-8"), csrf_token.encode("ascii"))):
        abort(403)
    with storage_lock:
        if get_sample(sha256) is None:
            abort(404)
        try:
            stream, size = open_report_file(malware_info, sha256, REPORT_FILES[report_id])
        except OSError:
            abort(404)
        try:
            response = send_file(stream, as_attachment=True, download_name=REPORT_FILES[report_id],
                                 mimetype="text/plain" if report_id == "ilspy" else "application/json", conditional=False, etag=False, max_age=0)
            response.content_length = size
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Cache-Control"] = "no-store"
            response.call_on_close(stream.close)
            return response
        except BaseException:
            stream.close()
            raise


@app.route("/sample/<sha256>/stored-file/<file_id>/delete", methods=["POST"])
def delete_stored_file(sha256, file_id):
    """Delete one report, original ZIP or verified payload ZIP."""
    if (os.geteuid() == 0 or request.host != "127.0.0.1:8080"
            or request.remote_addr != "127.0.0.1"
            or not secrets.compare_digest(request.form.get("csrf_token", "").encode("utf-8"), csrf_token.encode("ascii"))):
        abort(403)
    if not re.fullmatch(r"[a-f0-9]{64}", sha256):
        abort(404)
    payload_match = re.fullmatch(r"payload-([a-f0-9]{64})", file_id)
    digest = payload_match.group(1) if payload_match else None
    filename = digest + ".zip" if digest else stored_file_names(sha256).get(file_id)
    if filename is None:
        abort(404)
    if request.form.get("confirmed") != "yes":
        abort(400, description="Confirmation required.")
    if analysis_queue is None:
        abort(409, description="Analysis queue unavailable.")
    try:
        # Same lock order as whole-sample deletion; prevent enqueue/start
        # from racing the file removal.
        with storage_lock, analysis_queue.guard:
            if analysis_queue.blocked or sample_is_active(sha256):
                abort(409, description="Wait for the analysis and cleanup to finish.")
            sample = get_sample(sha256)
            if sample is None:
                abort(404)
            directory = malware_info / sha256
            if digest:
                entry = _verified_payload_entry(sample, directory, digest)
                if entry is None:
                    abort(404)
                size = unlink_payload(malware_info, sha256, digest)
                entry.update(kind="payload", status="deleted", reason="Deleted by user",
                             deleted_at=datetime.now(timezone.utc).isoformat(),
                             deleted_zip_size=size)
                try:
                    # Unique private temporary file, not a predictable .tmp path.
                    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8",
                            dir=directory, prefix=".metadata-", delete=False) as stream:
                        temporary = Path(stream.name)
                        try:
                            json.dump(sample, stream, indent=2, ensure_ascii=False)
                            stream.flush()
                            os.fsync(stream.fileno())
                            os.replace(temporary, directory / "metadata.json")
                        finally:
                            temporary.unlink(missing_ok=True)
                except OSError as error:
                    print(f"[DELETE PAYLOAD METADATA] {error}", file=sys.stderr)
                    abort(500, description="Payload ZIP was deleted, but its metadata update failed.")
            else:
                projector = {"dynamic": project_cape, "emulation": project_emulation}.get(file_id)
                def preserve_compact_evidence():
                    if projector:
                        retain_projection(directory, filename, projector)
                    # Preserve migrated risk evidence independently of older UI caches.
                    if file_id == "dynamic":
                        retain_projection(directory, filename, cape_execution, cache_suffix='.risk.json',
                                          projection_version=CAPE_SCHEMA, max_bytes=64*1024*1024)
                    elif file_id == "emulation":
                        retain_projection(directory, filename,
                            lambda report: {**emulation_scoring_summary(report), 'sha256':report.get('sha256')},
                            cache_suffix='.risk.json',projection_version=EMULATION_SCHEMA_VERSION,max_bytes=64*1024*1024)
                    elif file_id in ('floss','strings'):
                        retain_projection(directory, filename,
                            lambda raw: {**text_evidence(raw),'sha256':sha256},cache_suffix='.risk.json',
                            projection_version=TEXT_SCHEMA,text_input=True,max_bytes=TEXT_LIMIT)
                before_delete = preserve_compact_evidence if projector or file_id in ('floss','strings') else None
                size = unlink_file(malware_info, sha256, filename, before_delete)
    except (FileNotFoundError, PermissionError, NotADirectoryError):
        abort(404)
    except OSError as error:
        print(f"[DELETE FILE] {error}", file=sys.stderr)
        abort(500, description="File could not be deleted. Check the terminal and retry.")
    return redirect(url_for("sample_detail", sha256=sha256,
                            message=f"Deleted {filename} ({size:,} bytes)."), code=303)


def _open_payload_zip(sha256, digest):
    """Open a fixed, regular ZIP from this repository without symlinks."""
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fds = []
    try:
        fds.append(os.open(malware_info, directory_flags))
        for component in (sha256, 'artifacts'):
            fds.append(os.open(component, directory_flags, dir_fd=fds[-1]))
        if any(os.fstat(fd).st_uid != os.getuid() for fd in fds):
            raise PermissionError("Unsafe payload archive directory")
        fd = os.open(digest + '.zip', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fds[-1])
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_size <= 0:
                raise PermissionError("Unsafe payload archive")
            return os.fdopen(fd, 'rb'), info.st_size
        except BaseException:
            os.close(fd)
            raise
    finally:
        for fd in reversed(fds):
            os.close(fd)


def _verified_payload_entry(sample, directory, digest):
    """Accept only a verified payload, including legacy manifests."""
    manifest = sample.get('artifact_archives') or {}
    entry = manifest.get(digest) if isinstance(manifest, dict) else None
    if not isinstance(entry, dict) or entry.get('status') != 'verified':
        return None
    if entry.get('kind') == 'payload':
        return entry
    if entry.get('kind') is None:
        projection = read_projection(directory, 'cape.json', project_cape, [])
        if any(item.get('kind') == 'Payload' and item.get('sha256') == digest
               for item in projection.get('artifacts', [])):
            return entry
    return None


@app.route("/sample/<sha256>/artifact/<digest>", methods=["POST"])
def download_artifact(sha256, digest):
    if (os.geteuid() == 0 or request.host != "127.0.0.1:8080"
            or request.remote_addr != "127.0.0.1"
            or not secrets.compare_digest(request.form.get("csrf_token", "").encode("utf-8"), csrf_token.encode("ascii"))):
        abort(403)
    if not re.fullmatch(r'[a-f0-9]{64}', digest) or not re.fullmatch(r'[a-f0-9]{64}', sha256):
        abort(404)
    with storage_lock:
        sample = get_sample(sha256)
        if not sample:
            abort(404)
        if _verified_payload_entry(sample, malware_info / sha256, digest) is None:
            abort(404)
        try:
            stream, size = _open_payload_zip(sha256, digest)
        except OSError:
            abort(404)
        try:
            response = send_file(stream, as_attachment=True, download_name=digest + '.zip',
                                 mimetype='application/zip', conditional=False, etag=False, max_age=0)
            response.content_length = size
            response.headers['X-Content-Type-Options'] = 'nosniff'
            response.headers['Cache-Control'] = 'no-store'
            response.call_on_close(stream.close)
            return response
        except BaseException:
            stream.close()
            raise


@app.route("/queue/<job_id>/<action>", methods=["POST"])
def manage_job(job_id, action):
    if os.geteuid() == 0 or request.host != "127.0.0.1:8080" or not secrets.compare_digest(request.form.get("csrf_token", ""), csrf_token):
        abort(403)
    if not analysis_queue or not re.fullmatch(r'[a-f0-9]{32}', job_id):
        abort(404)
    try:
        if action == 'cancel':
            state = analysis_queue.cancel(job_id)
            message = 'Cancellation requested. Refresh to see when cleanup finishes.' if state == 'cancelling' else 'Pending analysis cancelled.'
        elif action == 'remove':
            analysis_queue.remove_job(job_id)
            message = 'Queue entry removed. Stored sample reports were not deleted.'
        else:
            abort(404)
    except (OSError, ValueError, RuntimeError) as error:
        return redirect(url_for('index', job=job_id, message=str(error)), code=303)
    return redirect(url_for('index', job=job_id, message=message), code=303)


@app.route("/delete", methods=["POST"])
def delete_selected():
    if os.geteuid() == 0 or request.host != "127.0.0.1:8080" or not secrets.compare_digest(request.form.get("csrf_token", ""), csrf_token):
        return "Forbidden", 403
    if analysis_queue is None or analysis_queue.blocked:
        return "Queue unavailable or cleanup unconfirmed.", 409
    if request.form.get("confirmed") != "yes":
        return "Confirmation required", 400
    try:
        with storage_lock:
            count = delete_samples(analysis_queue, malware_info, sha256_file, sha512_file, request.form.getlist("sha256"))
    except ValueError as exc:
        return str(exc), 400
    except DeletionConflict as exc:
        return str(exc), 409
    except (OSError, RuntimeError) as exc:
        print(f"[DELETE] {exc}", file=sys.stderr)
        return "Deletion incomplete. Check terminal and retry.", 500
    return redirect(url_for("index", message=f"Deleted {count} sample(s)."), code=303)


@app.route("/submit", methods=["POST"])
def submit_sample():
    if os.geteuid() == 0 or request.host != "127.0.0.1:8080" or not secrets.compare_digest(request.form.get("csrf_token", ""), csrf_token):
        return "Forbidden", 403
    mode = request.form.get("mode", "static")
    if mode not in ("static", "cape", "speakeasy", "emulation", "full"):
        return redirect(url_for("index", message="Invalid analysis mode"), code=303)
    if mode in ("speakeasy", "emulation", "full"):
        available, reason = check_speakeasy_availability()
        if not available:
            return redirect(url_for("index", message=reason), code=303)
    if mode in ("cape", "full"):
        available, reason = check_cape_availability()
        if not available:
            return redirect(url_for("index", message=reason), code=303)
    if mode in ("cape", "full") and request.form.get("cape_cleanup_consent") != "accepted":
        return redirect(url_for("index", message="Explicit consent to complete CAPE data deletion is required."), code=303)
    uploaded_file = request.files.get("sample")

    if uploaded_file is None or not uploaded_file.filename:
        return redirect(url_for("index", message="No file selected."), code=303)

    filename = secure_filename(uploaded_file.filename)

    if not filename:
        filename = "sample.bin"

    try:
        with analysis_queue.upload_workspace() as temp_dir:

            sample_path = temp_dir / filename

            uploaded_file.save(str(sample_path))

            sample_size = sample_path.stat().st_size

            if sample_size == 0:
                return redirect(url_for("index", message="The submitted file is empty."), code=303)

            if sample_size > MAX_SAMPLE_SIZE:
                return redirect(url_for("index", message="Maximum sample size exceeded."), code=303)

            print(f"[VenomStrike] Sample received: {filename}")

            # All validation is serialized in the worker, so cancellation/cleanup
            # cannot race with a second container launched by a request thread.
            job = analysis_queue.enqueue(sample_path, filename, mode)
            return redirect(url_for("index", message="Sample submitted."), code=303)

    except InvalidPEError as error:
        return redirect(url_for("index", message=str(error)), code=303)

    except Exception as error:
        print(
            f"[VenomStrike][ERROR] Analysis failed: {error}",
            file=sys.stderr
        )

        return redirect(url_for("index", message="Analysis failed. Check the terminal for details."), code=303)



@app.errorhandler(413)
def file_too_large(error):
    return redirect(url_for("index", message="Maximum sample size exceeded."), code=303)



def signal_backend_shutdown():
    """Use the existing SIGTERM handler, only after the HTTP response closes."""
    if shutdown_gate.claim_signal():
        # Stop listening. main() drains existing operations before cleanup.
        os.kill(os.getpid(), signal.SIGTERM)


@app.route("/shutdown", methods=["POST"])
def shutdown():
    if (os.geteuid() == 0 or request.host != "127.0.0.1:8080"
            or request.remote_addr != "127.0.0.1"
            or request.headers.get("Origin", "http://127.0.0.1:8080") != "http://127.0.0.1:8080"
            or not secrets.compare_digest(
                request.form.get("csrf_token", "").encode("utf-8"), csrf_token.encode("ascii"))):
        abort(403)
    if request.form.get("confirmed") != "yes":
        return {"message": "Explicit shutdown confirmation is required."}, 400
    if analysis_queue is None:
        return {"message": "Analysis queue is unavailable."}, 503

    # Prepare the acknowledgement before sealing the queue. Closing this
    # non-streaming response happens after Werkzeug has written its body.
    response = make_response({
        "status": "shutting_down",
        "message": "Shutdown accepted. VenomStrike is closing safely. You can close this tab."
    }, 202)
    response.headers["Cache-Control"] = "no-store"
    try:
        shutdown_gate.begin(analysis_queue, interrupt=request.form.get("interrupt") == "yes")
    except ShutdownConflict as error:
        return {"message": str(error)}, 409
    except Exception as error:
        print(f"[SHUTDOWN] Unable to verify queue state: {error}", file=sys.stderr)
        return {"message": "Cannot verify queue state. Shutdown was not started."}, 503
    response.call_on_close(signal_backend_shutdown)
    return response


@app.route("/health")
def health():
    # Keep HTTP 200 while closing so the desktop launcher does not try to
    # start another instance before the existing listener has stopped.
    return {"status": "shutting_down" if shutdown_gate.requested else "running"}, 200


def handle_shutdown_signal(signum, frame):
    raise KeyboardInterrupt


def verify_queued_archive(sample):
    sha256, sha512, _ = calculate_hashes(sample)
    verify_archive(malware_info / sha256 / (sha256 + ".zip"),
                   sha256, sha512, sample.stat().st_size)
    return sha256


def main():
    global analysis_queue
    if os.geteuid() == 0:
        print("[ERROR] Run VenomStrike without sudo.", file=sys.stderr)
        return 1
    os.umask(0o077)
    analysis_queue = AnalysisQueue(script / "Queue", analyze_sample, verify_queued_archive, recover=recover_containers)
    signal.signal(signal.SIGTERM, handle_shutdown_signal)
    exit_status = 0
    try:
        print("[VenomStrike] http://127.0.0.1:8080/ (CAPE on demand)")
        app.run(host="127.0.0.1", port=8080, debug=False,
                use_reloader=False, threaded=True, request_handler=ShutdownRequestHandler)
    except KeyboardInterrupt:
        print("[VenomStrike] Shutdown requested. Cancelling current analysis and waiting for cleanup...")
    finally:
        # External SIGTERM/Ctrl+C follows the same cleanup contract as the UI.
        shutdown_gate.seal()
        analysis_queue.begin_shutdown_interrupting()
        shutdown_gate.wait_idle()
        try:
            analysis_queue.close(recover=recover_containers)
            print("[VenomStrike] Temporary uploads and tracked containers cleaned.")
        except Exception as error:
            exit_status = 1
            print(f"[SHUTDOWN] Cleanup not confirmed: {error}", file=sys.stderr)
        finally:
            try:
                session.close()
            except CapeManagerError as error:
                exit_status = 1
                print(f"[CAPE] {error}", file=sys.stderr)
    return exit_status


if __name__ == "__main__":
    sys.exit(main())
