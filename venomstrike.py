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
import tempfile
import time
import signal
import secrets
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
from modules.sample_repository import get_dashboard_samples, get_statistics, get_sample
from modules.cape_manager import (cape_session, CapeManagerError, session, check_cape_availability)
from modules.queue_manager import AnalysisQueue
from modules.archive_manager import archive_sample, verify_archive
from modules.clamav_scanner import scan_clamav
from modules.container_manager import (check_speakeasy_availability, check_image_availability, run_isolated, ContainerError, STATIC_IMAGE, PE_IMAGE, CLAM_IMAGE, INPUT)
from modules.speakeasy_scanner import scan_speakeasy
from modules.deletion_manager import delete_samples, DeletionConflict
from flask import abort, redirect, url_for
from threading import RLock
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

MAX_SAMPLE_SIZE = 100 * 1024 * 1024

app.config["MAX_CONTENT_LENGTH"] = MAX_SAMPLE_SIZE + 1024 * 1024

analysis_queue = None
csrf_token = secrets.token_urlsafe(32)

@app.context_processor
def inject_token():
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
    if not isinstance(info, dict) or set(info) != {'architecture','format','type','imphash','timestamp','timestamp_utc','sections','warnings'}:
        raise ContainerError('Invalid PE metadata.')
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

    for rule_file in yara_rules_folder.iterdir():
        if rule_file.suffix.lower() not in (".yara", ".yar"):
            continue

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


def analyze_sample(sample_path, use_cape=False, use_speakeasy=False):
    sample = Path(sample_path).resolve()
    if not sample.is_file():
        raise FileNotFoundError("Sample file not found.")

    # Authorize in the single queue worker before any sample analysis.
    if use_cape:
        session.authorize()

    for image in (STATIC_IMAGE, PE_IMAGE, CLAM_IMAGE):
        available, reason = check_image_availability(image)
        if not available:
            raise ContainerError(reason)
    pe_info = inspect_pe(sample)
    sha256_hash, sha512_hash, md5_hash = calculate_hashes(sample)
    output_dir = malware_info / sha256_hash
    with storage_lock:
        archive_path = archive_sample(sample, malware_info, sha256_hash, sha512_hash)
        metadata_path = output_dir / "metadata.json"
        metadata = {
            "sha256": sha256_hash, "sha512": sha512_hash, "md5": md5_hash,
            "filename": sample.name, "size": sample.stat().st_size,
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
        metadata.setdefault("speakeasy_status", "not_requested")
        if metadata.get("cape_status") == "reported" and not (output_dir / "cape.json").is_file():
            metadata["cape_status"] = "pending"
            metadata.pop("cape_summary", None)
        if metadata.get("cape_status") != "reported" and not use_cape:
            metadata["cape_status"] = "not_requested"
        if metadata.get("static_status") == "completed" and not all((output_dir / name).is_file() for name in (*REPORTS.values(), "yara.txt")):
            metadata["static_status"] = "pending"

        write_json_report(metadata_path, metadata)
        register_hashes(sha256_hash, sha512_hash)

    # Refresh the local signature result on every submission, even cached analyses.
    metadata["clamav"] = scan_clamav(sample)
    write_json_report(metadata_path, metadata)

    if metadata.get("static_status") != "completed":
        try:
            results = analyze_with_hextopsy(sample, output_dir, metadata.get("hextopsy"))
            if metadata.get("yara_status") == "COMPLETED" and (output_dir / "yara.txt").is_file():
                matches, status = metadata.get("yara_matches", []), "COMPLETED"
            else:
                matches, status = scan_with_yara_binary(yara_rules_folder, sample)
                save_yara_report(output_dir, matches, status)
            metadata["hextopsy"] = results
            metadata["yara_status"] = status
            metadata["yara_matches"] = matches or []
            metadata["static_status"] = ("completed" if len(results) == len(TOOLS)
                and all(value == "COMPLETED" for value in results.values())
                and status == "COMPLETED" else "partial")
            write_json_report(metadata_path, metadata)
        except Exception:
            metadata["static_status"] = "failed"
            write_json_report(metadata_path, metadata)
            raise

    if metadata["clamav"]["status"] not in ("detected", "undetected"):
        metadata["static_status"] = "partial"
        write_json_report(metadata_path, metadata)

    if use_speakeasy:
        metadata["speakeasy_status"] = "running"
        metadata.pop("speakeasy_error", None)
        metadata.pop("speakeasy_summary", None)
        write_json_report(metadata_path, metadata)
        try:
            if pe_info["architecture"] not in ("x86", "x64"):
                raise ValueError("Speakeasy supports x86/x64 PE files only.")
            metadata["speakeasy_summary"] = scan_speakeasy(sample, output_dir, write_json_report)
            metadata["speakeasy_status"] = "reported"
        except Exception as error:
            metadata["speakeasy_status"] = "failed"
            metadata["speakeasy_error"] = str(error)
        write_json_report(metadata_path, metadata)

    if not use_cape or metadata.get("cape_status") == "reported":
        write_json_report(metadata_path, metadata)
        return metadata

    try:
        with cape_session() as request_cleanup:
            task_id = find_existing_analysis(sha256_hash)
            metadata["cape_task_id"] = task_id
            if task_id is None:
                print("[CAPE] Submitting file to local sandbox...")
                task_id = submit_to_cape(sample)
                metadata["cape_task_id"] = task_id
                metadata["cape_status"] = "submitted"
                write_json_report(metadata_path, metadata)
                wait_for_analysis(task_id)
            report_path = collect_cape_report(task_id, output_dir, sha256_hash)
            metadata["cape_summary"] = process_report(report_path, output_dir)
            metadata["cape_status"] = "reported"
            metadata.pop("cape_error", None)
            metadata["cape_cleanup_status"] = "pending"
            write_json_report(metadata_path, metadata)
            with metadata_path.open(encoding="utf-8") as file:
                if json.load(file) != metadata:
                    raise OSError("Saved metadata verification failed")
            request_cleanup()
        metadata["cape_cleanup_status"] = "completed"
    except (CapeAPIError, CapeParserError, CapeManagerError, OSError) as error:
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
    if verdict not in ("all", "malicious", "suspicious", "clean", "unknown"):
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
              if job.get("sha256") and job["status"] in ("pending", "running")}
    selected = request.args.get("job")
    return render_template(
        "index.html", jobs=jobs, active_hashes=active, stored_hashes=stored_hashes,
        active_count=sum(job["status"] in ("pending", "running") for job in jobs),
        samples=samples[start:start + per_page], statistics=statistics,
        query=query, verdict=verdict, matched=matched, per_page=per_page,
        page=page, pages=pages, start=start, selected_job=selected,
        message=request.args.get("message")
    )


@app.route("/sample/<sha256>")
def sample_detail(sha256):
    with storage_lock:
        result = get_sample(sha256)
    if result is None:
        abort(404)
    return render_template("sample.html", result=result)


@app.route("/delete", methods=["POST"])
def delete_selected():
    if os.geteuid() == 0 or request.host != "127.0.0.1:8080" or not secrets.compare_digest(request.form.get("csrf_token", ""), csrf_token):
        return "Forbidden", 403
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
    if mode not in ("static", "cape", "speakeasy", "full"):
        return redirect(url_for("index", message="Invalid analysis mode"), code=303)
    if mode in ("speakeasy", "full"):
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
        with tempfile.TemporaryDirectory(
            prefix="venomstrike_"
        ) as temp_dir:

            sample_path = Path(temp_dir) / filename

            uploaded_file.save(str(sample_path))

            sample_size = sample_path.stat().st_size

            if sample_size == 0:
                return redirect(url_for("index", message="The submitted file is empty."), code=303)

            if sample_size > MAX_SAMPLE_SIZE:
                return redirect(url_for("index", message="Maximum sample size exceeded."), code=303)

            print(f"[VenomStrike] Sample received: {filename}")

            # CAPE jobs validate the PE in the worker after authorization.
            if mode not in ("cape", "full"):
                inspect_pe(sample_path)
            job = analysis_queue.enqueue(sample_path, filename, mode)
            return redirect(url_for("index", job=job), code=303)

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



@app.route("/health")
def health():
    return {"status": "running"}, 200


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
    analysis_queue = AnalysisQueue(script / "Queue", analyze_sample, verify_queued_archive)
    signal.signal(signal.SIGTERM, handle_shutdown_signal)
    try:
        print("[VenomStrike] http://127.0.0.1:8080/ (CAPE on demand)")
        app.run(host="127.0.0.1", port=8080, debug=False,
                use_reloader=False, threaded=True)
    except KeyboardInterrupt:
        print("[VenomStrike] Shutdown requested. Waiting for current analysis...")
    finally:
        analysis_queue.close()
        try:
            session.close()
        except CapeManagerError as error:
            print(f"[CAPE] {error}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
