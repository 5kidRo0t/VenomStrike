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
import subprocess
import shutil
import tempfile
import time
import signal
import secrets
import pefile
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


from modules.cape_manager import (cape_session, CapeManagerError, session,
                                  check_cape_availability)
from modules.queue_manager import AnalysisQueue
from modules.archive_manager import archive_sample, verify_archive
from modules.clamav_scanner import scan_clamav
from modules.container_manager import check_speakeasy_availability
from modules.speakeasy_scanner import scan_speakeasy
from modules.deletion_manager import delete_samples, DeletionConflict
from flask import redirect, url_for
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
    try:
        pe = pefile.PE(str(sample), fast_load=True)
    except pefile.PEFormatError as error:
        raise InvalidPEError("The submitted file is not a valid PE.") from error
    try:
        magic = pe.OPTIONAL_HEADER.Magic
        if magic not in (0x10B, 0x20B):
            raise InvalidPEError("Unsupported PE optional header.")
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        machine = pe.FILE_HEADER.Machine
        timestamp = pe.FILE_HEADER.TimeDateStamp
        return {
            "architecture": {0x14c: "x86", 0x8664: "x64", 0xaa64: "ARM64", 0x1c4: "ARM"}.get(machine, f"0x{machine:04x}"),
            "format": "PE32+" if magic == 0x20B else "PE32",
            "type": "DLL" if pe.is_dll() else "EXE" if pe.is_exe() else "PE",
            "imphash": pe.get_imphash() or None,
            "timestamp": timestamp,
            "timestamp_utc": datetime.fromtimestamp(timestamp, timezone.utc).isoformat(),
            "sections": [{"name": section.Name.rstrip(b"\0").decode("ascii", errors="replace"),
                          "virtual_address": section.VirtualAddress,
                          "virtual_size": section.Misc_VirtualSize,
                          "raw_size": section.SizeOfRawData,
                          "entropy": round(section.get_entropy(), 4)} for section in pe.sections],
            "warnings": pe.get_warnings(),
        }
    finally:
        pe.close()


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
    available = [
        tool for tool, command in TOOLS.items()
        if shutil.which(command[0])
    ]

    results = dict(previous or {})

    for tool in available:
        if results.get(tool) == "COMPLETED" and (output_dir / REPORTS[tool]).is_file():
            continue
        output_file = output_dir / REPORTS[tool]

        timeout = LIMITS[tool]["timeout"]
        max_output = LIMITS[tool]["max_output_mb"] * 1024 * 1024

        status = "COMPLETED"
        exit_code = None

        try:
            with tempfile.TemporaryFile() as stdout_tmp, \
                 tempfile.TemporaryFile() as stderr_tmp:

                process = subprocess.Popen(
                    TOOLS[tool] + [str(sample)],
                    stdout=stdout_tmp,
                    stderr=stderr_tmp,
                    start_new_session=(os.name == "posix")
                )

                start_time = time.monotonic()

                while process.poll() is None:
                    elapsed = time.monotonic() - start_time

                    output_size = (
                        os.fstat(stdout_tmp.fileno()).st_size +
                        os.fstat(stderr_tmp.fileno()).st_size
                    )

                    if elapsed > timeout:
                        status = "TIMEOUT"
                        stop_process(process)
                        break

                    if output_size > max_output:
                        status = "OUTPUT LIMIT"
                        stop_process(process)
                        break

                    time.sleep(0.25)

                exit_code = process.wait()

                if status == "COMPLETED":
                    output_size = (
                        os.fstat(stdout_tmp.fileno()).st_size +
                        os.fstat(stderr_tmp.fileno()).st_size
                    )

                    if output_size > max_output:
                        status = "OUTPUT LIMIT"

                stdout_tmp.seek(0)
                stderr_tmp.seek(0)

                stdout_data = stdout_tmp.read().decode(
                    "utf-8", errors="replace"
                )

                stderr_data = stderr_tmp.read().decode(
                    "utf-8", errors="replace"
                )

            if status == "COMPLETED" and exit_code != 0:
                status = "ERROR"

            with open(output_file, "w", encoding="utf-8") as report:
                report.write(stdout_data)

                if stderr_data:
                    report.write("\n\n--- STDERR ---\n")
                    report.write(stderr_data)

                report.write(f"\n\n--- STATUS: {status} ---\n")
                report.write(f"--- Exit code: {exit_code} ---\n")

            results[tool] = status

        except OSError:
            results[tool] = "ERROR"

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
    yara = shutil.which("yara")

    if yara is None:
        return None, "YARA_NOT_FOUND"

    if not yara_rules_folder.is_dir():
        return None, "RULES_FOLDER_NOT_FOUND"

    matches = []
    failed = False

    for rule_file in yara_rules_folder.iterdir():
        if rule_file.suffix.lower() not in (".yara", ".yar"):
            continue

        try:
            result = subprocess.run(
                [
                    yara,
                    str(rule_file),
                    str(target_file)
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=60
            )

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

        except OSError as error:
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

    cape_authorized = True
    if use_cape and metadata.get("cape_status") != "reported":
        try:
            session.authorize()
        except CapeManagerError as error:
            cape_authorized = False
            metadata["cape_status"] = "failed"
            metadata["cape_error"] = str(error)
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

    if not use_cape or not cape_authorized or metadata.get("cape_status") == "reported":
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
    result = None
    selected = request.args.get("job")
    for job in jobs:
        if job["id"] == selected and job["sha256"]:
            path = malware_info / job["sha256"] / "metadata.json"
            if path.is_file():
                result = json.loads(path.read_text(encoding="utf-8"))
    return render_template("index.html", jobs=jobs, result=result, message=request.args.get("message"))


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
