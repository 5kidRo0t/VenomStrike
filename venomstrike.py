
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
import subprocess
import shutil
import tempfile
import time
import signal
import socket
from pathlib import Path

from flask import Flask


CAPE_SERVICES = (
    "cape.service",
    "cape-web.service",
    "cape-processor.service",
    "cape-rooter.service"
)

CAPE_HOST = "127.0.0.1"
CAPE_PORT = 8000
CAPE_START_TIMEOUT = 120


class CapeManagerError(Exception):
    """Raised when CAPE cannot be managed by VenomStrike."""


def get_systemctl():
    systemctl = shutil.which("systemctl")
    if systemctl is None:
        raise CapeManagerError("systemctl is not available.")
    return systemctl


def get_sudo():
    sudo = shutil.which("sudo")
    if sudo is None:
        raise CapeManagerError("sudo is not available.")
    return sudo


def authenticate_user():
    if os.geteuid() == 0:
        return

    print("[CAPE] Administrative authentication required.")

    try:
        result = subprocess.run([get_sudo(), "-v"])
    except OSError as error:
        raise CapeManagerError(f"Could not run sudo: {error}") from error

    if result.returncode != 0:
        raise CapeManagerError("Administrative authentication failed.")


def run_systemctl(action):
    systemctl = get_systemctl()

    if os.geteuid() == 0:
        command = [systemctl, action, *CAPE_SERVICES]
    else:
        command = [get_sudo(), "-n", systemctl, action, *CAPE_SERVICES]

    try:
        result = subprocess.run(command)
    except OSError as error:
        raise CapeManagerError(
            f"Could not execute systemctl {action}: {error}"
        ) from error

    if result.returncode != 0:
        raise CapeManagerError(f"Failed to {action} CAPE services.")


def get_active_cape_services():
    systemctl = get_systemctl()
    active_services = []

    for service in CAPE_SERVICES:
        try:
            result = subprocess.run(
                [systemctl, "is-active", service],
                capture_output=True,
                text=True
            )
        except OSError as error:
            raise CapeManagerError(
                f"Could not check {service}: {error}"
            ) from error

        if result.stdout.strip() == "active":
            active_services.append(service)

    return active_services


def is_cape_available():
    try:
        with socket.create_connection((CAPE_HOST, CAPE_PORT), timeout=2):
            return True
    except OSError:
        return False


def wait_for_cape(timeout=CAPE_START_TIMEOUT):
    start_time = time.monotonic()

    while time.monotonic() - start_time < timeout:
        if is_cape_available():
            return True
        time.sleep(1)

    return False


def start_cape_session():
    active_services = get_active_cape_services()

    if active_services:
        if is_cape_available():
            print("[CAPE] An existing CAPE session is already available.")
            print("[CAPE] VenomStrike will not stop this external session.")
            return False

        names = ", ".join(active_services)
        raise CapeManagerError(
            "Some CAPE services are already active, but the web "
            f"interface is unavailable: {names}. "
            "Check the CAPE services before continuing."
        )

    if is_cape_available():
        raise CapeManagerError(
            "Port 8000 is already in use, but no CAPE services "
            "were detected. Refusing to manage an unknown process."
        )

    authenticate_user()
    print("[CAPE] Starting services...")
    run_systemctl("start")

    if not wait_for_cape():
        print("[CAPE][ERROR] Web interface did not become available.")

        try:
            run_systemctl("stop")
        except CapeManagerError as error:
            print(
                f"[CAPE][ERROR] Startup rollback failed: {error}",
                file=sys.stderr
            )

        raise CapeManagerError(
            "CAPE failed to become available on port 8000."
        )

    print("[CAPE] Services started successfully.")
    print("[CAPE] Web interface: http://127.0.0.1:8000/")
    return True


def stop_cape_session():
    if os.geteuid() != 0:
        # Request fresh authentication for the shutdown operation.
        # sudo -k invalidates the cached sudo timestamp for this user.
        subprocess.run([get_sudo(), "-k"])

    authenticate_user()
    print("[CAPE] Stopping services...")
    run_systemctl("stop")
    print("[CAPE] Services stopped successfully.")


script = Path(__file__).resolve().parent

hashes_dir = script / "Hashes"
sha256_file = hashes_dir / "SHA256.txt"
sha512_file = hashes_dir / "SHA512.txt"

malware_info = script / "Malware_Info"

yaragen_module = script / "modules" / "yaragen.py"
yara_rules_folder = script / "modules" / "yar_rules"

app = Flask(__name__)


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


def register_hashes(sha256_hash, sha512_hash):
    hashes_dir.mkdir(parents=True, exist_ok=True)

    with open(sha256_file, "a+", encoding="utf-8") as f256:
        f256.seek(0)
        registered_sha256 = {
            line.strip() for line in f256
        }

    with open(sha512_file, "a+", encoding="utf-8") as f512:
        f512.seek(0)
        registered_sha512 = {
            line.strip() for line in f512
        }

    if (
        sha256_hash in registered_sha256
        or sha512_hash in registered_sha512
    ):
        return False

    with open(sha256_file, "a", encoding="utf-8") as f256:
        f256.write(sha256_hash + "\n")

    with open(sha512_file, "a", encoding="utf-8") as f512:
        f512.write(sha512_hash + "\n")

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


def analyze_with_hextopsy(sample, output_dir):
    available = [
        tool for tool, command in TOOLS.items()
        if shutil.which(command[0])
    ]

    results = {}

    for tool in available:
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

            elif result.returncode not in (0, 1):
                matches.append(
                    f"ERROR [{rule_file.name}]: {result.stderr.strip()}"
                )

        except subprocess.TimeoutExpired:
            matches.append(f"TIMEOUT [{rule_file.name}]")

        except OSError as error:
            matches.append(f"ERROR [{rule_file.name}]: {error}")

    return matches, "COMPLETED"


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


def analyze_sample(sample_path):
    sample = Path(sample_path).resolve()

    if not sample.is_file():
        raise FileNotFoundError("Sample file not found.")

    sha256_hash, sha512_hash, md5_hash = calculate_hashes(sample)

    if not register_hashes(sha256_hash, sha512_hash):
        return False

    output_dir = malware_info / sha256_hash
    output_dir.mkdir(parents=True, exist_ok=True)

    hextopsy_results = analyze_with_hextopsy(sample, output_dir)

    # YARA rule generation disabled.
    # Automatic rule generation was considered unnecessary for the
    # default VenomStrike workflow. The module is retained for users
    # who want to enable, modify or extend this functionality.

    # generate_yara(sample)

    yara_matches, yara_status = scan_with_yara_binary(
        yara_rules_folder,
        sample
    )

    save_yara_report(
        output_dir,
        yara_matches,
        yara_status
    )

    return True


@app.route("/")
def index():
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>VenomStrike</title>
    </head>
    <body>
        <h1>VenomStrike</h1>
        <p>Malware analysis platform is running.</p>
    </body>
    </html>
    """


@app.route("/health")
def health():
    return {"status": "running"}, 200


def handle_shutdown_signal(signum, frame):
    raise KeyboardInterrupt


def main():
    cape_started = False
    shutdown_failed = False

    signal.signal(signal.SIGTERM, handle_shutdown_signal)

    try:
        print("[VenomStrike] Initializing...")

        cape_started = start_cape_session()

        print("[VenomStrike] Starting Flask server...")
        print("[VenomStrike] Interface: http://127.0.0.1:8080/")

        app.run(
            host="127.0.0.1",
            port=8080,
            debug=False,
            use_reloader=False,
            threaded=True
        )

    except CapeManagerError as error:
        print(f"[CAPE][ERROR] {error}", file=sys.stderr)
        return 1

    except KeyboardInterrupt:
        print("\\n[VenomStrike] Shutdown requested.")

    except OSError as error:
        print(
            f"[VenomStrike][ERROR] {error}",
            file=sys.stderr
        )
        return 1

    finally:
        if cape_started:
            try:
                stop_cape_session()
            except CapeManagerError as error:
                shutdown_failed = True
                print(
                    f"[CAPE][ERROR] Failed to stop CAPE: {error}",
                    file=sys.stderr
                )

    if shutdown_failed:
        print(
            "[VenomStrike][ERROR] Shutdown incomplete. "
            "CAPE may still be running.",
            file=sys.stderr
        )
        return 1

    print("[VenomStrike] Shutdown complete.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
