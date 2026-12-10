
import os
import shutil
import socket
import subprocess
import time


SERVICES = (
    "cape.service",
    "cape-web.service",
    "cape-processor.service",
    "cape-rooter.service"
)

CAPE_HOST = "127.0.0.1"
CAPE_PORT = 8000
START_TIMEOUT = 120


class CapeManagerError(Exception):
    pass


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

    sudo = get_sudo()

    print("[CAPE] Administrative authentication required.")

    result = subprocess.run([sudo, "-v"])

    if result.returncode != 0:
        raise CapeManagerError(
            "Administrative authentication failed."
        )


def run_systemctl(action):
    systemctl = get_systemctl()

    if os.geteuid() == 0:
        command = [systemctl, action, *SERVICES]
    else:
        command = [
            get_sudo(),
            "-n",
            systemctl,
            action,
            *SERVICES
        ]

    result = subprocess.run(command)

    if result.returncode != 0:
        raise CapeManagerError(
            f"Failed to {action} CAPE services."
        )


def check_services_stopped():
    systemctl = get_systemctl()

    active_services = []

    for service in SERVICES:
        result = subprocess.run(
            [systemctl, "is-active", service],
            capture_output=True,
            text=True
        )

        if result.stdout.strip() == "active":
            active_services.append(service)

    if active_services:
        names = ", ".join(active_services)

        raise CapeManagerError(
            f"Some CAPE services are already active: {names}. "
            "Stop them before starting VenomStrike."
        )


def wait_for_cape(timeout=START_TIMEOUT):
    start_time = time.monotonic()

    while time.monotonic() - start_time < timeout:
        try:
            with socket.create_connection(
                (CAPE_HOST, CAPE_PORT),
                timeout=2
            ):
                return True

        except OSError:
            time.sleep(1)

    return False


def start_cape_session():
    authenticate_user()
    check_services_stopped()

    print("[CAPE] Starting services...")

    run_systemctl("start")

    if not wait_for_cape():
        print("[CAPE][ERROR] Web interface did not become available.")

        try:
            run_systemctl("stop")
        except CapeManagerError:
            pass

        raise CapeManagerError(
            "CAPE failed to become available on port 8000."
        )

    print("[CAPE] Services started successfully.")
    print("[CAPE] Web interface: http://127.0.0.1:8000/")


def stop_cape_session():
    if os.geteuid() != 0:
        # Invalidate the previous sudo authentication.
        subprocess.run([get_sudo(), "-k"])

    authenticate_user()

    print("[CAPE] Stopping services...")

    run_systemctl("stop")

    print("[CAPE] Services stopped successfully.")
