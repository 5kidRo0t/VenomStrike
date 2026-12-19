#!/usr/bin/env bash
# Build the Hextopsy image as the current unprivileged user.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

if (( EUID == 0 )); then
    echo "[!] Do not run this installer with sudo or as root." >&2
    exit 1
fi

if ! command -v python3 >/dev/null || ! command -v podman >/dev/null \
    || ! command -v newuidmap >/dev/null || ! command -v newgidmap >/dev/null \
   || ! command -v setfacl >/dev/null; then
    if command -v apt-get >/dev/null && command -v sudo >/dev/null; then
        echo "[*] Installing host prerequisites (only this step uses sudo)..."
        sudo apt-get update
        sudo apt-get install -y python3 podman uidmap acl fuse-overlayfs dbus-user-session
    else
        echo "[!] Install Python 3, Podman, uidmap, acl and rootless storage support using your package manager." >&2
        exit 1
    fi
fi

# Do not configure broad subordinate UID ranges automatically; they must not overlap.
account="$(id -un)"
for mapping in /etc/subuid /etc/subgid; do
    if [[ -r "$mapping" ]] && ! awk -F: -v u="$account" -v n="$(id -u)" \
        '($1 == u || $1 == n) && $3 >= 65536 { ok=1 } END { exit !ok }' "$mapping"; then
        echo "[!] No subordinate range of at least 65536 IDs for $account in $mapping." >&2
        echo "    Ask your administrator to assign unused, non-overlapping subuid/subgid ranges." >&2
        echo "    Then log out/in and run podman system migrate, if required." >&2
        exit 1
    fi
done
unset CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST
python3 - <<'PY'
import json
import subprocess
import sys
try:
    host = json.loads(subprocess.check_output(
        ["podman", "--remote=false", "info", "--format", "json"], text=True))["host"]
    assert host["security"]["rootless"] is True, "Podman is not rootless"
    assert host["cgroupVersion"] == "v2", "cgroups v2 required"
    # Actual resource limits are verified inside the containers.
except (AssertionError, KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
    print(f"[!] Container prerequisites not satisfied: {error}", file=sys.stderr)
    sys.exit(1)
PY

echo "[*] Building isolated tools image; Internet is required for installation only."
# The build context contains ONLY the Containerfile and guard, not the repository or samples.
podman --remote=false build --pull=always --no-cache \
    --tag localhost/hextopsy-tools:0.4 \
    --file containers/Containerfile containers

echo "[*] Running live isolation verification..."
python3 tests/verify_isolation.py
echo "[+] Installation complete. Run: python3 hextopsy.py <file>"
