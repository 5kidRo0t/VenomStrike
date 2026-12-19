#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# VenomStrike installer -- multi-distribution Linux, x86_64, rootless.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
export PYTHONDONTWRITEBYTECODE=1

say()  { printf '\n[VenomStrike] %s\n' "$*"; }
warn() { printf '[WARNING] %s\n' "$*" >&2; }
die()  { printf '[ERROR] %s\n' "$*" >&2; exit 1; }
stage="initial checks"
scratch=""
LOG=""
cleanup() {
    local rc=$?
    if [[ -n "$scratch" ]]; then rm -rf -- "$scratch"; fi
    if (( rc != 0 )); then
        printf '\n[ERROR] Installation did not finish (stage: %s, exit: %s).\nFix the reported problem and rerun install.sh.\n' "$stage" "$rc" >&2
        [[ -z "$LOG" ]] || printf 'Installation log: %s\n' "$LOG" >&2
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'printf "[ERROR] Line %s failed.\n" "$LINENO" >&2' ERR

usage() {
    cat <<'HELP'
VenomStrike installer

Usage: ./install.sh [--help | --diagnose]

Package families: APT (Debian/Ubuntu and derivatives, Kali, REMnux,
Mint, Parrot); DNF (Fedora, RHEL, Rocky, Alma); Pacman (Arch, Manjaro);
and Zypper (openSUSE). Compatibility is verified on each host.
--diagnose prints host information without installing packages.
No minimum distro release is enforced; actual capabilities are checked.

Place install.sh alongside venomstrike.py and launch.sh, in the extracted
VenomStrike project. Use a permanent directory owned by your normal user.

Installs missing host packages, prepares the project Python virtual environment,
builds the four rootless Podman analysis images, checks ClamAV signatures,
tests the analysis isolation with a harmless file, and registers the desktop icon.

No CAPE installation, supervisor, services, virtual machines or configuration.
Existing samples, hashes, rules and queue are preserved.
The installer needs Internet access for dependencies and sudo for host packages
or missing subordinate ID ranges. Do not run install.sh with sudo.
The installer does not enable third-party repositories, change SELinux/AppArmor,
upgrade the entire OS, or reset Podman storage. Some distributions may need
additional enabled repositories or newer native packages.
HELP
}
if [[ ${1:-} == --help || ${1:-} == -h ]]; then usage; exit 0; fi

# Prefer the native family over arbitrary package managers installed alongside it.
detect_family() {
    local token
    local -a tokens=()
    read -r -a tokens <<< "${ID_LIKE:-}"
    for token in "${ID:-}" "${tokens[@]}"; do
        case "$token" in
            ubuntu|debian|kali|remnux|linuxmint|mint|parrot|pop|elementary|zorin|neon|raspbian|devuan|apt) echo apt; return 0 ;;
            fedora|rhel|centos|rocky|almalinux|ol|nobara|bazzite|dnf) echo dnf; return 0 ;;
            arch|archlinux|manjaro|endeavouros|garuda|cachyos|archcraft|pacman) echo pacman; return 0 ;;
            opensuse*|suse|sles|sled|zypper) echo zypper; return 0 ;;
        esac
    done
    # Unknown derivative: infer only when there is exactly one available manager.
    local -a found=()
    command -v apt-get >/dev/null && found+=(apt)
    if command -v dnf >/dev/null || command -v dnf5 >/dev/null; then found+=(dnf); fi
    command -v pacman >/dev/null && found+=(pacman)
    command -v zypper >/dev/null && found+=(zypper)
    if (( ${#found[@]} == 1 )); then printf '%s\n' "${found[0]}"; return 0; fi
    return 1
}

show_diagnostics() {
    printf 'VenomStrike host diagnostics (no package changes)\n'
    printf 'Distribution: %s (ID=%s; ID_LIKE=%s)\n' "${PRETTY_NAME:-unknown}" "${ID:-unknown}" "${ID_LIKE:-none}"
    printf 'Family: %s\n' "${FAMILY:-unrecognized}"
    printf 'Kernel / architecture: '; uname -srmo
    printf 'UID: %s\n' "$EUID"
    [[ -d /run/systemd/system ]] && echo 'systemd: present' || echo 'systemd: not detected'
    [[ -r /sys/fs/cgroup/cgroup.controllers ]] && echo 'cgroups: v2' || echo 'cgroups: v2 unavailable'
    if command -v systemctl >/dev/null && systemctl --user show-environment >/dev/null 2>&1; then
        echo 'systemd user session: available'
    else
        echo 'systemd user session: unavailable'
    fi
    for cmd in python3 python3.12 python3.11 python3.10 podman crun newuidmap newgidmap getsubids freshclam clamscan xdg-open; do
        printf '%-14s %s\n' "$cmd" "$(command -v "$cmd" || echo missing)"
    done
    if command -v python3 >/dev/null; then python3 --version || true; fi
    if command -v podman >/dev/null; then podman --version || true; fi
    if command -v crun >/dev/null; then crun --version || true; fi
    if command -v getenforce >/dev/null; then printf 'SELinux: '; getenforce || true; fi
    if command -v getsubids >/dev/null; then
        printf 'Subordinate UID/GID counts (minimum 65536 each):\n'
        getsubids "$(id -un)" 2>/dev/null | awk '{n+=$4} END {print "  UID: " n+0}' || true
        getsubids -g "$(id -un)" 2>/dev/null | awk '{n+=$4} END {print "  GID: " n+0}' || true
    fi
    printf 'ClamAV database directory: '
    if [[ -d /var/lib/clamav && -r /var/lib/clamav && -x /var/lib/clamav ]]; then
        echo available
    else
        echo missing-or-inaccessible
    fi
    printf 'Disk availability for the current directory:\n'; df -h . || true
}

[[ -r /etc/os-release ]] || die "Cannot identify your Linux distribution."
. /etc/os-release
FAMILY="$(detect_family || true)"
if [[ ${1:-} == --diagnose && $# == 1 ]]; then show_diagnostics; exit 0; fi
(( $# == 0 )) || { usage >&2; exit 2; }
(( EUID != 0 )) || die "Run as your regular desktop user, NOT sudo."

PROJECT="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd -P)"
cd -- "$PROJECT"
[[ -O "$PROJECT" && -w "$PROJECT" ]] || die "Project must be owned and writable by your user: $PROJECT"
[[ "$PROJECT" != *:* && "$PROJECT" != *$'\n'* && "$PROJECT" != *$'\r'* && "$PROJECT" != *$'\t'* ]] || die "Use a project path without colons or control characters."
for f in venomstrike.py launch.sh requirements.txt containers/Containerfile.static \
         containers/Containerfile.pe containers/Containerfile.clamav \
         containers/speakeasy/Containerfile containers/inspect_pe.py \
         modules/third_party/pecheck.py modules/container_manager.py static/images/logo.png; do
    [[ -f "$f" && ! -L "$f" ]] || die "Missing or unexpected project file: $f"
done
[[ -d modules/yar_rules && ! -L modules/yar_rules ]] || die "Missing YARA rules directory."

[[ -n "$FAMILY" ]] || die "No supported native package manager could be identified. Use --diagnose."
case "$FAMILY" in
    apt) command -v apt-get >/dev/null && command -v apt-cache >/dev/null && command -v dpkg-query >/dev/null || die "APT tools missing." ;;
    dnf) if command -v dnf >/dev/null; then DNF=dnf; elif command -v dnf5 >/dev/null; then DNF=dnf5; else die "DNF missing."; fi; command -v rpm >/dev/null || die "RPM missing." ;;
    pacman) command -v pacman >/dev/null || die "Pacman missing." ;;
    zypper) command -v zypper >/dev/null && command -v rpm >/dev/null || die "Zypper/RPM missing." ;;
esac
# Retain a unique log on each retry. No sample content is sent to any service.
state_home="${XDG_STATE_HOME:-$HOME/.local/state}"
[[ "$state_home" = /* ]] || die "XDG_STATE_HOME must be absolute."
mkdir -p -- "$state_home/venomstrike"
LOG="$(mktemp "$state_home/venomstrike/install.XXXXXXXX.log")"
exec > >(tee -a "$LOG") 2>&1
say "Installation log: $LOG"
say "Project: $PROJECT"
say "Distribution: ${PRETTY_NAME:-$ID} ($FAMILY)"
say "CAPE Sandbox will not be installed or configured."
[[ -d /run/systemd/system ]] || die "This VenomStrike backend requires Linux booted with systemd. A non-systemd init, live container, or restricted VM may not work."
[[ -f /sys/fs/cgroup/cgroup.controllers ]] || die "Cgroups v2 are required by the backend. Use a host with cgroups v2 enabled."
[[ $(uname -m) == x86_64 ]] || die "The current PE/Speakeasy images target x86_64. Other architectures have not been validated."
command -v sudo >/dev/null || die "Install sudo and use an account authorized for package administration."

if command -v getenforce >/dev/null && [[ $(getenforce) == Enforcing ]]; then
    warn "SELinux is enforcing. This backend does not explicitly relabel bind mounts; the isolation tests must pass before installation is accepted. SELinux will not be disabled or reconfigured."
fi

# Hold the same lock as AnalysisQueue throughout installation; never touch its DB.
stage="project directories"
for d in Hashes Malware_Info Queue Queue/pending Queue/runtime; do
    [[ ! -L "$d" ]] || die "Refusing symbolic link: $d"
    mkdir -p -- "$d"
    [[ -d "$d" && -O "$d" ]] || die "Unsafe or non-user-owned directory: $d"
    chmod 0700 -- "$d"
done
for f in SHA256.txt SHA512.txt; do
    file="Hashes/$f"
    [[ ! -L "$file" ]] || die "Refusing symbolic link: $file"
    if [[ ! -e "$file" ]]; then
        ( set -o noclobber; : > "$file" )
    fi
    [[ -f "$file" && -O "$file" ]] || die "Unsafe hash file: $file"
    chmod 0600 -- "$file"
done
[[ ! -L Queue/worker.lock && ! -L Queue/queue.db ]] || die "Unsafe queue lock or database."
if [[ -e Queue/worker.lock ]]; then
    [[ -f Queue/worker.lock && -O Queue/worker.lock ]] || die "Unsafe queue lock."
fi
command -v flock >/dev/null || die "flock (util-linux) is needed; install it first."
exec 9>>Queue/worker.lock
flock -n 9 || die "Close the VenomStrike backend gracefully before installing or updating."
chmod 0600 Queue/worker.lock

# Resolve packages from the enabled repositories. Alternatives are checked,
# not blindly passed to the package manager. Nothing is installed from an
# arbitrary third-party repository; the host's trust policy remains intact.
stage="host dependencies ($FAMILY)"
metadata_ready=0
pending=()
missing_roles=()
package_installed() {
    case "$FAMILY" in
        apt) [[ $(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null || true) == installed ]] ;;
        dnf|zypper) rpm -q --quiet "$1" ;;
        pacman) pacman -Q "$1" >/dev/null 2>&1 ;;
    esac
}
refresh_metadata() {
    (( metadata_ready == 0 )) || return 0
    case "$FAMILY" in
        apt) sudo apt-get update ;;
        dnf) "$DNF" -q makecache ;;
        zypper) sudo zypper --non-interactive refresh ;;
        pacman)
            # Never refresh only the Arch sync DB (partial upgrades are unsupported).
            # If stale, the user must perform their normal full system upgrade.
            ;;
    esac
    metadata_ready=1
}
package_available() {
    case "$FAMILY" in
        apt) apt-cache show "$1" 2>/dev/null | grep -Fx "Package: $1" >/dev/null ;;
        dnf) "$DNF" -q list --available "$1" >/dev/null 2>&1 ;;
        pacman) pacman -Si "$1" >/dev/null 2>&1 ;;
        zypper) zypper --non-interactive --no-refresh --xmlout search --match-exact --type package "$1" 2>/dev/null | grep -F "name=\"$1\"" >/dev/null ;;
    esac
}
add_package() {
    local p
    for p in "${pending[@]}"; do [[ "$p" != "$1" ]] || return 0; done
    pending+=("$1")
}
require_package() {
    local role=$1 p
    shift
    for p in "$@"; do if package_installed "$p"; then return 0; fi; done
    refresh_metadata
    for p in "$@"; do
        if package_available "$p"; then add_package "$p"; return 0; fi
    done
    missing_roles+=("$role (tried: $*)")
}
optional_package() {
    local p
    for p in "$@"; do if package_installed "$p"; then return 0; fi; done
    refresh_metadata
    for p in "$@"; do
        if package_available "$p"; then add_package "$p"; return 0; fi
    done
    warn "Optional helper unavailable: $*"
}
# For a missing executable or interpreter, an already installed package is
# not enough evidence: check other candidates rather than silently accepting it.
require_new_package() {
    local role=$1 p
    shift
    refresh_metadata
    for p in "$@"; do
        if ! package_installed "$p" && package_available "$p"; then
            add_package "$p"
            return 0
        fi
    done
    missing_roles+=("$role (no suitable new package; tried: $*)")
}
need_command() {
    local cmd=$1
    shift
    command -v "$cmd" >/dev/null && return 0
    require_new_package "$cmd" "$@"
}
install_pending() {
    if (( ${#missing_roles[@]} )); then
        printf '[ERROR] No package found in enabled repositories for:\n' >&2
        printf '  - %s\n' "${missing_roles[@]}" >&2
        case "$FAMILY" in
            apt) warn "Check enabled distro repositories (Ubuntu may require Universe)." ;;
            dnf) warn "Enterprise Linux may require its compatible EPEL/CRB repositories; enable them according to your distribution documentation." ;;
            pacman) warn "If the local repository databases are stale, update the system with the normal sudo pacman -Syu procedure, then retry." ;;
            zypper) warn "Check the enabled repositories for your Leap/Tumbleweed version." ;;
        esac
        die "Resolve the missing packages before continuing. No repositories will be enabled automatically."
    fi
    if (( ${#pending[@]} )); then
        say "Installing missing packages: ${pending[*]}"
        case "$FAMILY" in
            apt) sudo apt-get install -y --no-install-recommends "${pending[@]}" ;;
            dnf) sudo "$DNF" install -y "${pending[@]}" ;;
            pacman) sudo pacman -S --needed --noconfirm "${pending[@]}" ;;
            zypper) sudo zypper --non-interactive install "${pending[@]}" ;;
        esac
    fi
    pending=()
    missing_roles=()
}

case "$FAMILY" in
    apt)
        need_command ss iproute2
        need_command newuidmap uidmap
        need_command newgidmap uidmap
        need_command freshclam clamav-freshclam
        if ! systemctl --user show-environment >/dev/null 2>&1; then
            require_package "systemd user D-Bus" dbus-user-session
        fi
        ;;
    dnf)
        need_command ss iproute
        need_command newuidmap shadow-utils shadow-utils-subid
        need_command newgidmap shadow-utils shadow-utils-subid
        need_command freshclam clamav-freshclam clamav-update
        ;;
    pacman)
        need_command ss iproute2
        need_command newuidmap shadow
        need_command newgidmap shadow
        need_command freshclam clamav
        ;;
    zypper)
        need_command ss iproute2
        need_command newuidmap shadow uidmap
        need_command newgidmap shadow uidmap
        need_command freshclam clamav clamav-freshclam
        ;;
esac
need_command curl curl
need_command xdg-open xdg-utils
need_command desktop-file-validate desktop-file-utils
need_command podman podman
need_command crun crun
need_command clamscan clamav
if ! command -v slirp4netns >/dev/null; then optional_package slirp4netns; fi
if ! command -v pasta >/dev/null; then optional_package passt; fi
if ! command -v fuse-overlayfs >/dev/null; then optional_package fuse-overlayfs; fi
# TLS trust package is needed even on minimal desktop installations.
if [[ "$FAMILY" == pacman ]]; then require_package "TLS certificates" ca-certificates ca-certificates-utils
else require_package "TLS certificates" ca-certificates; fi
install_pending

# Do not impose a distribution version. Prefer a working, installed CPython
# close to the development interpreter, then try the native package candidates.
python_usable() {
    command -v "$1" >/dev/null || return 1
    "$1" -c 'import sys, os, signal, ssl, sqlite3; assert sys.version_info >= (3,10); assert hasattr(os,"pidfd_open") and hasattr(signal,"pidfd_send_signal")' >/dev/null 2>&1
}
select_python() {
    local candidate
    for candidate in python3.12 python3 python3.11 python3.13 python3.14 python3.10; do
        if python_usable "$candidate"; then command -v "$candidate"; return 0; fi
    done
    return 1
}
HOST_PY="$(select_python || true)"
if [[ -z "$HOST_PY" ]]; then
    case "$FAMILY" in
        apt) require_new_package "Python >=3.10" python3.12 python3.11 python3.13 python3.10 python3 ;;
        dnf) require_new_package "Python >=3.10" python3.12 python3.11 python3.13 python3.10 python3 ;;
        pacman) require_new_package "Python >=3.10" python ;;
        zypper) require_new_package "Python >=3.10" python312 python311 python313 python310 python3 ;;
    esac
    install_pending
    HOST_PY="$(select_python || true)"
fi
[[ -n "$HOST_PY" ]] || die "No usable Python >=3.10 in the enabled repositories. A newer native Python is needed; no system Python will be replaced."
say "Using $HOST_PY ($("$HOST_PY" --version))"
py_minor="$("$HOST_PY" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
py_compact="${py_minor//./}"
# Only install a venv/pip package when the selected interpreter cannot create
# a working virtual environment. No pip package is installed globally by us.
scratch="$(mktemp -d -t venomstrike-install.XXXXXXXX)"
if ! "$HOST_PY" -m venv "$scratch/venv-probe" >"$scratch/venv-probe.log" 2>&1; then
    cat "$scratch/venv-probe.log"
    case "$FAMILY" in
        apt) require_new_package "Python $py_minor venv" "python$py_minor-venv" python3-venv ;;
        dnf) require_new_package "Python $py_minor pip/venv" "python$py_minor-pip" python3-pip ;;
        pacman) require_new_package "Python pip" python-pip ;;
        zypper) require_new_package "Python $py_minor pip/venv" "python$py_compact-pip" python3-pip ;;
    esac
    install_pending
    rm -rf -- "$scratch/venv-probe"
    "$HOST_PY" -m venv "$scratch/venv-probe" || die "Cannot create a venv with $HOST_PY. Check its native venv/ensurepip package."
fi
"$scratch/venv-probe/bin/python" -m pip --version || die "The selected Python venv has no pip."
rm -rf -- "$scratch/venv-probe"

for tool in podman crun newuidmap newgidmap curl xdg-open \
    desktop-file-validate ss freshclam clamscan; do
    command -v "$tool" >/dev/null || die "Required executable not found: $tool"
done
[[ -x /usr/bin/crun ]] || die "The backend requires /usr/bin/crun. Install the native crun package."
# Set up a missing subordinate ID range only for a local user using files-based
# subid allocation. Never replace existing ranges or reset Podman storage.
stage="rootless Podman"
if ! systemctl --user show-environment >/dev/null 2>&1; then
    die "No working systemd user session. Log out/in after package installation and rerun."
fi
user="$(id -un)"
say "Checking subordinate UID/GID mappings for $user."
map_plan="$("$HOST_PY" - "$user" <<'PY'
import grp
import os
import pwd
import re
import shutil
import subprocess
import sys
from pathlib import Path

user = sys.argv[1]
uid = os.getuid()
needed = 65536
args = []

def fail(message):
    sys.exit(message)

def files_provider():
    nss = Path("/etc/nsswitch.conf")
    for line in nss.read_text().splitlines() if nss.exists() else []:
        if line.strip().startswith("subid:"):
            return line.split(":", 1)[1].split("#")[0].strip() == "files"
    return True

def configured_ranges(group):
    if shutil.which("getsubids"):
        cmd = ["getsubids"] + (["-g"] if group else []) + [user]
        result = subprocess.run(cmd, capture_output=True, text=True)
        records = []
        for line in result.stdout.splitlines():
            fields = line.split()
            if len(fields) != 4 or not fields[2].isdigit() or not fields[3].isdigit():
                fail("Unexpected getsubids output; inspect your subordinate ID configuration.")
            records.append((int(fields[2]), int(fields[3])))
        if result.returncode and records:
            fail("Could not verify subordinate IDs.")
        if records:
            return records
        if not files_provider():
            fail("Subordinate IDs are not supplied by the configured NSS provider.")
    if not files_provider():
        fail("No getsubids executable available for this NSS provider.")
    path = Path("/etc/subgid" if group else "/etc/subuid")
    records = []
    if path.exists():
        for line in path.read_text().splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            fields = line.split(":")
            if len(fields) != 3 or not all(f.isdecimal() for f in fields[1:]):
                fail(f"Unexpected entry in {path}.")
            if fields[0] in (user, str(uid)):
                records.append((int(fields[1]), int(fields[2])))
    return records

def allocate(group):
    kind = "GID" if group else "UID"
    path = Path("/etc/subgid" if group else "/etc/subuid")
    current = configured_ranges(group)
    if sum(count for _, count in current) >= needed:
        return
    if current:
        fail(f"Existing subordinate {kind} mapping is smaller than {needed}; "
             "ask the system administrator to extend it without replacing old mappings.")
    passwd = Path("/etc/passwd").read_text()
    if not any(line.split(":")[0] == user and line.split(":")[2] == str(uid)
               for line in passwd.splitlines() if len(line.split(":")) >= 3):
        fail("Automatic subordinate ID allocation is only supported for local accounts.")
    if not files_provider():
        fail("Non-files subid provider detected. Contact the system administrator.")
    defs = {}
    for line in Path("/etc/login.defs").read_text().splitlines():
        fields = line.split("#", 1)[0].split()
        if len(fields) >= 2 and fields[1].isdigit():
            defs[fields[0]] = int(fields[1])
    start = defs.get(f"SUB_{kind}_MIN", 100000)
    end = defs.get(f"SUB_{kind}_MAX", 600100000)
    taken = []
    if path.exists():
        for line in path.read_text().splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            fields = line.split(":")
            if len(fields) != 3 or not all(re.fullmatch(r"[0-9]+", f) for f in fields[1:]):
                fail(f"Unexpected entry in {path}; refusing automatic modification.")
            owner, first, count = fields
            first, count = int(first), int(count)
            if owner in (user, str(uid)):
                fail(f"Existing entry in {path} could not be verified by getsubids.")
            if count > 0:
                taken.append((first, first + count - 1))
    # Do not overlap any existing local/NSS account IDs either.
    ids = [g.gr_gid for g in grp.getgrall()] if group else [p.pw_uid for p in pwd.getpwall()]
    taken.extend((n, n) for n in ids)
    for first, last in sorted(taken):
        if last < start:
            continue
        if start + needed - 1 < first:
            break
        start = max(start, last + 1)
    if start + needed - 1 > end:
        fail(f"No free {needed}-ID range within login.defs for subordinate {kind}s.")
    args.extend(["--add-subgids" if group else "--add-subuids", f"{start}-{start + needed - 1}"])

allocate(False)
allocate(True)
print(" ".join(args))
PY
)"
if [[ -n "$map_plan" ]]; then
    read -r -a mapping_args <<< "$map_plan"
    say "Allocating previously missing subordinate IDs: $map_plan"
    command -v usermod >/dev/null || die "usermod is unavailable. Ask your administrator to allocate subordinate IDs."
    sudo usermod "${mapping_args[@]}" "$user"
fi
# Verify the real active user namespace; do not migrate or reset existing
# Podman storage automatically because other containers may be running.
if ! podman --remote=false unshare cat /proc/self/uid_map | awk '{if ($3>1) n+=$3} END {exit !(n>=65536)}'; then
    die "Rootless UID map unavailable. Re-login; if existing Podman storage uses old maps, consult podman system migrate (it can stop other containers)."
fi
if ! podman --remote=false unshare cat /proc/self/gid_map | awk '{if ($3>1) n+=$3} END {exit !(n>=65536)}'; then
    die "Rootless GID map unavailable. Re-login or consult your administrator."
fi
PODMAN=(podman --remote=false --cgroup-manager=systemd --runtime=/usr/bin/crun)
if ! "${PODMAN[@]}" info --format json | "$HOST_PY" -c '
import json, sys
host = json.load(sys.stdin)["host"]
security = host["security"]
assert security["rootless"] is True, "Rootless Podman required"
assert security["seccompEnabled"] is True, "Seccomp required"
assert host["serviceIsRemote"] is False, "Local Podman required"
assert host["cgroupVersion"] == "v2", "Cgroups v2 required"
'; then
    die "Podman is not ready. Check the user session and security settings. If ID ranges were just added to an existing Podman setup, consult podman system migrate (it can stop other containers). Never disable security checks."
fi

stage="Python virtual environment"
say "Preparing .venv using the project's requirements.txt."
[[ ! -L .venv ]] || die "Refusing a symbolic-link virtual environment."
if [[ ! -x .venv/bin/python ]]; then
    "$HOST_PY" -m venv .venv
fi
PY="$PROJECT/.venv/bin/python"
python_usable "$PY" || die "Existing .venv is incompatible. Close VenomStrike, rename .venv to a backup, and rerun. No automatic deletion."
"$PY" -m pip --version >/dev/null || die "Existing .venv has no pip. Rename .venv to a backup and rerun."
"$PY" -m pip install --disable-pip-version-check -r requirements.txt
"$PY" -m pip check
"$PY" -c 'import flask, requests, pefile, pyzipper; import modules.container_manager; import venomstrike'

stage="ClamAV signatures"
db_ready() {
    local base f found
    for base in main daily; do
        found=0
        for f in "/var/lib/clamav/$base.cvd" "/var/lib/clamav/$base.cld"; do
            if [[ -r "$f" && -s "$f" ]]; then found=1; break; fi
        done
        (( found )) || return 1
    done
}
freshclam_active() {
    local unit
    for unit in clamav-freshclam.service freshclam.service clamav-update.service \
                clamav-freshclam-once.service freshclam-once.service; do
        if systemctl is-active --quiet "$unit"; then return 0; fi
    done
    if command -v pgrep >/dev/null && pgrep -x freshclam >/dev/null; then return 0; fi
    return 1
}
if ! db_ready; then
    say "Preparing signatures in /var/lib/clamav (the path used by this backend)."
    if freshclam_active; then
        say "FreshClam is already active; waiting up to 5 minutes for its initial download."
        for ((i=0; i<60; i++)); do
            if db_ready; then break; fi
            sleep 5
        done
    else
        # Preserve distribution-specific configuration, owner and service policy.
        sudo timeout 600 freshclam ||
            warn "FreshClam returned an error; checking whether valid database files exist."
    fi
fi
db_ready || die "ClamAV signature files missing/unreadable in /var/lib/clamav. Check the distro FreshClam service/configuration and database permissions. This backend expects that path; no system data directory will be relabeled or chmodded."
say "ClamAV main and daily database files are available."
freshclam_scheduled() {
    local unit
    freshclam_active && return 0
    for unit in clamav-freshclam-once.timer clamav-freshclam.timer freshclam.timer freshclam-once.timer; do
        if systemctl is-active --quiet "$unit"; then return 0; fi
    done
    return 1
}
if ! freshclam_scheduled; then
    warn "No active FreshClam service/timer detected. Keep signatures updated with sudo freshclam or your distro's updater."
fi

# Build from minimal contexts: never send Malware_Info, Queue, private hashes,
# rules, .venv or other project data into a container image/build context.
stage="rootless container images"
mkdir -p "$scratch/static/modules/third_party" "$scratch/pe" "$scratch/clamav" "$scratch/speakeasy"
cp containers/Containerfile.static "$scratch/static/Containerfile"
cp modules/third_party/pecheck.py "$scratch/static/modules/third_party/pecheck.py"
cp containers/Containerfile.pe "$scratch/pe/Containerfile"
cp containers/inspect_pe.py "$scratch/pe/inspect_pe.py"
cp containers/Containerfile.clamav "$scratch/clamav/Containerfile"
cp containers/speakeasy/Containerfile "$scratch/speakeasy/Containerfile"

for image in static pe clamav speakeasy; do
    say "Building localhost/venomstrike-$image:latest (as $user; cached layers may be reused)."
    "${PODMAN[@]}" build --pull=missing --tag "localhost/venomstrike-$image:latest" \
        --file "$scratch/$image/Containerfile" "$scratch/$image"
done

# Exercise THE SAME guarded run path used for actual analysis. No malware is
# downloaded or tested. The project already applies network=none, seccomp,
# read-only rootfs and verified cgroup limits; do not weaken these settings.
stage="isolated analysis smoke tests"
say "Testing the four images and their security limits with a harmless local text file."
if command -v getenforce >/dev/null && [[ $(getenforce) == Enforcing ]]; then
    warn "A bind-mount access error here may require explicit SELinux-aware mount handling in the backend, not disabling SELinux."
fi
"$PY" - "$scratch" <<'PY'
from pathlib import Path
import json
import sys
from modules.container_manager import (
    STATIC_IMAGE, PE_IMAGE, CLAM_IMAGE, IMAGE, INPUT,
    check_image_availability, run_isolated,
)
root = Path(sys.argv[1])
sample = root / "safe-test.txt"
sample.write_text("VenomStrike installer smoke test\n", encoding="ascii")

def test(image, command, **kwargs):
    available, reason = check_image_availability(image)
    if not available:
        raise RuntimeError(f"{image}: {reason}")
    result = run_isolated(image, sample, command, **kwargs)
    if result.returncode != 0:
        raise RuntimeError(f"{image}: exit {result.returncode}\n{result.stderr[:4000]}\n{result.stdout[:2000]}")
    return result.stdout

test(STATIC_IMAGE, ["/bin/sh", "-ec",
    'test -r /input/sample.exe; for tool in binwalk pecheck.py peframe exiftool floss strings; do command -v "$tool"; done; '
    'python -c "import pefile, yara, pyasn1, pyzipper; from floss.main import main"'])
print("[OK] Static analysis tools", flush=True)

rules = root / "test-rules"
rules.mkdir()
(rules / "check.yar").write_text(
    'rule VenomStrikeInstallerCheck { strings: $a = "VenomStrike installer smoke test" condition: $a }\n'
)
test(PE_IMAGE, ["python3", "-c", "import pefile"])
# Execute the actual inspector as the same unprivileged user as production.
# The harmless text file is deliberately not a PE: a JSON rejection is expected.
output = test(PE_IMAGE, ["python3", "/opt/inspect_pe.py", INPUT])
result = json.loads(output)
if not isinstance(result, dict) or result.get("invalid") != "The submitted file is not a valid PE.":
    raise RuntimeError("PE inspector did not reject the harmless non-PE test file as expected.")
print("[OK] PE inspector executes and rejects non-PE input", flush=True)

output = test(PE_IMAGE, ["yara", "/rules/check.yar", INPUT], rules=rules)
if "VenomStrikeInstallerCheck" not in output:
    raise RuntimeError("YARA did not match the harmless test string.")
print("[OK] YARA rule matching", flush=True)

output = test(CLAM_IMAGE, ["clamscan", "--no-summary", "--", INPUT],
              timeout=180, memory_mb=4096, database="/var/lib/clamav")
if f"{INPUT}: OK" not in output:
    raise RuntimeError("ClamAV did not report the benign file as OK.")
print("[OK] ClamAV engine and installed signatures", flush=True)

output = test(IMAGE, ["speakeasy", "--help"], timeout=60)
for flag in ("--no-auto-mount", "--limits-per-run-time", "--limits-total-time"):
    if flag not in output:
        raise RuntimeError(f"Speakeasy is missing a CLI option required by this VenomStrike release: {flag}")
print("[OK] Speakeasy CLI", flush=True)
PY

stage="desktop launcher"
say "Registering VenomStrike in the desktop application's menu."
chmod u+x -- launch.sh
data_home="${XDG_DATA_HOME:-$HOME/.local/share}"
[[ "$data_home" = /* ]] || die "XDG_DATA_HOME must be an absolute path."
applications="$data_home/applications"
mkdir -p -- "$applications"
# Generate a .desktop entry with desktop-spec quoting (not Bash quoting).
"$HOST_PY" - "$PROJECT" "$scratch/venomstrike.desktop" <<'PY'
from pathlib import Path
import sys
project, destination = map(Path, sys.argv[1:])

def value(text):
    return str(text).replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")

def argument(path):
    text = str(path).replace("%", "%%")
    quoted = '"' + ''.join('\\' + char if char in '\\"$`' else char for char in text) + '"'
    return value(quoted)

destination.write_text(
    "[Desktop Entry]\n"
    "Version=1.0\n"
    "Type=Application\n"
    "Name=VenomStrike\n"
    "Comment=Local malware analysis platform\n"
    f"Exec={argument(project / 'launch.sh')}\n"
    f"Path={value(project)}\n"
    f"Icon={value(project / 'static/images/logo.png')}\n"
    "Terminal=false\n"
    "Categories=System;Security;\n"
    "StartupNotify=false\n",
    encoding="utf-8",
)
PY
desktop-file-validate "$scratch/venomstrike.desktop"
install -m 0644 -- "$scratch/venomstrike.desktop" "$applications/venomstrike.desktop"
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$applications" || warn "Desktop database refresh failed; the entry was still installed."
fi

stage="finished"
printf '\n[OK] VenomStrike installation finished.\n'
printf '  Project:  %s\n' "$PROJECT"
printf '  Launcher: %s\n' "$applications/venomstrike.desktop"
printf '  Log:      %s\n' "$LOG"
printf '  URL:      http://127.0.0.1:8080/\n'
printf '  Open VenomStrike from the application menu or execute ./launch.sh.\n'
printf '  Keep the project directory in this location.\n'
printf '  CAPE Sandbox and its privileged integration were not installed.\n'
