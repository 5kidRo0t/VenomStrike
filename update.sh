#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
export PYTHONDONTWRITEBYTECODE=1
if [[ ! -x .venv/bin/python ]]; then
    echo "[!] Run bash install.sh first." >&2
    exit 1
fi
# Clean rebuild: removes old VenomStrike images first, then builds and verifies the new set. No rollback.
exec .venv/bin/python -m modules.update_tools "$@"
