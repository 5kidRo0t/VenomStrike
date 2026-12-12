#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later

set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
units=(cape.service cape-web.service cape-processor.service cape-rooter.service)
umask 077
mkdir -p /run/venomstrike
exec 9>/run/venomstrike/cape.lock
flock -n 9 || exit 1
for unit in "${units[@]}"; do
    state=$(systemctl show -p ActiveState --value "$unit")
    [[ "$state" == inactive || "$state" == failed ]] || exit 1
    [[ $(systemctl show -p LoadState --value "$unit") == loaded ]] || exit 1
done
cleanup() {
    trap - EXIT
    systemctl stop "${units[@]}" >&2 || exit 1
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
systemctl start "${units[@]}" >&2
printf 'CAPE_READY\n'
if IFS= read -r -t 3000 action && [[ "$action" == CLEAN_AFTER_SAVE ]]; then
    # Stop all services before touching the database.
    systemctl stop "${units[@]}" >&2
    trap - EXIT
    /usr/sbin/runuser -u cape -- /bin/bash -c 'cd /opt/CAPEv2 && exec .venv/bin/python utils/cleaners.py --clean' >&2
fi
