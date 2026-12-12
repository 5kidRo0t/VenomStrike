#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
units=(cape.service cape-web.service cape-processor.service cape-rooter.service)
mkdir -p /run/venomstrike
exec 9>/run/venomstrike/cape.lock
flock -n 9 || exit 1
inactive() {
    local unit state
    for unit in "${units[@]}"; do
        state=$(systemctl show -p ActiveState --value "$unit") || return 1
        [[ "$state" == inactive || "$state" == failed ]] || return 1
        [[ $(systemctl show -p LoadState --value "$unit") == loaded ]] || return 1
    done
}
inactive || exit 1
owned=0
stop_owned() {
    if (( owned )); then
        systemctl stop "${units[@]}" >&2 || return 1
        inactive || return 1
        owned=0
    fi
}
trap 'stop_owned' EXIT
trap 'exit 1' HUP INT TERM
printf 'SESSION_READY_V2\n'
while IFS= read -r action; do
    case "$action" in
        START)
            if (( owned == 0 )) && inactive; then
                owned=1
                if systemctl start "${units[@]}" >&2; then printf 'START_OK\n'; else stop_owned || exit 1; printf 'ERROR\n'; fi
            else printf 'ERROR\n'; fi ;;
        STOP)
            if stop_owned; then printf 'STOP_OK\n'; else printf 'ERROR\n'; exit 1; fi ;;
        CLEAN_AFTER_SAVE)
            if (( owned )) && stop_owned && inactive && /usr/sbin/runuser -u cape -- /bin/bash -c 'cd /opt/CAPEv2 && exec .venv/bin/python utils/cleaners.py --clean' >&2; then
                printf 'CLEAN_OK\n'
            else printf 'ERROR\n'; exit 1; fi ;;
        SHUTDOWN)
            stop_owned || exit 1
            printf 'SHUTDOWN_OK\n'; exit 0 ;;
        *) printf 'ERROR\n'; exit 1 ;;
    esac
done
