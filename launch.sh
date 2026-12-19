#!/bin/bash

cd "$(dirname "$(readlink -f "$0")")" || exit 1

URL="http://127.0.0.1:8080/"

# Si VenomStrike ya está iniciado, abrir únicamente el navegador.
if curl -fs --max-time 2 "${URL}health" > /dev/null; then
    xdg-open "$URL"
    exit 0
fi

source .venv/bin/activate || exit 1

python3 venomstrike.py &
PID=$!

# Permitir un cierre ordenado.
trap 'kill -TERM "$PID" 2>/dev/null; wait "$PID"; exit 0' INT TERM HUP

# Esperar a que el servidor esté disponible.
while kill -0 "$PID" 2>/dev/null; do
    if curl -fs --max-time 2 "${URL}health" > /dev/null; then
        xdg-open "$URL" &
        break
    fi
    sleep 1
done

wait "$PID"
