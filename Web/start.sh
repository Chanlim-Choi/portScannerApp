#!/bin/sh
# Builds the scanner if needed and starts the web app in the background.
# Run on the Mac: Web/start.sh   (stop it with Web/stop.sh)
set -e
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
DATA="$HOME/Library/Application Support/PortScannerWeb"
PID_FILE="$DATA/server.pid"
LOG="$HOME/Library/Logs/PortScannerWeb.log"
PORT="${PORT:-8770}"
mkdir -p "$DATA" "$(dirname "$LOG")"

# A pid file only counts if that process really is this server (after a
# restart the number may belong to something else).
if [ -f "$PID_FILE" ]; then
    PID="$(cat "$PID_FILE")"
    if ps -p "$PID" -o command= 2>/dev/null | grep -q "Web/server.py"; then
        echo "Already running (pid $PID). Stop it first with Web/stop.sh."
        exit 1
    fi
    rm -f "$PID_FILE"
fi

# Rebuild when the sources changed since the last build.
if [ ! -x Web/build/scanner ] || [ "$(Web/source-hash.sh)" != "$(cat Web/build/scanner.source 2>/dev/null)" ]; then
    Web/build.sh
fi

# Keep the log from growing without limit.
if [ -f "$LOG" ] && [ "$(wc -c < "$LOG")" -gt 5000000 ]; then
    mv "$LOG" "$LOG.1"
fi

# Room for many connections and scanner pipes (the default is 256).
ulimit -n 4096 2>/dev/null || true
nohup /usr/bin/python3 "$ROOT/Web/server.py" --port "$PORT" >> "$LOG" 2>&1 &
echo $! > "$PID_FILE"
sleep 1
if ! kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "The server did not start; see $LOG"
    rm -f "$PID_FILE"
    exit 1
fi

INTERFACE="$(route -n get default 2>/dev/null | awk '/interface:/ { print $2 }')"
ADDRESS="$(ipconfig getifaddr "${INTERFACE:-en0}" 2>/dev/null || true)"
NAME="$(scutil --get LocalHostName 2>/dev/null || hostname -s)"
echo "Port Scanner is running."
if [ -n "$ADDRESS" ]; then
    echo "  On your phone, open http://$ADDRESS:$PORT (or http://$NAME.local:$PORT)"
else
    echo "  On your phone, open http://$NAME.local:$PORT"
fi
echo "  Password: /usr/bin/python3 $ROOT/Web/server.py --show-password"
echo "  Log:      $LOG"
