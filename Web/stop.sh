#!/bin/sh
# Stops the web app started by Web/start.sh. Scans it was running stop too.
PID_FILE="$HOME/Library/Application Support/PortScannerWeb/server.pid"
if [ ! -f "$PID_FILE" ]; then
    echo "Not running."
    exit 0
fi
PID="$(cat "$PID_FILE")"
# Only stop the process if it really is this server; after a restart the
# number may belong to something else.
if ps -p "$PID" -o command= 2>/dev/null | grep -q "Web/server.py"; then
    kill "$PID"
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$PID" 2>/dev/null || break
        sleep 0.5
    done
    echo "Stopped."
else
    echo "Not running."
fi
rm -f "$PID_FILE"
