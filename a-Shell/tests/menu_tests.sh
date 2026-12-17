#!/bin/sh
# Runs inside the scanner container (see ../test.sh): drives the menu with
# typed answers and checks what it prints. $1 is "main" or "noping" (a
# container where ping is not allowed and interfaces cannot be read).
set -u

MODE="${1:-main}"
NET=172.30.250
OUT=/tmp/out
mkdir -p "$OUT"
export PYTHONDONTWRITEBYTECODE=1 PORTSCAN_HOME=/tmp/home
# Behave as on an iPhone, and show the typed answers as a terminal would.
export PORTSCAN_PHONE=1 PORTSCAN_ECHO=1
portscan() { timeout "$1" python3 /src/portscan.py; }

passed=0
failed=0
ok() { passed=$((passed + 1)); echo "ok    $1"; }
bad() { failed=$((failed + 1)); echo "FAIL  $1"; }
# expect FILE TEXT: the output contains TEXT.
expect() {
    if grep -qF -- "$2" "$1"; then ok "$(basename "$1"): $2"; else bad "$(basename "$1"): $2"; fi
}
# expect_line FILE TEXT: some line is exactly TEXT.
expect_line() {
    if grep -qxF -- "$2" "$1"; then ok "$(basename "$1"): line \"$2\""; else bad "$(basename "$1"): line \"$2\""; fi
}
expect_not() {
    if grep -qF -- "$2" "$1"; then bad "$(basename "$1"): no \"$2\""; else ok "$(basename "$1"): no \"$2\""; fi
}
# expect_count FILE TEXT N: TEXT appears on exactly N lines.
expect_count() {
    count="$(grep -cF -- "$2" "$1")"
    if [ "$count" = "$3" ]; then ok "$(basename "$1"): $3 x \"$2\""; else bad "$(basename "$1"): $3 x \"$2\" (got $count)"; fi
}
# timing FILE PATTERN: shows how long something took, for the log.
timing() { grep -h "$2" "$1" | sed "s/^/info  $(basename "$1"): /"; }
finished() {
    # $1 output file, $2 exit status
    if [ "$2" = "0" ]; then ok "$(basename "$1"): exited cleanly"; else bad "$(basename "$1"): exit status $2"; fi
    expect_not "$1" "Traceback"
}

# Keep every packet inside the test network, and away from its gateway
# (the Docker host, at .254). The network is --internal as well.
if iptables -A OUTPUT -o lo -j ACCEPT && iptables -A OUTPUT -d "$NET.254" -j DROP \
    && iptables -A OUTPUT ! -d "$NET.0/24" -j DROP; then
    echo "Isolated: only $NET.0/24 (not its gateway) is reachable."
else
    echo "iptables failed; the Docker network is internal, so nothing else is reachable anyway."
fi

if [ "$MODE" = "noping" ]; then
    echo "== No ping, no interface list, first run"
    export PORTSCAN_NO_INTERFACES=1
    printf '%s\n' 1 "$NET.10" '' q | portscan 300 > "$OUT/noping" 2>&1
    finished "$OUT/noping" $?
    expect "$OUT/noping" "seems not to be on Wi-Fi"
    expect "$OUT/noping" "Network set to $NET.0/24"
    expect "$OUT/noping" "Found 4 devices"
    timing "$OUT/noping" "Found .* devices in"
    expect "$OUT/noping" "Ping was not available"
    echo
    echo "$passed passed, $failed failed"
    if [ "$failed" != "0" ]; then cat "$OUT/noping"; exit 1; fi
    exit 0
fi

echo "== Unit tests"
python3 -m unittest discover -s /src/tests -p 'test_*.py' > "$OUT/unit" 2>&1
status=$?
tail -3 "$OUT/unit"
if [ "$status" = "0" ]; then ok "unit tests"; else bad "unit tests"; cat "$OUT/unit"; fi

echo "== Installed by the README's line, and run by name"
# As curl leaves it there: without the execute permission, which a-Shell
# does not need but Linux does.
mkdir -p /tmp/bin
cp /src/portscan.py /tmp/bin/portscan
chmod +x /tmp/bin/portscan
PATH="/tmp/bin:$PATH" env portscan --version > "$OUT/options" 2>&1
expect "$OUT/options" "portscan 1."

echo "== Options"
python3 /src/portscan.py --help >> "$OUT/options" 2>&1
python3 /src/portscan.py --bogus >> "$OUT/options" 2>&1
expect "$OUT/options" "Only scan networks and devices"
expect "$OUT/options" "Unknown option: --bogus"

echo "== First run: find devices, then scans and mistakes"
printf '%s\n' \
    1 3 '' \
    5 1-100 4 '' \
    5 445,446 "$NET.11" '' \
    2 nas.invalid '' \
    2 10.1 '' \
    2 99 '' \
    2 "office printer" '' \
    5 70000 '' \
    7 2 '' \
    h '' \
    x \
    q | portscan 300 > "$OUT/first" 2>&1
finished "$OUT/first" $?
expect_not "$OUT/first" "If iOS asks now"
expect "$OUT/first" "Looking for devices on $NET.0/24"
expect "$OUT/first" "Found 4 devices"
timing "$OUT/first" "Found .* devices in"
expect_line "$OUT/first" "  1  $NET.1    ps-router"
expect_line "$OUT/first" "  2  $NET.5    this iPhone"
expect_line "$OUT/first" "  3  $NET.10   Office Printer"
expect_count "$OUT/first" "Quick scan: $NET.10" 2
expect "$OUT/first" "22/tcp    open  ssh"
expect "$OUT/first" "631/tcp   open  ipp"
expect "$OUT/first" "8080/tcp  open  http-proxy"
expect "$OUT/first" "4 open ports"
expect "$OUT/first" "Ports 1-100: $NET.11"
expect "$OUT/first" "100 closed, 0 filtered."
expect "$OUT/first" "445/tcp   open  microsoft-ds"
expect "$OUT/first" "1 open port in"
expect "$OUT/first" "Could not find \"nas.invalid\""
expect "$OUT/first" "\"10.1\" is not one address"
expect "$OUT/first" "There is no device number 99"
expect "$OUT/first" "\"70000\" is not a port or range"
expect "$OUT/first" "Saved results"
expect "$OUT/first" " devices"
expect "$OUT/first" " quick $NET.10"
expect_count "$OUT/first" "Ports 445,446" 2
expect "$OUT/first" "445/tcp   open   microsoft-ds"
expect "$OUT/first" "Port Scanner for a-Shell"
expect "$OUT/first" "Type a number from the menu."
expect_not "$OUT/first" "$NET.12"
cat /tmp/home/portscan-results/*_quick_"$NET".10.txt > "$OUT/saved" 2>/dev/null
expect "$OUT/saved" "22/tcp    open   ssh"
cat /tmp/home/portscan-results/*_devices.txt > "$OUT/saved-devices" 2>/dev/null
expect "$OUT/saved-devices" "Office Printer (Example LaserJet 100)"

echo "== Local Network access refused, then allowed"
iptables -I OUTPUT 2 -d "$NET.0/24" -j DROP
rm -f /tmp/typing
mkfifo /tmp/typing
( echo 1; sleep 3; echo; sleep 3; iptables -D OUTPUT 2; echo; sleep 25; printf '%s\n' '' q ) > /tmp/typing &
portscan 120 < /tmp/typing > "$OUT/allow" 2>&1
finished "$OUT/allow" $?
wait
expect "$OUT/allow" "If iOS asks now"
expect_count "$OUT/allow" "a-Shell cannot reach your network." 1
expect "$OUT/allow" "Found 4 devices"

echo "== All 65535 ports"
printf '%s\n' 4 "$NET.10" '' q | portscan 300 > "$OUT/full" 2>&1
finished "$OUT/full" $?
expect "$OUT/full" "4 open ports"
expect "$OUT/full" "65531 closed, 0 filtered."
timing "$OUT/full" "open ports in"

echo "== All 65535 ports of a device that hides them"
# This took 17 minutes when every port was given a second, twice.
printf '%s\n' 4 "$NET.12" '' q | portscan 100 > "$OUT/hidden" 2>&1
finished "$OUT/hidden" $?
expect "$OUT/hidden" "0 closed, 65535 filtered."
timing "$OUT/hidden" "No open ports found"

echo "== All ports of this device itself: none is open"
# A connection can be given the very port it is trying, and so reach itself.
printf '%s\n' 4 "$NET.5" '' q | portscan 300 > "$OUT/itself" 2>&1
finished "$OUT/itself" $?
expect "$OUT/itself" "No open ports found"
expect "$OUT/itself" "65535 closed, 0 filtered."

echo "== Ctrl-C (on a computer) stops a scan and returns to the menu"
( sleep 6; pkill -INT -f "/src/portscan.py" ) &
printf '%s\n' 4 "$NET.12" '' q | PORTSCAN_PHONE=0 portscan 120 > "$OUT/ctrl-c" 2>&1
finished "$OUT/ctrl-c" $?
expect "$OUT/ctrl-c" "Full scan: $NET.12"
expect "$OUT/ctrl-c" "Ctrl-C stops it."
expect "$OUT/ctrl-c" "Stopped."
expect_count "$OUT/ctrl-c" "Choose:" 2
wait

echo "== Return stops a scan"
rm -f /tmp/typing
mkfifo /tmp/typing
( printf '%s\n' 4 "$NET.12"; sleep 4; printf '\n'; sleep 1; printf '%s\n' '' q ) > /tmp/typing &
PORTSCAN_RETURN_STOPS=1 portscan 120 < /tmp/typing > "$OUT/return" 2>&1
finished "$OUT/return" $?
expect "$OUT/return" "Press Return to stop."
expect "$OUT/return" "Full scan: $NET.12"
expect "$OUT/return" "Stopped."
expect_count "$OUT/return" "Choose:" 2
wait

echo "== A double tap on Return does not stop the scan it starts"
rm -f /tmp/typing
mkfifo /tmp/typing
( printf '%s\n' 3 "$NET.12"; sleep 0.3; printf '\n'; sleep 8; printf '%s\n' '' q ) > /tmp/typing &
PORTSCAN_RETURN_STOPS=1 portscan 120 < /tmp/typing > "$OUT/double" 2>&1
finished "$OUT/double" $?
expect "$OUT/double" "Standard scan: $NET.12"
expect_not "$OUT/double" "Stopped."
expect "$OUT/double" "0 closed, 1000 filtered."
wait

echo "== The network goes away during a scan, and comes back"
CARD=$(ip -4 addr | sed -n "s/.*inet $NET\.5\/.* //p")
( sleep 5; ip addr del "$NET.5/24" dev "$CARD"; sleep 4; ip addr add "$NET.5/24" dev "$CARD" ) &
printf '%s\n' 4 "$NET.12" '' q | portscan 120 > "$OUT/gap" 2>&1
finished "$OUT/gap" $?
wait
expect "$OUT/gap" "0 closed, 65535 filtered."
expect_not "$OUT/gap" "No connection"
timing "$OUT/gap" "No open ports found"

echo "== The network goes away for good"
( sleep 5; ip addr del "$NET.5/24" dev "$CARD" ) &
printf '%s\n' 5 1-100,445,1000-3000 "$NET.11" '' 4 "$NET.12" '' q | portscan 120 > "$OUT/lost" 2>&1
finished "$OUT/lost" $?
wait
ip addr add "$NET.5/24" dev "$CARD"
expect "$OUT/lost" "2101 closed, 0 filtered."
expect "$OUT/lost" "No connection to that network."
expect_not "$OUT/lost" "did not answer"
expect_not "$OUT/lost" "65535 filtered"

echo "== A device that is not there"
printf '%s\n' 5 1-300 "$NET.99" '' q | portscan 120 > "$OUT/absent" 2>&1
finished "$OUT/absent" $?
if grep -qE "did not answer|300 filtered" "$OUT/absent"; then ok "absent: no answer reported"; else bad "absent: no answer reported"; fi
expect_not "$OUT/absent" "/tcp "

echo "== A network typed by hand"
printf '%s\n' 6 "$NET.0/28" 1 '' q | portscan 300 > "$OUT/typed" 2>&1
finished "$OUT/typed" $?
expect "$OUT/typed" "Network set to $NET.0/28"
expect "$OUT/typed" "Looking for devices on $NET.0/28"
expect "$OUT/typed" "Found 4 devices"
timing "$OUT/typed" "Found .* devices in"

echo
echo "$passed passed, $failed failed"
if [ "$failed" != "0" ]; then
    for file in "$OUT"/*; do
        echo "----- $file"
        cat "$file"
    done
fi
[ "$failed" = "0" ]
