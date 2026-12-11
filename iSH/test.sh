#!/bin/sh
# Tests the iSH menu in a 32-bit Alpine container, the system iSH emulates:
#   docker run --rm --platform linux/386 -v "$PWD/iSH:/src:ro" alpine:3.14 sh /src/test.sh
# It installs portscan from /src, starts two listening ports on this
# container, then drives the menu and checks what it prints.
set -u
failures=0
check() {
    if grep -q -- "$2" /tmp/run.txt; then
        echo "ok    $1"
    else
        echo "FAIL  $1 (expected: $2)"
        failures=$(( failures + 1 ))
    fi
}

echo "Alpine $(cat /etc/alpine-release)"
PORTSCAN_LOCAL=/src/portscan sh /src/install.sh > /tmp/install.log 2>&1 || { cat /tmp/install.log; exit 1; }
nmap --version | head -1
# Keep the test on this container. With network admin rights
# (docker run --cap-add NET_ADMIN), a firewall rule drops packets to
# 192.0.2.0/24 silently (so scans of it are slow, as behind a real firewall)
# and a pretend router at 10.99.0.1 is unreachable, so nothing leaves the
# container. Without those rights there is no router to guess from and the
# range test is skipped.
if ip route add unreachable 10.99.0.0/24 2>/dev/null \
    && apk add -q iptables >/dev/null 2>&1 \
    && iptables -A OUTPUT -d 192.0.2.0/24 -j DROP 2>/dev/null; then
    isolated=1
    printf 'nameserver 10.99.0.1\n' > /etc/resolv.conf
else
    isolated=0
    : > /etc/resolv.conf
fi
echo "isolated network: $isolated"

# Two open ports on this container.
( while true; do nc -l -p 2222 < /dev/null; done ) > /dev/null 2>&1 &
( while true; do nc -l -p 8080 < /dev/null; done ) > /dev/null 2>&1 &
sleep 1

# Menu input, one answer per line:
#  quick scan with a number before any device list;
#  change network: refuse the suggestion, a too-large block, then 127.0.0.1/32;
#  find devices (Return after the Local Network note, Return at the end);
#  custom ports above 65535; custom ports with spaces on device 1;
#  a bad target; a slow scan that gets Ctrl-C; saved results; quit.
printf '%s\n' \
    2 1 '' \
    6 n 10.0.0.0/8 127.0.0.1/32 \
    1 '' '' \
    5 70000 '' \
    5 '2222, 8080, 9' 1 '' \
    5 1-3000 'bad;name' '' \
    5 1-3000 192.0.2.1 '' \
    7 1 '' > /tmp/in
if [ "$isolated" = "1" ]; then
    # A 10-address range with nothing open: "No open ports", not a failure.
    printf '%s\n' 5 1 192.0.2.1-10 '' >> /tmp/in
fi
printf '%s\n' q >> /tmp/in
(
    for _ in $(seq 1 300); do
        grep -q 'Ports 1-3000: 192.0.2.1' /tmp/run.txt 2>/dev/null && break
        sleep 1
    done
    sleep 20
    kill -INT "$(pgrep -f 'bin/portscan' | head -1)"
) &
portscan < /tmp/in > /tmp/run.txt 2>&1
status=$?
sleep 1

check "number before any device list" "There is no device list yet"
check "network too large is refused" "Type an address like 192.168.1.23"
check "network set by hand" "Network set to 127.0.0.1/32"
check "Local Network note waits for Return" "Press Return when done"
check "device search finds this container" "Found 1 device(s)"
check "port above 65535 is refused" "Ports are numbers from 1 to 65535"
check "custom scan finds port 2222" "2222/tcp"
check "custom scan finds port 8080" "8080/tcp"
check "bad target is refused" "is not an address or name"
check "progress is shown" "still working, 15 s"
check "Ctrl-C stops the scan" "Stopped."
check "saved results are listed" "Saved results"
check "a saved result can be shown" "Ports 2222,8080,9 of 127.0.0.1"
if [ "$isolated" = "1" ]; then
    check "range with nothing open is not a failure" "No open ports found"
    if grep -q "different Wi-Fi" /tmp/run.txt; then
        echo "FAIL  a typed network was questioned although the router did not change"
        failures=$(( failures + 1 ))
    else
        echo "ok    typed network kept while the router is the same"
    fi
fi
if [ "$(pgrep nmap | wc -l)" -ne 0 ]; then
    echo "FAIL  nmap still running after Ctrl-C"
    failures=$(( failures + 1 ))
else
    echo "ok    no nmap left running"
fi
if [ "$status" -ne 0 ]; then
    echo "FAIL  portscan exited with $status"
    failures=$(( failures + 1 ))
fi
if [ -n "$(ls -A /root/.portscan/tmp 2>/dev/null)" ]; then
    echo "FAIL  temporary files left behind"
    failures=$(( failures + 1 ))
else
    echo "ok    no temporary files left"
fi

if [ "$failures" -ne 0 ]; then
    echo "--- transcript ---"
    cat /tmp/run.txt
    exit 1
fi
echo "All checks passed."
