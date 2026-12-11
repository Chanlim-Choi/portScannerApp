#!/bin/sh
# Installs Port Scanner for iSH. In iSH, run:
#   wget -qO- https://raw.githubusercontent.com/Chanlim-Choi/portScannerApp/main/iSH/install.sh | sh
# Then type:  portscan

SOURCE="${PORTSCAN_SOURCE:-https://raw.githubusercontent.com/Chanlim-Choi/portScannerApp/main/iSH/portscan}"
TARGET="/usr/local/bin/portscan"

if [ "$(id -u)" != "0" ]; then
    echo "Please run this as root (the normal iSH user)."
    exit 1
fi

# Questions go to the terminal, because this script itself arrives on stdin.
# Without a terminal the default (yes) is taken.
ask_yes() {
    printf '%s [Y/n] ' "$1"
    reply=""
    if ! read -r reply < /dev/tty 2>/dev/null; then
        echo ""
        reply=""
    fi
    case "$reply" in
        n|N|no|No|NO) return 1 ;;
    esac
    return 0
}

# The App Store version of iSH fetches packages from its own server, which
# often stops answering. The standard Alpine mirror for the same release
# works; iSH rewrites the list at start while its /ish folder exists, so that
# folder is removed (as the iSH wiki recommends).
on_ish_server() {
    grep -q "apk.ish.app" /etc/apk/repositories 2>/dev/null
}

use_alpine_mirror() {
    release="$(cut -d. -f1,2 /etc/alpine-release 2>/dev/null)"
    if [ -z "$release" ]; then
        echo "Cannot tell which Alpine version this is."
        return 1
    fi
    echo "Switching to the standard Alpine mirror for v$release..."
    rm -rf /ish
    cat > /etc/apk/repositories <<EOF
http://dl-cdn.alpinelinux.org/alpine/v$release/main
http://dl-cdn.alpinelinux.org/alpine/v$release/community
EOF
    timeout 180 apk update >/dev/null 2>&1
}

offer_mirror() {
    on_ish_server || return 1
    echo ""
    echo "iSH's own package server is not answering."
    echo "The standard Alpine mirror usually works"
    echo "instead (iSH then stops resetting the list)."
    ask_yes "Switch to the standard Alpine mirror?" || return 1
    use_alpine_mirror
}

echo "Updating the package list (up to two"
echo "minutes on iSH)..."
if ! timeout 120 apk update >/dev/null 2>&1; then
    if ! offer_mirror; then
        echo "The package list could not be downloaded."
        echo "Check the internet connection and run this"
        echo "again."
        exit 1
    fi
fi

echo "Installing nmap (a few minutes on iSH)..."
if ! timeout 900 apk add nmap; then
    if offer_mirror && timeout 900 apk add nmap; then
        :
    else
        echo "nmap could not be installed. Check the"
        echo "internet connection and run this again."
        exit 1
    fi
fi

mkdir -p "$(dirname "$TARGET")" || exit 1
if [ -n "${PORTSCAN_LOCAL:-}" ] && [ -f "$PORTSCAN_LOCAL" ]; then
    cp "$PORTSCAN_LOCAL" "$TARGET.new" || exit 1
elif ! wget -qO "$TARGET.new" "$SOURCE"; then
    rm -f "$TARGET.new"
    echo "Could not download portscan from"
    echo "$SOURCE"
    exit 1
fi
# A proxy or error page instead of the script would install garbage.
if ! head -1 "$TARGET.new" | grep -q '^#!/bin/sh' || ! grep -q "Port Scanner for iSH" "$TARGET.new"; then
    rm -f "$TARGET.new"
    echo "The downloaded file is not portscan. Try again"
    echo "later."
    exit 1
fi
chmod 755 "$TARGET.new" && mv "$TARGET.new" "$TARGET" || exit 1

echo ""
echo "Done. Type  portscan  and press Return."
