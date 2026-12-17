#!/bin/sh
# Starts one stand-in device for the tests (see ../test.sh). $1 is its role.
set -eu

case "$1" in
    router)
        # The first address of the network, as on most home networks.
        exec python3 /src/tests/device.py 53 80
        ;;
    printer)
        # Answers on a few ports, and names itself over Bonjour (mDNS) the
        # way a network printer does.
        mkdir -p /etc/avahi/services /run/avahi-daemon
        cat > /etc/avahi/avahi-daemon.conf <<'EOF'
[server]
host-name=printbox
use-ipv4=yes
use-ipv6=no
enable-dbus=no
[publish]
publish-addresses=yes
publish-hinfo=no
publish-workstation=no
EOF
        cat > /etc/avahi/services/printer.service <<'EOF'
<?xml version="1.0" standalone='no'?>
<!DOCTYPE service-group SYSTEM "avahi-service.dtd">
<service-group>
  <name>Office Printer</name>
  <service>
    <type>_ipp._tcp</type>
    <port>631</port>
    <txt-record>ty=Example LaserJet 100</txt-record>
  </service>
</service-group>
EOF
        avahi-daemon --daemonize --no-drop-root --no-chroot --no-rlimits
        exec python3 /src/tests/device.py 22 80 631 8080
        ;;
    quiet)
        # Ignores ping, like many phones and Windows PCs, but has a port.
        iptables -A INPUT -p icmp --icmp-type echo-request -j DROP
        exec python3 /src/tests/device.py 445
        ;;
    dark)
        # Drops everything, like a strict firewall.
        iptables -A INPUT -p icmp -j DROP
        iptables -A INPUT -p tcp -j DROP
        exec python3 /src/tests/device.py 22
        ;;
    *)
        echo "unknown role $1" >&2
        exit 2
        ;;
esac
