#!/usr/bin/env python3
"""Port Scanner for a-Shell.

Finds the devices on your Wi-Fi and checks which ports they have open, from
the iPhone itself: no server and no computer. Made for a-Shell, the free
terminal app for iPhone and iPad; it also runs on any computer with Python
3.8 or later. Install it with the line in the README, then type:  portscan

iOS gives apps no raw network access, so, like the iPhone app, every check
is an ordinary TCP connection (a "connect scan", nmap -sT). It finds open,
closed and filtered ports, but not operating systems. Messages are kept
narrow for an iPhone held upright.

a-Shell runs Python inside the app itself rather than as a separate process,
so this uses one thread, closes every socket it opens, and is stopped with
Return: there, Ctrl-C can end Python halfway and upset the next run.
"""

import collections
import errno
import ipaddress
import json
import os
import random
import re
import select
import selectors
import shutil
import socket
import struct
import sys
import time
import unicodedata

VERSION = "1.0"

# --- where things are kept ---------------------------------------------------


def _base_dir():
    override = os.environ.get("PORTSCAN_HOME")
    if override:
        return override
    home = os.path.expanduser("~")
    documents = os.path.join(home, "Documents")
    # a-Shell keeps the user's files in ~/Documents, which the Files app shows,
    # so saved results can be opened and shared from there.
    return documents if os.path.isdir(documents) else home


BASE_DIR = _base_dir()
RESULTS_DIR = os.path.join(BASE_DIR, "portscan-results")
DATA_DIR = os.path.join(BASE_DIR, ".portscan")
STATE_FILE = os.path.join(DATA_DIR, "state.json")

# --- the system we run on ----------------------------------------------------

try:
    _UNAME = os.uname()
except AttributeError:  # pragma: no cover (Windows)
    _UNAME = None
_MACHINE = _UNAME.machine if _UNAME else ""

# Apple systems (macOS, iOS) lay out socket addresses and ICMP sockets
# differently from Linux.
DARWIN = sys.platform in ("darwin", "ios") or bool(_UNAME and _UNAME.sysname in ("Darwin", "iOS"))
IOS = (sys.platform == "ios" or _MACHINE.startswith(("iPhone", "iPad", "iPod"))
       or os.environ.get("APPNAME", "").startswith("a-Shell"))
# PORTSCAN_PHONE=1 makes the tests behave as on an iPhone.
PHONE = IOS or os.environ.get("PORTSCAN_PHONE") == "1"
# What to call the device and the app this runs in, in messages.
DEVICE_WORD = "iPad" if _MACHINE.startswith("iPad") else ("iPhone" if PHONE else "device")
THIS_DEVICE = "this " + DEVICE_WORD
APP_NAME = "a-Shell mini" if "mini" in os.environ.get("APPNAME", "") else "a-Shell"

# --- tuning --------------------------------------------------------------------

# Most devices answer ping. For those that do not, a connection to any port
# that is accepted or refused proves the device is there; most devices
# refuse unknown ports, and these are the ones firewalled devices tend to
# leave open: web, SSH, Windows file sharing and remote desktop, iPhones and
# iPads (62078), AirPlay.
DISCOVERY_PORTS = [80, 443, 22, 445, 62078, 7000, 8080, 3389]
PING_TIMEOUT = 1.0
PING_ROUNDS = 2
DISCOVERY_TIMEOUT = 0.75
# Connections in flight at once while looking for devices. Most go to
# addresses where nobody is, so they cost nothing but a file descriptor.
DISCOVERY_CONNECTIONS = 256
SCAN_TIMEOUT = 1.0
# A port that did not answer is tried once more before it counts as filtered.
SCAN_RETRIES = 1
# Connections opened at once when a scan starts; one more is allowed for every
# answer. Until the phone knows a device's hardware address (ARP), iOS holds
# only 16 packets for it and drops the rest, which would make open ports look
# filtered.
INITIAL_WINDOW = 8
# Most connections in flight at once. Each one holds a file descriptor and
# iOS gives apps few, so this is also capped by the limit (connection_limit).
MAX_CONNECTIONS = 128
# A device that gives "host unreachable" this many times, with no port
# answering, is taken to be off or gone.
UNREACHABLE_LIMIT = 24
# An attempt that took this much longer than its timeout was interrupted: iOS
# paused the app (the user switched to another one, or locked the phone).
PAUSE_GAP = 2.0
# A device that answered before but is now unreachable gets this long to come
# back. Apple systems give "host is down" for 20 seconds at a time.
GONE_TIME = 30.0
# Refusals this far apart are separate times away, not one long one. (While a
# device stays away, Apple systems try again for 5 seconds in between.)
GONE_GAP = 10.0
# How often a scan checks that the Wi-Fi is still there. Well within
# SCAN_TIMEOUT, so that whatever was sent without it is still waiting for an
# answer, and can be cancelled, when that is noticed.
WIFI_CHECK = 0.5
# Wi-Fi that stays away this long ends a scan. Joining again after unlocking
# the phone, or on the next access point, takes a few seconds.
LOST_TIME = 10.0
# So does Wi-Fi that has gone away this many times.
MOST_LOSSES = 20
# Return does not stop a scan this soon after it starts: it is the second tap
# of a double tap.
DOUBLE_TAP = 0.7
# The largest network that can be searched (4096 addresses).
LARGEST_NETWORK = 20
NAME_WAIT = 1.5
ICMP_PAYLOAD = b"portscan ping"

# --- text on screen ------------------------------------------------------------


def _use_color():
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("PORTSCAN_COLOR") == "1":
        return True
    try:
        return sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


if _use_color():
    BOLD, DIM, RED, GREEN, YELLOW, BLUE, RESET = (
        "\033[1m", "\033[2m", "\033[31m", "\033[32m", "\033[33m", "\033[34m", "\033[0m")
else:
    BOLD = DIM = RED = GREEN = YELLOW = BLUE = RESET = ""

LIVE = _use_color()


def say(text=""):
    print(text, flush=True)


def warn(text):
    say(YELLOW + text + RESET)


def fail(text):
    say(RED + text + RESET)


def note(text):
    say(DIM + text + RESET)


def screen_width():
    columns = 0
    try:
        # The size now: the phone may have been turned since the start.
        columns = os.get_terminal_size(sys.stdout.fileno()).columns
    except (AttributeError, OSError, ValueError):
        pass
    if columns <= 0:
        try:
            columns = shutil.get_terminal_size((40, 24)).columns
        except (OSError, ValueError):
            columns = 40
    return max(30, min(columns, 100))


def printable(text):
    """Text that came from another device (or a saved file), safe to show:
    control characters could otherwise drive the terminal, and direction
    marks could reorder a line."""
    clean = []
    for character in str(text):
        code = ord(character)
        if code < 32 or 127 <= code < 160 or 0xD800 <= code < 0xE000:
            clean.append("?")
        elif 0x200E <= code <= 0x200F or 0x2028 <= code <= 0x202E or 0x2066 <= code <= 0x2069:
            continue
        else:
            clean.append(character)
    return "".join(clean)


def text_width(text):
    """Columns the text takes on screen: Chinese, Japanese and Korean
    characters and emoji take two, accents and joiners none."""
    width = 0
    for character in text:
        if unicodedata.category(character) in ("Mn", "Me", "Cf"):
            continue
        width += 2 if unicodedata.east_asian_width(character) in "WF" else 1
    return width


def fit(text, room):
    """Shortens text to `room` columns, marking the cut with "..."."""
    if text_width(text) <= room:
        return text
    mark = "..." if room > 3 else ""
    kept = ""
    width = 0
    for character in text:
        width += text_width(character)
        if width > room - len(mark):
            break
        kept += character
    return kept + mark


def wrap(text, room):
    """Splits a long line at spaces into lines of at most `room` columns.
    The ones after the first are indented."""
    lines = []
    while text_width(text) > room:
        cut = width = 0
        for character in text:
            width += text_width(character)
            if width > room:
                break
            cut += 1
        space = text.rfind(" ", cut // 2, cut + 1)
        if space > 0:
            cut = space
        lines.append(text[:cut].rstrip())
        text = "    " + text[cut:].strip()
    return lines + [text]


def format_time(seconds):
    seconds = int(round(seconds))
    if seconds < 60:
        return "%d s" % seconds
    if seconds < 3600:
        return "%d min %d s" % (seconds // 60, seconds % 60)
    return "%d h %d min" % (seconds // 3600, (seconds % 3600) // 60)


def plural(count, word):
    return "%d %s%s" % (count, word, "" if count == 1 else "s")


class EndOfInput(Exception):
    """Input ended (the terminal closed, or a script ran out of lines)."""


def ask(prompt=""):
    """Reads one answer, without stray carriage returns, byte-order marks or
    spaces around it. Full-width characters from Chinese, Japanese and Korean
    keyboards become ordinary ones."""
    try:
        answer = input(prompt)
    except EOFError:
        raise EndOfInput()
    if os.environ.get("PORTSCAN_ECHO") == "1":  # for tests, which type nothing
        say(answer)
    answer = answer.replace("\r", "").replace("﻿", "")
    return unicodedata.normalize("NFKC", answer).strip()


def confirm(question):
    """A yes/no question that defaults to yes. Returns True, False, or the
    text typed when it is neither (for example a network)."""
    answer = ask("%s [Y/n] " % question)
    word = answer.lower().rstrip(".!")
    if word in ("", "y", "yes", "ye", "yep", "yeah", "ok", "okay", "sure"):
        return True
    if word in ("n", "no", "nope", "nah"):
        return False
    return answer


def picked(answer, count):
    """The index for a number typed from a list of `count`, or None."""
    if not is_number(answer) or len(answer) > 6:
        return None
    number = int(answer)
    return number - 1 if 1 <= number <= count else None


def pause():
    ask("\n%sPress Return for the menu.%s" % (DIM, RESET))


class Progress:
    """A progress line that redraws itself on a screen, and stays quiet
    (apart from a note every 15 seconds) when output goes to a file."""

    def __init__(self):
        self.started = time.monotonic()
        self.shown = ""
        self.last_draw = 0.0
        self.last_note = self.started

    def update(self, text, force=False):
        now = time.monotonic()
        if LIVE:
            if force or now - self.last_draw >= 0.25:
                self.last_draw = now
                self.shown = fit(text, screen_width() - 1)
                sys.stdout.write("\r\033[K" + DIM + self.shown + RESET)
                sys.stdout.flush()
        elif now - self.last_note >= 15:
            self.last_note = now
            say("  still working, %s" % format_time(now - self.started))

    def line(self, text):
        """Prints a line of results above the progress line."""
        if LIVE and self.shown:
            sys.stdout.write("\r\033[K")
            say(text)
            sys.stdout.write(DIM + self.shown + RESET)
            sys.stdout.flush()
        else:
            say(text)

    def clear(self):
        if LIVE and self.shown:
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()
        self.shown = ""

    def elapsed(self):
        return time.monotonic() - self.started


# --- ports ---------------------------------------------------------------------

TOP100_SPEC = (
    "7,9,13,21-23,25-26,37,53,79-81,88,106,110-111,113,119,135,139,143-144,179,199,389,427,"
    "443-445,465,513-515,543-544,548,554,587,631,646,873,990,993,995,1025-1029,1110,1433,"
    "1720,1723,1755,1900,2000-2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,"
    "5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000-6001,6646,7070,8000,8008-8009,"
    "8080-8081,8443,8888,9100,9999-10000,32768,49152-49157"
)
TOP1000_SPEC = (
    "1,3-4,6-7,9,13,17,19-26,30,32-33,37,42-43,49,53,70,79-85,88-90,99-100,106,109-111,113,"
    "119,125,135,139,143-144,146,161,163,179,199,211-212,222,254-256,259,264,280,301,306,311,"
    "340,366,389,406-407,416-417,425,427,443-445,458,464-465,481,497,500,512-515,524,541,"
    "543-545,548,554-555,563,587,593,616-617,625,631,636,646,648,666-668,683,687,691,700,705,"
    "711,714,720,722,726,749,765,777,783,787,800-801,808,843,873,880,888,898,900-903,911-912,"
    "981,987,990,992-993,995,999-1002,1007,1009-1011,1021-1100,1102,1104-1108,1110-1114,1117,"
    "1119,1121-1124,1126,1130-1132,1137-1138,1141,1145,1147-1149,1151-1152,1154,1163-1166,"
    "1169,1174-1175,1183,1185-1187,1192,1198-1199,1201,1213,1216-1218,1233-1234,1236,1244,"
    "1247-1248,1259,1271-1272,1277,1287,1296,1300-1301,1309-1311,1322,1328,1334,1352,1417,"
    "1433-1434,1443,1455,1461,1494,1500-1501,1503,1521,1524,1533,1556,1580,1583,1594,1600,"
    "1641,1658,1666,1687-1688,1700,1717-1721,1723,1755,1761,1782-1783,1801,1805,1812,"
    "1839-1840,1862-1864,1875,1900,1914,1935,1947,1971-1972,1974,1984,1998-2010,2013,"
    "2020-2022,2030,2033-2035,2038,2040-2043,2045-2049,2065,2068,2099-2100,2103,2105-2107,"
    "2111,2119,2121,2126,2135,2144,2160-2161,2170,2179,2190-2191,2196,2200,2222,2251,2260,"
    "2288,2301,2323,2366,2381-2383,2393-2394,2399,2401,2492,2500,2522,2525,2557,2601-2602,"
    "2604-2605,2607-2608,2638,2701-2702,2710,2717-2718,2725,2800,2809,2811,2869,2875,"
    "2909-2910,2920,2967-2968,2998,3000-3001,3003,3005-3007,3011,3013,3017,3030-3031,3052,"
    "3071,3077,3128,3168,3211,3221,3260-3261,3268-3269,3283,3300-3301,3306,3322-3325,3333,"
    "3351,3367,3369-3372,3389-3390,3404,3476,3493,3517,3527,3546,3551,3580,3659,3689-3690,"
    "3703,3737,3766,3784,3800-3801,3809,3814,3826-3828,3851,3869,3871,3878,3880,3889,3905,"
    "3914,3918,3920,3945,3971,3986,3995,3998,4000-4006,4045,4111,4125-4126,4129,4224,4242,"
    "4279,4321,4343,4443-4446,4449,4550,4567,4662,4848,4899-4900,4998,5000-5004,5009,5030,"
    "5033,5050-5051,5054,5060-5061,5080,5087,5100-5102,5120,5190,5200,5214,5221-5222,"
    "5225-5226,5269,5280,5298,5357,5405,5414,5431-5432,5440,5500,5510,5544,5550,5555,5560,"
    "5566,5631,5633,5666,5678-5679,5718,5730,5800-5802,5810-5811,5815,5822,5825,5850,5859,"
    "5862,5877,5900-5904,5906-5907,5910-5911,5915,5922,5925,5950,5952,5959-5963,5987-5989,"
    "5998-6007,6009,6025,6059,6100-6101,6106,6112,6123,6129,6156,6346,6389,6502,6510,6543,"
    "6547,6565-6567,6580,6646,6666-6669,6689,6692,6699,6779,6788-6789,6792,6839,6881,6901,"
    "6969,7000-7002,7004,7007,7019,7025,7070,7100,7103,7106,7200-7201,7402,7435,7443,7496,"
    "7512,7625,7627,7676,7741,7777-7778,7800,7911,7920-7921,7937-7938,7999-8002,8007-8011,"
    "8021-8022,8031,8042,8045,8080-8090,8093,8099-8100,8180-8181,8192-8194,8200,8222,8254,"
    "8290-8292,8300,8333,8383,8400,8402,8443,8500,8600,8649,8651-8652,8654,8701,8800,8873,"
    "8888,8899,8994,9000-9003,9009-9011,9040,9050,9071,9080-9081,9090-9091,9099-9103,"
    "9110-9111,9200,9207,9220,9290,9415,9418,9485,9500,9502-9503,9535,9575,9593-9595,9618,"
    "9666,9876-9878,9898,9900,9917,9929,9943-9944,9968,9998-10004,10009-10010,10012,"
    "10024-10025,10082,10180,10215,10243,10566,10616-10617,10621,10626,10628-10629,10778,"
    "11110-11111,11967,12000,12174,12265,12345,13456,13722,13782-13783,14000,14238,"
    "14441-14442,15000,15002-15004,15660,15742,16000-16001,16012,16016,16018,16080,16113,"
    "16992-16993,17877,17988,18040,18101,18988,19101,19283,19315,19350,19780,19801,19842,"
    "20000,20005,20031,20221-20222,20828,21571,22939,23502,24444,24800,25734-25735,26214,"
    "27000,27352-27353,27355-27356,27715,28201,30000,30718,30951,31038,31337,32768-32785,"
    "33354,33899,34571-34573,35500,38292,40193,40911,41511,42510,44176,44442-44443,44501,"
    "45100,48080,49152-49161,49163,49165,49167,49175-49176,49400,49999-50003,50006,50300,"
    "50389,50500,50636,50800,51103,51493,52673,52822,52848,52869,54045,54328,55055-55056,"
    "55555,55600,56737-56738,57294,57797,58080,60020,60443,61532,61900,62078,63331,64623,"
    "64680,65000,65129,65389"
)


def is_number(text):
    """True for plain digits only (str.isdigit() also accepts signs like the
    superscript 2, which int() refuses)."""
    return bool(text) and all(character in "0123456789" for character in text)


def _number(text):
    if not is_number(text):
        raise ValueError
    return int(text)


def port_tokens(text):
    """Splits "22, 80 443 1-1024" into its parts. The iPhone keyboard turns
    two hyphens into a dash, so dashes count as hyphens."""
    text = re.sub("[‐-―−]+", "-", text)
    text = re.sub(r"\s*-\s*", "-", text.strip())
    return [token for token in re.split(r"[\s,]+", text) if token]


def parse_ports(text):
    """Turns "22,80,443" or "1-1024" (commas or spaces between; "-" alone
    means every port) into a sorted list. Raises ValueError with a message
    for people."""
    wanted = set()
    for token in port_tokens(text):
        try:
            if "-" in token:
                low, high = token.split("-", 1)
                first = _number(low) if low else 1
                last = _number(high) if high else 65535
            else:
                first = last = _number(token)
        except ValueError:
            first = last = 0
        if not 1 <= first <= last <= 65535:
            raise ValueError('"%s" is not a port or range\n(1-65535).' % fit(printable(token), 13))
        wanted.update(range(first, last + 1))
    if not wanted:
        raise ValueError("Type at least one port, for example\n22,80,443 or 1-1024.")
    return sorted(wanted)


TOP100 = parse_ports(TOP100_SPEC)
TOP1000 = parse_ports(TOP1000_SPEC)

_SERVICES = """
1 tcpmux|7 echo|9 discard|13 daytime|17 qotd|19 chargen|20 ftp-data|21 ftp|22 ssh
23 telnet|25 smtp|26 rsftp|37 time|43 whois|49 tacacs|53 domain|70 gopher|79 finger
80 http|81 hosts2-ns|88 kerberos-sec|106 pop3pw|110 pop3|111 rpcbind|113 ident
119 nntp|135 msrpc|139 netbios-ssn|143 imap|144 news|161 snmp|179 bgp|199 smux
389 ldap|427 svrloc|443 https|444 snpp|445 microsoft-ds|464 kpasswd5|465 smtps
500 isakmp|513 login|514 shell|515 printer|543 klogin|544 kshell|548 afp|554 rtsp
587 submission|593 http-rpc-epmap|631 ipp|636 ldapssl|646 ldp|873 rsync
902 vmware-auth|990 ftps|993 imaps|995 pop3s|1025 NFS-or-IIS|1026 LSA-or-nterm
1027 IIS|1029 ms-lsa|1080 socks|1110 nfsd-status|1194 openvpn|1433 ms-sql-s
1434 ms-sql-m|1521 oracle|1720 h323q931|1723 pptp|1755 wms|1883 mqtt|1900 upnp
2000 cisco-sccp|2001 dc|2049 nfs|2121 ccproxy-ftp|2222 ssh-alt|2375 docker
2376 docker-tls|2717 pn-requester|3000 ppp|3128 squid-http|3260 iscsi
3268 globalcatLDAP|3269 globalcatLDAPssl|3283 netassistant|3306 mysql
3389 ms-wbt-server|3689 daap|3986 mapper-ws_ethd|4444 krb524|4899 radmin
5000 upnp|5001 commplex-link|5009 airport-admin|5051 ida-agent|5060 sip
5061 sip-tls|5101 admdog|5190 aol|5222 xmpp-client|5357 wsdapi|5432 postgresql
5555 adb|5631 pcanywheredata|5666 nrpe|5672 amqp|5800 vnc-http|5900 vnc
5901 vnc-1|5985 wsman|5986 wsmans|6000 X11|6001 X11:1|6379 redis
6443 kubernetes-api|6667 irc|7000 airplay|7070 realserver|7100 font-service
8000 http-alt|8008 http|8009 ajp13|8080 http-proxy|8081 blackice-icecap
8086 influxdb|8088 radan-http|8123 polipo|8443 https-alt|8554 rtsp-alt
8883 secure-mqtt|8888 sun-answerbook|9000 cslistener|9090 zeus-admin
9100 jetdirect|9200 elasticsearch|9418 git|9999 abyss|10000 snet-sensor-mgmt
11211 memcache|27017 mongod|32400 plex|32768 filenet-tms|62078 iphone-sync
"""
SERVICE_NAMES = {}
for _entry in _SERVICES.replace("\n", "|").split("|"):
    if _entry.strip():
        _port, _name = _entry.split()
        SERVICE_NAMES[int(_port)] = _name

# --- networks and addresses ------------------------------------------------------

PRIVATE_NETWORKS = [ipaddress.ip_network(block) for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
# Interface names: Wi-Fi and Ethernet on iOS, macOS and Linux; mobile data;
# VPNs and tunnels (whose networks are not the Wi-Fi's and must not be swept).
WIFI_INTERFACES = ("en", "eth", "wlan", "wl")
OTHER_INTERFACES = ("pdp_ip", "rmnet", "ccmni", "wwan", "utun", "ipsec", "ppp", "tun", "tap", "wg", "gif", "stf",
                    "awdl", "llw", "anpi", "ap", "bridge", "docker", "veth", "lo")


def is_private(address):
    address = ipaddress.ip_address(address)
    return any(address in block for block in PRIVATE_NETWORKS)


def own_address():
    """The address this device uses for its main route, found without
    sending anything (a UDP socket only picks a route when connected)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))
            return probe.getsockname()[0]
    except OSError:
        return None


def _sockaddr_ipv4(pointer, check_family):
    """Reads the IPv4 address from a struct sockaddr, or None."""
    import ctypes
    if not pointer:
        return None
    if DARWIN:
        # struct sockaddr starts with a length byte, then the family. Netmasks
        # may be cut short, their missing bytes being zero.
        length = ctypes.string_at(pointer, 1)[0]
        raw = ctypes.string_at(pointer, max(2, min(length, 8)))
        family = raw[1]
    else:
        raw = ctypes.string_at(pointer, 8)
        family = int.from_bytes(raw[0:2], sys.byteorder)
    if check_family and family != socket.AF_INET:
        return None
    octets = bytearray(4)
    for index in range(4):
        if 4 + index < len(raw):
            octets[index] = raw[4 + index]
    return ipaddress.IPv4Address(bytes(octets))


def interface_addresses():
    """[(interface, address, prefix)] for this device's IPv4 addresses, from
    getifaddrs(), or None when they cannot be read."""
    if os.environ.get("PORTSCAN_NO_INTERFACES") == "1":  # for tests
        return None
    try:
        import ctypes
    except ImportError:
        return None

    class IfAddrs(ctypes.Structure):
        pass

    IfAddrs._fields_ = [
        ("next", ctypes.POINTER(IfAddrs)),
        ("name", ctypes.c_char_p),
        ("flags", ctypes.c_uint),
        ("addr", ctypes.c_void_p),
        ("netmask", ctypes.c_void_p),
        ("dstaddr", ctypes.c_void_p),
        ("data", ctypes.c_void_p),
    ]
    try:
        library = ctypes.CDLL(None)
        getifaddrs = library.getifaddrs
        freeifaddrs = library.freeifaddrs
    except (OSError, AttributeError, TypeError):
        return None
    getifaddrs.argtypes = [ctypes.POINTER(ctypes.POINTER(IfAddrs))]
    getifaddrs.restype = ctypes.c_int
    freeifaddrs.argtypes = [ctypes.POINTER(IfAddrs)]
    freeifaddrs.restype = None

    head = ctypes.POINTER(IfAddrs)()
    if getifaddrs(ctypes.byref(head)) != 0:
        return None
    found = []
    try:
        node = head
        while node:
            entry = node.contents
            up = entry.flags & 0x1
            loopback = entry.flags & 0x8
            if up and not loopback and entry.name:
                address = _sockaddr_ipv4(entry.addr, True)
                if address is not None:
                    mask = _sockaddr_ipv4(entry.netmask, False)
                    prefix = bin(int(mask)).count("1") if mask is not None else 24
                    found.append((entry.name.decode("utf-8", "replace"), str(address), prefix))
            node = entry.next
    finally:
        freeifaddrs(head)
    return found


class Detected:
    """The network this device seems to be on."""

    def __init__(self, address, prefix, sure):
        self.address = address
        # Networks larger than 256 addresses are narrowed to the 256 around
        # this device; `whole` is the network as the Wi-Fi defines it.
        self.whole = ipaddress.ip_interface("%s/%d" % (address, prefix)).network
        self.network = ipaddress.ip_interface("%s/%d" % (address, max(prefix, 24))).network
        # False when the interface could not be checked to be Wi-Fi (or
        # Ethernet), so the user is asked first.
        self.sure = sure


def detect_network():
    """Finds the Wi-Fi network: the private address of a Wi-Fi or Ethernet
    interface, preferring the one the main route uses. Returns a Detected, or
    None (no Wi-Fi, or only a mobile-data address)."""
    main = own_address()
    interfaces = interface_addresses()
    if interfaces is None:
        # The interfaces could not be read: guess from the main route, and
        # let the user check it (it might be mobile data or a VPN).
        if main is not None and is_private(main):
            return Detected(main, 24, False)
        return None

    candidates = [(name, address, prefix) for name, address, prefix in interfaces
                  if is_private(address) and not name.startswith(OTHER_INTERFACES)]
    wifi = [item for item in candidates if item[0].startswith(WIFI_INTERFACES)]
    for name, address, prefix in wifi:
        if address == main:
            return Detected(address, prefix, True)
    if wifi:
        return Detected(wifi[0][1], wifi[0][2], True)
    # An interface of another name (some Linux systems), but never mobile
    # data or a VPN: ask the user first.
    if candidates:
        return Detected(candidates[0][1], candidates[0][2], False)
    return None


def no_network():
    """True without any connection: Wi-Fi off and no mobile data. (A Wi-Fi
    that gives out public addresses is not detected but does have a route.)"""
    return detect_network() is None and own_address() is None


def parse_network(text):
    """A network typed by the user: a block such as 192.168.1.0/24 (from /20
    to /32), or an address, meaning the 256 addresses around it. Returns an
    IPv4Network or None."""
    text = text.strip()
    try:
        if "/" in text:
            address, prefix = text.split("/", 1)
            if not LARGEST_NETWORK <= _number(prefix) <= 32:
                return None
            ipaddress.IPv4Address(address)
            return ipaddress.ip_network(text, strict=False)
        ipaddress.IPv4Address(text)
        return ipaddress.ip_interface(text + "/24").network
    except ValueError:
        return None


def network_hosts(network):
    if network.prefixlen >= 31:
        return [str(address) for address in network]
    return [str(address) for address in network.hosts()]


def sort_key(address):
    try:
        return int(ipaddress.IPv4Address(address))
    except ValueError:
        return 1 << 32


# --- saved settings ----------------------------------------------------------------


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as handle:
            state = json.load(handle)
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def save_state(state):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        temporary = STATE_FILE + ".new"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=1)
        os.replace(temporary, STATE_FILE)
    except OSError:
        pass


# --- stopping ----------------------------------------------------------------------


class Stopped(Exception):
    """The user stopped the scan."""


class StopKey:
    """Lets the user stop a scan by pressing Return, as well as with Ctrl-C.
    Only used when typing comes from a keyboard (not from a script)."""

    def __init__(self):
        self.enabled = False
        self.pressed = False
        self.ignore_until = 0.0
        setting = os.environ.get("PORTSCAN_RETURN_STOPS")
        try:
            self.fd = sys.stdin.fileno()
            self.enabled = setting != "0" and (setting == "1" or IOS or os.isatty(self.fd))
        except (AttributeError, ValueError, OSError):
            self.fd = None

    def _typed(self):
        """Reads what was typed, without waiting. None when nothing was."""
        try:
            if not select.select([self.fd], [], [], 0)[0]:
                return None
            return os.read(self.fd, 4096)
        except (OSError, ValueError):
            self.enabled = False
            return None

    def check(self):
        """True once the user has pressed Return (reading that line)."""
        if not self.pressed and self.enabled and self._typed() is not None:
            self.pressed = time.monotonic() >= self.ignore_until
        return self.pressed

    def reset(self):
        """Called before a scan: a second tap on Return that started the scan
        must not stop it right away."""
        self.pressed = False
        self.ignore_until = time.monotonic() + DOUBLE_TAP
        for _ in range(20):
            if not self.enabled or not self._typed():
                break


STOP = StopKey()


def stop_hint():
    if PHONE:
        return "Press Return to stop."
    if STOP.enabled:
        return "Return or Ctrl-C stops it."
    return "Ctrl-C stops it."


# --- ping (ICMP echo) -----------------------------------------------------------------


def icmp_checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def echo_request(identifier, sequence, payload):
    header = struct.pack("!BBHHH", 8, 0, 0, identifier, sequence)
    checksum = icmp_checksum(header + payload)
    return struct.pack("!BBHHH", 8, 0, checksum, identifier, sequence) + payload


def parse_echo_reply(data):
    """(identifier, sequence) of an echo reply, or None. Apple systems give
    ICMP datagram sockets the whole IPv4 packet and Linux only the ICMP
    message, so a leading IPv4 header is skipped when there is one."""
    offset = 0
    if data and data[0] >> 4 == 4:
        offset = (data[0] & 0x0F) * 4
        if offset < 20:
            return None
    if len(data) < offset + 8 or data[offset] != 0 or data[offset + 1] != 0:
        return None
    _, _, _, identifier, sequence = struct.unpack("!BBHHH", data[offset:offset + 8])
    return identifier, sequence


# Why a whole search could not work, rather than one address not answering.
NO_PING, BLOCKED, OFFLINE = "no ping", "blocked", "offline"

# iOS gives "no route to host" straight away, not "not permitted", when the
# app has no Local Network access. Apple systems say the same for a ping when
# there is no network at all: no_network() tells these apart.
_BLOCKED_ERRORS = {errno.EHOSTUNREACH, errno.EPERM, errno.EACCES}
_OFFLINE_ERRORS = {errno.ENETUNREACH, errno.ENETDOWN, errno.EADDRNOTAVAIL}


def ping_sweep(addresses, replies, timeout=PING_TIMEOUT, rounds=PING_ROUNDS, progress=None):
    """Pings every address from one unprivileged ICMP socket (iOS and macOS
    allow these; Linux when net.ipv4.ping_group_range does). Addresses that
    do not answer are asked again on the next round. Adds {address: seconds}
    to `replies`. Returns None, or NO_PING, BLOCKED or OFFLINE when the
    system would not send."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except OSError:
        return NO_PING
    targets = list(addresses)[:4096]
    identifier = random.randint(1, 0xFFFF)
    sent_at = {}
    selector = selectors.DefaultSelector()

    def drain():
        while True:
            try:
                data, source = sock.recvfrom(2048)
            except OSError:
                return
            reply = parse_echo_reply(data)
            if reply is None:
                continue
            reply_id, sequence = reply
            # Linux rewrites the identifier on these sockets and only
            # delivers this socket's replies; Apple systems need the check.
            if (DARWIN and reply_id != identifier) or sequence not in sent_at:
                continue
            if targets[sequence % 4096] == source[0] and source[0] not in replies:
                replies[source[0]] = time.monotonic() - sent_at[sequence]

    def send(address, sequence):
        """None when sent, or the error number."""
        packet = echo_request(identifier, sequence, ICMP_PAYLOAD)
        code = None
        for _ in range(3):
            try:
                sock.sendto(packet, (address, 0))
                return None
            except OSError as error:
                code = error.errno
                if code not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR, errno.ENOBUFS):
                    return code
                time.sleep(0.01)
        return code

    def check_stop():
        if STOP.check():
            raise Stopped()

    try:
        sock.setblocking(False)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256 * 1024)
        except OSError:
            pass
        selector.register(sock, selectors.EVENT_READ)
        for round_number in range(max(1, min(rounds, 15))):
            tried = blocked = offline = 0
            for index, address in enumerate(targets):
                check_stop()
                if address in replies:
                    continue
                sequence = round_number * 4096 + index
                sent_at[sequence] = time.monotonic()
                code = send(address, sequence)
                tried += 1
                blocked += code in _BLOCKED_ERRORS
                offline += code in _OFFLINE_ERRORS
                drain()
                if index % 16 == 15:
                    time.sleep(0.002)
                if progress:
                    progress(len(targets), len(replies))
            # Judged by most addresses: this device's own address always
            # works, and iOS lets apps reach the router when it handles DNS.
            if tried and offline * 2 > tried:
                return OFFLINE
            if tried and blocked * 2 > tried:
                return OFFLINE if no_network() else BLOCKED
            deadline = time.monotonic() + timeout
            while len(replies) < len(targets):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                if selector.select(min(remaining, 0.1)):
                    drain()
                check_stop()
                if progress:
                    progress(len(targets), len(replies))
        return None
    finally:
        selector.close()
        sock.close()


def send_refused(address):
    """True when the system refuses to send to `address`. Sending also makes
    iOS ask the user about Local Network access, if it has not yet."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        packet = echo_request(random.randint(1, 0xFFFF), 0, ICMP_PAYLOAD)
        port = 0
    except OSError:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        packet = b""
        port = 9  # discard
    try:
        sock.sendto(packet, (address, port))
        return False
    except OSError as error:
        return error.errno in _BLOCKED_ERRORS
    finally:
        sock.close()


def local_network_blocked(network, own=None):
    """True when iOS keeps this app off the local network. Tried with a few
    ordinary addresses: the router and this device's own address can be
    reached even without access."""
    hosts = [address for address in network_hosts(network) if address != own]
    if len(hosts) > 4:
        hosts = hosts[1:-1]
    count = len(hosts)
    sample = sorted({hosts[index] for index in (count // 4, count // 2, 3 * count // 4) if index < count})
    # Twice, because "no route to host" is also said once about an address
    # that was just tried and where nobody is.
    return bool(sample) and all(send_refused(address) for address in sample + sample)


# --- TCP connections ----------------------------------------------------------------

OPEN, CLOSED, FILTERED, UNREACHABLE, DENIED, NO_NETWORK, BUSY, INTERRUPTED = (
    "open", "closed", "filtered", "unreachable", "denied", "no network", "busy", "interrupted")

_STATES = {}
for _state, _errors in (
        (CLOSED, "ECONNREFUSED ECONNRESET"),
        (UNREACHABLE, "EHOSTUNREACH EHOSTDOWN"),
        (DENIED, "EPERM EACCES"),
        (NO_NETWORK, "ENETUNREACH ENETDOWN"),
        # Out of file descriptors, buffers or local ports: wait and try again.
        (BUSY, "EMFILE ENFILE ENOBUFS EADDRNOTAVAIL EAGAIN"),
        # What sockets say after iOS paused the app and closed them.
        (INTERRUPTED, "EBADF ENOTCONN EPIPE EOPNOTSUPP ECONNABORTED")):
    for _error in _errors.split():
        if hasattr(errno, _error):
            _STATES[getattr(errno, _error)] = _state
_IN_PROGRESS = {errno.EINPROGRESS, errno.EINTR, getattr(errno, "WSAEWOULDBLOCK", errno.EINPROGRESS)}


def connection_limit(wanted):
    """How many connections may be in flight, up to `wanted`. Each one holds
    a file descriptor and iOS starts apps with a low limit (often 256), so
    this first asks for more, then leaves room for the files and sockets
    a-Shell itself has open (all its windows share one process)."""
    soft = 256
    used = 0
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        for target in (4096, 2048, 1024):
            if soft == resource.RLIM_INFINITY or soft >= target:
                break
            if hard != resource.RLIM_INFINITY and hard < target:
                continue
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
                soft = target
                break
            except (ValueError, OSError):
                continue
        if soft == resource.RLIM_INFINITY:
            soft = 4096
        # New files get the lowest free number, which tells how many are open.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as lowest:
            used = lowest.fileno()
    except (ImportError, OSError, ValueError):
        pass
    return max(16, min(wanted, soft - used - 64))


def connected_to_itself(sock):
    """True when the system happened to give a connection to this device the
    very port it was connecting to. Nothing is listening there."""
    try:
        return sock.getsockname() == sock.getpeername()
    except OSError:
        return False


class Connections:
    """TCP connection attempts in flight together, each ending as nmap -sT
    would report it."""

    def __init__(self, timeout):
        self.timeout = timeout
        self.selector = selectors.DefaultSelector()
        self.waiting = collections.OrderedDict()  # socket -> (key, start), oldest first

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.cancel()
        self.selector.close()

    def __len__(self):
        return len(self.waiting)

    def _drop(self, sock):
        entry = self.waiting.pop(sock)
        try:
            self.selector.unregister(sock)
        except (KeyError, OSError, ValueError):
            pass
        sock.close()
        return entry

    def cancel(self):
        """Ends all attempts. Returns their keys."""
        return [self._drop(sock)[0] for sock in list(self.waiting)]

    def start(self, address, port, key):
        """Starts an attempt. Returns its state when that is known at once,
        otherwise None; finished() gives it later, along with `key`."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        except OSError as error:
            return _STATES.get(error.errno, FILTERED)
        try:
            sock.setblocking(False)
            code = sock.connect_ex((address, port))
            if code in _IN_PROGRESS:
                self.waiting[sock] = (key, time.monotonic())
                self.selector.register(sock, selectors.EVENT_WRITE)
                return None
            if code == 0 and connected_to_itself(sock):
                code = errno.ECONNREFUSED
        except OSError as error:
            self.waiting.pop(sock, None)
            code = error.errno
        sock.close()
        return OPEN if code in (0, errno.EISCONN) else _STATES.get(code, FILTERED)

    def finished(self, wait):
        """The attempts that ended, as [(key, state, seconds)], waiting up to
        `wait` seconds for one to."""
        if not self.waiting:
            return []
        oldest = next(iter(self.waiting.values()))[1]
        wait = max(0.0, min(wait, oldest + self.timeout - time.monotonic()))
        results = []
        for event, _ in self.selector.select(wait):
            sock = event.fileobj
            try:
                code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            except OSError as error:
                code = error.errno
            if code == 0 and connected_to_itself(sock):
                code = errno.ECONNREFUSED
            key, started = self._drop(sock)
            state = OPEN if code == 0 else _STATES.get(code, FILTERED)
            results.append((key, state, time.monotonic() - started))
        now = time.monotonic()
        while self.waiting:
            sock, (key, started) = next(iter(self.waiting.items()))
            age = now - started
            if age < self.timeout:
                break
            self._drop(sock)
            results.append((key, INTERRUPTED if age > self.timeout + PAUSE_GAP else FILTERED, age))
        return results


class ScanResult:
    def __init__(self, address, ports):
        self.address = address
        self.total = len(ports)
        self.states = {}
        self.counts = collections.Counter()
        # Why the scan gave up: UNREACHABLE, DENIED, NO_NETWORK or BUSY.
        self.problem = None

    def record(self, port, state):
        self.states[port] = state
        self.counts[state] += 1

    def count(self, state):
        return self.counts[state]

    def open_ports(self):
        return sorted(port for port, state in self.states.items() if state == OPEN)


def wait_for_wifi(on_network, progress):
    """Waits for the Wi-Fi to come back. False when it stays away."""
    progress.update("  Waiting for the Wi-Fi...", force=True)
    started = time.monotonic()
    while time.monotonic() - started <= LOST_TIME:
        if STOP.check():
            raise Stopped()
        if on_network():
            return True
        time.sleep(0.25)
    return False


def scan_ports(result, ports, limit, progress, timeout=SCAN_TIMEOUT, retries=SCAN_RETRIES, on_network=None):
    """Connects to each port of one device, a few at a time at first and more
    as answers come back. Fills in `result` as it goes, so that what was
    found is kept when the user stops. Open ports are printed when found.
    `on_network`, if given, tells whether the Wi-Fi is still there: without
    it, connections may leave over mobile data and simply get no answer."""
    queue = collections.deque(ports)
    tries = collections.Counter()
    pauses = collections.Counter()
    window = min(INITIAL_WINDOW, limit)
    most = limit
    unreachable = denied = answered = 0
    stuck_since = gone_since = gone_last = None
    told_paused = False
    checked = time.monotonic()
    losses = 0
    with Connections(timeout) as connections:
        while queue or len(connections):
            if STOP.check():
                raise Stopped()
            if on_network and time.monotonic() - checked > WIFI_CHECK:
                if not on_network():
                    # The attempts in flight say nothing about the ports.
                    queue.extend(connections.cancel())
                    losses += 1
                    if losses > MOST_LOSSES or not wait_for_wifi(on_network, progress):
                        result.problem = NO_NETWORK
                        return
                    window = min(INITIAL_WINDOW, limit)
                    stuck_since = None
                checked = time.monotonic()
            results = []
            for _ in range(window - len(connections)):
                if not queue:
                    break
                port = queue.popleft()
                state = connections.start(result.address, port, port)
                if state is not None:
                    results.append((port, state, 0.0))
                    if state not in (OPEN, CLOSED):
                        break
            results += connections.finished(0 if results else 0.25)
            for port, state, seconds in results:
                if state == UNREACHABLE and answered and seconds == 0.0:
                    # The device went quiet, and for a while the system does
                    # not even try. Wait for it to come back.
                    queue.appendleft(port)
                    now = time.monotonic()
                    if gone_since is None or now - gone_last > GONE_GAP:
                        gone_since = now
                    gone_last = now
                    if now - gone_since > GONE_TIME:
                        result.problem = UNREACHABLE
                        return
                    time.sleep(0.05)
                    continue
                if state in (BUSY, NO_NETWORK):
                    # Try the port again shortly, with fewer at once when out
                    # of file descriptors; give up if it does not pass.
                    queue.appendleft(port)
                    if state == BUSY:
                        limit = max(INITIAL_WINDOW, min(limit, len(connections) + 1))
                        window = min(window, limit)
                    now = time.monotonic()
                    stuck_since = stuck_since or now
                    if now - stuck_since > (10 if answered else 3):
                        result.problem = state
                        return
                    time.sleep(0.05)
                    continue
                if state == INTERRUPTED and pauses[port] < 3:
                    pauses[port] += 1
                    queue.append(port)
                    if not told_paused and PHONE:
                        told_paused = True
                        progress.line("  (Was paused in the background.)")
                    continue
                stuck_since = None
                limit = min(limit + 1, most)
                window = min(window + 1, limit)
                if state in (OPEN, CLOSED):
                    answered += 1
                    gone_since = None
                    result.record(port, state)
                    if state == OPEN:
                        progress.line("  %s%-9s open  %s%s" % (
                            GREEN, "%d/tcp" % port, SERVICE_NAMES.get(port, ""), RESET))
                    continue
                denied += state == DENIED
                unreachable += state == UNREACHABLE
                if state == FILTERED and tries[port] < retries:
                    tries[port] += 1
                    queue.append(port)
                    continue
                result.record(port, FILTERED)
            if not answered and denied >= 3:
                result.problem = DENIED
                return
            if not answered and unreachable >= UNREACHABLE_LIMIT:
                result.problem = UNREACHABLE
                return
            done = len(result.states)
            progress.update("  %d%%  %d of %d ports, %d open" % (
                100 * done // max(1, result.total), done, result.total, result.count(OPEN)))


def find_quiet_hosts(addresses, found, limit, progress):
    """For addresses that ignored ping: a device is there if any of a few
    common ports accepts or refuses a connection. Adds {address: seconds} to
    `found`. Every address is asked about one port before any is asked about
    the next, which gives sleeping phones and laptops time to wake up."""
    addresses = list(addresses)
    attempts = ((address, port) for port in DISCOVERY_PORTS for address in addresses)
    again = collections.deque()
    tries = collections.Counter()
    settled = set()
    total = len(addresses) * len(DISCOVERY_PORTS)
    started = 0
    more = True
    with Connections(DISCOVERY_TIMEOUT) as connections:
        while more or again or len(connections):
            if STOP.check():
                raise Stopped()
            results = []
            while len(connections) < limit and len(results) < 64:
                if again:
                    attempt = again.popleft()
                else:
                    attempt = next(attempts, None)
                    if attempt is None:
                        more = False
                        break
                    started += 1
                if attempt[0] in settled:
                    continue
                state = connections.start(attempt[0], attempt[1], attempt)
                if state is not None:
                    results.append((attempt, state, 0.0))
                    if state == BUSY:
                        break
            results += connections.finished(0 if results else 0.25)
            busy = False
            for attempt, state, seconds in results:
                address = attempt[0]
                if state in (OPEN, CLOSED):
                    found.setdefault(address, seconds)
                    settled.add(address)
                elif state in (UNREACHABLE, DENIED, NO_NETWORK):
                    # Nobody answers the hardware-address question for it.
                    settled.add(address)
                elif state in (BUSY, INTERRUPTED) and tries[attempt] < 5:
                    tries[attempt] += 1
                    again.append(attempt)
                    busy = True
            if busy:
                time.sleep(0.05)
            progress.update("  Checking quiet addresses: %d%%" % (100 * started // max(1, total)))


# --- names: DNS messages -------------------------------------------------------------

TYPE_PTR, TYPE_TXT = 12, 16


def dns_query(query_id, labels, query_type, recursive=False):
    """A standard DNS query for one name, given as a list of labels."""
    body = b""
    for label in labels:
        encoded = label.encode("utf-8")[:63]
        body += bytes([len(encoded)]) + encoded
    flags = 0x0100 if recursive else 0
    return struct.pack("!HHHHHH", query_id, flags, 1, 0, 0, 0) + body + b"\0" + struct.pack("!HH", query_type, 1)


def read_name(data, offset):
    """Reads a possibly compressed name. Returns (labels, offset after the
    name where it started), or None for a malformed name. Labels are not
    cleaned up here: they are compared and sent back as they are."""
    labels = []
    resume = None
    jumps = 0
    size = 0
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return labels, (resume if resume is not None else offset + 1)
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data) or jumps >= 16:
                return None
            if resume is None:
                resume = offset + 2
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            jumps += 1
            continue
        size += length + 1
        # Names are at most 255 bytes; without this a small packet could
        # describe a huge amount of work.
        if length >= 64 or offset + 1 + length > len(data) or size > 255:
            return None
        labels.append(data[offset + 1:offset + 1 + length].decode("utf-8", "replace"))
        offset += 1 + length
    return None


def parse_records(data, query_id):
    """All PTR and TXT records in a response to query `query_id`, as
    (name labels, type, value): the target's labels for PTR, and a dict of
    key=value entries for TXT. Returns [] for anything else."""
    if len(data) < 12:
        return []
    response_id, flags, questions, answers, authority, additional = struct.unpack("!HHHHHH", data[:12])
    if response_id != query_id or not flags & 0x8000:
        return []
    offset = 12
    for _ in range(questions):
        name = read_name(data, offset)
        if name is None or name[1] + 4 > len(data):
            return []
        offset = name[1] + 4
    records = []
    for _ in range(min(answers + authority + additional, 200)):
        name = read_name(data, offset)
        if name is None or name[1] + 10 > len(data):
            break
        labels, offset = name
        record_type, _, _, length = struct.unpack("!HHIH", data[offset:offset + 10])
        start = offset + 10
        if start + length > len(data):
            break
        if record_type == TYPE_PTR:
            target = read_name(data, start)
            if target is not None and target[0]:
                records.append((labels, TYPE_PTR, target[0]))
        elif record_type == TYPE_TXT:
            entries = {}
            position = start
            while position < start + length:
                size = data[position]
                if position + 1 + size > start + length:
                    break
                text = data[position + 1:position + 1 + size].decode("utf-8", "replace")
                position += 1 + size
                key, _, value = text.partition("=")
                if key:
                    entries.setdefault(key.lower(), value)
            records.append((labels, TYPE_TXT, entries))
        offset = start + length
    return records


def reverse_labels(address):
    """192.168.1.20 -> ["20", "1", "168", "192", "in-addr", "arpa"]."""
    return list(reversed(address.split("."))) + ["in-addr", "arpa"]


# --- names: Bonjour service types -------------------------------------------------------

SERVICE_TYPES = {
    "_companion-link._tcp": ("Apple device", 0),
    "_device-info._tcp": ("Device information", 0),
    "_airplay._tcp": ("AirPlay", 1),
    "_raop._tcp": ("AirPlay speaker", 1),
    "_googlecast._tcp": ("Google Cast", 1),
    "_sonos._tcp": ("Sonos", 1),
    "_amzn-wplay._tcp": ("Fire TV", 1),
    "_androidtvremote2._tcp": ("Android TV", 1),
    "_spotify-connect._tcp": ("Spotify speaker", 4),
    "_ipp._tcp": ("printer", 2),
    "_ipps._tcp": ("printer", 2),
    "_printer._tcp": ("printer", 2),
    "_pdl-datastream._tcp": ("printer", 2),
    "_uscan._tcp": ("scanner", 2),
    "_scanner._tcp": ("scanner", 2),
    "_smb._tcp": ("file sharing", 3),
    "_afpovertcp._tcp": ("file sharing", 3),
    "_nfs._tcp": ("file sharing", 3),
    "_adisk._tcp": ("Time Machine disk", 3),
    "_workstation._tcp": ("computer", 3),
    "_ssh._tcp": ("SSH", 3),
    "_sftp-ssh._tcp": ("SFTP", 3),
    "_rfb._tcp": ("screen sharing", 3),
    "_hue._tcp": ("Hue bridge", 4),
    "_home-assistant._tcp": ("Home Assistant", 4),
    "_esphomelib._tcp": ("ESPHome device", 4),
    "_hap._tcp": ("HomeKit accessory", 5),
    "_homekit._tcp": ("home hub", 5),
    "_http._tcp": ("web page", 6),
    "_mqtt._tcp": ("MQTT broker", 6),
}

APPLE_FAMILIES = {
    "AppleTV": "Apple TV", "MacBookPro": "MacBook Pro", "MacBookAir": "MacBook Air", "MacBook": "MacBook",
    "Macmini": "Mac mini", "MacPro": "Mac Pro", "iMac": "iMac", "iMacPro": "iMac", "Mac": "Mac",
    "iPhone": "iPhone", "iPad": "iPad", "iPod": "iPod touch",
}


def apple_family(model):
    """Plain names for Apple's model identifiers: "Mac14,2" -> "Mac",
    "AudioAccessory5,1" -> "HomePod mini". None for anything else."""
    letters = ""
    for character in model:
        if not character.isalpha():
            break
        letters += character
    parts = model[len(letters):].split(",")
    if not letters or len(parts) != 2 or not is_number(parts[0]) or not is_number(parts[1]):
        return None
    if letters == "AudioAccessory":
        return "HomePod mini" if parts[0] == "5" else "HomePod"
    return APPLE_FAMILIES.get(letters)


# iPhones, Apple TVs and HomePods give the name of their circuit board in some
# answers: "J255AP".
BOARD_NAME = re.compile(r"[A-Z][0-9]{2,3}[a-z]{0,2}AP")
# Made-up models: file servers give these to get an icon in the Mac's Finder.
ICON_MODELS = ("MacSamba", "RackMac", "Xserve", "TimeCapsule")


def looks_like_machine_id(name):
    """True for names built from a serial number or ID, such as
    "Google-Home-Mini-3f2a9c41d7e8b6a0": twelve or more hexadecimal
    characters in a row (ignoring dashes), including a digit."""
    run = 0
    digit = False
    for character in name:
        if character == "-":
            continue
        if character in "0123456789abcdefABCDEF":
            run += 1
            digit = digit or character.isdigit()
            if run >= 12 and digit:
                return True
        else:
            run = 0
            digit = False
    return False


def clean_instance(instance, service_type):
    """Strips the hardware address some services put in their names, and the
    number Bonjour adds to tell apart devices with the same name."""
    name = instance
    if service_type in ("_raop._tcp", "_sonos._tcp") and "@" in name:
        name = name.split("@", 1)[1]
    if name.endswith(")") and " (" in name:
        head, _, tail = name.rpartition(" (")
        if is_number(tail[:-1]):
            name = head
    if name.endswith("]") and " [" in name:
        head, _, inside = name.rpartition(" [")
        inside = inside[:-1]
        hex_digits = sum(1 for character in inside if character in "0123456789abcdefABCDEF")
        if hex_digits >= 6 and all(character in "0123456789abcdefABCDEF:-" for character in inside):
            name = head
    return name


def clean_host_name(name):
    name = name.rstrip(".")
    if name.lower().endswith(".local"):
        name = name[:-6]
    return name


def tidy(name):
    """A name from another device, made safe to show and to save."""
    return printable(name).strip()[:80]


class Device:
    def __init__(self, address):
        self.address = address
        self.host_name = None      # from the device's own Bonjour
        self.dns_name = None       # from the router
        self.service_name = None   # the name a person gave it, e.g. "Living Room"
        self.service_rank = 99
        self.model = None
        self.kinds = []
        self.this_device = False

    def set_model(self, model):
        """Keeps the first model given, unless a later one says more."""
        model = tidy(model)
        if model.startswith(ICON_MODELS):
            return
        if not self.model or (apple_family(model) and not apple_family(self.model)):
            self.model = model

    def name(self):
        if self.this_device:
            return THIS_DEVICE
        host = self.host_name or self.dns_name
        if self.service_name and not (looks_like_machine_id(self.service_name) and host):
            return self.service_name
        return host or self.service_name

    def description(self):
        """What kind of device it is, when known: "Apple TV", "printer"."""
        if self.model:
            family = apple_family(self.model)
            if family:
                return family
            if BOARD_NAME.fullmatch(self.model):
                return "Apple device"
            if len(self.model) <= 24 and not looks_like_machine_id(self.model):
                return self.model
        return self.kinds[0] if self.kinds else None

    def kind(self):
        return None if self.this_device else self.description()

    def label(self):
        return device_label(self.name(), self.kind())


def is_host_name(name):
    """True for names like living-room-tv.home.lan, as opposed to names
    people type, such as "Dr. Chen's Mac"."""
    return "." in name.strip(".") and all(character.isalnum() or character in "-_." for character in name)


def device_label(name, kind, room=None):
    """"Living Room (Apple TV)". When it does not fit in `room` columns, the
    kind goes first, then the end of the name."""
    name = name or ""
    kind = kind or ""
    if name and kind and kind.lower() in name.lower():
        kind = ""
    if name and kind:
        full = "%s (%s)" % (name, kind)
    else:
        full = name or ("(%s)" % kind if kind else "")
    if room is None or text_width(full) <= room:
        return full
    if text_width(name) > room and is_host_name(name):
        # The first part is the one that tells devices apart.
        name = name.strip(".").split(".")[0]
    return fit(name or full, room)


DEVICE_INFO = "_device-info._tcp"


def name_servers(addresses):
    """DNS servers likely to know this network's devices: those in the
    system's settings that are on a private network, else the usual router
    addresses among the devices found. Public servers know nothing about
    private addresses, so they are not asked."""
    servers = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                words = line.split()
                if len(words) >= 2 and words[0] == "nameserver":
                    try:
                        server = ipaddress.IPv4Address(words[1])
                    except ValueError:
                        continue
                    if server.is_loopback or is_private(server):
                        servers.append(str(server))
    except OSError:
        pass
    if not servers:
        servers = [address for address in addresses if address.endswith((".1", ".254"))]
    return list(dict.fromkeys(servers))[:2]


class NameFinder:
    """Asks each device for its own names, by unicast UDP to its Bonjour port
    5353 (RFC 6762 "legacy unicast"; unlike multicast this needs no special
    permission on iOS): the name of its address, the kinds of service it
    offers, the names it gave the best of those, and Apple's model. The
    router is asked too: it knows the names devices gave when they joined."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setblocking(False)
        # query id -> (device, purpose, service type, server, packet)
        self.pending = {}
        self.types = collections.defaultdict(set)
        # The _device-info instance (as labels) of devices whose answer had
        # no model, to ask for it directly.
        self.info_names = {}

    def close(self):
        self.sock.close()

    def send(self, device, labels, query_type, purpose, service_type=None, server=None):
        # Random ids, so one device cannot guess another's and answer for it.
        query_id = random.randint(1, 0xFFFF)
        while query_id in self.pending:
            query_id = random.randint(1, 0xFFFF)
        target = (server, 53) if server else (device.address, 5353)
        packet = dns_query(query_id, labels, query_type, recursive=bool(server))
        self.pending[query_id] = (device, purpose, service_type, target, packet)
        self._transmit(packet, target)
        if len(self.pending) % 16 == 0:
            time.sleep(0.002)

    def _transmit(self, packet, target):
        try:
            self.sock.sendto(packet, target)
        except OSError:
            pass  # tried once more in collect()

    def collect(self, wait):
        """Handles answers until all have come or `wait` seconds have passed,
        asking again halfway: phones asleep on Wi-Fi miss the first packet."""
        started = time.monotonic()
        asked_again = False
        selector = selectors.DefaultSelector()
        selector.register(self.sock, selectors.EVENT_READ)
        try:
            while self.pending:
                elapsed = time.monotonic() - started
                if elapsed >= wait:
                    break
                if STOP.check():
                    raise Stopped()
                if elapsed >= wait / 2 and not asked_again:
                    asked_again = True
                    for _, _, _, target, packet in list(self.pending.values()):
                        self._transmit(packet, target)
                if selector.select(0.1):
                    # A few at a time, so a flood cannot hold up the checks
                    # above.
                    for _ in range(20):
                        if not self._receive():
                            break
        finally:
            selector.close()
        self.pending.clear()

    def _receive(self):
        """Handles one packet. False when there is none."""
        try:
            data, source = self.sock.recvfrom(9000)
        except OSError:
            return False
        if len(data) >= 12:
            query_id = struct.unpack("!H", data[:2])[0]
            entry = self.pending.get(query_id)
            if entry is not None and entry[3][0] == source[0]:
                del self.pending[query_id]
                self.handle(entry[:3], parse_records(data, query_id))
        return True

    def handle(self, entry, records):
        device, purpose, service_type = entry
        texts = {}
        for labels, record_type, value in records:
            if record_type == TYPE_TXT:
                texts[".".join(labels).lower()] = value
        if purpose != "router":
            # Apple devices add their model to other answers.
            for owner, value in texts.items():
                if owner.endswith("." + DEVICE_INFO + ".local") and value.get("model"):
                    device.set_model(value["model"])
        for labels, record_type, value in records:
            if record_type != TYPE_PTR:
                continue
            if purpose in ("address", "router"):
                if [label.lower() for label in labels] == reverse_labels(device.address):
                    name = tidy(clean_host_name(".".join(value)))
                    if purpose == "address":
                        device.host_name = device.host_name or name
                    else:
                        device.dns_name = device.dns_name or name
            elif purpose == "types":
                if len(value) >= 3 and value[0].startswith("_") and value[1].lower() in ("_tcp", "_udp"):
                    self.types[device.address].add("%s.%s" % (value[0].lower(), value[1].lower()))
            elif purpose == "instances" and len(value) >= 4:
                if ".".join(value[1:3]).lower() != service_type:
                    continue
                txt = texts.get(".".join(value).lower())
                if txt and txt.get("md") == "Google Cast Group":
                    continue  # a group of speakers that this one leads
                if txt is not None:
                    # Google Cast keeps the name people see in "fn" and the
                    # model in "md"; AirPlay and printers use "model"/"ty",
                    # and other Apple services "rpMd". AirPlay speakers use
                    # "am", and "md" for something else.
                    if service_type == "_raop._tcp":
                        model = txt.get("am")
                    else:
                        model = txt.get("model") or txt.get("md") or txt.get("ty") or txt.get("rpmd")
                    if model:
                        device.set_model(model)
                elif service_type == DEVICE_INFO:
                    self.info_names[device.address] = value
                name = tidy((txt or {}).get("fn") or clean_instance(value[0], service_type))
                rank = SERVICE_TYPES.get(service_type, ("", 9))[1]
                if name and rank < device.service_rank:
                    device.service_name = name
                    device.service_rank = rank

    def run(self, devices, servers=()):
        targets = [device for device in devices if not device.this_device]
        for device in targets:
            self.send(device, reverse_labels(device.address), TYPE_PTR, "address")
            self.send(device, ["_services", "_dns-sd", "_udp", "local"], TYPE_PTR, "types")
            self.send(device, ["_device-info", "_tcp", "local"], TYPE_PTR, "instances", DEVICE_INFO)
            for server in servers:
                self.send(device, reverse_labels(device.address), TYPE_PTR, "router", server=server)
        self.collect(NAME_WAIT)

        # Second round: the names of the services that name a device best,
        # and the model from _device-info when its answer did not carry it.
        for device in targets:
            offered = self.types.get(device.address, set())
            known = sorted((SERVICE_TYPES[kind][1], kind) for kind in offered if kind in SERVICE_TYPES)
            for rank, kind in known:
                title = SERVICE_TYPES[kind][0]
                tells = rank in (1, 2, 4, 5) or kind in ("_companion-link._tcp", "_workstation._tcp", "_smb._tcp")
                if tells and title not in device.kinds:
                    device.kinds.append(title)
            for rank, kind in [item for item in known if item[1] != DEVICE_INFO][:2]:
                if rank <= 3:
                    service, protocol = kind.split(".")
                    self.send(device, [service, protocol, "local"], TYPE_PTR, "instances", kind)
            if not device.model and device.address in self.info_names:
                self.send(device, self.info_names[device.address], TYPE_TXT, "model")
        self.collect(NAME_WAIT)


def look_up_names(devices, progress):
    progress.update("  Looking up names...", force=True)
    finder = NameFinder()
    try:
        finder.run(devices, name_servers([device.address for device in devices]))
    finally:
        finder.close()


# --- choosing the network ---------------------------------------------------------------


def wifi_name(detected):
    """What to remember a Wi-Fi by: its whole network, or None."""
    return str(detected.whole) if detected else None


class Session:
    def __init__(self):
        self.state = load_state()
        # The user chose to go on without Wi-Fi.
        self.without_wifi = False
        self.limit = connection_limit(MAX_CONNECTIONS)
        self.discovery_limit = connection_limit(DISCOVERY_CONNECTIONS)

    def save(self):
        save_state(self.state)

    def text(self, key):
        """A saved value, if it is text (the file may have been edited)."""
        value = self.state.get(key)
        return value if isinstance(value, str) else ""

    def saved_network(self):
        return parse_network(self.text("network"))

    def header_network(self):
        """The network to show in the menu, without asking anything."""
        saved = self.saved_network()
        if saved is not None:
            return str(saved)
        detected = detect_network()
        return str(detected.network) if detected else None

    def remember(self, network, detected):
        self.state["network"] = str(network)
        self.state["network_seen"] = wifi_name(detected)
        if self.text("devices_network") != str(network):
            self.forget_devices()
        self.save()
        say("Network set to %s%s%s." % (BOLD, network, RESET))

    def offer(self, detected, reason):
        """Offers a guessed network. Returns the network chosen, or None."""
        say("")
        say(reason)
        say("%s%s%s." % (BOLD, detected.address, RESET))
        say("So your network is probably")
        say("%s%s%s." % (BOLD, detected.network, RESET))
        note("(To check: Settings > Wi-Fi > (i) next")
        note("to your network. The IP Address should")
        note("start with %s.)" % ".".join(detected.address.split(".")[:3]))
        while True:
            answer = confirm("Use it?")
            if answer is False:
                return None
            network = detected.network if answer is True else parse_network(answer)
            if network is not None:
                self.remember(network, detected)
                return network
            fail("Type y, n, or your network.")

    def ask_network(self):
        say("")
        say("Type your network, for example")
        say("%s192.168.1.0/24%s, or this %s's" % (BOLD, RESET, DEVICE_WORD))
        say("address (Settings > Wi-Fi > (i) > IP")
        say("Address).")
        note("Return cancels.")
        while True:
            answer = ask("Network: ")
            if not answer:
                return None
            network = parse_network(answer)
            if network is not None:
                self.remember(network, detect_network())
                return network
            fail("Type an address like 192.168.1.23, or a")
            fail("block like 192.168.1.0/24 (/%d to /32)." % LARGEST_NETWORK)

    def network(self):
        """The network to search, asking when it is not known or this device
        seems to have moved to another Wi-Fi. None if cancelled."""
        saved = self.saved_network()
        detected = detect_network()
        if detected is None:
            say("")
            warn("This %s seems not to be on Wi-Fi." % DEVICE_WORD)
            if saved is None:
                chosen = self.ask_network()
                self.without_wifi = chosen is not None
                return chosen
            self.without_wifi = confirm("Search %s anyway?" % saved) is True
            return saved if self.without_wifi else None
        if saved is None:
            if detected.sure:
                return detected.network
            return self.offer(detected, "This %s's address seems to be" % DEVICE_WORD) or self.ask_network()
        moved = (wifi_name(detected) != self.text("network_seen")
                 and ipaddress.ip_address(detected.address) not in saved)
        if moved:
            say("")
            warn("You may be on a different Wi-Fi now.")
            chosen = self.offer(detected, "This %s's address is now" % DEVICE_WORD)
            if chosen is not None:
                return chosen
            # Remember this network, so the question is not asked again.
            self.state["network_seen"] = wifi_name(detected)
            self.save()
            say("Keeping %s." % saved)
        return saved

    def change_network(self):
        detected = detect_network()
        if detected is not None and self.offer(detected, "This %s's address is" % DEVICE_WORD) is not None:
            return
        if self.ask_network() is None and self.saved_network() is not None:
            say("Keeping %s." % self.saved_network())

    def local_network_ready(self, network):
        """iOS asks once whether an app may reach devices on the local
        network, and connections made before the answer fail. When access is
        missing, this makes iOS ask and waits for the user to allow it.
        False if the user gives up."""
        if not PHONE:
            return True
        detected = detect_network()
        own = detected.address if detected else None
        if no_network() or not local_network_blocked(network, own):
            return True
        say("")
        say("%s%s needs Local Network access%s" % (BOLD, APP_NAME, RESET))
        say("If iOS asks now, tap %sAllow%s. (Its text" % (BOLD, RESET))
        say("about \"Relay\" is only a-Shell's own.)")
        while True:
            if ask("Then press Return (q: menu): ").lower() in ("q", "quit"):
                return False
            for _ in range(5):
                if not local_network_blocked(network, own):
                    return True
                time.sleep(0.2)
            permission_help()

    # --- devices found last time ---

    def keep_devices(self, network, devices):
        detected = detect_network()
        self.state["devices"] = devices
        self.state["devices_network"] = str(network)
        self.state["devices_seen"] = wifi_name(detected)
        self.state["devices_time"] = time.strftime("%Y-%m-%d %H:%M")
        self.save()

    def forget_devices(self):
        for key in ("devices", "devices_network", "devices_seen", "devices_time", "last_target", "last_target_seen"):
            self.state.pop(key, None)

    def elsewhere(self):
        """True when this device has moved to another Wi-Fi since the device
        list was made, so its addresses now mean other devices."""
        detected = detect_network()
        network = parse_network(self.text("devices_network"))
        return (detected is not None and network is not None
                and ipaddress.ip_address(detected.address) not in network
                and wifi_name(detected) != self.text("devices_seen"))

    def devices(self):
        devices = self.state.get("devices")
        if not isinstance(devices, list) or self.elsewhere():
            return []
        return [device for device in devices
                if isinstance(device, dict) and is_address(device.get("address"))]

    def keep_target(self, address):
        detected = detect_network()
        # Without Wi-Fi, a known device still belongs to the Wi-Fi it was on.
        if detected is not None or address != self.text("last_target"):
            self.state["last_target_seen"] = wifi_name(detected)
        self.state["last_target"] = address
        self.save()

    def last_target(self):
        """The device scanned last, offered for Return. Not on another Wi-Fi,
        where its address means another device."""
        detected = detect_network()
        if detected is not None and wifi_name(detected) != self.text("last_target_seen"):
            return ""
        return printable(self.text("last_target"))

    def name_for(self, address):
        """The name the last device search found for `address`, or ""."""
        for device in self.devices():
            if device.get("address") == address:
                return known_name(device)
        return ""


def is_address(text):
    try:
        ipaddress.IPv4Address(text if isinstance(text, str) else "")
        return True
    except ValueError:
        return False


def known_name(device, key="name"):
    """A name from the saved device list, which may have been edited."""
    value = device.get(key)
    return tidy(value) if isinstance(value, str) else ""


def permission_help():
    warn("%s cannot reach your network." % APP_NAME)
    warn("Turn it on in the Settings app: Privacy")
    warn("& Security > Local Network >")
    warn("%s. Then come back here." % APP_NAME)


# --- results ---------------------------------------------------------------------------


def save_copy(kind, heading, lines):
    """Keeps a result as a text file: `heading` and the time, then `lines`."""
    safe = "".join(character if character.isalnum() or character in ".-" else "_" for character in kind)
    start = os.path.join(RESULTS_DIR, "%s_%s" % (time.strftime("%Y-%m-%d_%H%M%S"), safe))
    text = "\n".join(heading + [time.strftime("%Y-%m-%d %H:%M"), ""] + lines) + "\n"
    say("")
    try:
        os.makedirs(RESULTS_DIR, exist_ok=True)
        path = start + ".txt"
        copy = 2
        while os.path.exists(path):
            path = "%s_%d.txt" % (start, copy)
            copy += 1
        with open(path, "w", encoding="utf-8", errors="replace") as handle:
            handle.write(text)
    except OSError as error:
        warn("Could not save a copy:")
        warn(str(error.strerror or error))
        return
    if PHONE:
        note("Saved: menu option 7, or the Files app")
        note("> %s > portscan-results." % APP_NAME)
    else:
        note("Saved; menu option 7 shows it.")


def device_lines(devices, color, width=None):
    """The numbered device list, one device a line. On a narrow screen the
    kind of device is left out, then the end of a long name."""
    width = width or screen_width()
    lines = []
    for number, device in enumerate(devices, 1):
        if not isinstance(device, dict):
            continue
        start = "%3d  %-15s " % (number, device.get("address", ""))
        room = max(8, width - len(start) - 1)
        label = device_label(known_name(device), known_name(device, "kind"), room)
        lines.append(start + (label or ((DIM if color else "") + "(no name)" + (RESET if color else ""))))
    return lines


# --- actions ---------------------------------------------------------------------------


def find_devices(session):
    network = session.network()
    if network is None or not session.local_network_ready(network):
        return
    addresses = network_hosts(network)
    detected = detect_network()
    own = detected.address if detected else None
    say("")
    say("%sLooking for devices on %s%s" % (BOLD, network, RESET))
    if detected and detected.network == network and detected.whole != network:
        note("(Part of %s; to search" % detected.whole)
        note("more of it, use menu option 6.)")
    if PHONE:
        note("Keep a-Shell on screen meanwhile.")
    note(stop_hint())
    STOP.reset()
    progress = Progress()
    found = {}
    devices = {}
    problem = None
    stopped = False

    def ping_progress(total, answered):
        progress.update("  Pinging %d addresses: %d answered" % (total, answered))

    def add(address):
        if address not in devices:
            devices[address] = Device(address)
            devices[address].this_device = address == own

    try:
        problem = ping_sweep(addresses, found, progress=ping_progress)
        if problem == BLOCKED and PHONE and not local_network_blocked(network, own):
            # "No route to host" also comes from addresses that have just
            # been tried and where nobody is, so try once more.
            problem = ping_sweep(addresses, found, progress=ping_progress)
        if problem != OFFLINE and not (problem == BLOCKED and PHONE):
            quiet = [address for address in addresses if address not in found and address != own]
            find_quiet_hosts(quiet, found, session.discovery_limit, progress)
        if own in addresses:
            add(own)
        for address in found:
            add(address)
        look_up_names(list(devices.values()), progress)
    except (KeyboardInterrupt, Stopped):
        stopped = True
        for address in found:
            add(address)
    progress.clear()
    elapsed = format_time(progress.elapsed())
    ordered = sorted(devices.values(), key=lambda device: sort_key(device.address))
    say("")
    if stopped:
        warn("Stopped.")
    if not [device for device in ordered if not device.this_device]:
        if not stopped:
            no_devices(problem, elapsed)
        pause()
        return
    saved = [{"address": device.address, "name": device.name() or "", "kind": device.kind() or ""}
             for device in ordered]
    recent = time.strftime("%Y-%m-%d %H:%M", time.localtime(time.time() - 3600))
    if stopped and session.text("devices_network") == str(network) and session.text("devices_time") >= recent:
        # Names are looked up last, so keep the ones found a moment ago.
        # Later, the same address may be another device.
        before = {device["address"]: device for device in session.devices() if known_name(device) != THIS_DEVICE}
        for device in saved:
            if not device["name"] and device["address"] in before:
                device["name"] = known_name(before[device["address"]])
                device["kind"] = known_name(before[device["address"]], "kind")
    session.keep_devices(network, saved)
    say("%sFound %s%s%s %s:" % (GREEN, plural(len(ordered), "device"), RESET,
                                " so far" if stopped else "", "in " + elapsed))
    for line in device_lines(saved, True):
        say(line)
    if problem == NO_PING:
        note("(Ping was not available, so devices that")
        note("only answer ping were missed.)")
    elif problem == BLOCKED and PHONE:
        permission_help()
    heading = "Devices on %s%s" % (network, " (stopped early)" if stopped else "")
    save_copy("devices", [heading], device_lines(saved, False, width=200))

    say("")
    answer = ask("Number of a device to quick-scan it,\nor Return for the menu: ")
    if answer and answer.lower() not in ("q", "quit", "n", "no"):
        target = find_target(session, answer)
        if target is not None:
            session.keep_target(target[0])
            run_scan(session, "Quick scan", target[0], TOP100, target[1])
        pause()


def no_devices(problem, elapsed):
    warn("No devices answered (%s)." % elapsed)
    if problem == BLOCKED and PHONE:
        permission_help()
        return
    if problem == OFFLINE:
        say("This %s is not connected to that" % DEVICE_WORD)
        say("network. Check the Wi-Fi.")
        return
    say("Check that this %s is on the right" % DEVICE_WORD)
    say("Wi-Fi and the network above is yours.")
    say("Guest Wi-Fi often keeps devices from")
    say("seeing each other.")


def find_target(session, answer):
    """The device meant by a number from the last list, an address or a
    name. Returns (address, name), or None after saying what is wrong."""
    devices = session.devices()
    if is_number(answer):
        index = picked(answer, len(devices))
        if index is not None:
            return devices[index]["address"], known_name(devices[index])
        if devices:
            fail("There is no device number %s." % fit(answer, 12))
        else:
            fail("There is no device list yet. Choose 1")
            fail("to find devices, or type an address.")
        return None

    shown = fit(printable(answer), 18)
    if is_address(answer):
        address = ipaddress.IPv4Address(answer)
        networks = [network for network in (session.saved_network(), parse_network(session.text("devices_network")))
                    if network is not None]
        detected = detect_network()
        if detected:
            networks.append(detected.whole)
        if address.is_multicast or address.is_unspecified or address == ipaddress.IPv4Address("255.255.255.255") or any(
                address in (network.network_address, network.broadcast_address)
                for network in networks if network.prefixlen < 31):
            fail("%s is not one device's" % answer)
            fail("address. Choose 1 to find devices.")
            return None
        return answer, session.name_for(answer)
    if all(character in "0123456789./" for character in answer):
        # "10.1" or "192.168.1": the system would read these as other
        # addresses (10.0.0.1), so ask for all four numbers.
        fail('"%s" is not one address.' % shown)
        fail("Type all four numbers, like")
        fail("192.168.1.20.")
        return None

    # A name as the device list shows it, or the start of one.
    def same(text):
        # Apple's own names have a curly apostrophe: "John's Mac".
        text = text.replace("\u2018", "'").replace("\u2019", "'")
        return unicodedata.normalize("NFKC", text).casefold()

    named = [(same(known_name(device)), device) for device in devices if known_name(device)]
    matches = [device for name, device in named if name == same(answer)] or \
        [device for name, device in named if name.startswith(same(answer))]
    if len(matches) == 1:
        return matches[0]["address"], known_name(matches[0])
    if len(matches) > 1:
        fail('Several devices are called "%s".' % fit(printable(answer), 10))
        fail("Type the number instead.")
        return None
    if answer.startswith("-") or any(character.isspace() for character in answer) or len(answer) > 253:
        fail('There is no device called')
        fail('"%s" in the last list.' % shown)
        return None
    # This can take a while, and cannot be stopped.
    note('Looking up "%s"...' % shown)
    for name in [answer] if "." in answer else [answer, answer + ".local"]:
        try:
            infos = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            continue
        if infos:
            return infos[0][4][0], printable(answer)
    fail('Could not find "%s".' % shown)
    note("Try its address, or a number from the")
    note("device list (option 1).")
    return None


def choose_target(session):
    """Asks which device to scan. Returns (address, name), or None."""
    devices = session.devices()
    last = session.last_target()
    if devices:
        when = session.text("devices_time")
        today = time.strftime("%Y-%m-%d ")
        say("")
        say("Devices found %s:" % (
            "today at " + when[len(today):] if when.startswith(today) else fit(printable(when) or "before", 20)))
        for line in device_lines(devices, True):
            say(line)
    say("")
    say("Device number, address or name")
    if last:
        answer = ask("(Return: %s, q: cancel): " % fit(last, 15))
    else:
        answer = ask("(q: cancel): ")
    if answer.lower() == "q":
        return None
    answer = answer or last
    if not answer:
        return None
    target = find_target(session, answer)
    if target is not None:
        session.keep_target(target[0])
    return target


def run_scan(session, title, address, ports, label=""):
    detected = detect_network()
    private = is_private(address)
    nearby = None
    if detected is not None:
        session.without_wifi = False
        if ipaddress.ip_address(address) in detected.whole:
            # For the rest of a Wi-Fi of more than 256 addresses.
            nearby = ipaddress.ip_interface(address + "/24").network
    elif PHONE and private and not session.without_wifi:
        # Over mobile data nothing would answer, and the device be blamed.
        say("")
        warn("This %s seems not to be on Wi-Fi." % DEVICE_WORD)
        session.without_wifi = confirm("Scan anyway?") is True
        if not session.without_wifi:
            return
    for network in (detected.network if detected else None, nearby, session.saved_network()):
        if network is not None and ipaddress.ip_address(address) in network:
            if not session.local_network_ready(network):
                return
            break
    label = label or session.name_for(address)
    room = screen_width() - 1
    say("")
    say("%s%s: %s%s" % (BOLD, fit(title, room - len(address) - 2), address, RESET))
    if label:
        say(device_label(label, "", room))
    note("%s. %s" % (plural(len(ports), "port"), stop_hint()))
    if len(ports) > 1000:
        worst = len(ports) * (SCAN_RETRIES + 1) * SCAN_TIMEOUT / session.limit
        note("Up to %d min if a firewall hides ports." % max(1, int(worst / 60 + 0.5)))
        if PHONE:
            note("Keep a-Shell on screen meanwhile.")
    STOP.reset()
    progress = Progress()
    result = ScanResult(address, ports)
    stopped = False

    def on_network():
        """Whether this device still has its Wi-Fi address. True when that
        cannot be told: failing connections then end the scan."""
        interfaces = interface_addresses()
        if interfaces is None:
            return own_address() in (detected.address, None)
        return any(interface[1] == detected.address for interface in interfaces)

    try:
        scan_ports(result, ports, session.limit, progress,
                   on_network=on_network if PHONE and private and detected else None)
    except (KeyboardInterrupt, Stopped):
        stopped = True
    progress.clear()
    elapsed = format_time(progress.elapsed())
    opened = result.open_ports()
    closed = result.count(CLOSED)
    filtered = result.count(FILTERED)
    say("")
    if stopped:
        warn("Stopped.")
    elif result.problem is not None:
        explain(result, session, elapsed)
    if stopped or result.problem is not None:
        if not opened and not closed:
            return
        say("Checked %d of %d ports." % (len(result.states), result.total))
    if opened:
        say("%s%s%s in %s" % (GREEN, plural(len(opened), "open port"), RESET, elapsed))
    else:
        say("No open ports found (%s)." % elapsed)
    counts = "%d closed, %d filtered." % (closed, filtered)
    note(counts)
    if not opened and not closed:
        say("The device may be off, or a firewall may")
        say("hide its ports.")

    lines = []
    if opened:
        lines.append("  %-9s %-6s %s" % ("PORT", "STATE", "SERVICE"))
    for port in opened:
        lines.append(("  %-9s %-6s %s" % ("%d/tcp" % port, "open", SERVICE_NAMES.get(port, ""))).rstrip())
    lines += [""] if opened else ["No open ports found."]
    if len(result.states) < result.total:
        lines.append("Stopped early: checked %d of %d ports." % (len(result.states), result.total))
    lines.append(counts)
    kind = title.split()[0].lower() if title.endswith("scan") else "ports"
    save_copy("%s_%s" % (kind, address), [title, address] + ([label] if label else []), lines)


def explain(result, session, elapsed):
    """Says why a scan gave up."""
    if result.problem == BUSY:
        warn("Too many connections are in use. Close")
        warn("other a-Shell windows and try again.")
    elif result.problem == NO_NETWORK:
        warn("No connection to that network.")
        say("Check the Wi-Fi.")
    elif result.problem == DENIED:
        warn("The system blocked the connections.")
    else:
        answered = result.count(OPEN) or result.count(CLOSED)
        warn("%s %s." % (result.address, "stopped answering" if answered else "did not answer"))
        say("The device may be off, asleep or no")
        say("longer on this network.")


def scan(session, title, ports):
    target = choose_target(session)
    if target is not None:
        run_scan(session, title, target[0], ports, target[1])


def custom_scan(session):
    say("")
    say("Ports to scan, for example %s22,80,443%s" % (BOLD, RESET))
    say("or %s1-1024%s (Return cancels):" % (BOLD, RESET))
    answer = ask("Ports: ")
    if not answer:
        return
    try:
        ports = parse_ports(answer)
    except ValueError as error:
        fail(str(error))
        return
    scan(session, "Ports " + ",".join(port_tokens(answer)), ports)


RESULT_NAME = re.compile(r"\d{4}-(\d\d-\d\d)_(\d\d)(\d\d)\d\d_([a-z]+)_?([0-9.]*?)(?:_\d+)?\.txt")
RESULTS_SHOWN = 10


def saved_results():
    def newest_first(name):
        try:
            return os.stat(os.path.join(RESULTS_DIR, name)).st_mtime_ns, name
        except OSError:
            return 0, name

    try:
        names = sorted((name for name in os.listdir(RESULTS_DIR) if name.endswith(".txt")),
                       key=newest_first, reverse=True)
    except OSError:
        names = []
    say("")
    if not names:
        say("No saved results yet.")
        return
    say("%sSaved results%s (newest first):" % (BOLD, RESET))
    for number, name in enumerate(names[:RESULTS_SHOWN], 1):
        match = RESULT_NAME.fullmatch(name)
        if match:
            day, hour, minute, kind, address = match.groups()
            name = "%s %s:%s %s %s" % (day, hour, minute, kind, address)
        say(fit("%2d %s" % (number, printable(name).rstrip()), screen_width() - 1))
    if len(names) > RESULTS_SHOWN:
        note("%d older ones: in the folder" % (len(names) - RESULTS_SHOWN))
        note("portscan-results.")
    answer = ask("Number to show (Return: menu): ")
    if not answer:
        return
    index = picked(answer, min(len(names), RESULTS_SHOWN))
    if index is None:
        fail("There is no result number %s." % fit(printable(answer), 12))
        return
    say("")
    try:
        with open(os.path.join(RESULTS_DIR, names[index]), encoding="utf-8", errors="replace") as handle:
            for line in handle.read(200000).split("\n"):
                for part in wrap(printable(line[:1000]), screen_width() - 1):
                    say(part)
    except OSError as error:
        fail("Could not open it: %s" % error.strerror)


HELP = """
{bold}Port Scanner for a-Shell {version}{reset}

1  Finds the devices on your Wi-Fi and
   lists them by number.
2  Checks the 100 most common ports of
   one device (seconds).
3  Checks the 1000 most common ports
   (under a minute).
4  Checks all 65535 ports (a minute or
   two; far longer behind a firewall).
5  Checks the ports you type.
6  Sets the network to search.
7  Shows saved results. They are also in
   the Files app, in the {app}
   folder portscan-results.

For a device, type its number from the
last list, its address (192.168.1.10) or
its name.

Press Return to stop a scan.{computer}

Keep a-Shell on screen while it scans:
iOS pauses apps in the background. The
screen stays on until you quit with q.

{app} needs Local Network access:
Settings > Privacy & Security > Local
Network > {app}.

Only scan networks and devices you are
allowed to test.
"""


def show_help():
    computer = "" if PHONE else "\n(Ctrl-C works too.)"
    say(HELP.format(bold=BOLD, reset=RESET, version=VERSION, app=APP_NAME, computer=computer).rstrip())


def menu(session):
    while True:
        network = session.header_network()
        say("")
        say("%s%sPort Scanner%s  %s%s%s" % (BOLD, BLUE, RESET, DIM, network or "network not set", RESET))
        say("  1  Find devices on my network")
        say("  2  Quick scan (top 100 ports)")
        say("  3  Standard scan (top 1000)")
        say("  4  Full scan (all ports)")
        say("  5  Custom ports")
        say("  6  Change network")
        say("  7  Saved results")
        say("  h  Help     q  Quit")
        answer = ask("Choose: ").lower()
        if answer in ("q", "quit", "exit"):
            return
        try:
            if answer == "1":
                find_devices(session)
                continue
            if answer == "2":
                scan(session, "Quick scan", TOP100)
            elif answer == "3":
                scan(session, "Standard scan", TOP1000)
            elif answer == "4":
                scan(session, "Full scan", list(range(1, 65536)))
            elif answer == "5":
                custom_scan(session)
            elif answer == "6":
                session.change_network()
                continue
            elif answer == "7":
                saved_results()
            elif answer in ("h", "help", "?"):
                show_help()
            else:
                if answer:
                    fail("Type a number from the menu.")
                continue
            pause()
        except KeyboardInterrupt:
            # Ctrl-C (on a computer) while not scanning: back to the menu.
            say("")


def main(arguments):
    try:
        # Never fail on a name the terminal's character set cannot show.
        sys.stdout.reconfigure(errors="replace")
    except (AttributeError, OSError, ValueError):
        pass
    if arguments[:1] in (["-h"], ["--help"]):
        show_help()
        return 0
    if arguments[:1] in (["-v"], ["--version"]):
        say("portscan %s" % VERSION)
        return 0
    if arguments:
        fail("Unknown option: %s (try --help)" % printable(arguments[0]))
        return 2
    try:
        menu(Session())
    except (EndOfInput, KeyboardInterrupt):
        try:
            say("")
        except OSError:
            pass
    except BrokenPipeError:
        # The output went to a command that stopped reading (| head).
        try:
            sys.stdout = open(os.devnull, "w")
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
