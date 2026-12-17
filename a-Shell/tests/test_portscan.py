"""Unit tests for the pieces of portscan.py that read input, networks, ping and
names. They send nothing beyond 127.0.0.1. The menu is in test_menu.py."""

import errno
import importlib.util
import ipaddress
import os
import socket
import struct
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("portscan", os.path.join(HERE, "..", "portscan.py"))
ps = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ps)


def name_bytes(name):
    out = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode()
        out += bytes([len(encoded)]) + encoded
    return out + b"\0"


def record(owner, record_type, rdata):
    return owner + struct.pack("!HHIH", record_type, 1, 120, len(rdata)) + rdata


def response(query_id, question, records):
    header = struct.pack("!HHHHHH", query_id, 0x8400, 1, len(records), 0, 0)
    return header + question + b"".join(records)


class PortTests(unittest.TestCase):
    def test_lists_and_ranges(self):
        self.assertEqual(ps.parse_ports("22, 80,443"), [22, 80, 443])
        self.assertEqual(ps.parse_ports("1-3,2"), [1, 2, 3])
        self.assertEqual(ps.parse_ports("65530-"), list(range(65530, 65536)))
        self.assertEqual(ps.parse_ports("-3"), [1, 2, 3])
        self.assertEqual(len(ps.parse_ports("-")), 65535)
        self.assertEqual(ps.parse_ports("22,,80,"), [22, 80])

    def test_spaces_and_dashes(self):
        # Spaces separate: "22 80" once scanned port 2280.
        self.assertEqual(ps.parse_ports("22 80"), [22, 80])
        self.assertEqual(ps.parse_ports(" 22 80, 443 "), [22, 80, 443])
        self.assertEqual(ps.parse_ports("1 - 3"), [1, 2, 3])
        self.assertEqual(ps.parse_ports("1\u20133"), [1, 2, 3])       # en dash
        self.assertEqual(ps.parse_ports("1\u20143 9"), [1, 2, 3, 9])  # "--" on an iPhone
        self.assertEqual(ps.port_tokens("22 80,  1 - 3"), ["22", "80", "1-3"])

    def test_bad_input(self):
        for text in ["", " ", "0", "65536", "70000", "5-1", "a", "1-2-3", "+5", "٣", "1.5", ",", "22;80"]:
            with self.assertRaises(ValueError, msg=text):
                ps.parse_ports(text)

    def test_top_lists(self):
        self.assertEqual(len(ps.TOP100), 100)
        self.assertEqual(len(ps.TOP1000), 1000)
        self.assertTrue(set(ps.TOP100) <= set(ps.TOP1000))
        for port in (22, 80, 443, 445, 3389, 8080):
            self.assertIn(port, ps.TOP100)

    def test_service_names(self):
        self.assertEqual(ps.SERVICE_NAMES[22], "ssh")
        self.assertEqual(ps.SERVICE_NAMES[62078], "iphone-sync")
        self.assertEqual(ps.SERVICE_NAMES[6001], "X11:1")


class NetworkTests(unittest.TestCase):
    def test_parse_network(self):
        self.assertEqual(str(ps.parse_network("192.168.1.23")), "192.168.1.0/24")
        self.assertEqual(str(ps.parse_network("192.168.1.23/24")), "192.168.1.0/24")
        self.assertEqual(str(ps.parse_network(" 10.0.5.9/23 ")), "10.0.4.0/23")
        self.assertEqual(str(ps.parse_network("10.0.0.7/32")), "10.0.0.7/32")
        self.assertEqual(str(ps.parse_network("10.0.0.0/20")), "10.0.0.0/20")
        for text in ["", "10.1", "192.168.1.0/8", "10.0.0.0/19", "192.168.1.0/33", "192.168.1.0/x", "300.1.1.1", "nas.local",
                     "192.168.1.0/", "/24"]:
            self.assertIsNone(ps.parse_network(text), text)

    def test_hosts(self):
        network = ipaddress.ip_network("192.168.1.0/24")
        hosts = ps.network_hosts(network)
        self.assertEqual(len(hosts), 254)
        self.assertEqual(hosts[0], "192.168.1.1")
        self.assertEqual(hosts[-1], "192.168.1.254")
        self.assertEqual(ps.network_hosts(ipaddress.ip_network("10.0.0.7/32")), ["10.0.0.7"])
        self.assertEqual(ps.network_hosts(ipaddress.ip_network("10.0.0.6/31")), ["10.0.0.6", "10.0.0.7"])

    def test_private(self):
        self.assertTrue(ps.is_private("192.168.0.1"))
        self.assertTrue(ps.is_private("172.31.255.1"))
        self.assertTrue(ps.is_private("10.9.8.7"))
        self.assertFalse(ps.is_private("172.32.0.1"))
        self.assertFalse(ps.is_private("100.64.0.1"))
        self.assertFalse(ps.is_private("8.8.8.8"))

    def test_sort_key(self):
        addresses = ["192.168.1.10", "192.168.1.9", "192.168.1.100"]
        self.assertEqual(sorted(addresses, key=ps.sort_key), ["192.168.1.9", "192.168.1.10", "192.168.1.100"])


    def detect(self, main, interfaces):
        with mock.patch.object(ps, "own_address", return_value=main), \
                mock.patch.object(ps, "interface_addresses", return_value=interfaces):
            return ps.detect_network()

    def test_detect_network(self):
        found = self.detect("192.168.100.45", [("en0", "192.168.100.45", 23)])
        self.assertEqual((str(found.network), str(found.whole), found.sure),
                         ("192.168.100.0/24", "192.168.100.0/23", True))
        # With a VPN or mobile data as the main route, still the Wi-Fi.
        found = self.detect("10.8.0.2", [("pdp_ip0", "10.33.1.9", 32), ("utun3", "10.8.0.2", 24),
                                         ("en0", "192.168.1.7", 24)])
        self.assertEqual((found.address, found.sure), ("192.168.1.7", True))
        # Mobile data only: never offered.
        self.assertIsNone(self.detect("10.33.1.9", [("pdp_ip0", "10.33.1.9", 32)]))
        self.assertIsNone(self.detect(None, []))
        self.assertFalse(self.detect("192.168.1.7", None).sure)
        self.assertIsNone(self.detect("100.70.1.2", None))
        self.assertEqual(str(self.detect("172.20.10.3", [("en0", "172.20.10.3", 28)]).network), "172.20.10.0/28")


class PingTests(unittest.TestCase):
    def test_checksum_round_trip(self):
        packet = ps.echo_request(0x1234, 7, b"hello")
        self.assertEqual(ps.icmp_checksum(packet), 0)
        packet = ps.echo_request(0xFFFF, 0xFFFF, b"odd")
        self.assertEqual(ps.icmp_checksum(packet), 0)

    def test_reply_without_and_with_ip_header(self):
        reply = bytearray(ps.echo_request(0x1234, 7, b"x"))
        reply[0] = 0  # echo reply
        self.assertEqual(ps.parse_echo_reply(bytes(reply)), (0x1234, 7))
        ip_header = bytes([0x45]) + bytes(19)
        self.assertEqual(ps.parse_echo_reply(ip_header + bytes(reply)), (0x1234, 7))

    def test_not_a_reply(self):
        request = ps.echo_request(1, 1, b"")
        self.assertIsNone(ps.parse_echo_reply(request))
        self.assertIsNone(ps.parse_echo_reply(b""))
        self.assertIsNone(ps.parse_echo_reply(bytes([0x41]) + bytes(30)))
        self.assertIsNone(ps.parse_echo_reply(bytes([0x45]) + bytes(10)))


class DNSTests(unittest.TestCase):
    def test_query(self):
        query = ps.dns_query(0xABCD, ["_services", "_dns-sd", "_udp", "local"], ps.TYPE_PTR)
        self.assertEqual(query[:12], struct.pack("!HHHHHH", 0xABCD, 0, 1, 0, 0, 0))
        self.assertEqual(query[12:], name_bytes("_services._dns-sd._udp.local") + struct.pack("!HH", 12, 1))

    def test_reverse_labels(self):
        self.assertEqual(ps.reverse_labels("192.168.1.20"), ["20", "1", "168", "192", "in-addr", "arpa"])

    def test_ptr_and_txt_with_compression(self):
        question = name_bytes("_ipp._tcp.local") + struct.pack("!HH", 12, 1)
        # Answer owner points to the question name (offset 12); the target
        # is "Office Printer" + pointer to it.
        owner = b"\xc0\x0c"
        target = bytes([14]) + b"Office Printer" + b"\xc0\x0c"
        txt_owner_offset = 12 + len(question) + len(owner) + 10
        txt = bytes([7]) + b"ty=Foo1" + bytes([5]) + b"fn=Hi" + bytes([4]) + b"flag"
        data = response(0x0102, question, [
            record(owner, 12, target),
            record(struct.pack("!H", 0xC000 | txt_owner_offset), 16, txt),
        ])
        records = ps.parse_records(data, 0x0102)
        self.assertEqual(records[0], (["_ipp", "_tcp", "local"], 12, ["Office Printer", "_ipp", "_tcp", "local"]))
        self.assertEqual(records[1][0], ["Office Printer", "_ipp", "_tcp", "local"])
        self.assertEqual(records[1][2], {"ty": "Foo1", "fn": "Hi", "flag": ""})

    def test_rejects(self):
        question = name_bytes("x.local") + struct.pack("!HH", 12, 1)
        good = response(5, question, [record(b"\xc0\x0c", 12, name_bytes("y.local"))])
        self.assertEqual(len(ps.parse_records(good, 5)), 1)
        self.assertEqual(ps.parse_records(good, 6), [])                      # other id
        query_flags = good[:2] + b"\x00\x00" + good[4:]
        self.assertEqual(ps.parse_records(query_flags, 5), [])               # not a response
        self.assertEqual(ps.parse_records(good[:20], 5), [])                 # cut short
        self.assertEqual(ps.parse_records(b"\x00" * 5, 0), [])

    def test_pointer_loop_and_bad_lengths(self):
        self.assertIsNone(ps.read_name(b"\xc0\x00", 0))
        self.assertIsNone(ps.read_name(b"\x05ab", 0))
        self.assertIsNone(ps.read_name(b"\x40" + b"a" * 64 + b"\0", 0))
        self.assertEqual(ps.read_name(b"\x01a\x00", 0), (["a"], 3))

    def test_long_names_are_refused(self):
        # Hundreds of records pointing at one chain of 2000 one-letter
        # labels once took a third of a second to read.
        self.assertIsNone(ps.read_name(b"\x01a" * 2000 + b"\0", 0))
        self.assertEqual(len(ps.read_name(b"\x01a" * 127 + b"\0", 0)[0]), 127)
        data = struct.pack("!HHHHHH", 1, 0x8400, 0, 60000, 0, 0)
        data += b"\x01a" * 2000 + b"\0" + struct.pack("!HHIH", 12, 1, 1, 2) + b"\xc0\x0c"
        data += (b"\xc0\x0c" + struct.pack("!HHIH", 12, 1, 1, 2) + b"\xc0\x0c") * 400
        started = time.monotonic()
        self.assertEqual(ps.parse_records(data, 1), [])
        self.assertLess(time.monotonic() - started, 0.1)

    def test_truncated_txt_is_safe(self):
        question = name_bytes("x.local") + struct.pack("!HH", 16, 1)
        txt = bytes([9]) + b"model=Ma"   # says 9 bytes, has 8
        data = response(9, question, [record(b"\xc0\x0c", 16, txt)])
        self.assertEqual(ps.parse_records(data, 9)[0][2], {})


class FakeFinder(ps.NameFinder):
    """A NameFinder whose devices answer from a table instead of the network."""

    def __init__(self, answers):
        ps.NameFinder.__init__(self)
        self.answers = answers
        self.sent = []

    def send(self, device, labels, query_type, purpose, service_type=None, server=None):
        asked = (server or device.address, ".".join(labels), query_type)
        self.sent.append(asked)
        self.pending[len(self.sent)] = ((device, purpose, service_type), asked)

    def collect(self, wait):
        for entry, asked in list(self.pending.values()):
            reply = self.answers.get(asked)
            if reply is not None:
                self.handle(entry, reply)
        self.pending.clear()


class RefusedSocket:
    """A socket whose packets the system refuses to send."""

    def __init__(self, code):
        self.code = code

    def sendto(self, *_):
        raise OSError(self.code, "refused")

    def recvfrom(self, _):
        raise BlockingIOError

    def __getattr__(self, _):
        return lambda *_: None


class RefusalTests(unittest.TestCase):
    def sweep(self, code, detected, main):
        with mock.patch.object(ps.socket, "socket", lambda *_: RefusedSocket(code)), \
                mock.patch.object(ps.selectors, "DefaultSelector"), \
                mock.patch.object(ps, "detect_network", return_value=detected), \
                mock.patch.object(ps, "own_address", return_value=main):
            return ps.ping_sweep(["192.168.1.%d" % number for number in range(1, 20)], {})

    def test_no_network_is_not_a_missing_permission(self):
        # Apple systems say "no route to host" to a ping in both cases.
        wifi = ps.Detected("192.168.1.7", 24, True)
        self.assertEqual(self.sweep(errno.EHOSTUNREACH, wifi, "192.168.1.7"), ps.BLOCKED)
        self.assertEqual(self.sweep(errno.EHOSTUNREACH, None, None), ps.OFFLINE)
        # Wi-Fi that gives out public addresses is not detected.
        self.assertEqual(self.sweep(errno.EHOSTUNREACH, None, "198.51.100.7"), ps.BLOCKED)
        self.assertEqual(self.sweep(errno.ENETUNREACH, None, None), ps.OFFLINE)

    def test_out_of_descriptors(self):
        # Asked during a scan, when none may be left.
        with mock.patch.object(ps.socket, "socket", side_effect=OSError(errno.EMFILE, "too many")):
            self.assertIsNone(ps.own_address())


class NameTests(unittest.TestCase):
    def test_apple_family(self):
        self.assertEqual(ps.apple_family("Mac14,2"), "Mac")
        self.assertEqual(ps.apple_family("MacBookPro18,3"), "MacBook Pro")
        self.assertEqual(ps.apple_family("AudioAccessory5,1"), "HomePod mini")
        self.assertEqual(ps.apple_family("AudioAccessory1,1"), "HomePod")
        self.assertEqual(ps.apple_family("AppleTV6,2"), "Apple TV")
        self.assertEqual(ps.apple_family("iPhone17,3"), "iPhone")
        self.assertIsNone(ps.apple_family("Google Home Mini"))
        self.assertIsNone(ps.apple_family("Foo1,2"))
        self.assertIsNone(ps.apple_family("Mac14"))
        self.assertIsNone(ps.apple_family(""))
        # Digits that int() refuses once ended the program.
        self.assertIsNone(ps.apple_family("AudioAccessory\u00b2,1"))
        self.assertIsNone(ps.apple_family("Mac14,\u2464"))

    def test_machine_ids(self):
        self.assertTrue(ps.looks_like_machine_id("Google-Home-Mini-3f2a9c41d7e8b6a0"))
        self.assertTrue(ps.looks_like_machine_id("a4c1b2d3e5f60718"))
        self.assertFalse(ps.looks_like_machine_id("Living Room"))
        self.assertFalse(ps.looks_like_machine_id("deadbeefcafe"))  # no digit

    def test_clean_instance(self):
        self.assertEqual(ps.clean_instance("A1B2C3D4E5F6@Living Room", "_raop._tcp"), "Living Room")
        self.assertEqual(ps.clean_instance("Printer (2)", "_ipp._tcp"), "Printer")
        self.assertEqual(ps.clean_instance("Brother MFC [3c2af495354f]", "_ipp._tcp"), "Brother MFC")
        self.assertEqual(ps.clean_instance("nas [00:11:22:33:44:55]", "_smb._tcp"), "nas")
        self.assertEqual(ps.clean_instance("Room (Kitchen)", "_airplay._tcp"), "Room (Kitchen)")
        self.assertEqual(ps.clean_instance("A@B", "_airplay._tcp"), "A@B")

    def test_finder_names_a_mac(self):
        device = ps.Device("192.168.1.20")
        reverse = "20.1.168.192.in-addr.arpa"
        answers = {
            ("192.168.1.20", reverse, 12): [(reverse.split("."), 12, ["Johns-MacBook", "local"])],
            ("192.168.1.20", "_services._dns-sd._udp.local", 12): [
                (["_services", "_dns-sd", "_udp", "local"], 12, ["_companion-link", "_tcp", "local"]),
                (["_services", "_dns-sd", "_udp", "local"], 12, ["_smb", "_tcp", "local"]),
                (["_services", "_dns-sd", "_udp", "local"], 12, ["junk"]),
            ],
            ("192.168.1.20", "_device-info._tcp.local", 12): [
                (["_device-info", "_tcp", "local"], 12, ["John’s MacBook", "_device-info", "_tcp", "local"]),
            ],
            ("192.168.1.20", "John’s MacBook._device-info._tcp.local", 16): [
                (["John’s MacBook", "_device-info", "_tcp", "local"], 16, {"model": "MacBookPro18,3"}),
            ],
            ("192.168.1.20", "_companion-link._tcp.local", 12): [
                (["_companion-link", "_tcp", "local"], 12, ["John’s MacBook Pro", "_companion-link", "_tcp", "local"]),
            ],
        }
        finder = FakeFinder(answers)
        try:
            finder.run([device])
        finally:
            finder.close()
        self.assertEqual(device.host_name, "Johns-MacBook")
        self.assertEqual(device.model, "MacBookPro18,3")
        self.assertEqual(device.name(), "John’s MacBook")
        self.assertEqual(device.label(), "John’s MacBook (MacBook Pro)")

    def test_finder_names_a_cast_speaker(self):
        device = ps.Device("192.168.1.30")
        answers = {
            ("192.168.1.30", "_services._dns-sd._udp.local", 12): [
                (["_services", "_dns-sd", "_udp", "local"], 12, ["_googlecast", "_tcp", "local"]),
            ],
            ("192.168.1.30", "_googlecast._tcp.local", 12): [
                (["_googlecast", "_tcp", "local"], 12, ["Google-Home-Mini-3f2a9c41d7e8b6a0", "_googlecast", "_tcp", "local"]),
                (["Google-Home-Mini-3f2a9c41d7e8b6a0", "_googlecast", "_tcp", "local"], 16,
                 {"fn": "Kitchen speaker", "md": "Google Home Mini"}),
            ],
        }
        finder = FakeFinder(answers)
        try:
            finder.run([device])
        finally:
            finder.close()
        self.assertEqual(device.label(), "Kitchen speaker (Google Home Mini)")

    def find(self, device, answers, servers=()):
        finder = FakeFinder(answers)
        try:
            finder.run([device], servers)
        finally:
            finder.close()

    def test_finder_reads_the_model_beside_other_answers(self):
        # Apple devices attach their _device-info record to the answer for
        # another service and do not list it.
        device = ps.Device("192.168.1.20")
        self.find(device, {
            ("192.168.1.20", "_services._dns-sd._udp.local", 12): [
                (["_services", "_dns-sd", "_udp", "local"], 12, ["_smb", "_tcp", "local"])],
            ("192.168.1.20", "_smb._tcp.local", 12): [
                (["_smb", "_tcp", "local"], 12, ["Studio", "_smb", "_tcp", "local"]),
                (["Studio", "_device-info", "_tcp", "local"], 16, {"model": "Macmini9,1"})],
        })
        self.assertEqual(device.label(), "Studio (Mac mini)")

    def offers(self, address, *kinds):
        """The answer to "which services do you have?"."""
        everything = ["_services", "_dns-sd", "_udp", "local"]
        return {(address, ".".join(everything), 12): [
            (everything, 12, kind.split(".") + ["local"]) for kind in kinds]}

    def test_board_names_are_not_shown(self):
        # Apple TVs, HomePods and iPhones give their circuit board's name in
        # _device-info, beside the real model.
        for board, texts, label in (("J255AP", {"model": "AppleTV14,1"}, "Kitchen (Apple TV)"),
                                    ("B520AP", {"model": "AudioAccessory5,1"}, "Kitchen (HomePod mini)"),
                                    ("J255AP", {"deviceid": "00:11"}, "Kitchen (Apple device)")):
            device = ps.Device("192.168.1.21")
            answers = self.offers("192.168.1.21", "_airplay._tcp")
            answers[("192.168.1.21", "_airplay._tcp.local", 12)] = [
                (["_airplay", "_tcp", "local"], 12, ["Kitchen", "_airplay", "_tcp", "local"]),
                (["Kitchen", "_device-info", "_tcp", "local"], 16, {"model": board}),
                (["Kitchen", "_airplay", "_tcp", "local"], 16, texts)]
            self.find(device, answers)
            self.assertEqual(device.label(), label)
        device = ps.Device("192.168.1.22")
        answers = self.offers("192.168.1.22", "_companion-link._tcp")
        answers[("192.168.1.22", "_companion-link._tcp.local", 12)] = [
            (["_companion-link", "_tcp", "local"], 12, ["Kim", "_companion-link", "_tcp", "local"]),
            (["Kim", "_companion-link", "_tcp", "local"], 16, {"rpmd": "iPad13,4"})]
        self.find(device, answers)
        self.assertEqual(device.label(), "Kim (iPad)")
        # Other makers' models that look a little like a board name.
        device.model = "WAX210AP"
        self.assertEqual(device.description(), "WAX210AP")

    def test_airplay_speakers(self):
        # Their "md" lists kinds of metadata; the model is in "am".
        for text, label in (({"md": "0,1,2", "am": "Beam"}, "Den (Beam)"), ({"md": "0,1,2"}, "Den (AirPlay speaker)")):
            device = ps.Device("192.168.1.26")
            answers = self.offers("192.168.1.26", "_raop._tcp")
            answers[("192.168.1.26", "_raop._tcp.local", 12)] = [
                (["_raop", "_tcp", "local"], 12, ["0011AA@Den", "_raop", "_tcp", "local"]),
                (["0011AA@Den", "_raop", "_tcp", "local"], 16, text)]
            self.find(device, answers)
            self.assertEqual(device.label(), label)

    def test_speaker_groups_are_not_devices(self):
        cast = ["_googlecast", "_tcp", "local"]
        group = [(cast, 12, ["Google-Cast-Group-1"] + cast),
                 (["Google-Cast-Group-1"] + cast, 16, {"md": "Google Cast Group", "fn": "Whole house"})]
        own = [(cast, 12, ["Google-Nest-Mini-1"] + cast),
               (["Google-Nest-Mini-1"] + cast, 16, {"md": "Google Nest Mini", "fn": "Kitchen speaker"})]
        for records in (group + own, own + group):
            device = ps.Device("192.168.1.23")
            answers = self.offers("192.168.1.23", "_googlecast._tcp")
            answers[("192.168.1.23", "_googlecast._tcp.local", 12)] = records
            self.find(device, answers)
            self.assertEqual(device.label(), "Kitchen speaker (Google Nest Mini)")

    def test_kinds(self):
        for kinds, kind in ((["_hap._tcp", "_hue._tcp"], "Hue bridge"), (["_hap._tcp"], "HomeKit accessory"),
                            (["_companion-link._tcp", "_airplay._tcp"], "Apple device"), (["_http._tcp"], None),
                            (["_device-info._tcp", "_smb._tcp"], "file sharing")):
            device = ps.Device("192.168.1.24")
            self.find(device, self.offers("192.168.1.24", *kinds))
            self.assertEqual(device.description(), kind)
        # File servers give a made-up model to get an icon in the Finder.
        device = ps.Device("192.168.1.25")
        device.kinds = ["file sharing"]
        for model in ("MacSamba", "RackMac", "Xserve", "TimeCapsule8,119"):
            device.set_model(model)
            self.assertEqual(device.description(), "file sharing")
        self.assertEqual(ps.clean_instance("Sonos-5CAAFDE47AC8@Living Room", "_sonos._tcp"), "Living Room")

    def test_finder_asks_the_router(self):
        device = ps.Device("192.168.1.40")
        reverse = "40.1.168.192.in-addr.arpa"
        answers = {("192.168.1.1", reverse, 12): [(reverse.split("."), 12, ["thermostat", "home", "lan"])]}
        self.find(device, answers, ["192.168.1.1"])
        self.assertEqual(device.label(), "thermostat.home.lan")
        # The device's own name is preferred.
        device = ps.Device("192.168.1.40")
        answers[("192.168.1.40", reverse, 12)] = [(reverse.split("."), 12, ["Hall-Thermostat", "local"])]
        self.find(device, answers, ["192.168.1.1"])
        self.assertEqual(device.label(), "Hall-Thermostat")

    def test_names_cannot_drive_the_terminal(self):
        evil = "\x1b]52;c;cHduZWQ=\x07\x1b[2J\rEvil TV\u202e\x9b1m"
        device = ps.Device("192.168.1.50")
        reverse = "50.1.168.192.in-addr.arpa"
        self.find(device, {
            ("192.168.1.50", reverse, 12): [(reverse.split("."), 12, ["evil\x1b[31mhost", "local"])],
            ("192.168.1.50", "_services._dns-sd._udp.local", 12): [
                (["_services", "_dns-sd", "_udp", "local"], 12, ["_airplay", "_tcp", "local"])],
            ("192.168.1.50", "_airplay._tcp.local", 12): [
                (["_airplay", "_tcp", "local"], 12, [evil, "_airplay", "_tcp", "local"]),
                ([evil, "_airplay", "_tcp", "local"], 16, {"model": "x\x1b[2Jy"})],
        })
        for text in (device.host_name, device.service_name, device.model, device.label()):
            self.assertTrue(text)
            self.assertFalse([c for c in text if ord(c) < 32 or 127 <= ord(c) < 160 or c == "\u202e"], repr(text))
        # Nor can a list saved or edited earlier.
        line = ps.device_lines([{"address": "10.0.0.9", "name": evil, "kind": "\x1b[2J"}], False, width=200)[0]
        self.assertNotIn("\x1b", line)
        self.assertNotIn("\r", line)

    def test_real_socket(self):
        # The real NameFinder, with the answers sent by hand on 127.0.0.1.
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        self.addCleanup(server.close)
        device = ps.Device("127.0.0.1")
        finder = ps.NameFinder()
        self.addCleanup(finder.close)
        sent = []
        finder._transmit = lambda packet, target: sent.append((packet, target))
        finder.send(device, ps.reverse_labels("127.0.0.1"), 12, "address")
        finder.send(device, ["_services", "_dns-sd", "_udp", "local"], 12, "types")
        self.assertEqual([target for _, target in sent], [("127.0.0.1", 5353)] * 2)
        ids = [struct.unpack("!H", packet[:2])[0] for packet, _ in sent]
        self.assertEqual(len(set(ids)), 2)
        finder.sock.bind(("127.0.0.1", 0))
        here = finder.sock.getsockname()
        question = sent[0][0][12:]
        wrong = next(number for number in range(1, 9) if number not in ids)
        server.sendto(response(wrong, question, [record(b"\xc0\x0c", 12, name_bytes("liar.local"))]), here)
        server.sendto(b"x", here)
        server.sendto(response(ids[0], question, [record(b"\xc0\x0c", 12, name_bytes("my-mac.local"))]), here)
        finder.collect(0.6)
        self.assertEqual(device.host_name, "my-mac")
        self.assertEqual(len(sent), 3)  # the one without an answer, once more

    def test_labels(self):
        device = ps.Device("10.0.0.2")
        self.assertEqual(device.label(), "")
        device.kinds = ["printer"]
        self.assertEqual(device.label(), "(printer)")
        device.host_name = "laserjet"
        self.assertEqual(device.label(), "laserjet (printer)")
        device.service_name = "a4c1b2d3e5f60718"
        self.assertEqual(device.name(), "laserjet")
        device.this_device = True
        self.assertEqual(device.label(), ps.THIS_DEVICE)


class TextTests(unittest.TestCase):
    def test_fit(self):
        self.assertEqual(ps.fit("hello", 10), "hello")
        self.assertEqual(ps.fit("hello world", 8), "hello...")
        self.assertEqual(ps.fit("hello", 2), "he")

    def test_wrap(self):
        self.assertEqual(ps.wrap("short", 39), ["short"])
        line = "  5  192.168.1.30    Upstairs Office Printer (HP LaserJet MFP M234sdw)"
        self.assertEqual(ps.wrap(line, 39), ["  5  192.168.1.30    Upstairs Office",
                                             "    Printer (HP LaserJet MFP M234sdw)"])
        for text in ("x" * 1000, "\uae40" * 300, "a b " * 250, " " * 1000):
            lines = ps.wrap(text, 30)
            self.assertLessEqual(max(map(ps.text_width, lines)), 30)
            self.assertEqual("".join(lines).replace(" ", ""), text.replace(" ", ""))

    def test_wide_characters(self):
        korean = "\uae40\ucca0\uc218\uc758 MacBook Pro"   # four double-width characters
        self.assertEqual(ps.text_width(korean), 20)
        self.assertEqual(ps.fit(korean, 20), korean)
        self.assertLessEqual(ps.text_width(ps.fit(korean, 17)), 17)
        self.assertTrue(ps.fit(korean, 17).endswith("..."))
        self.assertEqual(ps.text_width("e\u0301"), 1)
        for width in (36, 40, 60):
            for line in ps.device_lines([{"address": "192.168.100.123", "name": korean, "kind": "Mac"}], False, width):
                self.assertLess(ps.text_width(line), width)

    def test_format_time(self):
        self.assertEqual(ps.format_time(4.4), "4 s")
        self.assertEqual(ps.format_time(125), "2 min 5 s")
        self.assertEqual(ps.format_time(3725), "1 h 2 min")

    def test_device_lines(self):
        devices = [
            {"address": "192.168.1.5", "name": "nas", "kind": "file sharing"},
            {"address": "192.168.1.6"},
            {"address": "192.168.1.7", "name": "Living Room", "kind": "Apple TV"},
            "junk",
            {"address": "192.168.1.9", "name": "", "kind": "printer"},
        ]
        lines = ps.device_lines(devices, False, width=60)
        self.assertEqual(lines[0].split(), ["1", "192.168.1.5", "nas", "(file", "sharing)"])
        self.assertIn("(no name)", lines[1])
        self.assertTrue(lines[2].endswith("Living Room (Apple TV)"))
        self.assertTrue(lines[3].endswith("(printer)"))
        self.assertTrue(lines[3].lstrip().startswith("5 "))
        # On a narrow screen the kind goes first, then the end of the name.
        narrow = ps.device_lines(devices, False, width=36)
        self.assertTrue(narrow[2].endswith("Living Room"))
        tiny = ps.device_lines(devices, False, width=30)
        self.assertTrue(tiny[2].endswith("..."))

    def test_device_label(self):
        self.assertEqual(ps.device_label("Living Room", "Apple TV"), "Living Room (Apple TV)")
        self.assertEqual(ps.device_label("Kitchen HomePod", "HomePod"), "Kitchen HomePod")
        self.assertEqual(ps.device_label("", "printer"), "(printer)")
        self.assertEqual(ps.device_label(None, None), "")
        self.assertEqual(ps.device_label("Living Room", "Apple TV", 12), "Living Room")
        self.assertEqual(ps.device_label("Living Room", "Apple TV", 8), "Livin...")
        # Network names keep their first part; names people type do not.
        self.assertEqual(ps.device_label("living-room-tv.home.lan", "", 17), "living-room-tv")
        self.assertEqual(ps.device_label("Dr. Chen's MacBook Pro", "MacBook Pro", 17), "Dr. Chen's Mac...")


if __name__ == "__main__":
    unittest.main()
