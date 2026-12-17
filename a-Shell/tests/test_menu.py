"""Unit tests for the scanning loops and the menu. The network is replaced by
stand-ins, apart from a few connections to 127.0.0.1."""

import builtins
import collections
import contextlib
import errno
import importlib.util
import io
import ipaddress
import json
import os
import random
import shutil
import socket
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "portscan.py")


def load(**environment):
    """The script as a module, as if started with these settings."""
    with mock.patch.dict(os.environ, environment):
        spec = importlib.util.spec_from_file_location("portscan", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


ps = load()


class Quiet:
    """A Progress that keeps the lines it is given."""

    def __init__(self):
        self.lines = []

    def update(self, text, force=False):
        pass

    def line(self, text):
        self.lines.append(text)


class FakeConnections:
    """Stands in for Connections: each port answers from a table of states,
    used up one by one (the last one repeats)."""

    def __init__(self, table, default="closed"):
        self.table = {port: list(states) for port, states in table.items()}
        self.default = default
        self.flying = []
        self.started = []
        self.most = 0

    def __call__(self, timeout):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.flying = []

    def __len__(self):
        return len(self.flying)

    def start(self, address, port, key):
        self.started.append(port)
        states = self.table.get(port, [self.default])
        state = states.pop(0) if len(states) > 1 else states[0]
        if state in (ps.BUSY, ps.NO_NETWORK, ps.UNREACHABLE, ps.DENIED):
            return state
        self.flying.append((key, state, 0.0))
        self.most = max(self.most, len(self.flying))
        return None

    def cancel(self):
        keys = [key for key, _, _ in self.flying]
        self.flying = []
        return keys

    def finished(self, wait):
        ps.time.monotonic()  # takes a moment (see `slow`)
        done, self.flying = self.flying[:4], self.flying[4:]
        return done


class World:
    """A device, the Wi-Fi it is on and a clock, to try the scan loop against
    any sequence of trouble. Stands in for Connections as well."""

    def __init__(self, chance):
        self.chance = chance
        self.now = 1000.0
        self.ports = list(range(1, chance.choice((2, 30, 101, 400, 1500))))
        self.limit = chance.choice((8, 16, 64, 128))
        states = chance.choice((("open", "closed", "filtered"), ("closed", "closed", "open"),
                                ("filtered",) * 30 + ("open",), ("filtered",)))
        self.states = {port: chance.choice(states) for port in self.ports}
        self.mobile = chance.random() < 0.7   # without Wi-Fi, silence or an error
        self.away = []                        # when the Wi-Fi is not there
        moment = self.now
        for _ in range(chance.choice((0, 1, 1, 2, 4))):
            moment += chance.choice((0.05, 0.5, 2, 5, 20)) * chance.random()
            length = chance.choice((0.3, 1, 1.2, 2.5, 5, 9, 1e9))
            self.away.append((moment, moment + length))
            moment += length + 0.1
        self.stop_at = self.now + chance.choice((1e9, 1e9, 1, 5, 15)) * chance.random()
        self.flying = {}
        self.steps = 0

    def truth(self, port):
        return self.states[port]

    def has_wifi(self):
        return not any(start <= self.now < end for start, end in self.away)

    def away_long(self):
        return any(end - start > 8 and start < self.now for start, end in self.away)

    def on_network(self):
        return self.has_wifi()

    def sleep(self, seconds):
        self.now += seconds

    def stop(self):
        self.steps += 1
        assert self.steps < 200000, "the scan does not end"
        return self.now >= self.stop_at

    def __call__(self, timeout):
        self.timeout = timeout
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.cancel()

    def __len__(self):
        return len(self.flying)

    def cancel(self):
        keys = list(self.flying)
        self.flying = {}
        return keys

    def start(self, address, port, key):
        assert key not in self.flying
        self.now += 0.00005
        if not self.has_wifi() and not self.mobile:
            return "no network"
        answers = self.has_wifi() and self.states[port] != "filtered"
        self.flying[key] = (self.now, self.now + (self.chance.uniform(0.002, 0.2) if answers else self.timeout),
                            self.states[port] if answers else "filtered")
        return None

    def finished(self, wait):
        if not self.flying:
            return []
        self.now = max(self.now, min(self.now + wait, min(end for _, end, _ in self.flying.values())))
        done = [(key, state, self.now - start) for key, (start, end, state) in self.flying.items() if end <= self.now]
        for key, _, _ in done:
            del self.flying[key]
        return done


class ScanTests(unittest.TestCase):
    def scan(self, table, ports, limit=64, default="closed", on_network=None, slow=False, fake=None):
        """With `slow`, half a second passes at every step."""
        fake = FakeConnections(table, default) if fake is None else fake
        result = ps.ScanResult("192.0.2.1", ports)
        progress = Quiet()
        clock = iter(number / 2 for number in range(1000000))
        real = time.monotonic
        with mock.patch.object(ps, "Connections", fake), mock.patch.object(ps.time, "sleep"), \
                mock.patch.object(ps.time, "monotonic", (lambda: next(clock)) if slow else real):
            ps.scan_ports(result, ports, limit, progress, on_network=on_network)
        return result, fake, progress

    def test_states(self):
        result, fake, progress = self.scan({22: ["open"], 80: ["filtered", "open"], 81: ["filtered"]}, range(1, 101))
        self.assertEqual(result.open_ports(), [22, 80])
        self.assertEqual((result.count("closed"), result.count("filtered")), (97, 1))
        self.assertEqual(len(result.states), 100)
        self.assertEqual(fake.started.count(81), 2)  # one retry
        self.assertIn("22/tcp", progress.lines[0])
        self.assertIsNone(result.problem)

    def test_starts_gently(self):
        _, fake, _ = self.scan({}, range(1, 2001), limit=64)
        self.assertEqual(fake.most, 64)
        _, fake, _ = self.scan({}, range(1, 9), limit=64)
        self.assertLessEqual(fake.most, ps.INITIAL_WINDOW)

    def test_out_of_descriptors(self):
        result, _, _ = self.scan({5: ["busy", "busy", "open"]}, range(1, 50))
        self.assertEqual(result.open_ports(), [5])
        self.assertEqual(len(result.states), 49)

    def test_paused_by_ios(self):
        # Attempts cut short when iOS paused the app say nothing about ports.
        result, _, _ = self.scan({5: ["interrupted", "interrupted", "open"], 6: ["interrupted"]}, range(1, 20))
        self.assertEqual(result.open_ports(), [5])
        self.assertEqual(result.states[6], "filtered")

    def test_device_gone(self):
        result, fake, _ = self.scan({}, range(1, 1000), default="unreachable")
        self.assertEqual(result.problem, ps.UNREACHABLE)
        self.assertLess(len(fake.started), 40)
        self.assertEqual(self.scan({}, range(1, 1000), default="denied")[0].problem, ps.DENIED)

    def test_device_goes_quiet(self):
        # Once a device that answered stops, the system refuses at once for
        # a while. The rest of the ports must not count as filtered.
        result, _, _ = self.scan({50: ["unreachable"] * 20 + ["open"]}, range(1, 1000))
        self.assertEqual(result.open_ports(), [50])
        self.assertEqual((result.count("closed"), result.problem), (998, None))
        gone = {port: ["unreachable"] for port in range(500, 1000)}
        result, _, _ = self.scan(gone, range(1, 1000), slow=True)
        self.assertEqual(result.problem, ps.UNREACHABLE)
        self.assertEqual((result.count("closed"), len(result.states)), (499, 499))
        # Two short naps, far apart, are not one long one.
        naps = {100: ["unreachable"] * 3 + ["filtered"], 3000: ["unreachable"] * 3 + ["filtered"], 1: ["open"]}
        result, _, _ = self.scan(naps, range(1, 5000), default="filtered", slow=True)
        self.assertEqual((len(result.states), result.problem), (4999, None))

    def test_network_lost(self):
        result, _, _ = self.scan({}, range(1, 1000), default="no network", slow=True)
        self.assertEqual(result.problem, ps.NO_NETWORK)

    def test_simulated_trouble(self):
        # Devices and Wi-Fi that come and go at random (but the same on every
        # run). Whatever happens, and however the scan ends, each state that
        # is reported must be true, and a scan without a problem complete.
        ends = collections.Counter()
        for seed in range(400):
            world = World(random.Random(seed))
            result = ps.ScanResult("192.0.2.1", world.ports)
            with mock.patch.object(ps, "Connections", world), \
                    mock.patch.object(ps.time, "monotonic", lambda: world.now), \
                    mock.patch.object(ps.time, "sleep", world.sleep), \
                    mock.patch.object(ps.STOP, "check", world.stop):
                try:
                    ps.scan_ports(result, world.ports, world.limit, Quiet(), on_network=world.on_network)
                    end = result.problem
                except ps.Stopped:
                    end = "stopped"
                    self.assertLess(world.now, world.stop_at + 2, seed)
            ends[end] += 1
            wrong = {port: state for port, state in result.states.items() if state != world.truth(port)}
            self.assertEqual(wrong, {}, seed)
            self.assertEqual(+result.counts, collections.Counter(result.states.values()), seed)
            self.assertEqual(world.flying, {}, seed)
            self.assertIn(end, (None, "stopped", ps.NO_NETWORK), seed)
            if end is None:
                self.assertEqual(len(result.states), len(world.ports), seed)
            if end == ps.NO_NETWORK:
                self.assertTrue(world.away_long(), seed)
        self.assertGreater(min(ends[None], ends["stopped"], ends[ps.NO_NETWORK]), 20, ends)

    def test_wifi_that_never_settles(self):
        turns = []
        result, _, _ = self.scan({}, range(1, 500), default="filtered", slow=True,
                                 on_network=lambda: turns.append(1) or len(turns) % 2 == 0)
        self.assertEqual(result.problem, ps.NO_NETWORK)
        self.assertLess(len(turns), 100)

    def test_wifi_comes_back(self):
        # Port 8 is in flight when the Wi-Fi goes: that try is not counted.
        asked = []
        result, _, _ = self.scan({8: ["filtered", "filtered", "open"]}, range(1, 101), slow=True,
                                 on_network=lambda: asked.append(1) or len(asked) > 5)
        self.assertEqual((result.problem, len(result.states), result.open_ports()), (None, 100, [8]))
        # "No network" again just after it is back does not end the scan.
        asked = []

        class Errors(list):
            def pop(self, _):
                asked.append("error")
                return list.pop(self, 0)

        def on_network():
            if "error" not in asked:
                return True
            asked.append("check")
            return asked.count("check") > 16

        fake = FakeConnections({}, "filtered")
        fake.table[60] = Errors(["no network", "no network", "closed"])
        result, _, _ = self.scan({}, [60], slow=True, on_network=on_network, fake=fake)
        self.assertEqual((result.problem, result.states), (None, {60: "closed"}))
        self.assertGreater(asked.index("error", 1), 16)  # the second came after the wait

    def test_waiting_for_wifi_is_explained(self):
        progress = Quiet()
        progress.update = lambda text, force=False: progress.lines.append(text)
        with mock.patch.object(ps.time, "sleep"), mock.patch.object(ps, "LOST_TIME", 0.01):
            self.assertFalse(ps.wait_for_wifi(lambda: False, progress))
        self.assertIn("Waiting for the Wi-Fi", progress.lines[0])

    def test_shortage_passes(self):
        result, fake, _ = self.scan({5: ["busy", "closed"]}, range(1, 3000), limit=64)
        self.assertEqual(fake.most, 64)
        self.assertEqual(len(result.states), 2999)

    def test_connection_to_itself(self):
        sock = mock.Mock()
        sock.getsockname.return_value = sock.getpeername.return_value = ("127.0.0.1", 50000)
        self.assertTrue(ps.connected_to_itself(sock))
        sock.getpeername.return_value = ("127.0.0.1", 50001)
        self.assertFalse(ps.connected_to_itself(sock))
        sock.getpeername.side_effect = OSError
        self.assertFalse(ps.connected_to_itself(sock))
        with ps.Connections(1) as connections, \
                mock.patch.object(ps.socket.socket, "connect_ex", return_value=0), \
                mock.patch.object(ps, "connected_to_itself", return_value=True):
            self.assertEqual(connections.start("127.0.0.1", 9, None), "closed")

    def test_quiet_hosts(self):
        found = {}
        with mock.patch.object(ps, "Connections", FakeConnections({22: ["closed"]}, "filtered")):
            ps.find_quiet_hosts(["192.0.2.1", "192.0.2.2"], found, 64, Quiet())
        self.assertEqual(sorted(found), ["192.0.2.1", "192.0.2.2"])
        found = {}
        many = ["192.0.2.%d" % number for number in range(1, 255)]
        fake = FakeConnections({}, "filtered")
        with mock.patch.object(ps, "Connections", fake):
            ps.find_quiet_hosts(many, found, 64, Quiet())
        self.assertEqual(found, {})
        self.assertEqual(len(fake.started), 254 * len(ps.DISCOVERY_PORTS))
        self.assertLessEqual(fake.most, 64)

    def test_real_connections(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        self.addCleanup(listener.close)
        unused = socket.socket()
        unused.bind(("127.0.0.1", 0))
        good, bad = listener.getsockname()[1], unused.getsockname()[1]
        unused.close()  # nobody there now: refused
        result = ps.ScanResult("127.0.0.1", [good, bad])
        # Windows takes two seconds to report a refused connection.
        ps.scan_ports(result, [good, bad], 16, Quiet(), timeout=5)
        self.assertEqual(result.states, {good: "open", bad: "closed"})

    def test_late_timeouts_count_as_pauses(self):
        waiting = mock.patch.object(ps.socket.socket, "connect_ex", return_value=errno.EINPROGRESS)
        with ps.Connections(0.01) as connections, \
                mock.patch.object(connections.selector, "select", return_value=[]):
            for key, age, state in (("quick", 0.02, "filtered"), ("paused", 60, "interrupted")):
                with waiting:
                    self.assertIsNone(connections.start("127.0.0.1", 9, key))
                sock = next(iter(connections.waiting))
                connections.waiting[sock] = (key, time.monotonic() - age)
                self.assertEqual(connections.finished(0)[0][:2], (key, state))
                self.assertEqual(len(connections), 0)
                self.assertEqual(sock.fileno(), -1)  # closed

    def test_errors(self):
        for code, state in ((errno.ECONNREFUSED, "closed"), (errno.EHOSTUNREACH, "unreachable"),
                            (errno.ENETUNREACH, "no network"), (errno.EMFILE, "busy"), (errno.EPERM, "denied"),
                            (errno.ETIMEDOUT, "filtered"), (0, "open")):
            with ps.Connections(1) as connections, \
                    mock.patch.object(ps.socket.socket, "connect_ex", return_value=code):
                self.assertEqual(connections.start("127.0.0.1", 9, None), state)


class StopKeyTests(unittest.TestCase):
    def test_double_tap(self):
        key = ps.StopKey()
        key.enabled = True
        typed = []
        key._typed = lambda: typed.pop(0) if typed else None
        clock = [100.0]
        with mock.patch.object(ps.time, "monotonic", lambda: clock[0]):
            typed.append(b"\n")      # already there when the scan starts
            key.reset()
            self.assertFalse(key.check())
            clock[0] += 0.2
            typed.append(b"\n")      # the second tap of a double tap
            self.assertFalse(key.check())
            clock[0] += 1
            self.assertFalse(key.check())
            typed.append(b"\n")
            self.assertTrue(key.check())
            self.assertTrue(key.check())


class LocalNetworkTests(unittest.TestCase):
    def test_not_fooled_by_the_router(self):
        # iOS lets apps reach the router (when it is the DNS server) and
        # their own address without Local Network access.
        network = ipaddress.ip_network("192.168.1.0/24")
        asked = []

        def refused(address):
            asked.append(address)
            return address not in ("192.168.1.1", "192.168.1.254", "192.168.1.64")

        with mock.patch.object(ps, "send_refused", refused):
            self.assertTrue(ps.local_network_blocked(network, "192.168.1.64"))
        self.assertFalse({"192.168.1.1", "192.168.1.254", "192.168.1.64"} & set(asked))
        with mock.patch.object(ps, "send_refused", return_value=False):
            self.assertFalse(ps.local_network_blocked(network))
        with mock.patch.object(ps, "send_refused", side_effect=[True, True, True, False, False, False]):
            # "No route to host" once, for addresses just found to be empty.
            self.assertFalse(ps.local_network_blocked(network))
        with mock.patch.object(ps, "send_refused", return_value=True):
            for text in ("192.168.1.4/30", "192.168.1.4/31"):
                self.assertTrue(ps.local_network_blocked(ipaddress.ip_network(text), "192.168.1.5"))
            self.assertFalse(ps.local_network_blocked(ipaddress.ip_network("192.168.1.4/32"), "192.168.1.4"))


class PhoneTests(unittest.TestCase):
    """The menu as on an iPhone, with the network replaced by stand-ins.
    Every line must fit an iPhone held upright: 40 columns."""

    NAMES = {"192.168.100.1": ("router.home.lan", ""), "192.168.100.7": ("Living Room", "Apple TV"),
             "192.168.100.123": ("Dr. Chen's MacBook Pro", "MacBook Pro"), "192.168.100.200": ("", "")}

    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.home)
        self.ps = load(PORTSCAN_PHONE="1", PORTSCAN_HOME=self.home, NO_COLOR="1")
        self.blocked = []        # answers for local_network_blocked, then False
        self.detected = self.ps.Detected("192.168.100.45", 23, True)
        self.ping = None
        self.stop_after = None
        self.problem = None
        self.alive = list(self.NAMES)
        self.main_address = "192.168.100.45"
        self.probed = []         # networks checked for access
        self.stop_names = False  # press Return while names are looked up
        self.interfaces = []
        self.still_there = None  # the last answer to "still on the Wi-Fi?"

    def state(self):
        with open(os.path.join(self.home, ".portscan", "state.json"), encoding="utf-8") as handle:
            return json.load(handle)

    def saved(self):
        folder = os.path.join(self.home, "portscan-results")
        return sorted(os.listdir(folder)) if os.path.isdir(folder) else []

    def run_menu(self, *answers, **options):
        module = self.ps
        answers = list(answers)
        output = io.StringIO()

        def fake_input(prompt=""):
            output.write(prompt)
            if not answers:
                output.write("\n")
                raise EOFError
            answer = answers.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            output.write("\n")      # the typed text is not counted
            return answer

        def ping(addresses, replies, progress=None, **_):
            if self.ping is None:
                replies.update((address, 0.01) for address in self.alive)
            return self.ping

        def blocked(network, own=None):
            self.probed.append(str(network))
            return self.blocked.pop(0) if self.blocked else False

        def names(devices, progress):
            if self.stop_names:
                raise module.Stopped()
            for device in devices:
                device.service_name, kind = self.NAMES.get(device.address, ("", ""))
                device.kinds = [kind] if kind else []

        def ports(result, wanted, limit, progress, on_network=None):
            for number, port in enumerate(wanted):
                if number == self.stop_after:
                    raise module.Stopped()
                result.record(port, "open" if port in (22, 443, 49152) else "closed")
                if port in (22, 443, 49152):
                    progress.line("  %-9s open  %s" % ("%d/tcp" % port, module.SERVICE_NAMES.get(port, "")))
            if on_network:
                with mock.patch.object(module, "interface_addresses", lambda: self.interfaces):
                    self.still_there = on_network()
            if self.problem:
                result.states.clear()
                result.counts.clear()
                result.problem = self.problem

        with mock.patch.object(builtins, "input", fake_input), contextlib.redirect_stdout(output), \
                mock.patch.object(module, "screen_width", lambda: 40), \
                mock.patch.object(module, "detect_network", lambda: self.detected), \
                mock.patch.object(module, "own_address", lambda: self.main_address), \
                mock.patch.object(module, "ping_sweep", ping), \
                mock.patch.object(module, "find_quiet_hosts"), \
                mock.patch.object(module, "look_up_names", names), \
                mock.patch.object(module, "scan_ports", ports), \
                mock.patch.object(module.time, "sleep"), \
                mock.patch.object(module, "local_network_blocked", blocked):
            self.assertEqual(module.main([]), 0)
        text = output.getvalue()
        if options.get("narrow", True):
            for line in text.split("\n"):
                self.assertLessEqual(module.text_width(line), 40, repr(line))
        self.assertEqual(answers, [], text)
        return text

    def test_find_and_scan(self):
        text = self.run_menu("1", "3", "", "q")
        self.assertIn("Found 5 devices", text)
        self.assertIn("(Part of 192.168.100.0/23; to search", text)
        self.assertIn("  2  192.168.100.7   Living Room", text)
        self.assertIn("  3  192.168.100.45  this iPhone", text)
        self.assertIn("Quick scan: 192.168.100.45", text)
        self.assertIn("Press Return to stop.", text)
        self.assertNotIn("Ctrl-C", text)
        self.assertNotIn("Local Network", text)
        self.assertEqual([name[18:] for name in self.saved()], ["devices.txt", "quick_192.168.100.45.txt"])

    def test_every_screen_fits(self):
        self.run_menu("1", "", "3", "Living Room", "", "4", "192.168.100.123", "",
                      "5", "22,443 49152-65535,1-5", "2", "", "7", "1", "", "h", "", "zzz",
                      "6", "n", "", "6", "maybe", "192.168.100.0/22", "5", "70000", "", "5", ",", "",
                      "2", "10.1", "", "2", "99", "", "2", "q", "", "7", "5", "", "q")

    def test_allowing_local_network(self):
        self.blocked = [True] + [True] * 5 + [True, False]
        text = self.run_menu("1", "", "", "", "q")
        self.assertIn("a-Shell needs Local Network access", text)
        self.assertEqual(text.count("cannot reach your network"), 1)
        self.assertIn("Found 5 devices", text)
        # Giving up leaves without searching.
        self.blocked = [True]
        self.assertNotIn("Looking for", self.run_menu("1", "q", "q"))
        # Scans ask too, rather than calling the device off.
        self.blocked = [True]
        text = self.run_menu("2", "192.168.100.7", "q", "", "q")
        self.assertIn("needs Local Network access", text)
        self.assertNotIn("did not answer", text)

    def test_local_network_on_large_wifi(self):
        # Every address of the Wi-Fi needs access, not only the 256 around
        # the iPhone.
        self.blocked = [True]
        text = self.run_menu("2", "192.168.101.50", "q", "", "q")
        self.assertIn("needs Local Network access", text)
        self.assertNotIn("did not answer", text)
        self.assertEqual(self.probed, ["192.168.101.0/24"])
        # On a small one, only its own addresses can tell.
        self.detected = self.ps.Detected("172.20.10.3", 28, True)
        self.probed = []
        self.run_menu("2", "172.20.10.1", "", "q")
        self.assertEqual(self.probed, ["172.20.10.0/28"])
        self.probed = []
        self.run_menu("2", "8.8.8.8", "", "q")
        self.assertEqual(self.probed, [])

    def test_airplane_mode(self):
        # With no network at all the permission is not the problem.
        self.run_menu("6", "y", "q")
        self.detected = self.main_address = None
        self.blocked = [True] * 20
        self.ping = self.ps.OFFLINE
        text = self.run_menu("1", "y", "", "q")
        self.assertNotIn("Local Network", text)
        self.assertIn("Check the Wi-Fi", text)
        self.problem = self.ps.NO_NETWORK
        text = self.run_menu("2", "192.168.100.7", "y", "", "q")
        self.assertNotIn("Local Network", text)
        self.assertIn("Check the Wi-Fi", text)

    def test_scan_without_wifi(self):
        # Over mobile data nothing answers: do not blame the device.
        self.run_menu("1", "", "q")
        self.detected, self.main_address = None, "10.33.1.9"
        text = self.run_menu("2", "2", "n", "", "q")
        self.assertIn("seems not to be on Wi-Fi", text)
        self.assertNotIn("Quick scan:", text)
        # Asked once; a VPN may well reach the address.
        text = self.run_menu("2", "2", "y", "", "3", "2", "", "q")
        self.assertEqual(text.count("seems not to be on Wi-Fi"), 1)
        self.assertIn("Quick scan:", text)
        self.assertIn("Standard scan:", text)
        self.assertNotIn("Wi-Fi", self.run_menu("2", "8.8.8.8", "", "q"))
        # Typing the network, as when sharing a hotspot, also settles it.
        os.remove(os.path.join(self.home, ".portscan", "state.json"))
        text = self.run_menu("1", "192.168.100.0/24", "1", "", "q")
        self.assertEqual(text.count("seems not to be on Wi-Fi"), 1)
        self.assertIn("Quick scan:", text)

    def test_still_on_wifi(self):
        wifi = ("en0", "192.168.100.45", 23)
        dock = ("en5", "10.0.0.9", 24)
        for interfaces, main, there in (([wifi], "192.168.100.45", True), ([dock, wifi], "10.0.0.9", True),
                                        ([dock], "10.0.0.9", False), ([], None, False),
                                        # The interfaces cannot be read: by the main route, if known.
                                        (None, "192.168.100.45", True), (None, "10.33.1.9", False), (None, None, True)):
            self.interfaces, self.main_address = interfaces, main
            self.run_menu("2", "192.168.100.7", "", "q")
            self.assertIs(self.still_there, there)
        self.still_there = None
        self.run_menu("2", "8.8.8.8", "", "q")
        self.assertIsNone(self.still_there)  # not checked

    def test_nothing_found(self):
        self.alive = []
        self.assertIn("Guest Wi-Fi", self.run_menu("1", "", "q"))
        self.ping = self.ps.OFFLINE
        self.assertIn("not connected", self.run_menu("1", "", "q"))
        self.ping = self.ps.BLOCKED
        self.blocked = [False, True]
        self.assertIn("cannot reach your network", self.run_menu("1", "", "q"))

    def test_no_wifi(self):
        self.run_menu("6", "y", "q")
        self.detected = None
        text = self.run_menu("1", "n", "q")
        self.assertIn("seems not to be on Wi-Fi", text)
        self.assertNotIn("Looking for", text)
        self.assertIn("Looking for", self.run_menu("1", "ok", "", "q"))

    def test_moving_to_another_wifi(self):
        self.run_menu("6", "y", "1", "2", "", "2", "2", "", "q")
        self.detected = self.ps.Detected("10.1.2.3", 24, True)
        self.alive = ["10.1.2.1"]
        # The old list and target mean other devices here.
        text = self.run_menu("2", "", "", "q")
        self.assertNotIn("Living Room", text)
        self.assertNotIn("192.168.100.7", text)
        # "ok" and "Yes." mean yes; anything unclear is asked again.
        text = self.run_menu("1", "what", "Ok.", "", "q")
        self.assertIn("Type y, n, or your network.", text)
        self.assertIn("Looking for devices on 10.1.2.0/24", text)
        self.assertEqual(self.state()["network"], "10.1.2.0/24")

    def test_last_device_belongs_to_its_wifi(self):
        self.assertIn("(Return: 192.168.100.7, q", self.run_menu("1", "", "2", "192.168.100.7", "", "2", "q", "", "q"))
        self.detected = self.ps.Detected("10.1.2.3", 24, True)
        self.alive = ["10.1.2.1"]
        # Also after a search here has replaced the device list.
        text = self.run_menu("1", "", "2", "10.1.2.50", "", "2", "q", "", "q")
        self.assertNotIn("192.168.100.7", text)
        self.assertIn("(Return: 10.1.2.50, q", text)
        self.detected = self.ps.Detected("192.168.100.45", 23, True)
        self.assertNotIn("10.1.2.50", self.run_menu("2", "q", "", "q"))
        # Choosing it while Wi-Fi is off does not lose it.
        self.run_menu("2", "192.168.100.7", "", "q")
        self.detected = None
        self.run_menu("2", "", "n", "", "q")
        self.detected = self.ps.Detected("192.168.100.45", 23, True)
        self.assertIn("(Return: 192.168.100.7, q", self.run_menu("2", "q", "", "q"))
        # Another address on the same Wi-Fi is not another Wi-Fi.
        self.run_menu("2", "192.168.100.7", "", "q")
        self.detected = self.ps.Detected("192.168.101.9", 23, True)
        self.assertIn("(Return: 192.168.100.7, q", self.run_menu("2", "q", "", "q"))

    def test_after_a_search(self):
        # The device scanned from the list is offered for a fuller scan.
        self.assertIn("(Return: 192.168.100.7, q", self.run_menu("1", "2", "", "3", "q", "", "q"))
        # q leaves, even when a device's name starts with it.
        self.NAMES = dict(self.NAMES, **{"192.168.100.200": ("QNAP-TS251", "")})
        for answer in ("q", "Q", "n"):
            text = self.run_menu("1", answer, "", "q")
            self.assertNotIn("Quick scan:", text)
            self.assertNotIn("Looking up", text)

    def test_stopped_search_keeps_names(self):
        self.run_menu("1", "", "q")
        self.stop_names = True
        text = self.run_menu("1", "", "2", "Living Room", "", "q")
        self.assertIn("Found 5 devices so far", text)
        self.assertIn("scan: 192.168.100.7\n", text)
        # The iPhone has another address now, and its old one another device.
        self.alive = ["192.168.100.45", "192.168.100.7"]
        self.detected = self.ps.Detected("192.168.100.60", 23, True)
        text = self.run_menu("1", "", "q")
        self.assertEqual(text.count("this iPhone"), 1)
        self.assertIn("Living Room", text)
        # A list from long ago may be about other devices.
        state = self.state()
        state["devices_time"] = "2026-01-01 10:00"
        with open(os.path.join(self.home, ".portscan", "state.json"), "w", encoding="utf-8") as handle:
            json.dump(state, handle)
        self.assertNotIn("Living Room", self.run_menu("1", "", "q"))

    def test_apostrophes(self):
        self.NAMES = dict(self.NAMES, **{"192.168.100.123": ("John\u2019s MacBook Pro", "")})
        self.run_menu("1", "", "q")
        self.assertIn("scan: 192.168.100.123\n", self.run_menu("2", "John's MacBook Pro", "", "q"))
        self.assertIn("scan: 192.168.100.123\n", self.run_menu("2", "John\u2019s MacBook Pro", "", "q"))

    def test_ashell_mini(self):
        self.ps = load(APPNAME="a-Shell-mini", PORTSCAN_HOME=self.home, NO_COLOR="1")
        self.blocked = [True] * 7
        text = self.run_menu("h", "", "1", "", "", "", "7", "1", "", "q")
        self.assertIn("a-Shell mini needs Local Network access", text)
        self.assertIn("a-Shell mini cannot reach your network", text)
        self.assertIn("Network > a-Shell mini.", text)

    def test_choosing_by_name(self):
        self.run_menu("1", "", "q")
        with mock.patch.object(self.ps.socket, "getaddrinfo", side_effect=OSError):
            self.assertIn("scan: 192.168.100.7\n", self.run_menu("2", "living room", "", "q"))
            self.assertIn("scan: 192.168.100.7\n", self.run_menu("2", "Liv", "", "q"))
            self.assertIn("scan: 192.168.100.45\n", self.run_menu("2", "this iPhone", "", "q"))
            self.assertIn("no device called", self.run_menu("2", "bed room", "", "q"))
            text = self.run_menu("2", "nas", "", "q")
            self.assertIn('Looking up "nas"...', text)
            self.assertIn('Could not find "nas"', text)
            for answer in ("a-very-long-host-name.example.com", "1.2.3.4.5.6.7.8.9.10.11.12", "a b c d e f g h i j k l m"):
                self.run_menu("2", answer, "", "q")   # must fit
        for address in ("192.168.100.0", "192.168.101.255", "255.255.255.255", "224.0.0.251", "0.0.0.0"):
            self.assertIn("is not one device's", self.run_menu("2", address, "", "q"))
        self.assertIn("is not one address", self.run_menu("2", "192.168.100.0/24", "", "q"))

    def test_full_width_digits(self):
        self.run_menu("1", "", "q")
        self.assertIn("scan: 192.168.100.7\n", self.run_menu("２", "②", "", "q"))
        self.assertIn("scan: 192.168.100.7\n", self.run_menu("2", "１９２．168.100.7", "", "q"))

    def test_stopping_keeps_what_was_found(self):
        self.stop_after = 500
        text = self.run_menu("4", "192.168.100.7", "", "q")
        self.assertIn("Stopped.", text)
        self.assertIn("Checked 500 of 65535 ports.", text)
        self.assertIn("2 open ports", text)
        with open(os.path.join(self.home, "portscan-results", self.saved()[0]), encoding="utf-8") as handle:
            content = handle.read()
        self.assertIn("22/tcp    open   ssh", content)
        self.assertIn("Stopped early: checked 500 of 65535 ports.", content)
        self.stop_after = 0
        self.assertNotIn("Checked", self.run_menu("4", "192.168.100.7", "", "q"))

    def test_scan_problems(self):
        for problem, words in ((self.ps.UNREACHABLE, "did not answer"), (self.ps.DENIED, "blocked the connections"),
                               (self.ps.NO_NETWORK, "Check the Wi-Fi"), (self.ps.BUSY, "Too many connections")):
            self.problem = problem
            self.assertIn(words, self.run_menu("2", "192.168.100.199", "", "q"))
            self.assertNotIn("stopped answering", self.run_menu("2", "192.168.100.199", "", "q"))
        self.assertEqual(self.saved(), [])

    def test_results_that_cannot_be_saved(self):
        with open(os.path.join(self.home, "portscan-results"), "w", encoding="utf-8"):
            pass  # a file where the folder should be
        self.assertIn("Could not save a copy", self.run_menu("2", "192.168.100.7", "", "q", narrow=False))

    def test_damaged_settings(self):
        os.makedirs(os.path.join(self.home, ".portscan"))
        path = os.path.join(self.home, ".portscan", "state.json")
        for state in ('{"last_target": 5, "devices": [{"address": 5}, 7, {"address": "10.0.0.9", "name": 3}]}',
                      '{"devices": "x", "network": 9, "devices_network": [], "devices_time": {}}', "[1]", "{", ""):
            for answers in (("2", "", "", "q"), ("2", "9", "", "1", "", "q")):
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(state)
                self.run_menu(*answers)

    def test_saved_results_list(self):
        folder = os.path.join(self.home, "portscan-results")
        os.makedirs(folder)
        for number in range(12):
            path = os.path.join(folder, "2026-12-12_1015%02d_standard_192.168.100.%d.txt" % (number, number + 100))
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("evil\x1b[2J\n")
            os.utime(path, (number + 1000, number + 1000))
        text = self.run_menu("7", "1", "", "q")
        self.assertIn(" 1 12-12 10:15 standard 192.168.100.111\n", text)
        self.assertIn("2 older ones", text)
        self.assertIn("evil?[2J", text)

    def test_ctrl_c_goes_back_to_the_menu(self):
        text = self.run_menu("2", KeyboardInterrupt(), "q")
        self.assertEqual(text.count("Choose:"), 2)
        self.run_menu(KeyboardInterrupt())


class FileTests(unittest.TestCase):
    def test_runs_by_name_in_a_shell(self):
        # a-Shell reads the first line as it is to find Python: a Windows
        # line ending or a byte-order mark would break the command.
        with open(SCRIPT, "rb") as handle:
            data = handle.read()
        self.assertTrue(data.startswith(b"#!/usr/bin/env python3\n"))
        self.assertNotIn(b"\r", data)


if __name__ == "__main__":
    unittest.main()
