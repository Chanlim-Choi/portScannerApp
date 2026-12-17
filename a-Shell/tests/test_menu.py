"""Unit tests for the scanning loops and the menu. The network is replaced by
stand-ins, apart from a few connections to 127.0.0.1."""

import builtins
import collections
import contextlib
import errno
import heapq
import importlib.util
import io
import ipaddress
import json
import os
import random
import shutil
import socket
import sys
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
    """A Progress that keeps what it is given."""

    def __init__(self):
        self.lines = []
        self.texts = []

    def update(self, text, force=False):
        if self.texts[-1:] != [text]:
            self.texts.append(text)

    def line(self, text):
        self.lines.append(text)


class FakeConnections:
    """Stands in for Connections while looking for devices: each port answers
    from a table, or with the default."""

    def __init__(self, table, default):
        self.table = table
        self.default = default
        self.flying = []
        self.started = []
        self.waits = []            # (connections in flight, how long to wait for them)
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
        self.flying.append((key, self.table.get(port, self.default), 0.0))
        self.most = max(self.most, len(self.flying))

    def finished(self, wait):
        self.waits.append((len(self.flying), wait))
        done, self.flying = self.flying[:4], self.flying[4:]
        return done


class World:
    """A device, the way there and a clock, to try a scan on any sequence of
    trouble in no time. Stands in for the network: for connections and for
    the socket the pings are sent from."""

    def __init__(self, ports, states=None, default="closed", seed=1, **settings):
        """`states`: {port: state, or a list of them used up one by one, the
        last one repeating}."""
        self.chance = random.Random(seed)
        self.now = self.began = 1000.0
        self.ports = list(ports)
        self.states = dict.fromkeys(self.ports, default)
        self.states.update(states or {})
        for port, state in self.states.items():
            self.states[port] = state if isinstance(state, str) else list(state)
        self.near = True
        self.limit = 2000
        # The way there: how many packets a second it carries and how many
        # may wait, how long it takes, and how many get lost on it anyway.
        self.speed = 1e9
        self.room = 1000
        self.delay = 0.002
        self.loss = 0
        # The device: whether it answers pings, how many pings, refusals and
        # connections of any kind a second, and when it is asleep.
        self.pings = True
        self.take_limit = None
        self.ping_limit = None
        self.refusal_limit = None
        self.asleep = []
        # This phone: when it is without Wi-Fi (None: not checked), whether
        # that gives silence or an error, when iOS pauses the app, and when
        # the user stops the scan.
        self.away = []
        self.mobile = True
        self.paused = []
        self.stop_at = 1e15
        self.locked = False        # its clock stands still meanwhile
        self.silently = False      # pings from before get no error, and no answer
        self.slept = 0.0
        self.slips = 0             # share of connections refused as too many
        # {port: (how many connections it takes, in how many seconds)} before
        # it ignores this phone, until there were no more for that long.
        self.guards = {}
        self.pings_left = 1e9      # how many pings it answers at all
        self.router = None         # when it is shared with other scans
        self.slow = (0, 0)         # how much longer connections take than pings, from and to
        self.woken = 0             # how long after the start it begins to take connections
        self.visits = collections.defaultdict(list)
        for name, value in settings.items():
            assert hasattr(self, name), name
            if name in ("asleep", "away", "paused") and value:
                value = [(self.began + start, self.began + end) for start, end in value]
            setattr(self, name, value)
        self.allowance = {}
        self.free_at = self.now
        self.sockets = []
        self.asked = []            # (time, port) of every try
        self.knocks = []           # the same for heartbeats
        self.pinged = 0
        self.most = 0              # connections in flight
        self.steps = 0

    @classmethod
    def at_random(cls, seed, calm=False):
        """With `calm`, the Wi-Fi may be poor but stays, and so does the
        device."""
        chance = random.Random(seed)
        pick = chance.choice
        ports = list(range(1, pick((2, 30, 101, 400, 1500, 3000))))
        states = pick((("open", "closed", "filtered"), ("closed", "closed", "closed", "open"),
                       ("filtered",) * 30 + ("open",), ("filtered",)))
        near = chance.random() < 0.8

        def moments(lengths):
            found = []
            moment = 0
            for _ in range(pick((0, 1, 1, 2, 4))):
                moment += pick((0.05, 0.5, 2, 5, 20)) * chance.random()
                length = pick(lengths)
                found.append((moment, moment + length))
                moment += length + 0.1
            return found

        settings = {
            "near": near, "limit": pick((16, 64, 250, 2000)), "speed": pick((1e9, 1e9, 8000, 3000, 1000)),
            "room": pick((50, 100, 1000)), "delay": pick((0.002, 0.005, 0.03)) if near else 0.04,
            "loss": pick((0, 0, 0, 0.01, 0.03)), "pings": pick((True, True, False)),
            "ping_limit": pick((None, None, None, 2, 0.4)), "refusal_limit": pick((None, None, None, 250)),
            "take_limit": pick((None,) * 9 + (25,)), "mobile": chance.random() < 0.7, "slips": pick((0, 0, 0.001))}
        if calm:
            settings["away"] = None
        else:
            settings["away"] = moments((0.3, 1, 1.2, 2.5, 5, 9, 1e9))
            settings["asleep"] = moments((0.3, 2, 8, 20, 1e9)) if chance.random() < 0.4 else []
            settings["paused"] = moments((3, 60)) if chance.random() < 0.2 else []
            settings["stop_at"] = 1000 + pick((1e9, 1e9, 1, 5, 15)) * chance.random()
        states = {port: pick(states) for port in ports}
        if chance.random() < 0.15:
            settings["guards"] = {port: pick(((4, 60), (10, 20), (30, 60), (5, 600))) for port in ports
                                  if states[port] == "open" and chance.random() < 0.5}
        return cls(ports, states, seed=seed, **settings)

    @staticmethod
    def within(periods, moment):
        return any(start <= moment < end for start, end in periods or ())

    def tick(self, seconds):
        """Time passes; iOS may pause the app meanwhile."""
        self.now += seconds
        for start, end in self.paused:
            if start <= self.now < end:
                if self.locked:
                    self.slept += end - self.now
                else:
                    self.now = end
                self.paused.remove((start, end))
                for sock in self.sockets:
                    sock.dead = True
                return

    def has_wifi(self):
        return not self.within(self.away, self.now)

    def stop(self):
        self.steps += 1
        assert self.steps < 500000, "the scan does not end"
        return self.now >= self.stop_at

    def may(self, what, limit):
        """Whether the device still answers, when it limits how often."""
        if limit is None:
            return True
        left, since = self.allowance.get(what, (max(1, limit), self.now))
        left = min(max(1, limit), left + (self.now - since) * limit)
        self.allowance[what] = (left - (left >= 1), self.now)
        return left >= 1

    def answer_at(self, what):
        """When the answer to a packet sent now comes back, or None."""
        if not self.has_wifi() or self.within(self.asleep, self.now):
            return None
        waiting = max(0.0, self.free_at - self.now)
        if waiting * self.speed > self.room:
            return None
        self.free_at = max(self.now, self.free_at) + 1 / self.speed
        if self.chance.random() < self.loss:
            return None
        if what == "ping":
            self.pings_left -= 1
            if self.pings_left < 0 or not (self.pings and self.may("ping", self.ping_limit)):
                return None
        if what != "ping" and not self.may("take", self.take_limit):
            return None
        if what == "filtered" or what == "closed" and not self.may("closed", self.refusal_limit):
            return None
        if what != "ping" and self.now - self.began < self.woken:
            return None
        slow = self.chance.uniform(*self.slow) if what != "ping" else 0
        return self.free_at + self.delay * self.chance.uniform(0.8, 2) + slow

    def scan(self):
        """Scans the device. Returns the result, the lines shown, and how it
        ended: None, a problem or "stopped"."""
        result = ps.ScanResult("192.0.2.1", self.ports)
        progress = Quiet()
        sockets = mock.Mock(socket=lambda *_: WorldSocket(self), AF_INET=2, SOCK_DGRAM=2, IPPROTO_ICMP=1)
        with mock.patch.object(ps, "Connections", lambda timeout: WorldConnections(self, timeout)), \
                mock.patch.object(ps, "socket", sockets), mock.patch.object(ps, "connection_limit"), \
                mock.patch.object(ps, "random", self.chance), \
                mock.patch.object(ps, "ROUTER", self.router or ps.Router()), \
                mock.patch.object(ps.time, "monotonic", lambda: self.now), \
                mock.patch.object(ps.time, "time", lambda: self.now + self.slept), \
                mock.patch.object(ps.time, "sleep", self.tick), mock.patch.object(ps.STOP, "check", self.stop):
            try:
                ps.scan_ports(result, self.ports, self.limit, progress, self.near,
                              None if self.away is None else self.has_wifi)
                end = result.problem
            except ps.Stopped:
                end = "stopped"
        self.took = self.now - self.began
        self.texts = progress.texts
        return result, progress.lines, end


class WorldConnections:
    """In place of Connections."""

    def __init__(self, world, timeout):
        self.world = world
        self.timeout = timeout
        self.flying = collections.OrderedDict()   # number -> (key, start, state)
        self.answers = []                         # (time, number), a heap
        self.number = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.cancel()

    def __len__(self):
        return len(self.flying)

    def cancel(self):
        keys = [entry[0] for entry in self.flying.values()]
        self.flying.clear()
        self.answers.clear()
        return keys

    def start(self, address, port, key):
        world = self.world
        world.tick(0.00003)
        state = world.states[port]
        most, seconds = world.guards.get(port, (1e9, 0))
        visits = world.visits[port]
        visits[:] = [moment for moment in visits if world.now - moment < seconds] + [world.now] if seconds else []
        if key != port:            # a heartbeat
            world.knocks.append((world.now, port))
            state = state if isinstance(state, str) else state[-1]
        else:
            world.asked.append((world.now, port))
            if not isinstance(state, str):
                state = state.pop(0) if len(state) > 1 else state[0]
        if not world.has_wifi() and not world.mobile:
            return ps.NO_NETWORK
        if state in (ps.BUSY, ps.NO_NETWORK, ps.UNREACHABLE, ps.DENIED):
            return state
        if world.slips and world.chance.random() < world.slips:
            return ps.BUSY
        if len(visits) > most:
            state = "filtered"
        self.number += 1
        self.flying[self.number] = (key, world.now, state)
        answer = world.answer_at(state)
        if answer is not None:
            heapq.heappush(self.answers, (answer, self.number))
        world.most = max(world.most, len(self.flying))
        return None

    def finished(self, wait):
        world = self.world
        if not self.flying:
            world.tick(0.00001)
            return []
        oldest = next(iter(self.flying.values()))[1]
        until = min(world.now + wait, oldest + self.timeout, *(answer for answer, _ in self.answers[:1]))
        world.tick(max(0.0, until - world.now) + 0.00001)
        done = []
        while self.answers and self.answers[0][0] <= world.now:
            answer, number = heapq.heappop(self.answers)
            if number in self.flying:
                key, start, state = self.flying.pop(number)
                done.append((key, state, answer - start))
        while self.flying:
            number, (key, start, _) = next(iter(self.flying.items()))
            if world.now - start < self.timeout:
                break
            late = world.now - start > self.timeout + 2
            done.append((key, ps.INTERRUPTED if late else ps.FILTERED, world.now - start))
            del self.flying[number]
        return done


class WorldSocket:
    """In place of the socket that pings are sent from."""

    def __init__(self, world):
        self.world = world
        self.replies = []
        self.dead = False
        world.sockets.append(self)

    def setblocking(self, _):
        pass

    def sendto(self, packet, _):
        if self.dead and not self.world.silently:
            raise OSError(errno.EPIPE, "")
        self.world.pinged += 1
        answer = self.world.answer_at("ping") if not self.dead else None
        if answer is not None:
            self.replies.append((answer, b"\0" + packet[1:]))

    def recvfrom(self, _):
        if self.dead or not self.replies or min(self.replies)[0] > self.world.now:
            raise BlockingIOError
        reply = min(self.replies)
        self.replies.remove(reply)
        return reply[1], ("192.0.2.1", 0)

    def close(self):
        if self in self.world.sockets:
            self.world.sockets.remove(self)


class ScanTests(unittest.TestCase):
    def test_states(self):
        world = World(range(1, 101), {22: "open", 80: ["filtered", "open"], 81: "filtered"})
        result, lines, end = world.scan()
        self.assertEqual(result.open_ports(), [22, 80])
        self.assertEqual((result.count("closed"), result.count("filtered")), (97, 1))
        self.assertEqual((len(result.states), end, result.unsure), (100, None, False))
        self.assertIn("22/tcp", lines[0])
        tries = collections.Counter(port for _, port in world.asked)
        self.assertEqual(tries.pop(81), 3)  # once more, as 80 showed that packets get lost
        self.assertEqual(tries.pop(80), 2)
        self.assertEqual(tries.pop(22), 1 + ps.CAREFUL_CONTROLS)  # to see whether it still answers
        self.assertEqual(set(tries.values()), {1})
        # A silent port is tried twice; at first, the common ones first.
        world = World(range(1, 1101), {80: "open"}, "filtered")
        self.assertEqual(world.scan()[0].count("filtered"), 1099)
        tries = collections.Counter(port for _, port in world.asked)
        self.assertEqual((tries.pop(80), set(tries.values())), (1 + ps.CONTROLS, {2}))
        first, second = [port for _, port in world.asked[:1100]], [port for _, port in world.asked[1100:]]
        self.assertEqual(first[:4], [80, 443, 22, 445])
        self.assertNotEqual(second[:2], [80, 443])     # (see test_router_that_takes_few_connections)
        # Nothing at all is fine too.
        self.assertEqual(World([]).scan()[2], None)

    def test_a_hundred_times_faster(self):
        # The scan used to try 128 ports at once for a second each, twice.
        before = 65535 * 2 / 128
        world = World(range(1, 65536), {80: "open", 60123: "open"}, "filtered", limit=4500)
        result = world.scan()[0]
        self.assertEqual((result.open_ports(), len(result.states)), ([80, 60123], 65535))
        self.assertGreater(before / world.took, 100)
        # Each port was tried twice even so.
        self.assertEqual(len(world.asked), 2 * 65533 + 2 + ps.CONTROLS)
        # Without heartbeats nobody knows whether packets get lost.
        world = World(range(1, 20001), {}, "filtered", pings=False, limit=4500)
        world.scan()
        self.assertGreater(40000 / 128 / world.took, 15)
        rates = collections.Counter(int(moment * 4) for moment, _ in world.asked)
        self.assertLess(max(rates.values()) * 4, 1.2 * ps.BLIND_RATE)

    def test_no_bursts(self):
        # A short scan takes half a second a round: losses take a moment to
        # notice.
        world = World(range(1, 1001), {}, "filtered")
        world.scan()
        early = [moment for moment, _ in world.asked if 0.1 < moment - world.began < 0.3]
        self.assertTrue(250 < len(early) < 450, len(early))
        # With few at once, those that time out together are not replaced
        # together.
        world = World(range(1, 3001), {}, "filtered", limit=64)
        world.scan()
        later = [moment for moment, _ in world.asked if moment - world.began > 2]
        self.assertLess(max(collections.Counter(int(moment * 50) for moment in later).values()), 35)

    def test_sleeps_while_there_is_nothing_to_do(self):
        # A device that answers at once, as this phone itself does.
        world = World(range(1, 1001), {}, delay=0.00001)
        world.scan()
        self.assertLess(world.steps / world.took, 3000)

    def test_internet_scans_stay_slow(self):
        # Every unanswered connection fills a place in the router's table for
        # two minutes.
        world = World(range(1, 6001), {443: "open"}, "filtered", near=False, delay=0.04, limit=4500)
        result = world.scan()[0]
        self.assertEqual(result.open_ports(), [443])
        self.assertLessEqual(world.most, 128)
        for start in range(0, int(world.took), 10):
            begun = [moment for moment, _ in world.asked if start <= moment - world.began < start + 120]
            self.assertLessEqual(len(begun), 14500)
        self.assertGreater(world.took, (12000 - 1000) / 110 * 0.95)
        self.assertEqual(world.pinged, 0)
        self.assertLess(len(world.knocks), 1.1 * world.took + 10)
        # A second scan right after it gets no new allowance.
        router = ps.Router()
        begun, now = [], 1000.0
        for _ in range(30):
            world = World(range(1, 501), {}, "filtered", near=False, delay=0.04, router=router)
            world.now = world.began = now
            world.scan()
            begun += [moment for moment, _ in world.asked]
            now = world.now
        for start in range(1000, int(now), 10):
            self.assertLessEqual(len([moment for moment in begun if start <= moment < start + 120]), 14500)
        # But ten minutes later.
        world = World(range(1, 501), {}, "filtered", near=False, delay=0.04, router=router)
        world.now = world.began = now + 600
        world.scan()
        self.assertLess(world.took, 7)
        # Answered ones do not.
        world = World(range(1, 6001), near=False, delay=0.04, limit=4500)
        world.scan()
        self.assertLess(world.took, 10)

    def test_starts_gently(self):
        # Until the device has answered, few packets are held for it.
        world = World(range(1, 2001), pings=False, delay=0.2)
        world.scan()
        early = [moment for moment, _ in world.asked if moment - world.began < 0.15]
        self.assertEqual(len(early), ps.INITIAL_WINDOW)
        self.assertGreater(world.most, 100)

    def test_weak_links(self):
        # Wi-Fi that carries fewer packets than the scan would like to send,
        # or loses some: it slows down, and still finds every open port.
        states = {port: "open" for port in range(7, 8000, 40)}
        missed = 0
        for speed, room, loss in ((8000, 100, 0), (3000, 50, 0), (3000, 1000, 0), (1000, 50, 0),
                                  (1e9, 50, 0.02), (3000, 50, 0.03)):
            for pings in (True, False):
                states[80] = "filtered" if pings else "open"     # to knock on
                world = World(range(1, 8001), states, "filtered", speed=speed, room=room, loss=loss,
                              pings=pings, limit=4500)
                result, _, end = world.scan()
                self.assertIsNone(end)
                missed += len([port for port in states if states[port] == "open" != result.states[port]])
                self.assertLess(world.took, 8 + 5 * 8000 / min(speed, 15000), (speed, room, loss, pings))
        self.assertLessEqual(missed, 5)     # of 2400
        del states[80]
        # Too fast for a long queue looks like a device that answers only now
        # and then.
        world = World(range(1, 20001), {port: "open" for port in range(7, 20000, 100)}, "filtered", speed=1000,
                      room=1000, delay=0.02, limit=4500)
        result = world.scan()[0]
        self.assertEqual((len(result.open_ports()), result.unsure), (200, False))
        # Then it goes no faster than before, for longer each time.
        world = World(range(1, 20001), {port: "open" for port in range(7, 20000, 100)}, "filtered", speed=2000,
                      room=2000, delay=0.02, limit=4500)
        self.assertEqual(len(world.scan()[0].open_ports()), 200)
        self.assertLess(world.took, 45)
        # A queue that holds a second's worth of packets looks like a device
        # that went quiet.
        world = World(range(1, 8001), states, "filtered", speed=1000, room=1000, delay=0.03, limit=4500)
        result, _, end = world.scan()
        self.assertEqual((end, len(result.open_ports())), (None, 200))
        self.assertLess(world.took, 60)

    def test_device_that_limits_refusals(self):
        states = {port: "open" for port in (22, 80, 4444, 5001)}
        world = World(range(1, 8001), states, refusal_limit=250)
        result = world.scan()[0]
        self.assertEqual(result.open_ports(), sorted(states))
        self.assertTrue(result.unsure)      # the rest is not called filtered
        self.assertGreater(result.count("closed"), 500)
        self.assertLess(world.took, 20)
        # The ones that matter most were asked again, slowly.
        self.assertLess(sum(result.states[port] == "filtered" for port in ps.TOP1000 if port <= 8000), 100)

    def test_router_that_takes_few_connections(self):
        # OpenWrt drops all but 25 a second, also for its open ports. So the
        # common ones are asked again, slowly.
        states = {port: "open" for port in (22, 53, 80, 443, 1883, 8080)}
        for ports in (ps.TOP1000, range(1, 65536)):
            world = World(ports, states, take_limit=25)
            result = world.scan()[0]
            self.assertEqual(result.open_ports(), [22, 53, 80, 443, 8080] + [1883] * (1883 in result.open_ports()))
            self.assertTrue(result.unsure)
            self.assertLess(sum(result.states[port] == "filtered" for port in ps.TOP100), 5)
            self.assertLess(world.took, 32)
            tries = collections.Counter(port for _, port in world.asked)
            self.assertGreaterEqual(min(tries[port] for port in ports if result.states[port] == "filtered"), 2)
        # So is one that ignores pings, though there is always another port to
        # knock on.
        world = World(range(1, 20001), {22: "open"}, take_limit=25, pings=False, limit=4500)
        self.assertTrue(world.scan()[0].unsure)
        self.assertLess(world.took, 45)
        # It is noticed in a short scan, and without pings, too.
        missed = 0
        for pings in (True, False):
            for seed in range(20):
                states = dict.fromkeys((22, 80, 443, 8443, 8888), "open")
                world = World(ps.TOP100, states, "filtered", seed, take_limit=25, pings=pings, limit=4500)
                result = world.scan()[0]
                missed += 5 - len(result.open_ports()) if not result.unsure else 0
                self.assertLess(world.took, 9)
        self.assertLessEqual(missed, 2)
        states = {port: "open" for port in (22, 53, 80, 443, 1883, 8080)}

        world = World(ps.TOP1000, states, take_limit=25, near=False, delay=0.04)
        result = world.scan()[0]
        self.assertTrue(result.unsure)
        self.assertLess(sum(result.states[port] == "filtered" for port in ps.TOP100), 5)

        # Looking for signs of life must not use up what it takes.
        world = World(range(1, 3001), {80: "open"}, "filtered", take_limit=25, pings=False, limit=250, delay=0.03)
        result, _, end = world.scan()
        self.assertEqual((end, result.unsure, len(result.states)), (None, True, 3000))
        self.assertLess(world.took, 60)

    def test_common_ports_are_asked_again_first(self):
        clock = mock.patch.object(ps.time, "monotonic", lambda: 1000.0)
        clock.start()
        self.addCleanup(clock.stop)
        scan = ps.PortScan(ps.ScanResult("192.0.2.1", ps.TOP1000), ps.TOP1000, 64, Quiet(), True, None)
        scan.heartbeat = mock.Mock(works=lambda: False, connections_fail=lambda: False, pings=False)
        scan.queue.clear()
        scan.silent = [(port, 0.0) for port in reversed(ps.TOP1000 + [9, 8])]
        scan.answered, scan.late, scan.tries = 100, 50, 1
        scan.round_started = 999.5
        self.assertTrue(scan.next_round())
        self.assertTrue(scan.result.unsure)
        self.assertEqual(list(scan.queue)[:5], [80, 443, 22, 445, 62078])
        self.assertEqual(len(scan.queue), int(ps.GENTLE_TIME * scan.pace.gentle))
        self.assertAlmostEqual(scan.pace.gentle, 80)

    def test_port_that_blocks_this_phone(self):
        # It takes a few connections, then none until there were no more for
        # a while: a rule many use against password guessing. The device is
        # still there.
        for near in (True, False):
            for guard in ((4, 60), (30, 60), (10, 10)) if near else ((4, 60),):
                for others in ({}, {5000: "open", 443: "closed"}, {9443: "open"}):
                    states = {80: "open", 22: "open", **others}
                    guards = dict.fromkeys((22, 80, 9443), guard)
                    world = World(range(1, 10001), states, "filtered", pings=False, guards=guards, near=near,
                                  delay=0.005 if near else 0.04, limit=4500)
                    result, _, end = world.scan()
                    case = near, guard, others
                    self.assertEqual((end, len(result.states)), (None, 10000), case)
                    self.assertEqual(result.open_ports(), sorted(p for p in states if states[p] == "open"), case)
                    self.assertLess(world.took, 45 if near else 210, case)
                    self.assertNotIn(22, [port for _, port in world.knocks])
                    self.assertLessEqual([port for _, port in world.asked].count(22), 4)
                    if 5000 in others:
                        self.assertFalse(result.unsure, case)
                        self.assertLess(world.took, 7 if near else 200, case)
        # Others tell that it takes connections still.
        world = World(ps.TOP1000, {22: "open", 80: "open"}, "filtered", guards={80: (1, 600)}, limit=4500)
        self.assertFalse(world.scan()[0].unsure)
        self.assertLess(world.took, 3)
        # One that has only a login is scanned without knocking.
        for port in (22, 2022):
            world = World(range(1, 10001), {port: "open"}, "filtered", pings=False, guards={port: (4, 60)}, limit=4500)
            result, _, end = world.scan()
            self.assertEqual((result.open_ports(), end, result.unsure), ([port], None, False))
            self.assertEqual(world.knocks, [])
            self.assertEqual([port for _, port in world.asked].count(port), 4)
        # Even so it is noticed when the device falls asleep.
        world = World(range(1, 10001), {2022: "open"}, "filtered", pings=False, asleep=[(1, 1e9)], limit=4500)
        self.assertTrue(world.scan()[0].unsure)
        # It may answer pings all the same.
        world = World(range(1, 65536), {80: "open"}, "filtered", guards={80: (4, 60)}, limit=4500)
        result, _, end = world.scan()
        self.assertEqual((result.open_ports(), end, result.unsure), ([80], None, True))
        self.assertLessEqual(len(world.asked), 2 * 65534 + 1 + ps.CONTROLS)
        self.assertGreaterEqual(len(world.asked), 2 * 65534 + 1)
        self.assertLess(world.took, 16)
        for others in ((443,), (443, 9000)):
            states = dict.fromkeys((80,) + others, "open")
            world = World(range(1, 65536), states, "filtered", guards={80: (4, 60)}, limit=4500)
            result = world.scan()[0]
            self.assertEqual((result.open_ports(), result.unsure), (sorted(states), False))
            self.assertLess(world.took, 12)

    def test_device_that_stops_answering_pings(self):
        for count in (10, 250):
            for states in ({80: "open"}, {22: "open", 99: "closed"}):
                world = World(range(1, 65536), states, "filtered", pings_left=count, limit=4500)
                result, _, end = world.scan()
                self.assertEqual((end, result.count("filtered"), result.unsure), (None, 65535 - len(states), False))
                self.assertLess(world.took, 18)
        # Nothing else is known to answer: no reason to give up.
        for count in (30, 100):
            for states in ({}, {22: "open", 15001: "open"}):
                world = World(range(1, 20001), states, "filtered", pings_left=count, limit=4500)
                result, _, end = world.scan()
                self.assertEqual((end, result.open_ports(), len(result.states)), (None, sorted(states), 20000))
                self.assertTrue(result.unsure and result.pings)
                self.assertLess(world.took, 45)
        # With the other ports closed, a full scan stays quick too.
        world = World(range(1, 65536), {80: "open"}, pings=False, guards={80: (10, 600)}, limit=4500)
        self.assertEqual(world.scan()[0].count("closed"), 65534)
        self.assertLess(world.took, 12)

    def test_short_dropout_costs_little(self):
        # The Wi-Fi is away for a moment while the phone changes to another
        # access point. Then it goes on as fast as before.
        for gap in (0.8, 2.5):
            world = World(range(1, 65536), {80: "open"}, "filtered", asleep=[(2, 2 + gap)], limit=4500)
            result = world.scan()[0]
            self.assertEqual((result.open_ports(), result.unsure), ([80], False))
            self.assertLess(world.took, 25, gap)
        # On slow Wi-Fi, and right at the start, pings are not given up.
        for start, gap, speed in ((5, 1, 2000), (5, 1.4, 5000), (0.1, 1.2, 1e9), (0.05, 0.6, 1e9)):
            world = World(range(1, 20001), {}, "filtered", delay=0.008, loss=0.01, room=100, speed=speed,
                          asleep=[(start, start + gap)], limit=4500)
            self.assertFalse(world.scan()[0].unsure, (start, gap, speed))
        for seed, start, gap, speed in ((0, 0.05, 1, 1e9), (3, 5, 1.4, 2000)):
            world = World(range(1, 20001), {}, "filtered", seed, delay=0.008, loss=0.01, room=100, speed=speed,
                          asleep=[(start, start + gap)], limit=4500)
            self.assertFalse(world.scan()[0].unsure, (start, gap, speed))

    def test_locked_phone(self):
        # Its clock stands still, and the socket for the pings is gone.
        world = World(range(1, 65536), {80: "open", 60123: "open"}, "filtered", paused=[(3, 60)], locked=True,
                      limit=4500)
        result, lines, end = world.scan()
        self.assertEqual((result.open_ports(), result.unsure, end), ([80, 60123], False, None))
        self.assertLess(world.took, 12)
        self.assertGreater(len(world.asked), 2 * 65533 + 2 + ps.CONTROLS + 100)

    def test_long_pause(self):
        # The hour does not count as how long answers take.
        world = World(range(1, 65536), {80: "open"}, "filtered", paused=[(3, 3603)], limit=4500)
        self.assertEqual(world.scan()[0].open_ports(), [80])
        self.assertLess(world.took - 3600, 12)
        # What was on its way then is tried again.
        self.assertGreater(len(world.asked), 2 * 65534 + 1 + ps.CONTROLS + 100)
        # The old socket for pings is no use, whether it says so or not, also
        # when the pause was too short to be noticed.
        for silently, pause in ((True, 60), (False, 60), (False, 0.001)):
            world = World(range(1, 20001), {}, "filtered", paused=[(1, 1 + pause)], silently=silently, limit=4500)
            result = world.scan()[0]
            self.assertEqual((len(result.states), result.unsure), (20000, False))
            self.assertLess(world.took - pause, 8)
        world = World(range(1, 20001), {}, "filtered", asleep=[(0.5, 70)], paused=[(5, 65)], silently=True, limit=4500)
        self.assertFalse(world.scan()[0].unsure)
        self.assertLess(world.took, 85)

    def test_what_is_told_meanwhile(self):
        states = {22: "open", 80: "open", 443: "open"}
        for near in (True, False):
            world = World(range(1, 5001), states, "filtered", near=near, delay=0.005 if near else 0.04, limit=4500)
            world.scan()
            shown = [int(text.split("%")[0]) for text in world.texts if "Checking" not in text]
            self.assertEqual(shown, sorted(shown))
            self.assertEqual((shown[0], shown[-1] > 95), (0, True))
            # Half way, every port was tried once.
            first, later = world.asked[4999][0], world.asked[9900 if near else 7500][0]
            world = World(range(1, 5001), states, "filtered", near=near, delay=0.005 if near else 0.04, limit=4500,
                          stop_at=first)
            result, _, end = world.scan()
            self.assertEqual((end, len(result.states)), ("stopped", 3))
            self.assertTrue(3000 < result.silent <= 4997, result.silent)
            self.assertTrue(30 <= int(world.texts[-1].split("%")[0]) <= 50, world.texts[-1])
            # Later, some were tried twice and the others once.
            world = World(range(1, 5001), states, "filtered", near=near, delay=0.005 if near else 0.04, limit=4500,
                          stop_at=later)
            result, _, end = world.scan()
            self.assertEqual((end, len(result.states) + result.silent), ("stopped", 5000))
            self.assertTrue(1000 < result.silent < 4000, result.silent)
        # Further rounds have a percentage of their own.
        world = World(range(1, 3001), {22: ["filtered", "open"], 80: "open"}, "filtered")
        world.scan()
        again = [int(text.split(":")[1].split("%")[0]) for text in world.texts if "Checking again" in text]
        self.assertEqual((again, len(again) > 5), (sorted(again), True))

    def test_how_long_it_may_take(self):
        for near in (True, False):
            for limit in (172, 1000, 4500):
                world = World(range(1, 20001), {}, "filtered", pings=False, near=near, limit=limit)
                world.scan()
                told = ps.longest_scan(20000, limit, near)
                self.assertTrue(0.75 < told / world.took < 1.1, (near, limit, told, world.took))

    def test_far_scans_do_not_start_over(self):
        # Once more for all the ports would take ten minutes.
        states = {80: ["filtered", "open"], 443: "open", 9000: ["filtered", "filtered", "open"]}
        world = World(range(1, 12001), states, "filtered", near=False, delay=0.04)
        result = world.scan()[0]
        self.assertEqual((result.open_ports(), len(result.states)), ([80, 443, 9000], 12000))
        tries = collections.Counter(port for _, port in world.asked)
        self.assertGreaterEqual(tries[81], 3)
        self.assertEqual(tries[11999], 2)
        # Heartbeats may take almost a second, by satellite.
        world = World(range(1, 2001), {80: "open"}, "filtered", near=False, delay=0.45)
        self.assertFalse(world.scan()[0].unsure)
        self.assertLess(world.took, 80)
        for answers in ("open", ["filtered", "open"]):     # at once, or only in the second round
            world = World(range(1, 12001), {7000: answers}, "filtered", pings=False, near=False, delay=0.04)
            self.assertEqual(world.scan()[0].count("filtered"), 11999)
            self.assertLess(world.took, 240)
        # So it is told when many may have been missed.
        states = {port: "open" for port in range(10, 12000, 40)}
        for seed in range(3):
            world = World(range(1, 12001), states, "filtered", seed, near=False, delay=0.04, loss=0.2)
            self.assertTrue(world.scan()[0].unsure)

    def test_link_that_is_too_slow_unnoticed(self):
        # The device ignores pings and only one port is open, so nothing tells
        # that packets get lost: the second round is slow enough for anything.
        # (In another order, as a device that takes only some of them would take
        # the same again.)
        world = World(range(1, 3001), {80: "open"}, "filtered")
        world.scan()
        first, second = ([port for _, port in tries] for tries in (world.asked[:3000], world.asked[3000:6000]))
        self.assertLess(sum(a == b for a, b in zip(first[1:], second)), 100)
        for speed in (2000, 3000):
            for seed in range(5):
                world = World(range(1, 20001), {15000 + seed: "open"}, "filtered", seed, pings=False, speed=speed,
                              room=50, limit=4500)
                self.assertEqual(world.scan()[0].open_ports(), [15000 + seed])

    def test_device_that_answers_pings_but_few_connections(self):
        # It slows down until connections get through as well.
        states = dict.fromkeys((80, 443, 8123, 14567, 18000), "open")
        for limit in (1000, 3000):
            world = World(range(1, 20001), states, "filtered", take_limit=limit, limit=4500)
            result, lines, _ = world.scan()
            self.assertEqual((result.open_ports(), result.unsure), (sorted(states), False))
            self.assertIn("  It limits connections: going slower.", lines)
            self.assertLess(world.took, 100)
        # There is an end to that, and it is told. Also when the only open
        # port is a login, which is asked three times at most.
        for limit in (25, 200):
            for port in (80, 22):
                states = {port: "open", 14567: "open", 18000: "open"}
                world = World(range(1, 20001), states, "filtered", take_limit=limit, limit=4500)
                result, _, end = world.scan()
                self.assertEqual((result.unsure, end), (True, None))
                self.assertIn(port, result.open_ports())
                self.assertLess(world.took, 35)
                self.assertLessEqual([port for _, port in world.asked + world.knocks].count(22), 8)
        # One that begins to ignore this phone, but not its pings.
        class Guarded(World):
            def answer_at(self, what):
                return super().answer_at(what) if what == "ping" or len(self.asked) < 500 else None

        for hidden in ({}, {15001: "open"}):
            self.assertTrue(Guarded(range(1, 20001), hidden, limit=4500).scan()[0].unsure)
        # The same after the Wi-Fi was away while the device was silent.
        world = World(range(1, 20001), states, "filtered", take_limit=200, limit=4500, asleep=[(0.4, 4)],
                      away=[(3, 5)])
        self.assertTrue(world.scan()[0].unsure)
        # Refusals that are limited are no reason: they hide no open port, and
        # each port is worth a second try.
        chance = random.Random(1)
        states = dict.fromkeys([80] + chance.sample(range(20000, 65000), 200), "open")
        world = World(range(1, 65536), states, refusal_limit=250, loss=0.02, limit=4500)
        result, lines, _ = world.scan()
        self.assertEqual((lines.count("  It limits connections: going slower."), result.unsure), (0, True))
        self.assertGreater(len(result.open_ports()), 198)
        states = dict.fromkeys((80, 443, 8123, 14567, 18000), "open")
        # A connection is tested in place of a ping, not right behind one:
        # where a queue is full, the ping takes the last place.
        world = World(range(1, 20001), states, "filtered", limit=4500)
        pinged = []
        answer_at = world.answer_at
        world.answer_at = lambda what: (pinged.append(world.now) if what == "ping" else None, answer_at(what))[1]
        world.scan()
        self.assertGreater(len(world.knocks), 5)
        for moment, _ in world.knocks:
            self.assertFalse([sent for sent in pinged if abs(sent - moment) < 0.0001])
        # Poor Wi-Fi is no reason to say so.
        for seed in (1, 2, 3):
            world = World(range(1, 20001), states, seed=seed, speed=5000, room=100, limit=4500)
            result, lines, _ = world.scan()
            self.assertFalse(result.unsure)
            self.assertNotIn("  It limits connections: going slower.", lines)
        # One that gets lost is one, even when the same port is asked again
        # several times.
        for port, ports in ((22, ps.TOP100), (80, ps.TOP1000)):
            world = World(ports, {port: ["open", "open", "filtered", "open"]}, "filtered", limit=4500)
            result, lines, _ = world.scan()
            self.assertEqual((result.unsure, len(lines)), (False, 1))
            self.assertLess(world.took, 3)
        unsure = 0
        for seed in range(200):
            world = World(ps.TOP100, {80: "open"}, "filtered", seed, loss=0.02, limit=4500)
            unsure += world.scan()[0].unsure
        self.assertLessEqual(unsure, 3)
        unsure = 0
        for seed in range(200):
            world = World(ps.TOP100, {80: "open"}, "filtered", seed, loss=0.03, pings=False, limit=4500)
            unsure += world.scan()[0].unsure
        self.assertLessEqual(unsure, 2)
        # Those that refuse are not asked more often than it takes.
        world = World(ps.TOP1000, {80: "closed"}, "filtered")
        world.scan()
        self.assertEqual([port for _, port in world.asked].count(80), 5)

    def test_few_ports_are_tried_three_times(self):
        missed, took = 0, []
        for seed in range(300):
            world = World(range(9000, 9005), {9001: "open"}, "filtered", seed, loss=0.1)
            missed += 9001 not in world.scan()[0].open_ports()
            took.append(world.took)
        self.assertLess(missed, 2)
        self.assertLess(sorted(took)[270], 2)
        self.assertLess(max(took), 8)
        # A standard scan as well, on this network.
        for near, count in ((True, 3), (False, 2)):
            world = World(ps.TOP1000, {80: "open"}, "filtered", near=near, delay=0.005 if near else 0.04)
            world.scan()
            self.assertEqual([port for _, port in world.asked].count(81), count)
        # A larger one when heartbeats get lost.
        world = World(range(1, 3001), {80: "open"}, "filtered", loss=0.1, limit=4500)
        world.scan()
        self.assertGreaterEqual([port for _, port in world.asked].count(81), 3)
        # As long as more answer each time there is another round, but not for
        # ever, and then the others are not called filtered.
        states = {port: ["filtered"] * (port % 5) + ["open"] for port in range(1, 1200, 50)}
        world = World(range(1, 1201), {**states, 80: "open", 7: ["filtered"] * 9 + ["open"]}, "filtered")
        result = world.scan()[0]
        self.assertEqual((len(result.open_ports()), result.unsure), (25, True))
        # The one to be sure about a port, also when the first tries were too
        # short for the device: at most one in three hundred may be missed.
        for near, settings in ((True, {"slow": (0.35, 0.6)}), (False, {"delay": 0.36})):
            missed = 0
            for seed in range(300):
                world = World([8123], {8123: "open"}, "filtered", seed, near=near, loss=0.02, **settings)
                missed += not world.scan()[0].open_ports()
                self.assertLess(world.took, 6)
            self.assertLessEqual(missed, 1)
        # Not when the device seems to be off.
        world = World(range(1, 101), {}, "filtered", pings=False)
        world.scan()
        self.assertEqual(len(world.asked), 200)

    def test_connections_slower_than_pings(self):
        # A part of the device that never sleeps answers the pings at once,
        # the rest takes its time.
        states = dict.fromkeys((22, 80, 443, 631, 9100), "open")
        for ports in (ps.TOP100, ps.TOP1000):
            for settings in ({"slow": (0.2, 0.3)}, {"slow": (0.35, 0.5)}, {"slow": (0.5, 0.9)},
                             {"woken": 0.6 if len(ports) == 100 else 1.3}):
                for default in ("closed", "filtered"):
                    world = World(ports, states, default, limit=4500, **settings)
                    result, _, end = world.scan()
                    self.assertEqual((result.open_ports(), end), (sorted(states), None),
                                     (len(ports), settings, default))
                    self.assertLess(world.took, 12)
        # In a full scan this is known from then on.
        states = dict.fromkeys((80, 443, 15000, 17000, 19000), "open")
        for default in ("closed", "filtered"):
            world = World(range(1, 20001), states, default, slow=(0.35, 0.5), limit=4500)
            result, lines, _ = world.scan()
            self.assertEqual((result.open_ports(), result.unsure), (sorted(states), False))
            self.assertIn("  It answers slowly: starting again.", lines)
            self.assertLess(world.took, 18)
        # One with a firewall costs a second more, not a third round.
        world = World(range(1, 65536), {}, "filtered", limit=4500)
        result = world.scan()[0]
        self.assertEqual((len(result.states), result.unsure, result.pings), (65535, False, True))
        self.assertEqual(len(world.asked), 2 * 65535 + ps.PATIENT_PORTS)
        self.assertLess(world.took, 12)
        # What was tried twice before counts when the scan is stopped then.
        world = World(range(1, 5001), {}, "filtered", limit=4500)
        world.scan()
        for moment in (0.2, 0.5, 0.9):
            stopped = World(range(1, 5001), {}, "filtered", limit=4500, stop_at=world.asked[10000][0] + moment)
            result, _, end = stopped.scan()
            self.assertEqual((end, len(result.states) >= 4900), ("stopped", True))

    def test_slow_ways(self):
        # By satellite, answers take longer than heartbeats may take at home.
        for delay in (0.3, 0.45):
            states = dict.fromkeys((22, 80, 443, 8443, 8888), "open")
            world = World(ps.TOP1000, states, "filtered", near=False, delay=delay)
            result, _, end = world.scan()
            self.assertEqual((result.open_ports(), end), (sorted(states), None))
            self.assertLess(world.took, 45)

    def test_device_that_cannot_keep_up(self):
        # It hangs for ten seconds when it gets too many connections a second.
        class Frail(World):
            crashes = 0
            began_at = count = 0

            def answer_at(self, what):
                if what != "ping":
                    if self.now - self.began_at > 0.2:
                        self.began_at, self.count = self.now, 0
                    self.count += 1
                    if self.count > 800 and not self.within(self.asleep, self.now):
                        self.asleep.append((self.now, self.now + 10))
                        self.crashes += 1
                return super().answer_at(what)

        for default in ("filtered", "closed"):
            world = Frail(range(1, 65536), {80: "open", 8123: "open", 50000: "open"}, default, limit=4500)
            result, _, end = world.scan()
            self.assertEqual((result.open_ports(), end, result.unsure), ([80, 8123, 50000], None, False))
            self.assertLessEqual(world.crashes, 3)

    def test_device_that_limits_pings(self):
        # Without a port that answers it goes on as if it ignored them.
        for limit in (1, 10, 20):
            world = World(range(1, 65536), {}, "filtered", ping_limit=limit, limit=4500)
            result, _, end = world.scan()
            self.assertEqual((end, result.unsure, result.pings), (None, True, True))
            self.assertLess(world.took, 70)
        for limit in (0.4, 2, 20):
            world = World(range(1, 3001), {22: "open", 2345: "open"}, "filtered", ping_limit=limit)
            result, _, end = world.scan()
            self.assertEqual((result.open_ports(), end), ([22, 2345], None))
            self.assertLess(world.took, 25, limit)

    def test_device_falls_asleep(self):
        # Silence meanwhile says nothing about its ports.
        states = {port: "open" for port in range(5, 20000, 100)}
        for near, pings in ((True, True), (True, False), (False, False)):
            world = World(range(1, 20001 if near else 2001), {port: state for port, state in states.items()
                                                              if near or port <= 2000},
                          "filtered", asleep=[(0.5, 12)], near=near, pings=pings)
            result, _, end = world.scan()
            self.assertEqual((len(result.open_ports()), end), (200 if near else 20, None))
            self.assertGreater(world.took, 12)
        # It wakes up during the first round: it does not limit its answers.
        for asleep in (0.8, 2, 4):
            states = dict.fromkeys((22, 80, 443, 445, 5000, 7000, 8080, 8443, 40000, 60000), "open")
            world = World(range(1, 65536), states, "filtered", pings=False, asleep=[(0, asleep)], limit=4500)
            result = world.scan()[0]
            self.assertEqual((result.open_ports(), result.unsure), (sorted(states), False))
        # Or it wakes up when all have been tried: none of that counts.
        world = World(range(1, 3001), {port: "open" for port in range(1, 3001, 10)}, "filtered", pings=False,
                      asleep=[(0, 1.5)])
        result = world.scan()[0]
        self.assertEqual((len(result.open_ports()), result.unsure), (300, False))
        # It naps during most of a short scan, or for a moment in a long one.
        for near, count, asleep in ((False, 100, (0.06, 2.2)), (False, 100, (0.06, 1.3)), (True, 100, (0.02, 1.2)),
                                    (False, 3000, (3, 5.5))):
            states = {port: "open" for port in range(0, count, 20) if port}
            world = World(range(1, count + 1), states, "filtered", near=near, delay=0.005 if near else 0.04,
                          pings=near, asleep=[asleep])
            result, _, end = world.scan()
            self.assertEqual((result.open_ports(), result.unsure, end), (sorted(states), False, None),
                             (near, count, asleep))
        # Far away, the first to answer may have woken it up.
        for asleep in (0.3, 2):
            states = {22: "open", 443: "open"}
            world = World(range(1, 8001), states, "filtered", near=False, delay=0.04, asleep=[(0, asleep)])
            result = world.scan()[0]
            self.assertEqual((result.open_ports(), result.unsure), ([22, 443], False))
        # Then the first round is as fast as it would have been.
        world = World(range(1, 20001), {22: "open", 15000: "open"}, "filtered", pings=False, asleep=[(0, 5)],
                      limit=4500)
        self.assertEqual(world.scan()[0].open_ports(), [22, 15000])
        self.assertLess(world.took, 29)
        for ports in ((80, 443, 6001), (443, 5900, 8080), (22, 80, 443)):
            world = World(range(1, 8001), dict.fromkeys(ports, "open"), "filtered", near=False, delay=0.04,
                          asleep=[(0, 0.5)])
            self.assertFalse(world.scan()[0].unsure, ports)
        # iOS pauses the app while the scan waits: the time does not count,
        # and the socket for the pings is a new one.
        world = World(range(1, 20001), {}, asleep=[(0.5, 70)], paused=[(5, 65)])
        result, _, end = world.scan()
        self.assertEqual((result.count("closed"), end), (20000, None))
        # For good: the scan gives up, and says nothing about the rest.
        world = World(range(1, 20001), {}, asleep=[(0.5, 1e9)])
        result, _, end = world.scan()
        self.assertEqual((end, result.count("filtered")), (ps.UNREACHABLE, 0))
        self.assertGreater(result.count("closed"), 100)
        self.assertLess(world.took, 45)

    def test_out_of_descriptors(self):
        result, _, end = World(range(1, 50), {5: ["busy", "busy", "open"]}).scan()
        self.assertEqual((result.open_ports(), len(result.states), end), ([5], 49, None))
        # A shortage passes: the number at once recovers.
        world = World(range(1, 8001), {100: ["busy", "filtered"]}, "filtered", limit=300)
        world.scan()
        self.assertEqual(world.most, 300)
        # Or it does not.
        world = World(range(1, 50), {}, "busy")
        self.assertEqual(world.scan()[2], ps.BUSY)
        self.assertLess(world.took, 5)

    def test_fewer_at_once_when_out_of_descriptors(self):
        # With room for 100, a scan that is allowed 2000 settles near there.
        world = World(range(1, 5001), {}, "filtered", pings=False)
        original = WorldConnections.start
        refused = []

        def start(connections, address, port, key):
            if len(connections.flying) >= 100:
                refused.append(port)
                world.tick(0.00003)
                return ps.BUSY
            return original(connections, address, port, key)

        with mock.patch.object(WorldConnections, "start", start):
            result, _, end = world.scan()
        self.assertEqual((len(result.states), end), (5000, None))
        self.assertLess(len(refused), 60)

    def test_paused_by_ios(self):
        # Attempts cut short when iOS paused the app say nothing about ports.
        ports = {port: "open" for port in range(1, 3000, 7)}
        world = World(range(1, 3001), ports, "filtered", paused=[(0.2, 60), (61, 120)])
        result, lines, end = world.scan()
        self.assertEqual((result.open_ports(), end), (sorted(ports), None))
        self.assertGreater(world.took, 60)
        with mock.patch.object(ps, "PHONE", True):
            world = World(range(1, 3001), {}, paused=[(0.2, 60)])
            lines = world.scan()[1]
        self.assertEqual(lines, ["  (Was paused in the background.)"])
        # A try that was cut short does not count.
        world = World(range(1, 20), {5: ["interrupted", "interrupted", "open"], 6: "interrupted"})
        result = world.scan()[0]
        self.assertEqual((result.open_ports(), result.states[6]), ([5], "filtered"))
        world = World(range(1, 2001), {5: ["interrupted", "interrupted", "open"]}, "filtered")
        self.assertEqual(world.scan()[0].open_ports(), [5])
        self.assertLess(world.took, 2)      # without another round
        # Afterwards it starts gently again: the phone may have forgotten the
        # device's hardware address.
        world = World(range(1, 20001), {}, "filtered", pings=False, paused=[(2, 60)])
        world.scan()
        after = [moment for moment, _ in world.asked if 60 < moment - world.began < 60.4]
        self.assertEqual(len(after), ps.INITIAL_WINDOW)

    def test_device_gone(self):
        world = World(range(1, 1000), {}, "unreachable", pings=False)
        self.assertEqual(world.scan()[2], ps.UNREACHABLE)
        self.assertLess(len(world.asked), 40)
        self.assertEqual(World(range(1, 1000), {}, "denied").scan()[2], ps.DENIED)

    def test_device_goes_quiet(self):
        # Once a device that answered stops, the system refuses at once for
        # a while. The rest of the ports must not count as filtered.
        result, _, end = World(range(1, 1000), {50: ["unreachable"] * 20 + ["open"]}).scan()
        self.assertEqual((result.open_ports(), result.count("closed"), end), ([50], 998, None))
        gone = {port: "unreachable" for port in range(500, 1000)}
        result, _, end = World(range(1, 1000), gone, pings=False).scan()
        self.assertEqual((end, result.count("filtered")), (ps.UNREACHABLE, 0))
        self.assertGreater(result.count("closed"), 10)
        # Two short naps, far apart, are not one long one.
        nap = ["unreachable"] * 3 + ["filtered"]
        world = World(range(1, 5001), {9100: "open", 200: nap, 4800: nap}, "filtered", pings=False, limit=16)
        world.ports.insert(0, 9100)
        self.assertEqual(world.scan()[2], None)
        tried = {port: moment for moment, port in world.asked[:5010]}
        self.assertGreater(tried[4800] - tried[200], ps.GONE_TIME)

    def test_network_lost(self):
        self.assertEqual(World(range(1, 1000), {}, "no network", away=None).scan()[2], ps.NO_NETWORK)
        for mobile in (True, False):
            world = World(range(1, 30001), {}, mobile=mobile, away=[(1, 1e9)])
            result, _, end = world.scan()
            self.assertEqual((end, result.count("filtered")), (ps.NO_NETWORK, 0))
            self.assertGreater(result.count("closed"), 500)

    def test_wifi_comes_back(self):
        for mobile in (True, False):
            world = World(range(1, 30001), {29999: "open"}, mobile=mobile, away=[(1, 6), (7, 9), (9.1, 9.2)])
            result, _, end = world.scan()
            self.assertEqual((end, result.count("closed"), result.open_ports()), (None, 29999, [29999]))
        # "No network" again just after it is back does not end the scan.
        world = World([60], {60: ["no network", "no network", "closed"]}, away=[(0.02, 8)])
        self.assertEqual(world.scan()[0].states, {60: "closed"})

    def test_tries_without_wifi_do_not_count(self):
        for near in (True, False):
            world = World(range(1, 1001), {}, "filtered", pings=False, near=near, delay=0.04, limit=64,
                          away=[(1, 1.4), (2, 2.3)])
            self.assertEqual(world.scan()[2], None)
            tries = collections.Counter(port for moment, port in world.asked if not world.within(world.away, moment))
            self.assertGreaterEqual(min(tries[port] for port in world.ports), 2)

    def test_wifi_that_never_settles(self):
        for mobile in (True, False):
            world = World(range(1, 60001), {}, "filtered", pings=False, mobile=mobile,
                          away=[(0.6 * number, 0.6 * number + 0.3) for number in range(1, 1000)])
            self.assertEqual(world.scan()[2], ps.NO_NETWORK)
            self.assertLess(world.took, 30)

    def test_wifi_goes_while_the_device_is_silent(self):
        world = World(range(1, 3001), {80: "open"}, asleep=[(0.2, 1e9)], away=[(3, 1e9)])
        self.assertEqual(world.scan()[2], ps.NO_NETWORK)
        self.assertLess(world.took, 20)

    def test_waiting_for_wifi_is_explained(self):
        progress = Quiet()
        progress.update = lambda text, force=False: progress.lines.append(text)
        with mock.patch.object(ps.time, "sleep"), mock.patch.object(ps, "LOST_TIME", 0.01):
            self.assertFalse(ps.wait_for_wifi(lambda: False, progress))
        self.assertIn("Waiting for the Wi-Fi", progress.lines[0])

    def test_says_when_unsure(self):
        # Packets keep getting lost however slowly it goes.
        world = World(range(1, 2001), {}, loss=0.45)
        result, _, end = world.scan()
        self.assertIsNone(end)
        self.assertGreater(result.count("filtered"), 0)
        self.assertTrue(result.unsure)
        # Stopped while packets were known to get lost, and more tries to come.
        silent = 0
        for stop in (3.5, 3.6, 3.7, 3.8, 3.9, 4):
            world = World(range(1, 2001), {}, loss=0.45, stop_at=1000 + stop)
            result, _, end = world.scan()
            self.assertEqual((end, result.unsure), ("stopped", True))
            silent += result.count("filtered")
        self.assertGreater(silent, 0)
        # Stopped in the second round, just after the device fell asleep.
        world = World(range(1, 1001), {80: "open"}, ["filtered", "open"], near=False, delay=0.04,
                      asleep=[(2.6, 99)], stop_at=1003.6)
        result, _, end = world.scan()
        self.assertEqual((end, result.count("filtered")), ("stopped", 0))
        self.assertGreater(result.count("open"), 50)

    def test_random_trouble(self):
        # Devices and Wi-Fi that come and go at random (but the same on every
        # run). Whatever happens, and however the scan ends, what it reports
        # must be true, and a scan without a problem complete.
        ends = collections.Counter()
        missed = seen = 0
        for seed in range(400):
            world = World.at_random(seed)
            pauses = [resumed for _, resumed in world.paused]
            result, _, end = world.scan()
            ends[end] += 1
            if end == "stopped":
                self.assertLess(world.now, max([world.stop_at] + pauses) + 3, seed)
            answered = result.count("open") + result.count("closed")
            for port, state in result.states.items():
                truth = world.states[port]
                if state != truth:
                    self.assertEqual(state, "filtered", (seed, port))
                # A device that slept from the start cannot be told from one
                # behind a firewall.
                if answered and truth != "filtered" and not world.take_limit:
                    seen += 1
                    missed += state != truth and not result.unsure
            self.assertEqual(+result.counts, collections.Counter(result.states.values()), seed)
            self.assertEqual(world.sockets, [], seed)
            if end is None:
                self.assertEqual(len(result.states), len(world.ports), seed)
            elif end == ps.NO_NETWORK:
                self.assertTrue(any(back - gone > 5 for gone, back in world.away), seed)
            elif end == ps.UNREACHABLE:
                self.assertTrue(any(back - gone > 15 for gone, back in world.asleep), seed)
            else:
                self.assertEqual(end, "stopped", seed)
        self.assertGreater(min(ends[None], ends["stopped"], ends[ps.NO_NETWORK]), 20, ends)
        self.assertLess(missed / seen, 0.0001, (missed, seen))

    def test_random_links(self):
        # The Wi-Fi may be poor, but the phone and the device stay on it.
        missed = wrong = total = 0
        for seed in range(300):
            world = World.at_random(seed, calm=True)
            result, _, end = world.scan()
            self.assertIsNone(end, seed)
            self.assertEqual(len(result.states), len(world.ports), seed)
            for port, state in result.states.items():
                total += 1
                if state != world.states[port]:
                    self.assertEqual(state, "filtered", (seed, port))
                    if not (world.take_limit and result.unsure):
                        missed += world.states[port] == "open"
                    wrong += world.states[port] == "closed" and not result.unsure
        self.assertLess(missed / total, 0.0002, (missed, total))
        self.assertLess(wrong / total, 0.0002, (wrong, total))


class HeartbeatTests(unittest.TestCase):
    def test_which_port(self):
        heartbeat = ps.Heartbeat("127.0.0.1", False)
        self.addCleanup(heartbeat.__exit__)
        self.assertFalse(heartbeat.works())
        # A printer would print a page, and logins lock this phone out, also
        # when they were moved to another port.
        for port in (9100, 22, 3306, 5900, 3389, 2022):
            heartbeat.answered(port, True)
            self.assertFalse(heartbeat.works())
        self.assertEqual(heartbeat.rare_ports, [22, 3306, 5900, 3389, 2022])
        heartbeat.answered(82, False)
        heartbeat.answered(83, False)
        self.assertEqual(heartbeat.port, 82)
        heartbeat.answered(443, True)        # refusals may be limited
        heartbeat.answered(80, True)
        self.assertEqual(heartbeat.port, 443)
        self.assertTrue(heartbeat.works())
        self.assertEqual(sorted(heartbeat.others), [80, 82, 83])
        # One that was given up may answer after all.
        self.assertTrue(heartbeat.drop_port())
        dropped, heartbeat.port = heartbeat.port, 443
        heartbeat.waiting = True
        heartbeat.answers = [(dropped, 5.0)]
        heartbeat.answered_at = 1.0
        self.assertEqual(heartbeat.back(6.0), (5.0, False))
        self.assertEqual((heartbeat.port, 443 in heartbeat.others), (dropped, True))
        self.assertIsNone(heartbeat.sock)    # no pings to other networks

    def test_answers(self):
        world = World([80], {80: "open"})
        sock = WorldSocket(world)
        with mock.patch.object(ps, "socket", mock.Mock(socket=lambda *_: sock)), mock.patch.object(ps, "DARWIN", True):
            heartbeat = ps.Heartbeat("192.0.2.1", True)
            self.addCleanup(heartbeat.__exit__)
            heartbeat.beat(world.now, True)
            self.assertEqual(heartbeat.heard(world.now), [])
            other = ps.echo_request(heartbeat.identifier ^ 1, heartbeat.number, b"x" * 8)
            sock.replies.insert(0, (world.now, b"\0" + other[1:]))   # for another app
            self.assertEqual(heartbeat.heard(world.now), [])
            right = b"\0" + ps.echo_request(heartbeat.identifier, heartbeat.number, b"x" * 8)[1:]
            with mock.patch.object(sock, "recvfrom", side_effect=[(right, ("192.0.2.9", 0)), BlockingIOError]):
                self.assertEqual(heartbeat.heard(world.now), [])     # from another device
            world.tick(0.1)
            (sent, seconds, counts), = heartbeat.heard(world.now)
            self.assertEqual((sent, counts), (1000.0, True))
            self.assertAlmostEqual(seconds, 0.1)
            self.assertTrue(heartbeat.pings)
            # Lost after a while, or once later ones have come back.
            world.loss = 1
            heartbeat.beat(world.now, True)
            self.assertEqual(heartbeat.heard(world.now + 0.5), [])
            self.assertEqual([seconds for _, seconds, _ in heartbeat.heard(world.now + 1.1)], [None])
            heartbeat.beat(world.now + 1, True)
            world.loss = 0
            world.tick(1.1)
            heartbeat.beat(world.now, True)
            world.tick(0.01)
            ended = heartbeat.heard(world.now)
            self.assertEqual(sorted(seconds is None for _, seconds, _ in ended), [False, True])


class PaceTests(unittest.TestCase):
    def pace(self, near=True):
        self.now = 100.0
        with mock.patch.object(ps, "ROUTER", ps.Router()):
            return ps.Pace(near, self.now)

    def run_for(self, pace, seconds, lost=False):
        until = self.now + seconds
        opened = 0
        while self.now < until:
            self.now += 0.02
            pace.heartbeat(self.now, None if lost else 0.005, True)
            count = pace.allowed(self.now)
            for _ in range(count):
                pace.opened()
            opened += count
        return opened

    def test_speeds_up_and_slows_down(self):
        pace = self.pace()
        self.assertLess(self.run_for(pace, 0.1), 200)
        self.run_for(pace, 2)
        self.assertEqual(pace.rate, ps.TOP_RATE)
        self.assertIsNone(pace.slow_down(self.now))
        start = self.now
        self.run_for(pace, 0.06, lost=True)
        since = pace.slow_down(self.now)
        self.assertTrue(start - 0.1 < since <= start + 0.03)
        self.assertLess(pace.rate, 0.8 * ps.TOP_RATE)
        self.assertIsNone(pace.slow_down(self.now))      # once
        # It stays below the speed that was too much, and after a while
        # without losses tries again: later each time.
        for patience in (2, 4, 8):
            self.run_for(pace, patience - 0.2)
            self.assertTrue(0.6 * ps.TOP_RATE < pace.rate < 0.97 * ps.TOP_RATE, pace.rate)
            self.run_for(pace, 1)
            self.assertEqual(pace.rate, ps.TOP_RATE)
            self.run_for(pace, 0.06, lost=True)
            self.assertIsNotNone(pace.slow_down(self.now))
        # Heartbeats sent before it slowed down are no reason to do so again.
        for _ in range(5):
            pace.heartbeat(start, None, True)
        self.assertFalse(pace.losing())

    def test_lowest_speed(self):
        pace = self.pace()
        for _ in range(20):
            self.run_for(pace, 0.2, lost=True)
            pace.slow_down(self.now)
        self.assertEqual(pace.rate, ps.LEAST_RATE)
        # Losses that began in the round before.
        pace = self.pace()
        self.run_for(pace, 0.2, lost=True)
        pace.forgive(pace.slow_down(self.now))
        self.assertEqual(pace.beats, [])

    def test_how_long_to_wait(self):
        pace = self.pace()
        self.assertEqual((pace.wait(0), pace.wait(1)), (0.5, 1.0))
        for _ in range(50):
            pace.measure(0.005)
        self.assertEqual((pace.wait(0), pace.wait(1)), (0.15, 0.3))
        for _ in range(50):
            pace.measure(0.1)
        self.assertTrue(0.15 <= pace.wait(0) < 0.3, pace.wait(0))
        for _ in range(50):
            pace.measure(3)
        self.assertEqual(pace.wait(0), 1.0)
        self.assertEqual(self.pace(near=False).wait(1), 1.0)

    def test_doubt(self):
        pace = self.pace()
        self.assertAlmostEqual(pace.doubt(0), 0.02)
        self.run_for(pace, 1)
        self.assertAlmostEqual(pace.doubt(0), 0.02)
        start = self.now
        self.run_for(pace, 0.5)
        self.run_for(pace, 0.5, lost=True)
        self.assertTrue(0.35 < pace.doubt(start) < 0.5)
        self.assertTrue(0.2 < pace.doubt(self.now) < 0.3)  # what was learned before still counts
        pace.forgive(start + 0.5)
        self.assertAlmostEqual(pace.doubt(start), 0.02)

    def test_no_bursts(self):
        pace = self.pace()
        self.run_for(pace, 2)
        self.now += 10
        self.assertEqual(pace.allowed(self.now), ps.BURST)
        pace = self.pace(near=False)
        self.assertEqual(pace.allowed(self.now), ps.FAR_BURST)


class ConnectionTests(unittest.TestCase):
    def test_connection_to_itself(self):
        sock = mock.Mock()
        sock.getsockname.return_value = sock.getpeername.return_value = ("127.0.0.1", 50000)
        self.assertEqual(ps.connected(sock), errno.ECONNREFUSED)
        sock.getpeername.return_value = ("127.0.0.1", 50001)
        self.assertEqual(ps.connected(sock), 0)
        sock.getpeername.side_effect = OSError
        self.assertEqual(ps.connected(sock), errno.ETIMEDOUT)
        with ps.Connections(1) as connections, \
                mock.patch.object(ps.socket.socket, "connect_ex", return_value=0), \
                mock.patch.object(ps, "connected", return_value=errno.ECONNREFUSED):
            self.assertEqual(connections.start("127.0.0.1", 9, None), "closed")

    def test_quiet_hosts(self):
        found = {}
        with mock.patch.object(ps, "Connections", FakeConnections({22: "closed"}, "filtered")):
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
        # Beyond the router it goes as slowly as a scan there.
        fake = FakeConnections({}, "filtered")
        clock = mock.Mock(now=1000.0)
        clock.monotonic = lambda: clock.now
        clock.sleep = lambda seconds: setattr(clock, "now", clock.now + seconds + 0.001)
        with mock.patch.object(ps, "Connections", fake), mock.patch.object(ps, "time", clock), \
                mock.patch.object(ps, "ROUTER", ps.Router()):
            ps.find_quiet_hosts(many, found, 500, Quiet(), False)
        self.assertEqual((len(fake.started), found), (254 * len(ps.DISCOVERY_PORTS), {}))
        self.assertLessEqual(fake.most, ps.FAR_CONNECTIONS)
        # It waits for answers when there is no room for more.
        self.assertGreater(min(wait for count, wait in fake.waits if count >= ps.FAR_CONNECTIONS), 0)
        self.assertGreater(clock.now - 1000, (254 * len(ps.DISCOVERY_PORTS) - 1000) / ps.FAR_RATE * 0.95)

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
        with mock.patch.multiple(ps, MOST_WAIT=5.0, LEAST_WAIT=5.0, LEAST_WAIT_FAR=5.0):
            ps.scan_ports(result, [good, bad], 16, Quiet())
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
                            (errno.ENETUNREACH, "no network"), (errno.EMFILE, "busy"), (errno.ENOSPC, "busy"),
                            (errno.EPERM, "denied"), (errno.ETIMEDOUT, "filtered"), (0, "open")):
            with ps.Connections(1) as connections, \
                    mock.patch.object(ps.socket.socket, "connect_ex", return_value=code), \
                    mock.patch.object(ps, "connected", return_value=0):
                self.assertEqual(connections.start("127.0.0.1", 9, None), state)

    def test_too_many_for_the_system(self):
        # The limit on open files was lowered: select() takes no more.
        with ps.Connections(1) as connections, \
                mock.patch.object(ps.socket.socket, "connect_ex", return_value=errno.EINPROGRESS), \
                mock.patch.object(connections.selector, "register", side_effect=ValueError):
            self.assertEqual(connections.start("127.0.0.1", 9, None), "busy")
            self.assertEqual(len(connections), 0)

    def test_apple_systems_are_asked_not_to_wait(self):
        # Without this option, a closed port on the same Wi-Fi takes a second.
        for darwin in (True, False):
            with mock.patch.object(ps, "DARWIN", darwin), ps.Connections(1) as connections, \
                    mock.patch.object(ps.socket.socket, "connect_ex", return_value=errno.EINPROGRESS), \
                    mock.patch.object(connections.selector, "register"), \
                    mock.patch.object(ps.socket.socket, "setsockopt", side_effect=OSError) as option:
                self.assertIsNone(connections.start("127.0.0.1", 9, None))
                self.assertEqual([tuple(call[0]) for call in option.call_args_list],
                                 [(socket.IPPROTO_TCP, 0x104, 0)] if darwin else [])

    def test_connection_limit(self):
        def limit(soft, hard, wanted=4500, refuse=()):
            limits = [soft, hard]

            def change(_, new):
                if new[0] in refuse:
                    raise ValueError("not allowed")
                self.assertEqual(new[1], hard)
                limits[:] = new

            module = mock.Mock(RLIM_INFINITY=-1, getrlimit=lambda _: tuple(limits), setrlimit=change)
            lowest = mock.MagicMock()
            lowest.__enter__.return_value.fileno.return_value = 20
            with mock.patch.dict(sys.modules, resource=module), \
                    mock.patch.object(ps.socket, "socket", return_value=lowest):
                return ps.connection_limit(wanted), limits[0]

        self.assertEqual(limit(256, -1), (4500, 5120))
        self.assertEqual(limit(256, 4096), (4096 - 20 - 256, 4096))
        self.assertEqual(limit(256, 256), (256 - 20 - 64, 256))
        self.assertEqual(limit(256, -1, refuse=(5120, 4096)), (2048 - 20 - 256, 2048))
        self.assertEqual(limit(-1, -1), (4500, -1))
        self.assertEqual(limit(10240, -1), (4500, 10240))
        self.assertEqual(limit(256, -1, wanted=500), (500, 5120))
        self.assertEqual(limit(70, 70), (16, 70))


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
        self.silent = 0
        self.answers_pings = False
        self.problem = None
        self.alive = list(self.NAMES)
        self.main_address = "192.168.100.45"
        self.routes = {}           # to some addresses another way
        self.probed = []         # networks checked for access
        self.stop_names = False  # press Return while names are looked up
        self.interfaces = []
        self.still_there = None  # the last answer to "still on the Wi-Fi?"
        self.near = None         # whether the last scan could go at full speed
        self.unsure = False
        self.hidden = ()         # ports that do not answer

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

        def quiet(addresses, found, limit, progress, near=True):
            self.searched_near = near

        def blocked(network, own=None):
            self.probed.append(str(network))
            return self.blocked.pop(0) if self.blocked else False

        def names(devices, progress):
            if self.stop_names:
                raise module.Stopped()
            for device in devices:
                device.service_name, kind = self.NAMES.get(device.address, ("", ""))
                device.kinds = [kind] if kind else []

        def ports(result, wanted, limit, progress, near=False, on_network=None):
            self.near = near
            result.unsure = self.unsure
            result.silent = self.silent
            result.pings = self.answers_pings
            for number, port in enumerate(wanted):
                if number == self.stop_after:
                    raise module.Stopped()
                result.record(port, "open" if port in (22, 443, 49152) else
                              "filtered" if port in self.hidden else "closed")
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
                mock.patch.object(module, "own_address", lambda to="": self.routes.get(to, self.main_address)), \
                mock.patch.object(module, "ping_sweep", ping), \
                mock.patch.object(module, "find_quiet_hosts", quiet), \
                mock.patch.object(module, "look_up_names", names), \
                mock.patch.object(module, "scan_ports", ports), \
                mock.patch.object(module, "connection_limit", lambda wanted: wanted), \
                mock.patch.object(module.time, "sleep"), \
                mock.patch.object(module, "local_network_blocked", blocked):
            self.assertEqual(module.main([]), 0)
        text = output.getvalue()
        if options.get("narrow", True):
            for line in text.split("\n"):
                self.assertLessEqual(module.text_width(line), 40, repr(line))
        self.assertEqual(answers, [], text)
        return text

    def newest(self):
        """The result that was saved last."""
        with open(os.path.join(self.home, "portscan-results", max(self.saved())), encoding="utf-8") as handle:
            return handle.read()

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
        # Those that gave no answer yet.
        self.silent, self.stop_after = 60000, 500
        text = self.run_menu("4", "192.168.100.7", "", "q")
        self.assertIn("Checked 500 of 65535 ports; 60000 more\ngave no answer so far.", text)
        self.assertIn("2 open ports", text)
        self.assertIn("60000 more gave no answer so far.", self.newest())
        self.stop_after = 0
        text = self.run_menu("4", "192.168.100.7", "", "q")
        self.assertIn("Checked 0 of 65535 ports; 60000 more\ngave no answer so far.", text)
        self.assertNotIn("No open ports", text)

    def test_full_speed_only_on_this_wifi(self):
        for address, near in (("192.168.100.7", True), ("192.168.101.9", True), ("192.168.102.9", False),
                              ("10.9.9.9", False), ("8.8.8.8", False)):
            text = self.run_menu("4", address, "", "q")
            self.assertIs(self.near, near, address)
            self.assertEqual("About 20 min if a firewall hides ports." in text, not near)
            self.assertEqual("could overload your router" in text, not near)
            self.assertEqual("Up to 2 min if a firewall hides ports." in text, near)
            self.assertNotIn("if a firewall hides", self.run_menu("3", address, "", "q"))
        # A VPN that takes over everything.
        self.routes = {"192.168.100.7": "10.8.0.2"}
        self.run_menu("2", "192.168.100.7", "", "q")
        self.assertFalse(self.near)
        self.routes = {}
        # A search is slowed down as well.
        self.run_menu("1", "", "q")
        self.assertTrue(self.searched_near)
        self.run_menu("6", "192.168.200.0/24", "1", "", "6", "192.168.100.0/24", "q")
        self.assertFalse(self.searched_near)
        self.main_address = "192.168.96.45"
        self.detected = self.ps.Detected("192.168.96.45", 24, True)
        self.run_menu("6", "192.168.96.0/20", "1", "", "6", "192.168.96.0/24", "q")  # more than this Wi-Fi
        self.assertFalse(self.searched_near)
        self.run_menu("1", "", "q")
        self.assertTrue(self.searched_near)
        self.main_address = "192.168.100.45"
        # A guess, or the saved network over a VPN or mobile data.
        self.detected = self.ps.Detected("192.168.100.45", 23, False)
        self.run_menu("2", "192.168.100.7", "", "q")
        self.assertFalse(self.near)
        self.run_menu("6", "10.9.9.0/24", "q")
        self.detected = None
        self.run_menu("2", "10.9.9.9", "y", "", "q")
        self.assertFalse(self.near)
        # Wi-Fi that gives out public addresses leads through a router.
        self.detected = self.ps.Detected("203.0.113.5", 24, True)
        self.run_menu("2", "203.0.113.9", "", "q")
        self.assertFalse(self.near)

    def test_missing_answers_are_not_called_filtered(self):
        self.hidden = (80, 81)
        text = self.run_menu("2", "192.168.100.7", "", "q")
        self.assertIn("2 filtered.", text)
        self.assertNotIn("Not every answer", text)
        self.unsure = True
        text = self.run_menu("2", "192.168.100.7", "", "q")
        self.assertIn("2 no answer.", text)
        self.assertIn("Not every answer came through", text)
        self.assertIn(" closed, 2 no answer.", self.newest())
        self.hidden = ()
        text = self.run_menu("2", "192.168.100.7", "", "q")
        self.assertIn(" 0 filtered.", text)
        self.assertNotIn("Not every answer", text)

    def test_everything_hidden(self):
        self.hidden = range(1, 65536)
        self.assertIn("The device may be off, or a firewall may", self.run_menu("5", "1-20", "192.168.100.7", "", "q"))
        self.answers_pings = True
        text = self.run_menu("5", "1-20", "192.168.100.7", "", "q")
        self.assertIn("The device is on (it answers pings), so", text)
        self.assertNotIn("may be off", text)

    def test_scan_problems(self):
        for problem, words in ((self.ps.UNREACHABLE, "did not answer"), (self.ps.DENIED, "blocked the connections"),
                               (self.ps.NO_NETWORK, "Check the Wi-Fi"), (self.ps.BUSY, "Too many connections")):
            self.problem = problem
            self.assertIn(words, self.run_menu("2", "192.168.100.199", "", "q"))
            self.assertNotIn("stopped answering", self.run_menu("2", "192.168.100.199", "", "q"))
        self.assertEqual(self.saved(), [])
        # It was there before.
        self.answers_pings, self.problem = True, self.ps.UNREACHABLE
        text = self.run_menu("2", "192.168.100.199", "", "q")
        self.assertIn("192.168.100.199 stopped answering.", text)
        self.assertIn("Or it blocks this iPhone for a while.", text)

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
