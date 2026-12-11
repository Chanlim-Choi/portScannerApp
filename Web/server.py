#!/usr/bin/env python3
"""Port Scanner web app.

Serves a phone-friendly page and runs scans on this Mac with the same engine
as the iPhone app (Web/build/scanner, built by Web/build.sh). Results stream to
the browser as they arrive (Server-Sent Events). Only standard-library Python
is used, so it runs with the python3 that comes with Xcode.

    python3 Web/server.py                 # serve on port 8770
    python3 Web/server.py --show-password # print the password
    python3 Web/server.py --set-password  # choose your own password

The password is created on first run and kept in
~/Library/Application Support/PortScannerWeb/password. Changing it signs
everyone out, also on a server that is already running.
"""

import argparse
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import select
import signal
import socket
import subprocess
import sys
import threading
import time
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent
STATIC_DIR = HERE / "static"
SCANNER = HERE / "build" / "scanner"
DEFAULT_DATA_DIR = Path.home() / "Library" / "Application Support" / "PortScannerWeb"

STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
    "/apple-touch-icon.png": ("apple-touch-icon.png", "image/png"),
}

COOKIE_NAME = "ps_session"
SESSION_SECONDS = 30 * 24 * 3600
MAX_BODY = 4096
MAX_LINE = 1024 * 1024
MAX_JOBS = 4
MAX_ATTEMPTS = 5
ATTEMPT_WINDOW = 600
HEARTBEAT_SECONDS = 5
SOCKET_TIMEOUT = 30
MAX_CONNECTIONS = 64
MAX_CONNECTIONS_PER_CLIENT = 16

TIMINGS = {"polite", "normal", "aggressive", "insane"}
PRESETS = {"quick", "standard", "all"}
TARGETS_PATTERN = re.compile(r"^[0-9A-Za-z.:,/*%_ -]{1,300}$")
PORTS_PATTERN = re.compile(r"^[0-9, -]{1,200}$")
CIDR_PATTERN = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
}

# macOS values from <netinet/tcp.h>, for Pythons that do not name them.
DARWIN_TCP_KEEPALIVE = 0x10
DARWIN_TCP_KEEPINTVL = 0x101
DARWIN_TCP_KEEPCNT = 0x102


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def write_private(path, text):
    """Writes a file only the current user can read, replacing it atomically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    temporary = path.with_suffix(".tmp")
    descriptor = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(str(temporary), str(path))


def new_password():
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    groups = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4)]
    return "-".join(groups)


def own_host_names(extra):
    """The names this Mac answers to: its Bonjour name (NAME.local) and host name."""
    names = {"localhost"}
    try:
        local = subprocess.run(["scutil", "--get", "LocalHostName"], capture_output=True, text=True, timeout=5).stdout.strip()
        if local:
            names.add(local.lower() + ".local")
    except (OSError, subprocess.TimeoutExpired):
        pass
    host = socket.gethostname().lower().rstrip(".")
    if host:
        names.add(host)
        names.add(host if host.endswith(".local") else host + ".local")
    for name in extra:
        names.add(name.lower().rstrip("."))
    return names


def enable_keepalive(connection):
    """Lets the system notice a phone that vanished from the network."""
    try:
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if sys.platform == "darwin":
            options = (
                (getattr(socket, "TCP_KEEPALIVE", DARWIN_TCP_KEEPALIVE), 20),
                (getattr(socket, "TCP_KEEPINTVL", DARWIN_TCP_KEEPINTVL), 5),
                (getattr(socket, "TCP_KEEPCNT", DARWIN_TCP_KEEPCNT), 3),
            )
        else:
            options = tuple(
                (getattr(socket, name), value)
                for name, value in (("TCP_KEEPIDLE", 20), ("TCP_KEEPINTVL", 5), ("TCP_KEEPCNT", 3))
                if hasattr(socket, name)
            )
        for option, value in options:
            connection.setsockopt(socket.IPPROTO_TCP, option, value)
    except OSError:
        pass


class State:
    """Password, sessions, sign-in attempts and running jobs, shared by all threads."""

    def __init__(self, data_dir):
        self.lock = threading.Lock()
        self.password_file = data_dir / "password"
        self.sessions_file = data_dir / "sessions.json"
        if not self.password_file.exists():
            write_private(self.password_file, new_password() + "\n")
        self.password = ""
        self.password_stamp = None
        self.sessions = {}
        with self.lock:
            self._refresh()
        self.attempts = {}
        self.jobs = 0
        self.processes = {}

    # Password and sessions. Methods starting with _ expect the lock to be held.

    def _stamp(self):
        try:
            info = self.password_file.stat()
            return (info.st_ino, info.st_mtime_ns, info.st_size)
        except OSError:
            return None

    def _refresh(self):
        """Picks up a password changed by --set-password (or by hand). A
        change signs everyone out, so no old cookie survives it."""
        stamp = self._stamp()
        if stamp is None or stamp == self.password_stamp:
            return
        first_load = self.password_stamp is None
        self.password_stamp = stamp
        self.password = self.password_file.read_text(encoding="utf-8").strip()
        if first_load:
            self.sessions = self._load_sessions()
        else:
            self.sessions = {}
            self._save_sessions()

    def _load_sessions(self):
        try:
            stored = json.loads(self.sessions_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        now = time.time()
        if not isinstance(stored, dict):
            return {}
        return {key: expiry for key, expiry in stored.items() if isinstance(expiry, (int, float)) and expiry > now}

    def _save_sessions(self):
        now = time.time()
        self.sessions = {key: expiry for key, expiry in self.sessions.items() if expiry > now}
        write_private(self.sessions_file, json.dumps(self.sessions))

    def check_password(self, attempt):
        with self.lock:
            self._refresh()
            expected = self.password
        try:
            return hmac.compare_digest(attempt.encode("utf-8"), expected.encode("utf-8"))
        except UnicodeEncodeError:
            return False

    def begin_attempt(self, client):
        """Counts a sign-in attempt. False when this address has made too many
        recently; checking and counting happen together, so a burst of
        simultaneous attempts cannot slip past the limit."""
        with self.lock:
            now = time.time()
            recent = [t for t in self.attempts.get(client, []) if now - t < ATTEMPT_WINDOW]
            if len(recent) >= MAX_ATTEMPTS:
                self.attempts[client] = recent
                return False
            recent.append(now)
            self.attempts[client] = recent
            if len(self.attempts) > 1000:
                self.attempts = {key: times for key, times in self.attempts.items() if times and now - times[-1] < ATTEMPT_WINDOW}
            return True

    def attempt_succeeded(self, client):
        with self.lock:
            self.attempts.pop(client, None)

    def create_session(self):
        token = secrets.token_urlsafe(32)
        with self.lock:
            self._refresh()
            self.sessions[hash_token(token)] = time.time() + SESSION_SECONDS
            self._save_sessions()
        return token

    def valid_session(self, token):
        if not token:
            return False
        with self.lock:
            self._refresh()
            expiry = self.sessions.get(hash_token(token))
            return expiry is not None and expiry > time.time()

    def end_session(self, token):
        with self.lock:
            self._refresh()
            if self.sessions.pop(hash_token(token), None) is not None:
                self._save_sessions()

    # Jobs: at most one search and one scan per signed-in browser, and
    # MAX_JOBS in all.

    def start_job(self, key):
        """Stops this browser's previous job of the same kind, then takes a slot."""
        with self.lock:
            previous = self.processes.get(key)
        if previous is not None and previous.poll() is None:
            previous.terminate()
        deadline = time.time() + 3
        while True:
            with self.lock:
                if key not in self.processes:
                    if self.jobs >= MAX_JOBS:
                        return False
                    self.jobs += 1
                    self.processes[key] = None
                    return True
            if time.time() > deadline:
                return False
            time.sleep(0.05)

    def set_process(self, key, process):
        with self.lock:
            self.processes[key] = process

    def finish_job(self, key):
        with self.lock:
            self.processes.pop(key, None)
            self.jobs = max(0, self.jobs - 1)

    def stop_all(self):
        with self.lock:
            running = [process for process in self.processes.values() if process is not None]
        for process in running:
            if process.poll() is None:
                process.terminate()


class Server(ThreadingHTTPServer):
    """Caps how many connections can be open, in all and from one address, so
    idle connections cannot use up the server's threads and files."""

    daemon_threads = True
    request_queue_size = 64

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.count_lock = threading.Lock()
        self.total = 0
        self.per_client = {}

    def process_request(self, request, client_address):
        client = client_address[0]
        with self.count_lock:
            if self.total >= MAX_CONNECTIONS or self.per_client.get(client, 0) >= MAX_CONNECTIONS_PER_CLIENT:
                self.shutdown_request(request)
                return
            self.total += 1
            self.per_client[client] = self.per_client.get(client, 0) + 1
        enable_keepalive(request)
        try:
            super().process_request(request, client_address)
        except Exception:
            self.release(client)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.release(client_address[0])

    def release(self, client):
        with self.count_lock:
            self.total = max(0, self.total - 1)
            remaining = self.per_client.get(client, 1) - 1
            if remaining > 0:
                self.per_client[client] = remaining
            else:
                self.per_client.pop(client, None)


class Handler(BaseHTTPRequestHandler):
    server_version = "PortScannerWeb"
    sys_version = ""
    # Applies to every read and write on the connection; a client that stalls
    # is disconnected instead of holding a thread forever.
    timeout = SOCKET_TIMEOUT
    state = None
    static_cache = {}
    host_names = {"localhost"}

    # --- helpers -----------------------------------------------------------

    def log_message(self, format, *args):
        text = format % args
        path = getattr(self, "path", "")
        if path and "?" in path:
            # Leave scan targets out of the log.
            text = text.replace(path, urlsplit(path).path)
        text = "".join(character if character.isprintable() else "?" for character in text)[:300]
        sys.stderr.write("%s %s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), self.address_string(), text))

    def host_is_allowed(self):
        """Accepts only this Mac's own names and IP addresses, so a web page
        elsewhere cannot reach the server through DNS rebinding."""
        host = self.headers.get("Host", "")
        if not host:
            return False
        if host.startswith("["):
            name = host[1:].split("]", 1)[0]
        else:
            name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        name = name.lower().rstrip(".")
        if name in self.host_names:
            return True
        try:
            ipaddress.ip_address(name)
            return True
        except ValueError:
            return False

    def request_is_same_origin(self):
        """Refuses requests that another site or page made the browser send."""
        site = self.headers.get("Sec-Fetch-Site")
        if site is not None and site not in ("same-origin", "none"):
            return False
        origin = self.headers.get("Origin")
        return origin is None or origin == "http://" + self.headers.get("Host", "")

    def session_token(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        try:
            cookie = SimpleCookie(raw)
        except CookieError:
            return None
        morsel = cookie.get(COOKIE_NAME)
        return morsel.value if morsel else None

    def logged_in(self):
        return self.state.valid_session(self.session_token())

    def send_bytes(self, status, body, content_type, extra_headers=None, cache=False):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache" if cache else "no-store")
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_bytes(status, body, "application/json; charset=utf-8", extra_headers)

    def read_json_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > MAX_BODY:
            return None
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return payload if isinstance(payload, dict) else None

    def query(self):
        values = parse_qs(urlsplit(self.path).query, keep_blank_values=False)
        return {key: items[0] for key, items in values.items() if items}

    # --- requests ----------------------------------------------------------

    def do_GET(self):
        if not self.host_is_allowed():
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Unknown host name."})
            return
        path = urlsplit(self.path).path

        if path in STATIC_FILES:
            name, content_type = STATIC_FILES[path]
            body = self.static_cache.get(name)
            if body is None:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
                return
            self.send_bytes(HTTPStatus.OK, body, content_type, cache=True)
            return

        if not path.startswith("/api/"):
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
            return
        if not self.request_is_same_origin():
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Request refused."})
            return
        if path == "/api/session":
            self.send_json(HTTPStatus.OK, {"loggedIn": self.logged_in()})
            return
        if not self.logged_in():
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Please sign in."})
            return

        if path == "/api/info":
            self.run_info()
        elif path == "/api/discover":
            params = self.query()
            cidr = params.get("cidr")
            if cidr is not None and not CIDR_PATTERN.match(cidr):
                self.stream_error("That is not a network block such as 192.168.1.0/24.")
                return
            self.stream_job(["discover"] + ([cidr] if cidr else []), "discover")
        elif path == "/api/scan":
            params = self.query()
            targets = params.get("targets", "").strip()
            ports = params.get("ports", "standard").strip()
            timing = params.get("timing", "normal")
            skip = "1" if params.get("skip") == "1" else "0"
            if not TARGETS_PATTERN.match(targets):
                self.stream_error("Enter an IP address, host name, range or network block.")
                return
            if ports not in PRESETS and not PORTS_PATTERN.match(ports):
                self.stream_error("Ports must look like 22,80,443 or 1-1024.")
                return
            if timing not in TIMINGS:
                self.stream_error("Unknown speed.")
                return
            self.stream_job(["scan", targets, ports, timing, skip], "scan")
        else:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        if not self.host_is_allowed() or not self.request_is_same_origin():
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Request refused."})
            return
        path = urlsplit(self.path).path
        client = self.client_address[0]

        if path == "/api/login":
            if not self.state.begin_attempt(client):
                self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "Too many tries. Wait 10 minutes, then try again."})
                return
            payload = self.read_json_body()
            password = payload.get("password") if payload else None
            if not isinstance(password, str) or not self.state.check_password(password.strip()):
                time.sleep(1)
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Wrong password."})
                return
            self.state.attempt_succeeded(client)
            token = self.state.create_session()
            cookie = "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Strict" % (COOKIE_NAME, token, SESSION_SECONDS)
            self.send_json(HTTPStatus.OK, {"loggedIn": True}, {"Set-Cookie": cookie})
            return

        if path == "/api/logout":
            token = self.session_token()
            if token:
                self.state.end_session(token)
            cookie = "%s=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" % COOKIE_NAME
            self.send_json(HTTPStatus.OK, {"loggedIn": False}, {"Set-Cookie": cookie})
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

    # --- scanner -----------------------------------------------------------

    def run_info(self):
        try:
            output = subprocess.run([str(SCANNER), "info"], capture_output=True, timeout=10, check=False).stdout
            info = json.loads(output.decode("utf-8").splitlines()[0])
        except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "The scanner is not built. Run Web/build.sh on the Mac."})
            return
        info.pop("event", None)
        self.send_json(HTTPStatus.OK, info)

    def start_stream(self):
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Accel-Buffering", "no")
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()

    def write_event(self, line):
        self.wfile.write(b"data: " + line + b"\n\n")
        self.wfile.flush()

    def write_json_event(self, payload):
        self.write_event(json.dumps(payload).encode("utf-8"))

    def stream_error(self, message):
        self.start_stream()
        self.write_json_event({"event": "error", "message": message})
        self.write_event(b'{"event":"end"}')

    def stream_job(self, arguments, kind):
        if not SCANNER.exists():
            self.stream_error("The scanner is not built. Run Web/build.sh on the Mac.")
            return
        key = (hash_token(self.session_token() or ""), kind)
        if not self.state.start_job(key):
            self.stream_error("Too many searches and scans are running on the Mac. Stop one, or try again in a few seconds.")
            return
        process = None
        try:
            self.start_stream()
            try:
                # The scanner's own stderr goes to the server log.
                process = subprocess.Popen([str(SCANNER)] + arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
            except OSError:
                self.write_json_event({"event": "error", "message": "The scanner could not be started."})
                self.write_event(b'{"event":"end"}')
                return
            self.state.set_process(key, process)

            connection = self.connection
            watch = [process.stdout, connection]
            pending = b""
            reported_error = False
            while True:
                ready, _, _ = select.select(watch, [], [], HEARTBEAT_SECONDS)
                if connection in ready:
                    # The browser sends nothing on this stream, so the socket
                    # becoming readable means it closed (Stop, or the page went
                    # away): end at once instead of at the next write.
                    try:
                        peek = connection.recv(1, socket.MSG_PEEK)
                    except OSError:
                        peek = b""
                    if not peek:
                        return
                    watch = [process.stdout]
                if process.stdout not in ready:
                    if not ready:
                        self.wfile.write(b": still working\n\n")
                        self.wfile.flush()
                    continue
                chunk = os.read(process.stdout.fileno(), 65536)
                if not chunk:
                    break
                pending += chunk
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    if line.strip():
                        reported_error = reported_error or b'"event":"error"' in line
                        self.write_event(line)
                if len(pending) > MAX_LINE:
                    pending = b""
            code = process.wait(timeout=5)
            if code != 0 and not reported_error:
                self.write_json_event({"event": "error", "message": "The scanner stopped unexpectedly. The log on the Mac may say why."})
            self.write_event(b'{"event":"end"}')
        except (OSError, subprocess.TimeoutExpired):
            # The browser went away or stalled; the scanner is stopped below.
            pass
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
            self.state.finish_job(key)


def load_static():
    cache = {}
    for name, _ in STATIC_FILES.values():
        path = STATIC_DIR / name
        if path.exists():
            cache[name] = path.read_bytes()
    return cache


def main():
    parser = argparse.ArgumentParser(description="Port Scanner web app")
    parser.add_argument("--port", type=int, default=8770)
    parser.add_argument("--bind", default="0.0.0.0", help="address to listen on (default: all)")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA_DIR, help="folder for the password and sessions")
    parser.add_argument("--host-name", action="append", default=[], help="another name the page may be opened with")
    parser.add_argument("--show-password", action="store_true", help="print the password and exit")
    parser.add_argument("--set-password", action="store_true", help="choose a new password and exit")
    options = parser.parse_args()

    state = State(options.data)
    if options.show_password:
        print(state.password)
        return
    if options.set_password:
        first = getpass.getpass("New password (at least 10 characters): ").strip()
        if len(first) < 10 or first != getpass.getpass("Again: ").strip():
            sys.exit("Passwords did not match or were too short; nothing changed.")
        write_private(state.password_file, first + "\n")
        write_private(state.sessions_file, "{}")
        print("Password changed. Everyone is signed out, also on a running server.")
        return

    Handler.state = state
    Handler.static_cache = load_static()
    Handler.host_names = own_host_names(options.host_name)
    server = Server((options.bind, options.port), Handler)

    def stop(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    print(
        "%s Port Scanner web app on http://%s:%d (password in %s)"
        % (time.strftime("%Y-%m-%d %H:%M:%S"), options.bind, options.port, state.password_file),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        state.stop_all()
        server.server_close()
        print("%s Stopped." % time.strftime("%Y-%m-%d %H:%M:%S"), flush=True)


if __name__ == "__main__":
    main()
