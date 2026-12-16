"""Synthetic round trip only. Run via phone-test.cjs, which privately consumes stdout."""
import hashlib
import hmac
import http.client
import http.server
import json
from pathlib import Path
import re
import secrets
import socket
import ssl
import ipaddress
import urllib.request
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sample = ("Warpdrop phone test " + secrets.token_hex(12) + "\n").encode()
name = "Warpdrop-test.txt"
received = threading.Event()


def origin(method, path, body=b"", headers=None):
    # Pin the exact ephemeral certificate before sending the local credential.
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=8,
                                       context=ssl._create_unverified_context())
    conn.connect()
    try:
        if hashlib.sha256(conn.sock.getpeercert(True)).hexdigest() != digest:
            raise RuntimeError("Warpdrop certificate mismatch")
        conn.request(method, path, body, headers or {})
        res = conn.getresponse()
        return res.status, res.getheaders(), res.read()
    finally:
        conn.close()


class ProtectedSample:
    """Independent AES-256-GCM keys for one outbound file and one return."""
    def __init__(self, data):
        self.keys = secrets.token_bytes(64)
        self.authorization = "Bearer " + hashlib.sha256(self.keys).hexdigest()
        self.data = data
        self.lock = threading.Lock()
        self.consumed = False
        iv = secrets.token_bytes(12)
        self.packet = iv + AESGCM(self.keys[:32]).encrypt(
            iv, data, b"warpdrop-test-v1/download")

    def accept(self, packet, store):
        if len(packet) != len(self.packet):
            return False
        try:
            plain = AESGCM(self.keys[32:]).decrypt(
                packet[:12], packet[12:], b"warpdrop-test-v1/return")
        except InvalidTag:
            return False
        if not hmac.compare_digest(plain, self.data):
            return False
        with self.lock:
            if self.consumed:
                return False
            self.consumed = True
        store(plain)
        return True


class LimitedServer(http.server.ThreadingHTTPServer):
    """Bound simultaneous handlers and aggregate events without request data."""
    def __init__(self, address, protected, store):
        super().__init__(address, Gateway)
        self.protected = protected
        self.store = store
        self.slots = threading.BoundedSemaphore(8)
        self.events = {"decoys": 0, "denied": 0}
        self.event_lock = threading.Lock()

    def event(self, kind):
        with self.event_lock:
            self.events[kind] += 1
            n = self.events[kind]
            if n & (n - 1) == 0:
                report(phase="security", **self.events)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class Gateway(http.server.BaseHTTPRequestHandler):
    page = Path(__file__).with_name("phone-encrypted.html").read_bytes()

    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def reply(self, code, body=b"", mime="application/octet-stream"):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, no-transform")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; connect-src 'self'; script-src 'unsafe-inline'; "
                         "style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def allowed(self):
        values = self.headers.get_all("Authorization", [])
        return len(values) == 1 and hmac.compare_digest(
            values[0].encode(), self.server.protected.authorization.encode())

    def reject(self):
        if self.path.partition("?")[0] in {"/.env", "/.git/config", "/wp-login.php"}:
            self.server.event("decoys")
            return self.reply(404)
        self.server.event("denied")
        self.reply(403)

    def do_GET(self):
        if self.path == "/":
            return self.reply(200, self.page, "text/html; charset=utf-8")
        if self.path == "/parcel" and self.allowed():
            return self.reply(200, self.server.protected.packet)
        self.reject()

    def do_POST(self):
        length = len(self.server.protected.packet)
        if (self.path != "/return" or not self.allowed()
                or "Transfer-Encoding" in self.headers
                or self.headers.get_all("Content-Length", []) != [str(length)]):
            return self.reject()
        if not self.server.protected.accept(self.rfile.read(length), self.server.store):
            return self.reject()
        self.reply(201)


def store_sample(plain):
    if origin("POST", "/upload?name=" + name, plain, auth)[0] != 201:
        raise RuntimeError("Local store failed")
    received.set()


def stop(p):
    if p and p.poll() is None:
        p.terminate()
        try:
            p.wait(4)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def report(**fields):
    print(json.dumps(fields), flush=True)


def tunnel_url(p):
    def read():
        for line in p.stderr:
            found = re.search(r"https://[a-z0-9-]+\.trycloudflare\.com\b", line)
            if found:
                urls.append(found[0])
                ready.set()
        ready.set()
    urls, ready = [], threading.Event()
    threading.Thread(target=read, daemon=True).start()
    ready.wait(40)
    if not urls:
        raise RuntimeError("No temporary Cloudflare URL")
    return urls[0]


def public_check(url, protected):
    # Use system trust and DNS hostname checks on the phone-facing endpoint.
    host = urllib.parse.urlsplit(url).hostname
    # A brand new name can be negatively cached locally. This lookup affects
    # this check only. TLS still validates the public hostname and chain.
    address = None
    print("Testing", host, file=sys.stderr, flush=True)
    # Give the provider time to publish the newly allocated hostname.
    time.sleep(12)
    for attempt in range(35):
        try:
            if not address:
                try:
                    address = socket.getaddrinfo(host, 443, socket.AF_INET)[0][4][0]
                except socket.gaierror:
                    resolver = ("https://dns.google/resolve" if attempt % 2 else
                                "https://cloudflare-dns.com/dns-query")
                    query = urllib.request.Request(resolver + "?name=" + host + "&type=A",
                                                   headers={"Accept": "application/dns-json"})
                    with urllib.request.urlopen(query, timeout=8) as dns:
                        answers = json.load(dns).get("Answer", [])
                        address = next((a["data"] for a in answers if a["type"] == 1), None)
                if not address or not ipaddress.ip_address(address).is_global:
                    address = None
                    raise ValueError("Waiting for public DNS")
            for path, headers in [("/", {}), ("/parcel", {"Authorization": protected.authorization})]:
                conn = http.client.HTTPSConnection(host, timeout=5)
                try:
                    if address:
                        sock = socket.create_connection((address, 443), timeout=5)
                        conn.sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
                    conn.request("GET", path, headers=headers)
                    res = conn.getresponse()
                    data = res.read()
                    if res.status != 200:
                        raise ValueError(f"HTTP {res.status}")
                    expected = Gateway.page if path == "/" else protected.packet
                    if not hmac.compare_digest(data, expected):
                        raise RuntimeError("Public page or encrypted file mismatch")
                finally:
                    conn.close()
            return
        except (OSError, ValueError, http.client.HTTPException) as err:
            print(type(err).__name__,str(err)[:120],file=sys.stderr,flush=True)
            time.sleep(2)
    raise RuntimeError("Public TLS or encrypted sample check failed")


if __name__ == "__main__":
    if sys.stdout.isatty() or sys.argv[1:] != ["--public-synthetic-test"]:
        sys.exit("Launch via tools/phone-test.cjs --public-synthetic-test")
    home = Path.home() / "warpdrop-check-dec16"
    binary = Path(__file__).resolve().parents[1] / "target/linux-x86_64/warpdrop"
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, name).write_bytes(sample)
        started = time.monotonic()
        server = subprocess.Popen([binary, "send", name, "--web", "--web-loopback",
                                   "--allow-web-output"], cwd=tmp, stderr=subprocess.PIPE, text=True)
        tunnel = gateway = None
        try:
            info = ""
            for line in server.stderr:
                info += line
                if "Ctrl+C to stop." in line:
                    break
            if "Ctrl+C to stop." not in info:
                raise RuntimeError("Local server failed to start")
            port, key = re.search(r"https://127\.0\.0\.1:(\d+)/#([a-f0-9]{64})", info).groups()
            port = int(port)
            digest = re.search(r"SHA-256: ([a-f0-9]{64})", info)[1]
            inbox = Path(re.search(r"Inbox: (.+)", info)[1])
            auth = {"Authorization": "Bearer " + key}
            form = ("token=" + key).encode()
            if origin("POST", "/file/0", form)[2] != sample:
                raise RuntimeError("Local sample mismatch")
            protected = ProtectedSample(sample)
            gateway = LimitedServer(("127.0.0.1", 0), protected, store_sample)
            threading.Thread(target=gateway.serve_forever, daemon=True).start()
            tunnel = subprocess.Popen([home / "cloudflared", "tunnel", "--no-autoupdate",
                                       "--protocol", "http2", "--url",
                                       "http://127.0.0.1:" + str(gateway.server_port)],
                                      stderr=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True)
            url = tunnel_url(tunnel)
            public_check(url, protected)
            report(phase="ready", link=url + "/#" + protected.keys.hex(), expires=time.time()+895-(time.monotonic()-started))
            while time.monotonic()-started < 895 and server.poll() is None and tunnel.poll() is None:
                if received.wait(1):
                    for f in inbox.glob("*-" + name):
                        if f.is_file() and not f.is_symlink() and f.stat().st_size == len(sample) and f.read_bytes() == sample:
                            report(phase="matched", filename=f.name)
                            time.sleep(2)
                            break
                    break
        finally:
            stop(tunnel)
            if gateway:
                gateway.server_close()
            stop(server)

