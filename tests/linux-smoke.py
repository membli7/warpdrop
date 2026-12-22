"""Linux integration checks for a local release binary, using only synthetic data."""
import hashlib
import http.client
import io
import os
import pty
import re
import select
import signal
import ssl
import subprocess as sp
import tempfile
import termios
import time
import zipfile
from contextlib import contextmanager
from pathlib import Path

if not __debug__:
    raise SystemExit("Smoke checks require Python assertions, remove -O or PYTHONOPTIMIZE")

exe = str(Path("target/release/warpdrop").resolve())


@contextmanager
def process(*args, **kwargs):
    p = sp.Popen([exe, *args], **kwargs)
    try:
        yield p
    finally:
        if p.poll() is None:
            p.kill()
        p.wait()


def until(fd, marker, seconds=15):
    deadline = time.monotonic() + seconds
    data = b""
    while not re.search(marker, data):
        assert select.select([fd], [], [], max(0, deadline-time.monotonic()))[0], "prompt timeout"
        chunk = os.read(fd, 8192)
        assert chunk, "unexpected exit before prompt"
        data += chunk
    return data


@contextmanager
def offer(*args):
    with process("--quiet", *args, stderr=sp.PIPE) as sender:
        line = until(sender.stderr.fileno(), rb"warpdrop \| code [^\n]+:\d+\r?\n").decode()
        code, port = re.search(r"code (\S+) \| [\d.]+:(\d+)", line).groups()
        yield sender, [code, "--addr", "127.0.0.1:" + port]


def run(*args):
    return sp.run([exe, *args], stdin=sp.DEVNULL, capture_output=True, timeout=30)


def attach_terminal():
    # This single-threaded Linux harness runs the child with the PTY slave
    # already on stdin. Give it a controlling terminal and all three standard
    # streams so Crossterm can query the window even when CI pipes stdout.
    os.login_tty(0)


def consent(key, label):
    with offer("send", "sample") as (sender, peer):
        master, slave = pty.openpty()
        termios.tcsetwinsize(slave, (30, 120))
        try:
            with process("recv", *peer, "--out", label, stdin=slave,
                         preexec_fn=attach_terminal) as recv:
                os.close(slave)
                slave = None
                prompt = until(master, rb"Expires in 90 seconds\.")
                assert b"Incoming folder: sample" in prompt and peer[0].encode() not in prompt
                assert not Path(label).exists()
                start = time.monotonic()
                if key:
                    time.sleep(.12)
                    os.write(master, key)
                accepted = key == b"Y"
                assert (recv.wait(timeout=105) == 0) == accepted
                if not key:
                    assert time.monotonic() - start >= 89
                assert (sender.wait(timeout=10) == 0) == accepted
                if accepted:
                    assert Path(label, "sample/data").read_bytes() == payload
                else:
                    assert not Path(label).exists()
        finally:
            os.close(master)
            if slave is not None:
                os.close(slave)
    print("PASS terminal", label)


def resume():
    big = Path("large")
    with big.open("wb") as f:
        for _ in range(16):
            f.write(payload)
    out = Path("resumed")
    args = ["send", "large", "--chunk-size", "65536", "--streams", "1"]
    with offer(*args) as (_, peer):
        with process("recv", *peer, "--accept", "--out", str(out), stderr=sp.PIPE) as recv:
            end = time.monotonic() + 15
            while time.monotonic() < end:
                states = list(out.glob("*.state"))
                if states and any(states[0].read_bytes()[32:]):
                    break
                time.sleep(.005)
            else:
                raise AssertionError("no saved chunks")
            recv.send_signal(signal.SIGINT)
            assert recv.wait(timeout=12) != 0 and b"cancelled" in recv.stderr.read()
            assert not (out / "large").exists()
    with offer(*args) as (sender, peer):
        result = run("recv", *peer, "--accept", "--out", str(out))
        assert result.returncode == sender.wait(timeout=10) == 0
        count = max(map(int, re.findall(rb"(\d+) resumed", result.stderr)))
        assert count > 0 and list(out.iterdir()) == [out / "large"]
        assert (out / "large").read_bytes() == big.read_bytes()
        print("PASS SIGINT and restart", count, "chunks resumed,", big.stat().st_size, "bytes")


def reject_linked_inbox():
    outside = Path("unused-parent").resolve()
    outside.mkdir()
    alias = Path("downloads-link").resolve()
    alias.symlink_to(outside, target_is_directory=True)
    result = sp.run([exe, "send", "sample", "--web", "--web-loopback",
                     "--allow-web-output", "--honeypot=false", "--web-seconds", "2"],
                    env=dict(os.environ, WARPDROP_DOWNLOADS=str(alias)),
                    stdin=sp.DEVNULL, capture_output=True, timeout=10)
    assert result.returncode == 42 and b"https://" not in result.stderr
    assert not list(outside.iterdir())
    print("PASS linked inbox rejected before directory creation")


def https():
    # Keep synthetic HTTPS sessions and their decoys on the test host.
    args = ("send", "sample", "--web", "--web-loopback")
    result = run(*args)
    assert result.returncode and b"--allow-web-output" in result.stderr
    assert b"https://" not in result.stderr and not Path("Downloads/Warpdrop").exists()
    with process(*args, "--allow-web-output", stderr=sp.PIPE) as server:
        info = until(server.stderr.fileno(), rb"Ctrl\+C to stop\.").decode()
        host, port, token = re.search(r"https://([\d.]+):(\d+)/#([a-f0-9]+)", info).groups()
        assert host == "127.0.0.1", "expected a loopback HTTPS listener"
        fingerprint = re.search(r"SHA-256: ([a-f0-9]+)", info)[1]
        auth = {"Authorization": "Bearer " + token}

        def request(method, path, body=None, headers=None):
            conn = http.client.HTTPSConnection(host, int(port), timeout=15,
                                               context=ssl._create_unverified_context())
            conn.connect()
            try:
                assert hashlib.sha256(conn.sock.getpeercert(True)).hexdigest() == fingerprint
                conn.request(method, path, body, headers or {})
                res = conn.getresponse()
                return res.status, res.read()
            finally:
                conn.close()

        assert request("GET", "/files")[0] == 401
        assert request("GET", "/files", headers=auth)[0] == 200
        assert request("POST", "/file/1", "token=wrong")[0] == 401
        assert request("POST", "/file/1", "token="+token) == (200, payload)
        status, archive = request("POST", "/archive", "token="+token)
        assert status == 200 and zipfile.ZipFile(io.BytesIO(archive)).read("sample/data") == payload
        assert request("POST", "/upload?name=item", payload, auth)[0] == 201
        inbox = Path("Downloads/Warpdrop")
        assert inbox.stat().st_mode & 0o077 == 0
        item, = inbox.glob("*.upload")
        assert len(list(inbox.glob(".warpdrop-canary-*.txt"))) == 1
        assert item.read_bytes() == payload and item.suffix == ".upload"
        for _ in range(2):
            assert request("POST", "/upload?name=sample.txt", b"example", auth)[0] == 201
        copies = list(inbox.glob("*-sample.txt"))
        assert len(copies) == 2 and all(f.read_bytes() == b"example" for f in copies)
        server.send_signal(signal.SIGINT)
        assert server.wait(timeout=10) == 0
        assert not list(inbox.glob(".warpdrop-canary-*.txt")), "canary remained after shutdown"
        print("PASS loopback HTTPS fingerprint, token rejection, file, ZIP, upload, inbox and cleanup")


    with process(*args, "--allow-web-output", "--web-seconds", "2",
                 stderr=sp.PIPE) as short:
        until(short.stderr.fileno(), rb"Ctrl\+C to stop\.")
        start = time.monotonic()
        assert short.wait(timeout=6) == 0 and time.monotonic() - start >= 1.8
        print("PASS HTTPS automatic expiry (2 seconds)")


with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    os.environ["WARPDROP_DOWNLOADS"] = str(Path(tmp) / "Downloads")
    payload = os.urandom(3145984)
    Path("sample").mkdir()
    Path("sample/data").write_bytes(payload)
    assert run("inspect", "sample").returncode == 0
    with offer("send", "sample") as (sender, peer):
        result = run("recv", *peer, "--out", "out")
        assert result.returncode and b"--accept" in result.stderr and not Path("out").exists()
        result = run("recv", *peer, "--accept", "--out", "out")
        assert result.returncode == sender.wait(timeout=10) == 0
        assert peer[0].encode() not in result.stderr
        assert Path("out/sample/data").read_bytes() == payload
        print("PASS unattended consent, receiver privacy and", len(payload), "bytes")
    for dest, opts, reason in [("out", [], b"destination already exists"),
                               ("quota", ["--max-bytes", "1"], b"exceeds --max-bytes")]:
        with offer("send", "sample") as (_, peer):
            result = run("recv", *peer, "--accept", "--out", dest, *opts)
            assert result.returncode and reason in result.stderr
    assert not Path("quota").exists() and Path("out/sample/data").read_bytes() == payload
    print("PASS collision and byte limit")
    with offer("clip", "send", "héllo") as (sender, peer):
        result = run("clip", "recv", *peer)
        assert result.stdout == "héllo".encode() and result.returncode == sender.wait(timeout=10) == 0
        print("PASS UTF-8 text")
    reject_linked_inbox()
    https()
    with offer("send", "sample") as (sender, peer):
        result = run("recv", *peer, "--accept")
        assert result.returncode == sender.wait(timeout=10) == 0
        assert Path("Downloads/Warpdrop/sample/data").read_bytes() == payload
        print("PASS default CLI and browser Downloads/Warpdrop destination")
    resume()
    if os.getenv("WARPDROP_TEST_MDNS") == "1":
        with offer("clip", "send", "discovery") as (sender, peer):
            result = run("clip", "recv", peer[0])
            assert result.stdout == b"discovery" and result.returncode == sender.wait(timeout=10) == 0, result.stderr
            print("PASS same-host mDNS discovery and transfer")
    for key, label in [(b"Y", "yes"), (b"N", "no"), (b"\r", "enter"),
                       (b"\x1b", "escape"), (None, "timeout")]:
        consent(key, label)

