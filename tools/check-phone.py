"""Local interoperability check. Never starts a tunnel or writes to Downloads."""
import argparse
import http.client
import json
import importlib.util
import os
import tempfile
import re
from contextlib import contextmanager
import subprocess
import threading
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
mode = parser.add_mutually_exclusive_group()
mode.add_argument("--binary", type=Path, help="Linux Warpdrop executable for pinned HTTPS")
mode.add_argument("--gateway-only", action="store_true",
                  help="use a synthetic inbox and skip the Rust HTTPS server")
args = parser.parse_args()
if not __debug__:
    parser.error("checks require Python assertions, remove -O or PYTHONOPTIMIZE")

tools = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("phone", tools / "phone-test.py")
phone = importlib.util.module_from_spec(spec)
spec.loader.exec_module(phone)
data = phone.sample
protected = phone.ProtectedSample(data)


@contextmanager
def local_backend():
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, phone.name).write_bytes(data)
        binary = args.binary.resolve() if args.binary else tools.parent / "target/linux-x86_64/warpdrop"
        if not binary.is_file():
            parser.error(f"missing Warpdrop executable at {binary}. Build and install it for the HTTPS test.")
        env = dict(os.environ, WARPDROP_DOWNLOADS=tmp)
        proc = subprocess.Popen([binary, "send", phone.name, "--web", "--web-loopback",
                                 "--web-seconds", "40", "--allow-web-output"],
                                cwd=tmp, env=env, stderr=subprocess.PIPE, text=True)
        try:
            info = ""
            for line in proc.stderr:
                info += line
                if "Ctrl+C to stop." in line:
                    break
            port, token = re.search(r"127\.0\.0\.1:(\d+)/#([a-f0-9]{64})", info).groups()
            phone.port = int(port)
            phone.auth = {"Authorization": "Bearer " + token}
            phone.digest = re.search(r"SHA-256: ([a-f0-9]{64})", info)[1]
            assert phone.origin("POST", "/file/0", ("token="+token).encode())[2] == data
            yield Path(tmp, "Warpdrop"), phone.store_sample
        finally:
            phone.stop(proc)


@contextmanager
def synthetic_backend():
    """Exercise the browser and gateway without launching any Warpdrop process."""
    with tempfile.TemporaryDirectory() as tmp:
        inbox = Path(tmp)
        canary = inbox / (".warpdrop-canary-" + "a" * 32 + ".txt")
        canary.write_text("c" * 64, encoding="ascii")

        def store(plain):
            with (inbox / ("b" * 16 + "-" + phone.name)).open("xb") as item:
                item.write(plain)
            phone.received.set()

        yield inbox, store
        assert canary.read_bytes() == b"c" * 64


backend = synthetic_backend if args.gateway_only else local_backend
with backend() as (inbox, store), phone.LimitedServer(
        ("127.0.0.1", 0), protected, store) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        for route, status in [("/.env", 404), ("/.git/config", 404),
                              ("/wp-login.php", 404), ("/parcel", 403), ("/files", 403)]:
            c = http.client.HTTPConnection(*server.server_address, timeout=3)
            c.request("GET", route)
            response = c.getresponse()
            assert response.status == status and response.read() == b""
            c.close()
        assert server.events == {"decoys": 3, "denied": 2}
        fixture = {"base": "http://127.0.0.1:" + str(server.server_port),
                   "sample": data.decode(), "keys": protected.keys.hex()}
        subprocess.run(["node", tools / "check-phone.mjs"], input=json.dumps(fixture),
                       text=True, timeout=20, check=True)
        # The running server keeps one canary until shutdown.
        canary, = inbox.glob(".warpdrop-canary-*.txt")
        assert re.fullmatch(r"\.warpdrop-canary-[0-9a-f]{32}\.txt", canary.name)
        assert not canary.is_symlink() and canary.is_file()
        item, = (p for p in inbox.iterdir() if p != canary)
        assert re.fullmatch(r"[0-9a-f]{16}-" + re.escape(phone.name), item.name)
        assert not item.is_symlink() and item.is_file()
        assert phone.received.is_set() and item.read_bytes() == data
        assert server.events == {"decoys": 3, "denied": 6}
        assert not phone.ProtectedSample(data).accept(protected.packet, store)
    finally:
        server.shutdown()

if args.gateway_only:
    print("PASS loopback gateway and synthetic inbox only. Rust HTTPS and device checks skipped.")
else:
    print("PASS private decoy counters, credential checks, single matching delivery through pinned Warpdrop HTTPS")
