#!/usr/bin/env python3
"""Temporary two-host tunnel benchmark for Linux. Run --help on the Iran host."""
import argparse
import errno
import ssl
import base64
import contextlib
import re
import hashlib
import hmac
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import secrets
import select
import shlex
import shutil
import socket
import socketserver
import statistics
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
import zipfile

REPOS = {"backhaul": "Musixal/Backhaul", "backpack": "AminMGMT/BackPack",
         "rathole": "rathole-org/rathole"}
MODES = {"backhaul": ["tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux", "udp"],
         "backpack": ["tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux", "udp", "kcp", "quic"],
         "rathole": ["tcp", "websocket", "noise", "tls"]}
LOOP = "127.0.0.1"


def fetch(url, limit):
    with urllib.request.urlopen(url, timeout=25) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("release exceeds download limit")
    return data


def engine(name, folder):
    installed = shutil.which(name)
    if installed:
        return os.path.abspath(installed)
    target = folder / name
    if target.exists():
        return str(target)
    if name not in REPOS:
        raise ValueError("custom executable missing from PATH: " + name)
    cpu = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    release = json.loads(fetch("https://api.github.com/repos/" + REPOS[name] +
                               "/releases/latest", 3_000_000))
    asset_name = name + "_linux_" + cpu + ".tar.gz"
    if name == "rathole":
        triple = {"amd64": "x86_64", "arm64": "aarch64"}[cpu]
        choices = ["rathole-" + triple + "-unknown-linux-" + abi + ".zip"
                   for abi in ("musl", "gnu")]
    else:
        choices = [asset_name]
    assets = {x["name"]: x for x in release["assets"]}
    asset = next((assets[x] for x in choices if x in assets), None)
    if not asset:
        raise ValueError("no matching release asset: " + ", ".join(choices))
    blob = fetch(asset["browser_download_url"], 96 << 20)
    if asset.get("digest") and asset["digest"] != "sha256:" + hashlib.sha256(blob).hexdigest():
        raise ValueError("release digest mismatch")
    if asset["name"].endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            member = next(m for m in archive.infolist() if Path(m.filename).name == name)
            with archive.open(member) as f:
                data = f.read(128 << 20)
    else:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
            member = next(m for m in archive if m.isfile() and Path(m.name).name == name)
            with archive.extractfile(member) as f:
                data = f.read(128 << 20)
    target.write_bytes(data)
    target.chmod(0o700)
    return str(target)


class Peer:
    def __init__(self, folder):
        self.folder = folder
        self.proc = None
        self.log = None
        self.cache = {}

    def prepare(self, name):
        if name not in self.cache:
            self.cache[name] = engine(name, self.folder)
        return self.cache[name]

    def start(self, name, config, args):
        self.stop()
        path = self.folder / "test.toml"
        path.write_text(config)
        self.log = open(self.folder / "engine.log", "w+")
        cmd = [self.prepare(name)] + [str(path) if a == "{config}" else a for a in args]
        self.proc = subprocess.Popen(cmd, cwd=self.folder, stdin=subprocess.DEVNULL,
                                     stdout=self.log, stderr=subprocess.STDOUT,
                                     env=dict(os.environ, SSL_CERT_FILE=str(self.folder / "root.pem"))
                                     if (self.folder / "root.pem").exists() else None)

    def trust(self, cert):
        (self.folder / "root.pem").write_text(cert)

    def stop(self):
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
            self.proc = None
        if self.log:
            self.log.close()
            self.log = None

    def tail(self):
        path = self.folder / "engine.log"
        if not path.exists():
            return ""
        with path.open("rb") as f:
            f.seek(max(0, path.stat().st_size - 1000))
            return f.read().decode(errors="replace").strip()


def receive(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("short reply")
        data.extend(chunk)
    return bytes(data)


def agent(reader=None, writer=None, pair=None):
    reader = reader or sys.stdin
    writer = writer or sys.stdout
    key = secrets.token_bytes(32)

    class TCP(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(3)
            try:
                data = receive(self.request, 32)
                self.request.sendall(hmac.digest(key, data, "sha256"))
            except OSError:
                pass

    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            if len(data) == 32:
                sock.sendto(hmac.digest(key, data, "sha256"), self.client_address)

    with tempfile.TemporaryDirectory() as tmp, socketserver.ThreadingTCPServer((LOOP, 0), TCP) as tcp, socketserver.UDPServer((LOOP, 0), UDP) as udp:
        peer = Peer(Path(tmp))
        for srv in (tcp, udp):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        print(json.dumps([key.hex(), tcp.server_address[1], udp.server_address[1]]), file=writer, flush=True)
        try:
            for line in reader:
                try:
                    op, args = json.loads(line)
                    if pair:
                        validate_action(op, args, *pair, {"tcp": tcp.server_address[1], "udp": udp.server_address[1]})
                    method = {"prepare": peer.prepare, "start": peer.start, "stop": peer.stop, "tail": peer.tail, "trust": peer.trust}[op]
                    result = {"ok": method(*args)}
                except Exception as exc:
                    result = {"error": str(exc) or type(exc).__name__}
                print(json.dumps(result), file=writer, flush=True)
        finally:
            peer.stop()


def reply(proc, timeout):
    if not isinstance(proc, Session) and not select.select([proc.stdout], [], [], timeout)[0]:
        raise RuntimeError("SSH agent response timed out")
    line = proc.stdout.readline()
    if not line:
        raise RuntimeError("SSH session closed")
    return json.loads(line)


def probe(port, key, proto, timeout):
    data = secrets.token_bytes(32)
    started = time.monotonic()
    typ = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    with socket.socket(type=typ) as sock:
        sock.settimeout(timeout)
        sock.connect((LOOP, port))
        sock.sendall(data)
        answer = receive(sock, 32) if proto == "tcp" else sock.recv(256)
    if not hmac.compare_digest(answer, hmac.digest(key, data, "sha256")):
        raise OSError("wrong endpoint")
    return round(1000 * (time.monotonic() - started), 2)


def builtins():
    for name, modes in MODES.items():
        for mode in modes:
            payloads = ["tcp", "udp"] if name in ("backpack", "rathole") else ["tcp"]
            if name == "backhaul" and mode == "tcp":
                payloads = ["tcp", "udp"]
            if name == "backhaul" and mode == "udp":
                payloads = ["udp"]
            for payload in payloads:
                args = ["-c", "{config}"]
                base = 'transport = "' + mode + '"\ntoken = "{token}"\n'
                server = '[server]\nbind_addr = "0.0.0.0:{port}"\n' + base
                server += 'ports = ["127.0.0.1:{entry}=127.0.0.1:{echo}"]\n'
                client = '[client]\nremote_addr = "{iran}:{port}"\n' + base
                if name != "rathole" and mode.startswith("wss"):
                    server += 'tls_cert = "cert.pem"\ntls_key = "private.pem"\n'
                if name != "rathole" and payload == "udp":
                    server += "accept_udp = true\n"
                if name == "rathole":
                    args = ["{config}"]
                    def config(side, addr, service):
                        s = '[' + side + ']\n' + addr + '\ndefault_token = "{token}"\n'
                        s += '[' + side + '.transport]\ntype = "' + mode + '"\n'
                        if mode == "websocket":
                            s += '[' + side + '.transport.websocket]\ntls = false\n'
                        if mode == "noise":
                            field = 'local_private_key = "{private_key}"' if side == "server" else 'remote_public_key = "{public_key}"'
                            s += '[' + side + '.transport.noise]\n' + field + '\n'
                        if mode == "tls":
                            tls = 'pkcs12 = "identity.pfx"\npkcs12_password = "{token}"' if side == "server" else 'trusted_root = "root.pem"\nhostname = "bench.test"'
                            s += '[' + side + '.transport.tls]\n' + tls + '\n'
                        return s + '[' + side + '.services.bench]\ntype = "' + payload + '"\n' + service
                    server = config("server", 'bind_addr = "0.0.0.0:{port}"', 'bind_addr = "127.0.0.1:{entry}"')
                    client = config("client", 'remote_addr = "{iran}:{port}"', 'local_addr = "127.0.0.1:{echo}"')
                yield dict(name=name+"/"+mode+"/"+payload, engine=name, payload=payload,
                           server=server, client=client, args=args)


def identity(folder):
    cert = str(Path(folder) / "session.pem")
    key = str(Path(folder) / "session.key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=tunnelbench", "-keyout", key,
                    "-out", cert], check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(cert).read_text())).hexdigest()
    return context, fingerprint


def pinned(sock, fingerprint):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    tls = ctx.wrap_socket(sock, server_hostname="tunnelbench")
    if not hmac.compare_digest(hashlib.sha256(tls.getpeercert(True)).hexdigest(), fingerprint):
        tls.close()
        raise ValueError("The pairing code does not match this server.")
    return tls


def listener(port):
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("", port))
        sock.listen(12)
    except BaseException:
        sock.close()
        raise
    return sock


@contextlib.contextmanager
def random_ports(control=False):
    for _ in range(100):
        with contextlib.ExitStack() as stack:
            port = 20000 + secrets.randbelow(45000)
            try:
                tcp = stack.enter_context(listener(port))
                udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                udp.bind(("", port))
                coordination = stack.enter_context(listener(port+1)) if control else None
            except OSError as exc:
                if exc.errno == errno.EADDRINUSE:
                    continue
                raise
            yield port, tcp, udp, coordination
            return
    raise OSError("Could not find a free test port.")


def show_pairing(mode, port, fingerprint, secret):
    print(f"Test port: {port} TCP/UDP", flush=True)
    if mode == "1":
        print(f"Control port: {port+1} TCP", flush=True)
    print("Pairing code for the server outside Iran:", f"{mode}.{port}.{fingerprint}.{secret.hex()}", flush=True)


def parse_code(code, mode):
    parts = code.strip().split(".")
    if len(parts) != 4 or parts[0] != mode:
        raise ValueError("The pairing code is incomplete or belongs to a different test.")
    _, port, fingerprint, secret = parts
    if not (re.fullmatch("[0-9]{1,5}", port) and 1 <= int(port) <= 65534
            and re.fullmatch("[0-9a-f]{64}", fingerprint) and re.fullmatch("[0-9a-f]{32}", secret)):
        raise ValueError("Invalid pairing code.")
    return int(port), fingerprint, bytes.fromhex(secret)


class Session:
    def __init__(self, sock):
        self.sock = sock
        self.stdin = sock.makefile("w")
        self.stdout = sock.makefile("r")

    def __enter__(self):
        return self

    def close(self):
        self.stdin.close()
        self.stdout.close()
        self.sock.close()

    def __exit__(self, *exc):
        self.close()


def validate_action(op, args, host, port, echo_ports):
    if op in ("tail", "stop") and not args:
        return
    if op == "prepare" and len(args) == 1 and args[0] in REPOS:
        return
    if op == "trust" and len(args) == 1 and len(args[0]) < 8192:
        ssl.PEM_cert_to_DER_cert(args[0])
        return
    if op == "start" and len(args) == 3:
        exe, cfg, argv = args
        for p in builtins():
            if exe != p["engine"] or argv != p["args"]:
                continue
            # Only the compiled-in client configuration may run on a paired peer.
            template = p["client"].format(iran=host, port=port, echo=echo_ports[p["payload"]],
                                          token="TOKENPLACEHOLDER", public_key="KEYPLACEHOLDER")
            pattern = re.escape(template).replace("TOKENPLACEHOLDER", "[a-f0-9]{48}")
            pattern = pattern.replace("KEYPLACEHOLDER", "[A-Za-z0-9+/]{43}=")
            if re.fullmatch(pattern, cfg):
                return
    raise ValueError("unsupported paired test request")


def run_paired(mode, role, host):
    if role == "2":
        port, fingerprint, secret = parse_code(input("Enter the pairing code from the Iran server: "), mode)
        if mode == "2":
            direct_client(host, port, fingerprint, secret)
            return
        with socket.create_connection((host, port+1), 12) as raw, pinned(raw, fingerprint) as sock:
            sock.settimeout(360)
            sock.sendall(secret)
            print("Connected to the Iran server. Results will appear there.", flush=True)
            with Session(sock) as session:
                agent(session.stdout, session.stdin, (host, port))
        return
    if mode == "2":
        direct_server()
        return
    with tempfile.TemporaryDirectory() as tmp, random_ports(control=True) as ports:
        port, tcp, udp, listen = ports
        ctx, fingerprint = identity(tmp)
        secret = secrets.token_bytes(16)
        show_pairing("1", port, fingerprint, secret)
        while True:
            raw, _ = listen.accept()
            try:
                raw.settimeout(8)
                sock = ctx.wrap_socket(raw, server_side=True)
                try:
                    if not hmac.compare_digest(receive(sock, len(secret)), secret):
                        raise ValueError("invalid code")
                except BaseException:
                    sock.close()
                    raise
                break
            except (ValueError, OSError):
                raw.close()
        tcp.close()
        udp.close()
        sock.settimeout(180)
        main(["--iran", host, "--port", str(port)], Session(sock))


def headers(sock):
    data = bytearray()
    while len(data) < 4096:
        data.extend(receive(sock, 1))
        if data.endswith(b"\r\n\r\n"):
            lines = data.decode("ascii").split("\r\n")
            fields = {}
            for line in lines[1:]:
                if line:
                    k, v = line.split(":", 1)
                    fields[k.lower()] = v.strip()
            return lines[0], fields
    raise ValueError("oversized upgrade request")


def ws_accept(key):
    return base64.b64encode(hashlib.sha1((key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()


def masking(data, mask):
    return bytes(b ^ mask[i % 4] for i, b in enumerate(data))


def signed(key, label, challenge):
    return hmac.digest(key, label + challenge, "sha256")


def response(key, packet):
    challenge, proof = packet[:32], packet[32:]
    if len(packet) != 64 or not hmac.compare_digest(signed(key, b"probe", challenge), proof):
        raise ValueError("invalid challenge")
    return signed(key, b"reply", challenge)


def direct_stream(raw, ctx, secret):
    with raw:
        raw.settimeout(3)
        secure = raw.recv(1, socket.MSG_PEEK) == b"\x16"
        with (ctx.wrap_socket(raw, server_side=True) if secure else contextlib.nullcontext(raw)) as sock:
            first = receive(sock, 1)
            if first == b"B":
                sock.sendall(response(secret, receive(sock, 64)))
                return
            if first != b"G":
                return
            line, fields = headers(sock)
            if "G"+line != "GET /bench HTTP/1.1" or fields.get("upgrade", "").lower() != "websocket":
                return
            accept = ws_accept(fields["sec-websocket-key"])
            sock.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n").encode())
            if receive(sock, 2) != b"\x82\xc0":
                return
            mask = receive(sock, 4)
            sock.sendall(b"\x82\x20"+response(secret, masking(receive(sock, 64), mask)))


def direct_server():
    secret = secrets.token_bytes(16)
    with tempfile.TemporaryDirectory() as tmp, random_ports() as ports:
        port, tcp, udp, _ = ports
        ctx, fingerprint = identity(tmp)
        show_pairing("2", port, fingerprint, secret)
        print("Press Ctrl+C to stop.", flush=True)
        while True:
            for ready in select.select([tcp, udp], [], [])[0]:
                try:
                    if ready is tcp:
                        sock, _ = tcp.accept()
                        direct_stream(sock, ctx, secret)
                    else:
                        data, addr = udp.recvfrom(1024)
                        udp.sendto(response(secret, data), addr)
                except (OSError, ValueError, KeyError):
                    continue


def direct_probe(mode, host, port, fingerprint, secret):
    challenge = secrets.token_bytes(32)
    packet = challenge + signed(secret, b"probe", challenge)
    start = time.monotonic()
    typ = socket.SOCK_DGRAM if mode == "UDP" else socket.SOCK_STREAM
    with socket.socket(type=typ) as raw:
        raw.settimeout(3)
        raw.connect((host, port))
        with (pinned(raw, fingerprint) if mode in ("TLS", "WSS") else contextlib.nullcontext(raw)) as sock:
            if mode in ("WS", "WSS"):
                key = base64.b64encode(secrets.token_bytes(16)).decode()
                sock.sendall((f"GET /bench HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n").encode())
                status, fields = headers(sock)
                if status.split()[:2] != ["HTTP/1.1","101"] or fields.get("sec-websocket-accept") != ws_accept(key):
                    raise ValueError("WebSocket upgrade failed")
                mask = secrets.token_bytes(4)
                sock.sendall(b"\x82\xc0"+mask+masking(packet, mask))
                if receive(sock, 2) != b"\x82\x20":
                    raise ValueError("invalid frame")
            else:
                sock.sendall(packet if mode == "UDP" else b"B"+packet)
            answer = sock.recv(256) if mode == "UDP" else receive(sock, 32)
            if not hmac.compare_digest(answer, signed(secret, b"reply", challenge)):
                raise ValueError("invalid response")
    return round(1000*(time.monotonic()-start), 2)


def interactive():
    return sys.stdout.isatty() and os.environ.get("TERM") != "dumb"


def ink(text, color):
    if interactive() and "NO_COLOR" not in os.environ:
        return f"\033[{color}m{text}\033[0m"
    return text


def heading(title):
    width = min(shutil.get_terminal_size().columns, 64)
    print("\n" + ink("TUNNELBENCH", "1;96") + "  /  " + ink(title, "1"))
    print(ink("-" * width, "36"))


class ResultsTable:
    def __init__(self, title, total):
        self.total = total
        self.index = 0
        self.compact = shutil.get_terminal_size().columns < 70
        heading(title)
        if not self.compact:
            print(ink(f"{'TEST':<25} {'STATUS':<10} {'REPLIES':>8} {'MEDIAN':>10}  SAMPLES", "2"))

    def start(self, name):
        self.index += 1
        self.name = name
        if interactive():
            self.live(f"[{self.index}/{self.total}] {name}  Starting...")
        else:
            print(f"[{self.index}/{self.total}] {name}", flush=True)

    def live(self, line):
        width = max(1, shutil.get_terminal_size().columns - 1)
        print("\r\033[2K" + ink(line[:width], "96"), end="", flush=True)

    def draw(self, values, total, done=False, error=False):
        if not done and not interactive():
            return
        valid = [v for v in values if v is not None]
        median = f"{statistics.median(valid):.1f} ms" if valid else "--"
        trail = "".join("." if v is not None else "x" for v in values[-12:])
        status = "TESTING"
        if done:
            status = "SETUP ERR" if error else "PASS" if len(valid) == total else "PARTIAL" if valid else "FAILED"
        replies = "--" if error else f"{len(valid)}/{len(values)}"
        if self.compact:
            line = f"{self.name}  {status}  {replies}  {median}"
        else:
            line = f"{self.name:<25} {status:<10} {replies:>8} {median:>10}  {trail}"
        if done:
            color = {"PASS":"92", "PARTIAL":"93", "FAILED":"91", "SETUP ERR":"91"}[status]
            print(("\r\033[2K" if interactive() else "") + line.replace(status, ink(status, color), 1), flush=True)
        else:
            self.live(line)


def direct_client(host, port, fingerprint, secret):
    results = {}
    modes = ("TCP", "UDP", "TLS", "WS", "WSS")
    table = ResultsTable("Transport test", len(modes))
    for mode in modes:
        table.start(mode)
        values = []
        last_error = None
        for _ in range(12):
            try:
                values.append(direct_probe(mode, host, port, fingerprint, secret))
            except (OSError, ValueError) as exc:
                values.append(None)
                last_error = str(exc)
            table.draw(values, 12)
            time.sleep(.15)
        valid = sorted(x for x in values if x is not None)
        median = statistics.median(valid) if valid else None
        results[mode] = dict(samples_ms=values, median_ms=median, success=len(valid), total=len(values), last_error=last_error)
        table.draw(values, 12, done=True)
    measured = [m for m in modes if results[m]["success"]]
    if measured:
        best = min(measured, key=lambda m: (-results[m]["success"], results[m]["median_ms"]))
        print("\nBest in this run:", ink(best, "1;92"))
    path = Path("transportbench-"+secrets.token_hex(4)+".json")
    path.write_text(json.dumps(dict(iran=host, port=port, results=results), indent=2))
    print("Report:", path.resolve())


def choice(prompt):
    while True:
        answer = input(prompt).strip().translate(str.maketrans("\u06f1\u06f2", "12"))
        if answer in ("1", "2"):
            return answer
        print("Enter 1 or 2.")


def menu():
    os.umask(0o077)
    heading("Test menu")
    print(ink("  [1]  Tunnel test", "1;96") + "\n       Compare tunnel engines and transports.\n")
    print(ink("  [2]  Transport test", "1;96") + "\n       Probe TCP, UDP, TLS, WS and WSS directly.\n")
    mode = choice("Select [1-2]: ")
    heading("Server role")
    role = choice("1) Iran server\n2) Server outside Iran\nSelect the role of this server: ")
    host = str(ipaddress.IPv4Address(input("Public IPv4 address of the Iran server: ").strip()))
    run_paired(mode, role, host)


def main(argv=None, session=None):
    parser = argparse.ArgumentParser(description=__doc__, epilog="--profiles accepts a JSON array in --templates format. Entries run sequentially. Custom engine names must be executable on both hosts. Template variables: {iran}, {port}, {entry}, {echo}, {token}; use {{ and }} for literal braces.")
    parser.add_argument("--iran", help="Iran public IPv4")
    parser.add_argument("--ssh", help="foreign user@host or SSH config alias")
    parser.add_argument("--port", type=int, help="test port (default: random free port)")
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--samples", type=int, default=12)
    parser.add_argument("--profiles", help="additional trusted JSON profiles")
    parser.add_argument("--only", help="profile name prefix")
    parser.add_argument("--templates", action="store_true")
    args = parser.parse_args(argv)
    profiles = list(builtins())
    if args.templates:
        print(json.dumps(profiles, indent=2))
        return
    if args.profiles:
        profiles.extend(json.loads(Path(args.profiles).read_text()))
    profiles = [p for p in profiles if p['name'].startswith(args.only or '')]
    if not profiles or not args.iran or (not session and (not args.ssh or args.ssh.startswith("-"))):
        parser.error("supply --iran and --ssh and select at least one profile")
    ipaddress.IPv4Address(args.iran)
    if args.port is None:
        with random_ports() as ports:
            args.port = ports[0]
        print("Test port:", args.port, flush=True)
    if not 1 <= args.samples <= 1000 or not 1 <= args.port <= 65535:
        parser.error("invalid --samples or --port")
    source = Path(__file__).read_text()
    remote = "python3 -u -c " + shlex.quote(source) + " --agent"
    cmd = ["ssh", "-T", "-p", str(args.ssh_port), "-o", "ConnectTimeout=12",
           "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3", args.ssh, remote]
    rows = []
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp, (session or subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)) as proc:
        peer = Peer(Path(tmp))

        def rpc(op, *params):
            proc.stdin.write(json.dumps([op, params]) + "\n")
            proc.stdin.flush()
            msg = reply(proc, 150)
            if "error" in msg:
                raise ValueError(msg["error"])
            return msg["ok"]

        try:
            key_hex, tcp, udp = reply(proc, 120)
            key = bytes.fromhex(key_hex)
            unavailable = {}
            table = ResultsTable("Tunnel test", len(profiles))
            for profile in profiles:
                name, exe, proto = (profile[k] for k in ("name", "engine", "payload"))
                if proto not in ("tcp", "udp"):
                    raise ValueError("unknown probe protocol " + proto)
                table.start(name)
                row = {"profile": name, "payload": proto, "status": "setup_error", "samples_ms": []}
                rows.append(row)
                ctx = {}
                token = secrets.token_hex(24)
                try:
                    if exe in unavailable:
                        raise ValueError(unavailable[exe])
                    try:
                        peer.prepare(exe)
                        rpc("prepare", exe)
                    except (ValueError, OSError, KeyError, StopIteration) as exc:
                        unavailable[exe] = str(exc) or type(exc).__name__
                        raise ValueError(unavailable[exe])
                    typ = socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM
                    with socket.socket(type=typ) as sock:
                        sock.bind((LOOP, 0))
                        entry = sock.getsockname()[1]
                    ctx = dict(iran=args.iran, port=args.port, entry=entry,
                               echo=tcp if proto == "tcp" else udp, token=token)
                    mode = name.split("/")[1] if "/" in name else ""
                    if mode == "tls" or mode.startswith("wss"):
                        def openssl(*parts):
                            result = subprocess.run(["openssl", *parts], cwd=tmp, capture_output=True, timeout=15)
                            if result.returncode:
                                raise ValueError(result.stderr.decode(errors="replace")[-500:])
                        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                                "-subj", "/CN=bench.test", "-addext", "subjectAltName=DNS:bench.test,IP:" + args.iran,
                                "-keyout", "private.pem", "-out", "cert.pem")
                        rpc("trust", (Path(tmp) / "cert.pem").read_text())
                        if mode == "tls":
                            openssl("pkcs12", "-export", "-inkey", "private.pem", "-in", "cert.pem",
                                    "-out", "identity.pfx", "-passout", "pass:" + token)
                    if mode == "noise" and exe == "rathole":
                        pair = subprocess.run([peer.prepare(exe), "--genkey"], capture_output=True, text=True, timeout=10)
                        keys = re.search(r"Private Key:\s*(\S+)\s*Public Key:\s*(\S+)", pair.stdout, re.I)
                        if not keys:
                            raise ValueError("rathole could not generate Noise credentials")
                        ctx.update(private_key=keys[1], public_key=keys[2])
                    peer.start(exe, profile["server"].format(**ctx), profile["args"])
                    rpc("start", exe, profile["client"].format(**ctx), profile["args"])
                    deadline = time.monotonic() + 18
                    while True:
                        try:
                            probe(entry, key, proto, 1)
                            break
                        except OSError as exc:
                            if peer.proc.poll() is not None or time.monotonic() >= deadline:
                                raise ValueError("startup: " + str(exc) + " | Iran: " + peer.tail() + " | abroad: " + rpc("tail"))
                            time.sleep(.4)
                    for i in range(args.samples):
                        try:
                            row["samples_ms"].append(probe(entry, key, proto, 3))
                        except OSError:
                            row["samples_ms"].append(None)
                        table.draw(row["samples_ms"], args.samples)
                        if i+1 < args.samples:
                            time.sleep(.4)
                    times = sorted(x for x in row["samples_ms"] if x is not None)
                    row.update(status="measured", success=len(times), total=args.samples,
                               median_ms=statistics.median(times) if times else None,
                               p95_ms=times[math.ceil(.95*len(times))-1] if times else None)
                except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
                    row["error"] = str(exc).replace(token, "[redacted]")
                    if ctx.get("private_key"):
                        row["error"] = row["error"].replace(ctx["private_key"], "[redacted]")
                finally:
                    peer.stop()
                    rpc("stop")
                table.draw(row["samples_ms"], args.samples, done=True, error="error" in row)
                if "error" in row:
                    detail = " ".join(row["error"].split())
                    print("  " + "".join(c for c in detail if c.isprintable())[:100])
        finally:
            peer.stop()
            proc.stdin.close()
            if not session:
                try:
                    proc.wait(5)
                except subprocess.TimeoutExpired:
                    proc.kill()
    ranked = sorted((r for r in rows if r.get("success", 0)), key=lambda r: (-r["success"], r["median_ms"]))
    ranking = {proto: [r["profile"] for r in ranked if r["payload"] == proto]
               for proto in ("tcp", "udp")}
    path = Path("tunnelbench-" + secrets.token_hex(4) + ".json")
    path.write_text(json.dumps(dict(iran=args.iran, port=args.port, results=rows,
                                    ranking=ranking), indent=2))
    for proto, names in ranking.items():
        print("Best for", proto.upper(), ":", names[0] if names else "no successful probes")
    print("Report:", path.resolve())


if __name__ == "__main__":
    if sys.argv[1:] == ["--agent"]:
        agent()
    else:
        try:
            menu() if len(sys.argv) == 1 else main()
        except KeyboardInterrupt:
            sys.exit(130)
        except (RuntimeError, ValueError, OSError) as error:
            sys.exit(str(error))
