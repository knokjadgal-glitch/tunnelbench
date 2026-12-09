#!/usr/bin/env python3
"""TJ Tunnel: named, supervised reverse port forwards for Ubuntu 22.04+."""
import ast
import asyncio
import base64
import contextlib
import fcntl
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import select
import shlex
import secrets
import shutil
import signal
import statistics
import socket
import ssl
import subprocess
import sys
import tarfile
import time
import threading
import tempfile
import urllib.request

APP_VERSION = "2.3.1"
VERSION = "0.72.0"
DIGESTS = {
    "amd64": "daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804",
    "arm64": "02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf",
}
ROOT = Path("/etc/tj-tunnel")
BIN = Path("/opt/tj-tunnel") / VERSION
UNITS = Path("/etc/systemd/system")
BASE_PROTOCOLS = ("tcp", "websocket", "wss", "quic", "kcp")
VARIANTS = {"ws-mux": "websocket", "wss-mux": "wss", "tcp-separate": "tcp", "http-connect": "tcp", "socks5": "tcp"}
PROTOCOLS = ("tcp", "websocket", "ws-mux", "http-connect", "socks5", "tcp-separate", "wss", "wss-mux", "quic", "kcp")


def wire_protocol(carrier):
    return VARIANTS.get(carrier, carrier)
LOG = 'log.to = "console"\nlog.level = "info"\nlog.disablePrintColor = true\n'


def relay_mode(carrier):
    if carrier in ("http-connect", "socks5"):
        return carrier
    return "wss" if wire_protocol(carrier) == "wss" else None


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def run(*cmd, **kwargs):
    return subprocess.run(cmd, check=True, **kwargs)


def checked_name(name):
    check(re.fullmatch(r"[a-z][a-z0-9-]{0,30}", name), "Use 1-31 lowercase letters, digits or hyphens; start with a letter.")
    return name


def port(n):
    n = int(n)
    check(1 <= n <= 65535, "Port outside 1-65535.")
    return n


def host(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        check(len(value) <= 253 and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", x) for x in value.split(".")), "Invalid IP or DNS hostname.")
        return value


def rules(text):
    result = []
    used = set()
    for item in text.split(","):
        proto, public, local = item.strip().split(":")
        check(proto in ("tcp", "udp", "both"), "Use tcp:PUBLIC:LOCAL, udp:PUBLIC:LOCAL or both:PUBLIC:LOCAL.")
        for kind in (("tcp", "udp") if proto == "both" else (proto,)):
            key = (kind, port(public))
            check(key not in used, "Duplicate public port/protocol.")
            used.add(key)
            result.append([kind, port(public), port(local)])
    return result


def connection(spec):
    name = checked_name(spec["name"])
    carrier = spec["carrier"]
    check(carrier in PROTOCOLS, "Unknown transport.")
    control = port(spec["port"])
    parsed = rules(",".join(f"{p}:{r}:{l}" for p,r,l in spec["rules"]))
    check(all(r != control for _, r, _ in parsed), "Choose a control port separate from all forwarded ports.")
    result = dict(name=name, host=host(spec["host"]), carrier=carrier, port=control, rules=parsed)
    if carrier == "tcp":
        result["tcp_profile"] = "shared"
    return result


def resources():
    cpu = len(os.sched_getaffinity(0))
    ram = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    try:
        ram = min(ram, int(Path("/sys/fs/cgroup/memory.max").read_text()))
    except (OSError, ValueError):
        pass
    try:
        quota, period = Path("/sys/fs/cgroup/cpu.max").read_text().split()
        cpu = min(cpu, max(1, (int(quota)+int(period)-1)//int(period)))
    except (OSError, ValueError):
        pass
    pool = max(1, min(16, 2*cpu, ram//(256<<20)))
    return pool, 65536 if ram < 2<<30 else 262144


def config(spec, role, token):
    pool, _ = resources()
    common = LOG + f'auth.method = "token"\nauth.token = {json.dumps(token)}\nauth.additionalScopes = ["HeartBeats","NewWorkConns"]\ntransport.tcpMux = true\n'
    carrier = spec["carrier"]
    c = wire_protocol(carrier)
    if c == "tcp":
        # FRPS logs each accepted user connection at info level.
        common = common.replace('log.level = "info"', 'log.level = "warn"')
    if c in ("tcp","websocket","wss"):
        pool = min(4, pool)
        if carrier == "tcp":
            pool = 1
        if carrier in ("websocket", "wss", "tcp-separate"):
            common = common.replace("transport.tcpMux = true", "transport.tcpMux = false")
    if role == "iran":
        ports = sorted({r for _,r,_ in spec["rules"]})
        common += f'bindAddr = "0.0.0.0"\nbindPort = {spec["port"]}\n'
        if c in ("quic", "kcp"):
            common += f'{c}BindPort = {spec["port"]}\n'
        force_tls = "true"
        if relay_mode(carrier):
            common = common.replace('bindAddr = "0.0.0.0"', 'bindAddr = "127.0.0.1"').replace(f'bindPort = {spec["port"]}', f'bindPort = {spec["inner"]}')
            common += 'proxyBindAddr = "0.0.0.0"\n'
            if c == "wss":
                force_tls = "false"  # Outer TLS terminates before the loopback WebSocket listener.
        return common + (f'transport.tls.force = {force_tls}\ntransport.tls.certFile = "server.pem"\n'
                         f'transport.tls.keyFile = "server.key"\ntransport.maxPoolCount = {32 if c == "tcp" else 16}\nallowPorts = [' +
                         ", ".join("{ single = %d }" % n for n in ports) + "]\n")
    address = spec["host"]
    if carrier in ("http-connect", "socks5"):
        scheme = "http" if carrier == "http-connect" else "socks5"
        authority = f"[{address}]" if ":" in address else address
        proxy = f"{scheme}://{authority}:{spec['port']}"
        common += f'transport.proxyURL = {json.dumps(proxy)}\n'
        address = "127.0.0.1"  # Fixed target inside our listener, never dialled remotely.
    common += f'serverAddr = {json.dumps(address)}\nserverPort = {spec["port"]}\nloginFailExit = false\ntransport.protocol = "{c}"\ntransport.poolCount = {pool}\n'
    common += 'transport.tls.enable = true\ntransport.tls.trustedCaFile = "ca.pem"\ntransport.tls.serverName = "tj-tunnel.local"\n'
    for kind, remote, local in spec["rules"]:
        common += f'\n[[proxies]]\nname = "{spec["name"]}-{kind}-{remote}"\ntype = "{kind}"\nlocalIP = "127.0.0.1"\nlocalPort = {local}\nremotePort = {remote}\n'
    return common


def certificate(directory):
    run("openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256",
        "-nodes","-sha256","-days","730","-subj","/CN=tj-tunnel.local",
        "-addext","subjectAltName=DNS:tj-tunnel.local","-addext","basicConstraints=critical,CA:TRUE",
        "-keyout","server.key","-out","server.pem",cwd=directory,stderr=subprocess.DEVNULL)
    return (directory/"server.pem").read_text()


def pairing(spec, token, cert):
    raw = json.dumps(dict(spec=spec,token=token,cert=cert),separators=(",",":")).encode()
    return "TJ1." + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def unpack(code):
    check(code.startswith("TJ1.") and len(code)<65536,"Invalid TJ pairing code.")
    payload = code[4:]
    data = json.loads(base64.b64decode(payload+"="*(-len(payload)%4), altchars=b"-_",validate=True))
    spec = connection(data["spec"])
    check(re.fullmatch("[0-9a-f]{64}",data["token"]),"Invalid token.")
    ssl.PEM_cert_to_DER_cert(data["cert"])
    return spec, data["token"], data["cert"]


def password_key(password, salt):
    check(bool(password), "Enter a tunnel password.")
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000).hex()


def password_pairing(spec, key, cert, salt):
    raw = json.dumps([connection(spec), cert, salt.hex()], separators=(",", ":")).encode()
    tag = hmac.digest(bytes.fromhex(key), b"TJ2:" + raw, "sha256")
    return "TJ2." + base64.urlsafe_b64encode(tag + raw).decode()


def join_details(code, ctrl, password):
    check(code.startswith("TJ2.") and len(code) < 65536, "Paste the setup code from the new Iran endpoint.")
    packet = base64.b64decode(code[4:], altchars=b"-_", validate=True)
    tag, raw = packet[:32], packet[32:]
    spec, cert, salt_hex = json.loads(raw)
    check(isinstance(salt_hex, str) and re.fullmatch("[0-9a-f]{32}", salt_hex), "Invalid setup code.")
    key = password_key(password, bytes.fromhex(salt_hex))
    expected = hmac.digest(bytes.fromhex(key), b"TJ2:" + raw, "sha256")
    check(hmac.compare_digest(tag, expected), "Incorrect tunnel password or damaged setup code.")
    spec = connection(spec)
    check(spec["port"] == ctrl, "Tunnel port must match the Iran endpoint.")
    ssl.PEM_cert_to_DER_cert(cert)
    return spec, key, cert


def number(value):
    digits = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")
    return value.strip().translate(digits)


TONES = {
    "accent": (109, 36), "muted": (245, 37), "good": (108, 32),
    "warning": (179, 33), "error": (174, 31),
}


def tone(text, role):
    term = os.environ.get("TERM", "")
    if not sys.stdout.isatty() or term == "dumb" or "NO_COLOR" in os.environ:
        return text
    soft, basic = TONES[role]
    code = f"38;5;{soft}" if "256color" in term or os.getenv("COLORTERM") else str(basic)
    return f"\033[{code}m{text}\033[0m"


def page(title):
    if sys.stdout.isatty() and os.environ.get("TERM") != "dumb":
        print("\033[2J\033[H", end="")
    print(tone("TJ Tunnel", "accent"), tone(f"v{APP_VERSION}  /", "muted"), title)
    print(tone("-" * min(48, shutil.get_terminal_size().columns), "muted"), flush=True)


def pause():
    input(tone("\n0  Back   (or press Enter)", "muted"))


class Back(Exception):
    pass


class EditBack(Back):
    pass


def back_input(prompt, hidden=False):
    print(tone("  0  Back", "muted"))
    value = getpass.getpass(prompt) if hidden else input(prompt).strip()
    if number(value) == "0":
        raise Back
    return value


def form(questions):
    # Replay only the questions preceding the one the user returned to.
    answers = []
    while True:
        index = 0

        def ask(*args, **kwargs):
            nonlocal index
            if index == len(answers):
                answers.append(field(*args, **kwargs))
            index += 1
            return answers[index - 1]

        try:
            return questions(ask)
        except Back:
            if not answers:
                raise
            answers.pop()


def field(title, prompt, convert=str, hint="", hidden=False):
    error = ""
    while True:
        page(title)
        if hint:
            print(hint + "\n")
        if error:
            print(tone(error, "error"))
        value = back_input(prompt, hidden)
        try:
            return convert(value)
        except (ValueError, KeyError, TypeError) as exc:
            error = "Error: " + str(exc)


def select_role(value):
    role = number(value)
    check(role in ("1", "2"), "Choose 1 or 2.")
    return role


def selected_port(value, auto):
    if not value and auto:
        with socket.socket() as sock:
            sock.bind(("", 0))
            return sock.getsockname()[1]
    return port(value)


def forwards(value):
    return rules(",".join("tcp:{0}:{0}".format(x.strip()) if x.strip().isdigit()
                          else x.strip() for x in value.split(",")))


def transport(value):
    value = value.lower() or "tcp"
    check(value in PROTOCOLS, "Choose one of the listed transports.")
    return value


def nonempty(value):
    check(bool(value), "Enter a tunnel password.")
    return value


def create_questions(ask):
    role = ask("Create tunnel / Server role", "Select [1/2]: ", select_role,
                 "Which server are you on?\n  [1] Iran\n  [2] Outside Iran")
    label = "Iran" if role == "1" else "Outside Iran"
    display = ask(f"{label} / Name", "Local name [optional]: ",
                    hint="For this server only. Press Enter to skip.")
    display = "".join(ch for ch in display if ch.isprintable() or ch == "\u200c")
    name = "tj-" + secrets.token_hex(8)
    title = f"{label} / {display}" if display else label
    ctrl = ask(title + " / Port", "Tunnel port [auto]: " if role == "1" else "Tunnel port: ",
                 lambda value: selected_port(value, role == "1"))
    password = ask(title + " / Password", "Tunnel password (hidden): ", nonempty,
                     hint=f"Tunnel port: {ctrl}", hidden=True)
    if role == "2":
        code = ask(title + " / Pairing", "Paste setup code from Iran: ")
        spec, key, cert = join_details(code, ctrl, password)
        return title, (dict(spec, name=name), "outside", key, cert), dict(display=display)
    maps = ask(title + " / Forward ports", "Forward ports: ", forwards,
                 "Example: 443,8080 or tcp:443:8443,both:8080:8080")
    addr = ask(title + " / Address", "Public Iran IP or hostname: ", host)
    carrier = ask(title + " / Transport", "Transport [tcp]: ", transport, ", ".join(PROTOCOLS))
    salt = secrets.token_bytes(16)
    spec = dict(name=name, host=addr, carrier=carrier, port=ctrl, rules=maps)
    return title, (spec, "iran", password_key(password, salt)), dict(salt=salt, display=display)


def create_wizard():
    title, args, kwargs = form(create_questions)
    page(title + " / Setup")
    create(*args, **kwargs)


def install_engine():
    if all((BIN/x).is_file() for x in ("frpc","frps")):
        return
    arch = {"x86_64":"amd64","aarch64":"arm64"}.get(platform.machine())
    check(arch in DIGESTS,"Supported architectures: amd64, arm64.")
    name = f"frp_{VERSION}_linux_{arch}"
    url = f"https://github.com/fatedier/frp/releases/download/v{VERSION}/{name}.tar.gz"
    BIN.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=BIN.parent) as tmp:
        tmp = Path(tmp)
        local = os.environ.get("TJ_FRP_ARCHIVE")
        source = open(local,"rb") if local else urllib.request.urlopen(url,timeout=60)
        digest = hashlib.sha256()
        with source, (tmp/"release.tgz").open("wb") as target:
            while True:
                block = source.read(1024*1024)
                if not block:
                    break
                digest.update(block)
                target.write(block)
        check(digest.hexdigest()==DIGESTS[arch],"Engine release checksum mismatch.")
        staged = tmp/"bin"
        staged.mkdir(mode=0o755)
        with tarfile.open(tmp/"release.tgz") as archive:
            for exe in ("frps","frpc"):
                member = archive.getmember(name+"/"+exe)
                check(member.isfile(),"Unexpected archive entry.")
                with archive.extractfile(member) as src, (staged/exe).open("wb") as dst:
                    shutil.copyfileobj(src,dst)
                (staged/exe).chmod(0o755)
        staged.chmod(0o755)
        staged.rename(BIN)
    # The service runs under a dynamic user.
    BIN.parent.chmod(0o755)


async def relay_handshake(mode, reader, writer, port_number):
    if mode == "http-connect":
        headers = await reader.readuntil(b"\r\n\r\n")
        target = f"CONNECT 127.0.0.1:{port_number} HTTP/1.".encode()
        check(headers.split(b"\r\n", 1)[0] in (target+b"0", target+b"1"), "Unsupported CONNECT target")
        return b"HTTP/1.1 200 Connection Established\r\n\r\n"
    greeting = await reader.readexactly(2)
    check(greeting[0] == 5 and greeting[1] > 0, "Invalid SOCKS greeting")
    methods = await reader.readexactly(greeting[1])
    check(0 in methods, "Unsupported SOCKS method")
    writer.write(b"\x05\x00")
    await writer.drain()
    request = await reader.readexactly(4)
    check(request == b"\x05\x01\x00\x01", "Unsupported SOCKS request")
    target = await reader.readexactly(6)
    check(target == socket.inet_aton("127.0.0.1") + port_number.to_bytes(2, "big"), "Unsupported SOCKS target")
    return b"\x05\x00\x00\x01" + bytes(6)


async def wss_service(engine, config_path, public, inner, mode="wss"):
    tls = None
    if mode == "wss":
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain("server.pem","server.key")

    async def pump(reader, writer):
        while True:
            data = await reader.read(65536)
            if not data:
                return
            writer.write(data)
            await writer.drain()

    async def accept(client, outbound):
        backend = None
        tasks = []
        try:
            peer = outbound.get_extra_info("socket")
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
            peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 15)
            peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 4)
            reply = None
            if mode != "wss":
                reply = await asyncio.wait_for(relay_handshake(mode, client, outbound, public), 8)
            upstream, backend = await asyncio.wait_for(asyncio.open_connection("127.0.0.1",inner), 8)
            if reply:
                outbound.write(reply)
                await outbound.drain()
            tasks = [asyncio.create_task(pump(client,backend)),asyncio.create_task(pump(upstream,outbound))]
            await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError):
            pass
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
            if backend:
                backend.close()
            outbound.close()

    server = await asyncio.start_server(accept,"0.0.0.0",public,ssl=tls,ssl_handshake_timeout=8 if tls else None,limit=16384,backlog=512)
    async with server:
        child = await asyncio.create_subprocess_exec(engine,"-c",config_path)
        try:
            return await child.wait()
        finally:
            if child.returncode is None:
                child.terminate()
                await child.wait()


def unit_name(name):
    return "tj-tunnel-"+checked_name(name)+".service"


def unit(spec, role):
    directory = ROOT/spec["name"]
    credentials = ["config.toml", "server.pem", "server.key"] if role=="iran" else ["config.toml","ca.pem"]
    binary = "frps" if role=="iran" else "frpc"
    credential_dir = Path("/run/credentials") / unit_name(spec["name"])
    command = f"{BIN/binary} -c {credential_dir}/config.toml"
    if role=="iran" and relay_mode(spec["carrier"]):
        credentials.append("relay.py")
        command = f'/usr/bin/python3 {credential_dir}/relay.py --{relay_mode(spec["carrier"])} {BIN/binary} {credential_dir}/config.toml {spec["port"]} {spec["inner"]}'
    lines = "".join(f"LoadCredential={x}:{directory/x}\n" for x in credentials)
    _, files = resources()
    return f"""[Unit]
Description=TJ Tunnel {spec['name']} ({role}, {spec['carrier']})
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
Type=simple
DynamicUser=yes
IPAccounting=yes
{lines}WorkingDirectory={credential_dir}
ExecStart={command}
UnsetEnvironment=HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
Restart=always
RestartSec=4
LimitNOFILE={files}
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
UMask=0077
[Install]
WantedBy=multi-user.target
"""


def verify_service(path):
    result = subprocess.run(["systemd-analyze", "verify", str(path)],
                            capture_output=True, text=True)
    if result.returncode:
        raise ValueError(f"{path.name} failed systemd validation:\n{result.stderr.strip() or result.stdout.strip()}")


def instances():
    return sorted(p.parent.name for p in ROOT.glob("*/instance.json"))


def listeners(spec):
    result = {(k,r) for k,r,_ in spec["rules"]}
    result.add(("tcp",spec["port"]))
    if spec["carrier"] in ("kcp","quic"):
        result.add(("udp",spec["port"]))
    if "inner" in spec:
        result.add(("tcp",spec["inner"]))
    return result


def check_ports(spec, previous=None, active=False):
    wanted = listeners(spec)
    for n in instances():
        if previous and n == previous["name"]:
            continue
        meta = json.loads((ROOT/n/"instance.json").read_text())
        if meta["role"]=="iran":
            check(not wanted.intersection(listeners(meta["spec"])),"Port conflict with TJ tunnel "+n)
    if active and previous:
        wanted -= listeners(previous)
    for kind,n in wanted:
        with socket.socket(type=socket.SOCK_STREAM if kind=="tcp" else socket.SOCK_DGRAM) as s:
            try:
                if kind == "tcp":
                    s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                s.bind(("",n))
                if kind == "tcp":
                    s.listen(1)
            except OSError as err:
                raise ValueError(f"{n}/{kind} unavailable: {err}") from err


@contextlib.contextmanager
def locked():
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    with (ROOT/".lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        yield


def tune_tcp_windows(base, settings_file):
    # Raise only the on-demand ceiling. Each socket still starts at the kernel default.
    lines = []
    for key in ("tcp_rmem","tcp_wmem"):
        node = base/key
        minimum, default, maximum = map(int,node.read_text().split())
        values = f"{minimum} {default} {max(maximum,16 << 20)}"
        if maximum < 16 << 20:
            node.write_text(values + "\n")
        lines.append(f"net.ipv4.{key} = {values}\n")
    auto = base/"tcp_moderate_rcvbuf"
    if auto.read_text().strip() != "1":
        auto.write_text("1\n")
    lines.append("net.ipv4.tcp_moderate_rcvbuf = 1\n")
    data = "".join(lines).encode()
    if not settings_file.exists() or settings_file.read_bytes() != data:
        atomic_write(settings_file,data,0o644)


def tune_network():
    """Apply host TCP tuning where the kernel supports it."""
    base = Path("/proc/sys/net/ipv4")
    try:
        tune_tcp_windows(base, Path("/etc/sysctl.d/99-tj-tunnel-windows.conf"))
    except (OSError,ValueError) as exc:
        print(f"TCP window tuning incomplete: {exc}")
    try:
        current = base/"tcp_congestion_control"
        available = base/"tcp_available_congestion_control"
        if "bbr" not in available.read_text().split() and shutil.which("modprobe"):
            subprocess.run(["modprobe","tcp_bbr"],capture_output=True,timeout=5)
        if "bbr" not in available.read_text().split():
            print(f"BBR unavailable on this kernel. Current TCP algorithm: {current.read_text().strip()}.")
            return
        if current.read_text().strip() != "bbr":
            current.write_text("bbr\n")
        if current.read_text().strip() != "bbr":
            print("Kernel did not activate BBR.")
            return
        path = Path("/etc/sysctl.d/99-tj-tunnel-bbr.conf")
        data = b"# TJ Tunnel host TCP default\nnet.ipv4.tcp_congestion_control = bbr\n"
        if not path.exists() or path.read_bytes() != data:
            atomic_write(path,data,0o644)
        print("Host TCP default: BBR (persisted for boot).")
    except (OSError,subprocess.TimeoutExpired) as exc:
        print(f"Network tuning incomplete: {exc}")


def create(spec, role, token, cert=None, salt=None, display=""):
    spec = connection(spec)
    dest = ROOT/spec["name"]
    service = unit_name(spec["name"])
    target = UNITS/service
    with locked():
        check(not dest.exists() and not target.exists(),"That instance name already exists.")
        if role=="iran":
            if relay_mode(spec["carrier"]):
                with socket.socket() as sock:
                    sock.bind(("127.0.0.1",0))
                    spec["inner"]=sock.getsockname()[1]
                check(spec["inner"] not in [spec["port"],*[r for _,r,_ in spec["rules"]]],"Retry to allocate a different internal port.")
            check_ports(spec)
        install_engine()
        with tempfile.TemporaryDirectory(dir=ROOT) as temp:
            stage = Path(temp)/"instance"
            stage.mkdir(mode=0o700)
            if role=="iran":
                if relay_mode(spec["carrier"]):
                    shutil.copyfile(__file__,stage/"relay.py")
                cert = certificate(stage)
                (stage/"pairing").write_text(password_pairing(spec,token,cert,salt))
            else:
                (stage/"ca.pem").write_text(cert)
            (stage/"config.toml").write_text(config(spec,role,token))
            (stage/"instance.json").write_text(json.dumps(dict(role=role,spec=spec,label=display or name_for_display(spec,role)), ensure_ascii=False))
            binary = BIN/("frps" if role=="iran" else "frpc")
            run(binary,"verify","-c","config.toml",cwd=stage)
            stage.rename(dest)
            owns_unit = False
            try:
                with target.open("x") as f:
                    owns_unit = True
                    f.write(unit(spec,role))
                verify_service(target)
                run("systemctl","daemon-reload")
                tune_network()
                result = subprocess.run(["systemctl","enable","--now",service])
                if result.returncode:
                    subprocess.run(["systemctl","status","--no-pager","--full",service])
                    raise ValueError(f"Could not start {service}. See the status above.")
            except BaseException:
                if owns_unit:
                    if subprocess.run(["systemctl","is-active","--quiet",service]).returncode == 0:
                        subprocess.run(["systemctl","stop",service])
                    if subprocess.run(["systemctl","is-enabled","--quiet",service]).returncode == 0:
                        subprocess.run(["systemctl","disable",service])
                    target.unlink()
                    subprocess.run(["systemctl","daemon-reload"],check=False)
                shutil.rmtree(dest)
                raise
    print("Created",service)
    if role=="iran":
        print("Allow inbound traffic to the following ports:")
        print(" ".join(f"{n}/{p}" for p,n in sorted(listeners(connection(spec)))))
        print("Private pairing code for the outside server:\n"+(dest/"pairing").read_text())
    else:
        print("Use Live server status for connections and Logs for warnings or errors.")


def name_for_display(spec, role):
    return f"{role}-{spec['port']}"


def remove_tunnel(name, label):
    svc = unit_name(name)
    page("Delete tunnel / " + label)
    print(f"This removes {label} ({name}) and its settings on this server.")
    if back_input("Type DELETE to confirm: ").strip() != "DELETE":
        print("Deletion cancelled.")
        return
    with locked():
        run("systemctl","disable","--now",svc)
        (UNITS/svc).unlink(missing_ok=True)
        run("systemctl","daemon-reload")
        shutil.rmtree(ROOT/name)
    print("Tunnel deleted.")


def edit_tunnel(name):
    folder = ROOT/name
    meta_path = folder/"instance.json"
    original = meta_path.read_bytes()
    meta = json.loads(original)
    role = meta["role"]
    old = meta["spec"]
    spec = connection(old)
    title = meta.get("label", name)
    mapping = ",".join(f"{p}:{r}:{l}" for p,r,l in spec["rules"])
    page("Manage tunnel / " + title)
    print(f"{role}   {spec['host']}:{spec['port']}   {spec['carrier']}\nForwards: {mapping}\n")
    print("  1  Edit local name\n  2  Edit tunnel port")
    if role == "outside":
        print("  3  Apply updated pairing code from Iran")
    else:
        print("  3  Show current pairing code")
    print("  4  Edit transport\n  5  Edit forward ports\n  6  Edit Iran address")
    print("  7  Edit password" if role == "iran" else "  7  Apply password changed on Iran")
    print("  9  Delete tunnel\n  0  Back")
    action = number(input("Select: "))
    if action == "0":
        raise EditBack
    check(action in ("1","2","3","4","5","6","7","9"), "Choose a listed option.")
    if action == "9":
        remove_tunnel(name,title)
        return
    if action == "7" and role == "outside":
        action = "3"
    if action == "1":
        label = field("Local name", "New label (Enter for automatic): ")
        label = "".join(c for c in label if c.isprintable() or c == "\u200c")
        with locked():
            check(meta_path.read_bytes() == original, "Settings changed. Reopen this tunnel.")
            meta["label"] = label or name_for_display(spec,role)
            atomic_write(meta_path,json.dumps(meta,ensure_ascii=False).encode(),0o600)
        print("Local name saved.")
        return
    if action == "3" and role == "iran":
        print((folder/"pairing").read_text())
        return
    cert = None
    password = ""
    if action == "3":
        code = field("Sync from Iran", "Paste setup code: ", hidden=True)
        if code.startswith("TJ1."):
            spec, new_key, cert = unpack(code)
        else:
            ctrl = field("Sync from Iran", "New tunnel port: ", port)
            password = field("Sync from Iran", "Tunnel password: ", nonempty, hidden=True)
            spec, new_key, cert = join_details(code,ctrl,password)
        spec["name"] = name
    else:
        new_key = None
        if action == "7":
            password = field("Edit password", "New tunnel password: ", nonempty, hidden=True)
        else:
            key, prompt, convert = {
                "2": ("port", "Tunnel port", port),
                "4": ("carrier", "Transport", transport),
                "5": ("rules", "Forward ports", forwards),
                "6": ("host", "Iran address", host),
            }[action]
            current = mapping if key == "rules" else spec[key]
            hint = ", ".join(PROTOCOLS) if key == "carrier" else ""
            spec[key] = field("Edit / " + prompt,f"{prompt} [{current}]: ",
                              lambda v: convert(v) if v else spec[key],hint)
    spec = connection(spec)
    page("Review changes")
    print(f"{spec['host']}:{spec['port']} via {spec['carrier']}\nForward ports: {spec['rules']}")
    if back_input("Apply settings to this instance? [y/N]: ").lower() != "y":
        return
    svc = unit_name(name)
    with locked(), tempfile.TemporaryDirectory(dir=ROOT) as temp:
        check(meta_path.read_bytes() == original, "Settings changed. Reopen this tunnel.")
        stage = Path(temp)
        runtime = folder/"config.toml"
        match = re.search(r'^auth\.token = "([0-9a-f]{64})"$',runtime.read_text(),re.M)
        check(match, "Could not read the current tunnel token.")
        key = new_key or match[1]
        active = subprocess.run(["systemctl","is-active","--quiet",svc]).returncode == 0
        if role == "iran":
            if relay_mode(spec["carrier"]):
                occupied = {spec["port"], *(r for _,r,_ in spec["rules"])}
                inner = old.get("inner")
                while inner is None or inner in occupied:
                    with socket.socket() as sock:
                        sock.bind(("127.0.0.1",0))
                        inner = sock.getsockname()[1]
                spec["inner"] = inner
                shutil.copyfile(__file__,stage/"relay.py")
            check_ports(spec,old,active)
            for filename in ("server.pem","server.key"):
                shutil.copyfile(folder/filename,stage/filename)
            cert = (stage/"server.pem").read_text()
            previous = (folder/"pairing").read_text()
            if password:
                salt = secrets.token_bytes(16)
                key = password_key(password,salt)
            elif previous.startswith("TJ2."):
                raw = base64.urlsafe_b64decode(previous[4:])[32:]
                salt = bytes.fromhex(json.loads(raw)[2])
            else:
                salt = None
            code = password_pairing(spec,key,cert,salt) if salt else pairing(spec,key,cert)
            (stage/"pairing").write_text(code)
        else:
            (stage/"ca.pem").write_text(cert or (folder/"ca.pem").read_text())
        (stage/"config.toml").write_text(config(spec,role,key))
        meta["spec"] = spec
        (stage/"instance.json").write_text(json.dumps(meta,ensure_ascii=False))
        run(BIN/("frps" if role=="iran" else "frpc"),"verify","-c","config.toml",cwd=stage)
        service_file = stage/svc
        service_file.write_text(unit(spec,role))
        verify_service(service_file)
        saved = {}
        restarted = False
        try:
            for src in stage.iterdir():
                dest = UNITS/svc if src == service_file else folder/src.name
                before = dest.read_bytes() if dest.exists() else None
                data = src.read_bytes()
                if before != data:
                    saved[dest] = before
                    atomic_write(dest,data,0o644 if src == service_file else 0o600)
            if UNITS/svc in saved:
                run("systemctl","daemon-reload")
            if active and saved:
                restarted = True
                run("systemctl","restart",svc)
                time.sleep(1)
                run("systemctl","is-active","--quiet",svc)
        except BaseException:
            for dest,before in saved.items():
                if before is None:
                    dest.unlink(missing_ok=True)
                else:
                    atomic_write(dest,before,0o644 if dest == UNITS/svc else 0o600)
            if UNITS/svc in saved:
                run("systemctl","daemon-reload")
            if restarted:
                run("systemctl","restart",svc)
            raise
    print("Settings saved.")
    if role == "iran":
        print("On the outside server choose Manage tunnels > Apply updated pairing code from Iran.")
        print("Private setup code:\n" + code)


def choose():
    names = instances()
    check(names,"No TJ tunnels on this server yet.")
    for i,name in enumerate(names,1):
        m=json.loads((ROOT/name/"instance.json").read_text())
        state=subprocess.run(["systemctl","is-active",unit_name(name)],capture_output=True,text=True).stdout.strip()
        print(f"  {i}. {m.get('label',name):<24} {m['role']:<8} {m['spec']['carrier']:<12} {state}")
    i=int(number(back_input("Instance number: ")))
    check(1<=i<=len(names),"Unknown instance.")
    return names[i-1]


def atomic_write(path, data, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        temp = Path(tmp.name)
        try:
            tmp.write(data)
            tmp.flush()
            os.fchmod(tmp.fileno(), mode)
            os.fsync(tmp.fileno())
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def relay_code(source):
    tree = ast.parse(source)
    return [ast.dump(n) for n in tree.body if getattr(n, "name", "") in ("relay_handshake", "wss_service")]


def sync_runtime():
    names = instances()
    if not names:
        return
    install_engine()
    changes = []
    services = set()
    source = Path(__file__).read_bytes()
    for name in names:
        folder = ROOT/checked_name(name)
        data = json.loads((folder/"instance.json").read_text())
        spec, role = data["spec"], data["role"]
        check(spec["name"] == name and role in ("iran","outside"), "Invalid instance metadata.")
        binary = BIN/("frps" if role=="iran" else "frpc")
        run(binary, "verify", "-c", "config.toml", cwd=folder)
        svc = unit_name(name)
        if spec["carrier"] in ("tcp","websocket","wss"):
            cfg = folder/"config.toml"
            before = cfg.read_bytes()
            shared = spec["carrier"] == "tcp"
            mux = b"true" if shared else b"false"
            after = re.sub(rb"(?m)^transport\.tcpMux = (true|false)$", b"transport.tcpMux = " + mux, before)
            if spec["carrier"] == "tcp":
                after = after.replace(b'log.level = "info"\n',b'log.level = "warn"\n',1)
            if role == "iran" and spec["carrier"] == "tcp":
                after = after.replace(b"transport.maxPoolCount = 16\n",b"transport.maxPoolCount = 32\n",1)
            elif role == "outside":
                size = 1 if shared else min(4, resources()[0])
                after = re.sub(rb"(?m)^transport\.poolCount = \d+$",
                               f"transport.poolCount = {size}".encode(),after,count=1)
            if before != after:
                with tempfile.NamedTemporaryFile(dir=folder, suffix=".toml") as tmp:
                    tmp.write(after)
                    tmp.flush()
                    run(binary, "verify", "-c", tmp.name, cwd=folder)
                changes.append((cfg,before,after))
                services.add(svc)
        path = UNITS/svc
        before = path.read_bytes()
        after = unit(spec, role).encode()
        if before != after:
            changes.append((path,before,after))
            services.add(svc)
        relay = folder/"relay.py"
        if role=="iran" and relay_mode(spec["carrier"]):
            old = relay.read_bytes()
            if relay_code(old) != relay_code(source):
                changes.append((relay,old,source))
                services.add(svc)
    active = [s for s in sorted(services) if subprocess.run(
        ["systemctl","is-active","--quiet",s]).returncode == 0]
    applied = []
    try:
        for path, before, after in changes:
            mode = path.stat().st_mode & 0o777
            atomic_write(path, after, mode)
            applied.append((path,before,mode))
        if changes:
            for svc in sorted(services):
                verify_service(UNITS/svc)
            run("systemctl","daemon-reload")
        tune_network()
        for svc in active:
            run("systemctl","restart",svc)
    except BaseException:
        for path, before, mode in reversed(applied):
            atomic_write(path, before, mode)
        if applied:
            subprocess.run(["systemctl","daemon-reload"])
            for svc in active:
                subprocess.run(["systemctl","restart",svc])
        raise


def release_data():
    url = "https://api.github.com/repos/knokjadgal-glitch/tunnelbench/contents/tunnelbench.py?ref=main"
    req = urllib.request.Request(url, headers={"Accept":"application/vnd.github+json","User-Agent":"TJ-Tunnel-Updater"})
    with urllib.request.urlopen(req,timeout=25) as response:
        meta = json.loads(response.read(2_000_000))
    check(meta["type"]=="file" and meta["encoding"]=="base64", "Invalid GitHub response.")
    data = base64.b64decode("".join(meta["content"].split()),validate=True)
    blob = b"blob " + str(len(data)).encode() + b"\0" + data
    check(hashlib.sha1(blob).hexdigest()==meta["sha"], "Downloaded file does not match GitHub's blob.")
    compile(data, "tj-tunnel.py", "exec")
    check(b"--apply-update" in data and b"APP_VERSION =" in data, "Invalid manager release.")
    return data


def update_manager():
    page("Update TJ Tunnel")
    print("Checking the public GitHub repository...", flush=True)
    data = release_data()
    target = Path(__file__).resolve()
    with locked():
        old = target.read_bytes()
        if old == data:
            print(f"Already up to date (v{APP_VERSION}).")
            return
        mode = target.stat().st_mode & 0o777
        with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
            candidate = Path(tmp)/"tj-tunnel.py"
            candidate.write_bytes(data)
            # Replace atomically before migrating so a failed replacement cannot
            # leave services upgraded with an older manager. Restore on failure.
            atomic_write(target,data,mode)
            try:
                run(sys.executable,candidate,"--apply-update")
            except BaseException:
                atomic_write(target,old,mode)
                raise
    print("Update applied. Opening the updated menu.", flush=True)
    os.execv(sys.executable,[sys.executable,str(target)])


def byte_size(value):
    if value is None:
        return "n/a"
    for suffix in ("B","KiB","MiB","GiB","TiB"):
        if value < 1024 or suffix == "TiB":
            return f"{value:.1f} {suffix}"
        value /= 1024


def tcp_details(meta):
    spec = meta["spec"]
    print(f"Transport: {spec['carrier']}   Tunnel port: {spec['port']}")
    if wire_protocol(spec["carrier"]) not in ("tcp","websocket","wss") or not shutil.which("ss"):
        return
    side = "sport" if meta["role"] == "iran" else "dport"
    result = subprocess.run(["ss","-Htin","state","established",side,"=",f":{port(spec['port'])}"],
                            capture_output=True,text=True,timeout=5)
    if result.returncode:
        print("TCP measurements unavailable.")
        return
    rtts = sorted(float(v) for v in re.findall(r"\brtt:([0-9.]+)/",result.stdout))
    if rtts:
        middle = len(rtts)//2
        median = (rtts[middle]+rtts[(len(rtts)-1)//2])/2
        print(f"Established TCP sockets with RTT: {len(rtts)}   Median RTT: {median:.1f} ms")
        retries = sum(int(v) for v in re.findall(r"\bretrans:\d+/(\d+)",result.stdout))
        print(f"Lifetime retransmissions across sampled sockets: {retries}")
    else:
        print("No TCP RTT samples for this port.")


def server_sample():
    cpu = {}
    for line in Path("/proc/stat").read_text().splitlines():
        fields = line.split()
        if not fields or not re.fullmatch(r"cpu\d*",fields[0]):
            continue
        ticks = list(map(int,fields[1:9]))
        cpu[fields[0]] = (sum(ticks),ticks[3],ticks[4],ticks[7])
    net = {}
    for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
        name, counters = line.rsplit(":",1)
        fields = counters.split()
        if name.strip() != "lo":
            net[name.strip()] = (int(fields[0]),int(fields[8]))
    tunnels = {}
    names = instances()
    if names:
        units = {unit_name(n):n for n in names}
        props = "Id,ActiveState,SubState,CPUUsageNSec,MemoryCurrent,TasksCurrent,NRestarts,InvocationID,IPIngressBytes,IPEgressBytes,UnitFileState"
        try:
            output = subprocess.run(["systemctl","show",*units,"--property="+props],
                                    text=True,capture_output=True,timeout=4).stdout
        except (OSError,subprocess.TimeoutExpired):
            output = ""
        for block in output.strip().split("\n\n"):
            values = dict(line.split("=",1) for line in block.splitlines() if "=" in line)
            if values.get("Id") in units:
                tunnels[units[values["Id"]]] = values
        for n in names:
            tunnels.setdefault(n,{})
    return time.monotonic(),cpu,net,tunnels


def meter(label, percent, detail, traffic=False):
    width = max(6,min(26,shutil.get_terminal_size().columns-39))
    filled = round(width*min(100,max(0,percent))/100)
    bar = "█"*filled + "░"*(width-filled)
    if not (sys.stdout.encoding or "").lower().startswith("utf"):
        bar = "#"*filled + "-"*(width-filled)
    role = "accent" if traffic else "error" if percent >= 90 else "warning" if percent >= 70 else "good"
    bar = tone(bar, role)
    print(f"{label:<8} {bar}  {detail}")


def server_dashboard():
    peaks = {}
    previous = server_sample()
    while True:
        time.sleep(0.6)
        current = server_sample()
        elapsed = current[0]-previous[0]
        page("Server status")
        uptime = int(float(Path("/proc/uptime").read_text().split()[0]))
        print(f"{socket.gethostname()}   Linux {platform.release()}   {time.strftime('%H:%M:%S %Z')}")
        print(f"Uptime {uptime//86400}d {uptime//3600%24}h {uptime//60%60}m")
        print("\nCPU")
        rows = []
        for name, ticks in current[1].items():
            old = previous[1].get(name)
            if old is None:
                continue
            total,idle,wait,steal = (a-b for a,b in zip(ticks,old))
            if total <= 0 or min(idle,wait,steal)<0:
                continue
            busy = max(0,100*(total-idle-wait)/total)
            if name == "cpu":
                meter("CPU",busy,f"{busy:.1f}%")
                print(f"I/O wait {100*wait/total:.1f}%   Steal {100*steal/total:.1f}%")
            else:
                rows.append((busy,name))
        print("Load (1/5/15 min) " + " / ".join(f"{n:.2f}" for n in os.getloadavg()))
        if rows:
            top = sorted(rows,reverse=True)[:4]
            print(f"{len(current[1])-1} logical CPUs   Busiest cores")
            for v,n in top:
                meter(n,v,f"{v:.0f}%")
        mem = {k:int(v)*1024 for k,v in re.findall(r"^(\w+):\s+(\d+) kB",Path("/proc/meminfo").read_text(),re.M)}
        print("\nMEMORY")
        for label,total,free in (("RAM","MemTotal","MemAvailable"),("Swap","SwapTotal","SwapFree")):
            cap,avail = mem.get(total),mem.get(free)
            if cap and avail is not None:
                pct = 100*(cap-avail)/cap
                meter(label,pct,f"{pct:.1f}%  {byte_size(cap-avail)} / {byte_size(cap)}")
                print(f"         available {byte_size(avail)}")
            else:
                print(label + ("  disabled" if cap == 0 else "  n/a"))
        disk = shutil.disk_usage("/")
        print(f"\nROOT DISK (/)   Used {byte_size(disk.used)} / {byte_size(disk.total)}   Free {byte_size(disk.free)}")
        meter("Disk",100*disk.used/disk.total,f"{100*disk.used/disk.total:.1f}%")
        print("\nNETWORK   RX/TX bars relative to interface peak this session")
        if not current[2]:
            print("No non-loopback interfaces visible.")
        for name,(rx,tx) in sorted(current[2].items()):
            old = previous[2].get(name)
            print(f"{name}   totals {byte_size(rx)} / {byte_size(tx)}")
            if old and rx>=old[0] and tx>=old[1]:
                down,up = (rx-old[0])*8/elapsed/1e6,(tx-old[1])*8/elapsed/1e6
                peak = peaks[name] = max(peaks.get(name,0),down,up)
                for label,rate in (("RX",down),("TX",up)):
                    meter(label,100*rate/peak if peak else 0,f"{rate:.2f} Mbit/s",traffic=True)
            else:
                print("Sampling...")
        print("\nTUNNELS   CPU 100% = one core")
        if not current[3]:
            print("No local TJ tunnels.")
        for name,status in current[3].items():
            try:
                label = json.loads((ROOT/name/"instance.json").read_text()).get("label",name)
            except (OSError,ValueError):
                label = name
            old = previous[3].get(name,{})
            cpu = "n/a"
            ns = status.get("CPUUsageNSec","")
            prior = old.get("CPUUsageNSec","")
            if status.get("InvocationID") and status["InvocationID"] == old.get("InvocationID") and ns.isdigit() and prior.isdigit() and int(ns)>=int(prior):
                cpu = f"{(int(ns)-int(prior))/1e7/elapsed:.1f}%"
            ram = status.get("MemoryCurrent","")
            print(f"{label}   {status.get('ActiveState','unknown')}/{status.get('SubState','unknown')}   CPU {cpu}   RAM {byte_size(int(ram) if ram.isdigit() else None)}   Tasks {status.get('TasksCurrent','n/a')}   Restarts {status.get('NRestarts','n/a')}")
            def accounted_bytes(prop):
                value = status.get(prop,"")
                if not value.isdigit() or int(value) >= 2**64-1:
                    return "n/a"
                return f"{int(value):,} B"
            print(f"  All service sockets (includes forwarding), since start: RX {accounted_bytes('IPIngressBytes')}   TX {accounted_bytes('IPEgressBytes')}   Boot: {status.get('UnitFileState','n/a')}")
        if not sys.stdin.isatty():
            return
        print("\nLive view   0 + Enter: back   d + Enter: tunnel details",flush=True)
        if select.select([sys.stdin],[],[],1.4)[0]:
            return sys.stdin.readline().strip().lower() == "d"
        previous = current


def install_shortcut():
    target = Path("/usr/local/bin/ba")
    manager = Path(__file__).resolve()
    command = "#!/bin/sh\nexec /usr/bin/python3 -I " + shlex.quote(str(manager)) + ' "$@"\n'
    try:
        existing = shutil.which("ba")
        if existing and Path(existing) != target:
            return f"Shortcut skipped: {existing} already provides ba."
        if target.is_symlink() or target.exists():
            if target.is_file() and not target.is_symlink() and target.read_bytes() == command.encode():
                return ""
            return f"Shortcut skipped: {target} already exists."
        target.parent.mkdir(parents=True,exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=target.parent) as tmp:
            tmp.write(command.encode())
            tmp.flush()
            os.fchmod(tmp.fileno(),0o755)
            os.link(tmp.name,target)
    except OSError as exc:
        return f"Could not install ba: {exc}"
    return ""


TEST_BYTES = 512 * 1024
TEST_ROUNDS = 3


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size-len(data))
        if not chunk:
            raise ConnectionError("Peer disconnected.")
        data.extend(chunk)
    return bytes(data)


def send_frame(sock, value):
    body = json.dumps(value, separators=(",",":")).encode()
    sock.sendall(len(body).to_bytes(4,"big") + body)


def read_frame(sock):
    size = int.from_bytes(read_exact(sock,4),"big")
    check(0 < size <= 16384, "Invalid tester message.")
    return json.loads(read_exact(sock,size))


def test_listener(address):
    sock = socket.socket()
    try:
        sock.bind((address,0))
        sock.listen(5)
        return sock
    except BaseException:
        sock.close()
        raise


def probe_responder(sock, block):
    for _ in range(7):
        sock.sendall(read_exact(sock,16))
    for _ in range(TEST_ROUNDS):
        check(read_exact(sock,len(block)) == block, "Download integrity check failed.")
        sock.sendall(b"Y")
        check(read_exact(sock,1) == b"R", "Invalid upload request.")
        sock.sendall(block)


def probe_measure(sock, block):
    pings,down,up = [],[],[]
    for _ in range(7):
        nonce = secrets.token_bytes(16)
        start = time.monotonic()
        sock.sendall(nonce)
        check(read_exact(sock,16) == nonce, "Echo mismatch.")
        pings.append(1000*(time.monotonic()-start))
    for _ in range(TEST_ROUNDS):
        start = time.monotonic()
        sock.sendall(block)
        check(read_exact(sock,1) == b"Y", "Peer verification failed.")
        up.append(len(block)*8/1e6/(time.monotonic()-start))
        start = time.monotonic()
        sock.sendall(b"R")
        check(read_exact(sock,len(block)) == block, "Download integrity check failed.")
        down.append(len(block)*8/1e6/(time.monotonic()-start))
    return dict(rtt=statistics.median(pings), down=statistics.median(down),
                up=statistics.median(up), spread=max(pings)-min(pings))


def tester_results(results):
    page("Tester / Results")
    print("Mbit/s   DOWN: outside to Iran   UP: Iran to outside")
    print("Median of 3 x 512 KiB per direction. RTT: median of 7 application echoes.")
    def detail(row):
        return (f"DOWN {row['down']:.2f}   UP {row['up']:.2f}   "
                f"RTT {row['rtt']:.1f} ms   RTT range {row['spread']:.1f} ms")
    if "direct" in results:
        print("\nDIRECT TCP + TLS   " + detail(results["direct"]))
    ranked = [(k,results[k]) for k in PROTOCOLS if "down" in results.get(k, {})]
    ranked.sort(key=lambda item:(-min(item[1]["down"],item[1]["up"]),item[1]["rtt"]))
    print("\n" + tone("Transport ranking", "accent"))
    print("Best first by two-way speed, then by latency.")
    if ranked:
        print(tone(f"Best in this run: {ranked[0][0]}", "good"))
    for pos,(carrier,row) in enumerate(ranked,1):
        peak = min(ranked[0][1]["down"],ranked[0][1]["up"])
        meter(f"{pos}. {carrier}",100*min(row["up"],row["down"])/peak,detail(row),traffic=True)
    for carrier in PROTOCOLS:
        if carrier not in results:
            print(f"  {carrier:<10} No result")
        elif carrier not in dict(ranked):
            print(f"  {carrier:<10} {tone('Failed', 'error')}   {results[carrier]['error']}")


@contextlib.contextmanager
def test_engine(folder,spec,role,key):
    path = folder/"probe.toml"
    content = config(spec,role,key.hex())
    if role == "iran":
        # Only the carrier listens publicly. The forwarded benchmark port is private.
        content = content.replace('proxyBindAddr = "0.0.0.0"\n','')
        content = 'proxyBindAddr = "127.0.0.1"\n' + content
    path.write_text(content)
    binary = BIN/("frps" if role == "iran" else "frpc")
    cmd = [binary,"-c",path]
    if role == "iran" and relay_mode(spec["carrier"]):
        cmd = [sys.executable,Path(__file__).resolve(),"--"+relay_mode(spec["carrier"]),binary,path,str(spec["port"]),str(spec["inner"])]
    env = {k:v for k,v in os.environ.items() if k.lower() not in ("http_proxy","https_proxy","all_proxy")}
    with (folder/"probe.log").open("wb") as log:
        proc = subprocess.Popen(cmd,cwd=folder,env=env,start_new_session=True,
                                stdout=log,stderr=subprocess.STDOUT)
        try:
            yield proc
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid,signal.SIGTERM)
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid,signal.SIGKILL)
                proc.wait()


def probe_error(folder):
    # Return a bounded classification, rather than forwarding raw engine logs.
    with (folder / "probe.log").open("rb") as log:
        log.seek(max(0, log.seek(0, os.SEEK_END) - 8192))
        tail = log.read().lower()
    for needle, message in (
        (b"address already in use", "port already in use"),
        (b"connection refused", "connection refused"),
        (b"x509", "certificate validation failed"),
        (b"token", "engine reported an authentication issue"),
        (b"i/o timeout", "connection timed out"),
        (b"connection reset", "connection reset"),
        (b"eof", "peer closed the connection"),
    ):
        if needle in tail:
            return message
    return ""


def listener_ready(proc, carrier_port):
    deadline = time.monotonic() + 5
    while proc.poll() is None and time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", carrier_port), timeout=.25):
                return True
        except OSError:
            time.sleep(.1)
    return False


class TimedProbe:
    def __init__(self, sock):
        self.socket = sock
        self.end = time.monotonic() + 40

    def set_timeout(self):
        left = self.end - time.monotonic()
        if left <= 0:
            raise TimeoutError("Transport measurement exceeded 40 seconds.")
        self.socket.settimeout(min(8, left))

    def recv(self, size):
        self.set_timeout()
        return self.socket.recv(size)

    def sendall(self, data):
        self.set_timeout()
        self.socket.sendall(data)


def serve_probe(listener, block, stopped):
    listener.settimeout(.25)
    while not stopped.is_set():
        try:
            data, _ = listener.accept()
        except socket.timeout:
            continue
        with data:
            try:
                probe_responder(TimedProbe(data), block)
            except (OSError, ValueError):
                pass
        return


def test_session(ctrl,folder,key,iran,addr,carrier_port=None):
    ctrl.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
    block = hashlib.shake_256(b"TJ tester data"+key).digest(TEST_BYTES)
    results = {}
    try:
        run_test_rounds(ctrl, folder, iran, addr, carrier_port, key, block, results)
    except (OSError, ValueError) as exc:
        tester_results(results)
        print(f"Test session interrupted: {exc}", flush=True)
        return
    tester_results(results)


def run_test_rounds(ctrl, folder, iran, addr, carrier_port, key, block, results):
    if iran:
        send_frame(ctrl,{"transports":PROTOCOLS,"snapshots":True,"diagnostics":True,"port":carrier_port,"cert":(folder/"server.pem").read_text()})
        print(tone("Measuring the direct connection...", "accent"), flush=True)
        results["direct"] = probe_measure(ctrl,block)
        # Allow extra registration time on high-latency paths. RTT is in ms.
        registration_seconds = min(24, max(12, round(10 + 12 * results["direct"]["rtt"] / 1000)))
    else:
        info = read_frame(ctrl)
        carrier_port = port(info["port"])
        (folder/"ca.pem").write_text(info["cert"])
        print(tone("Measuring the direct connection...", "accent"), flush=True)
        probe_responder(ctrl,block)
    ctrl.settimeout(90)  # Covers registration, a bounded measurement and cleanup.
    # Older peers always run the five original probes in a fixed order.
    # Their first cleanup acknowledgement also serves as capability discovery.
    schedule = list(BASE_PROTOCOLS)
    for i,carrier in enumerate(schedule,1):
        print(tone(f"[{i}]", "accent"), f"Testing {carrier}", flush=True)
        with test_listener("127.0.0.1") as local:
            local_port = local.getsockname()[1]
            if iran:
                local.close()
                public = local_port
            else:
                public = port(read_frame(ctrl))
            spec = dict(name="tj-test",host=addr,carrier=carrier,port=carrier_port,
                        rules=[["tcp",public,local_port]])
            if iran and relay_mode(carrier):
                with test_listener("127.0.0.1") as inner:
                    spec["inner"] = inner.getsockname()[1]
            with test_engine(folder,spec,"iran" if iran else "outside",key) as proc:
                if iran:
                    ready = listener_ready(proc, carrier_port)
                    if ready and "inner" in spec:
                        ready = listener_ready(proc, spec["inner"])
                    send_frame(ctrl, public)
                    deadline = time.monotonic() + registration_seconds
                    try:
                        check(ready, "Iran engine did not open its test port.")
                        while True:
                            check(proc.poll() is None,"Test listener failed to start.")
                            try:
                                data = socket.create_connection(("127.0.0.1",public),timeout=1)
                                break
                            except OSError:
                                check(time.monotonic() < deadline, f"Forward port did not open within {registration_seconds} seconds.")
                                time.sleep(.15)
                        with data:
                            results[carrier] = probe_measure(TimedProbe(data),block)
                    except (OSError,ValueError) as exc:
                        results[carrier] = {"error":str(exc)}
                    send_frame(ctrl,"done")
                else:
                    stopped = threading.Event()
                    worker = threading.Thread(target=serve_probe, args=(local, block, stopped))
                    worker.start()
                    try:
                        check(read_frame(ctrl)=="done", "Test session lost sync.")
                    finally:
                        stopped.set()
                        worker.join()
            if iran:
                peer = read_frame(ctrl)
                check(peer == "closed" or isinstance(peer, dict), "Peer cleanup failed.")
                if i == 1 and isinstance(peer, dict) and isinstance(peer.get("transports"), list):
                    schedule[1:] = [p for p in PROTOCOLS[1:] if p in peer["transports"]]
                if "error" in results[carrier]:
                    for side, reason in (("Iran", probe_error(folder)),
                                         ("Outside", peer.get("error") if isinstance(peer, dict) else "")):
                        if reason:
                            results[carrier]["error"] += f"  {side}: {reason}"
                if isinstance(peer, dict) and peer.get("snapshots"):
                    send_frame(ctrl, results)
            else:
                reply = {"error": probe_error(folder), "snapshots": True, "transports": PROTOCOLS}
                if i == 1 and isinstance(info.get("transports"), list):
                    schedule[1:] = [p for p in info["transports"][1:] if p in PROTOCOLS]
                send_frame(ctrl, reply if info.get("diagnostics") else "closed")
                if info.get("snapshots"):
                    results.update(read_frame(ctrl))
    if iran:
        send_frame(ctrl,results)
    else:
        results.update(read_frame(ctrl))


def route_hops(addr):
    print("\nROUTE HOPS   Outside to Iran (up to 12 hops)")
    if not shutil.which("traceroute"):
        print("Hop details unavailable (traceroute is not installed).")
        return
    try:
        result = subprocess.run(["traceroute","-n","-m","12","-q","1","-w","1",addr],
                                capture_output=True,text=True,timeout=16)
        print(result.stdout.strip() or "No hop replies.")
    except (OSError,subprocess.TimeoutExpired):
        print("Hop trace unavailable or timed out.")


def tester_questions(ask):
    role = ask("Tester / This server","Select [1/2]: ",select_role,"[1] Iran\n[2] Outside Iran")
    if role == "1":
        return role, None, None, None
    addr = ask("Tester / Iran address","Iran IPv4 address: ",lambda v:str(ipaddress.IPv4Address(v)))
    def decode(value):
        compact = value.replace("-","").strip().upper()
        check(re.fullmatch("[A-Z2-7]{16}",compact),"Enter the 16-character pairing code.")
        raw = base64.b32decode(compact)
        return port(int.from_bytes(raw[:2],"big")),raw[2:]
    ctrl_port,secret = ask("Tester / Pair","Code from Iran: ",decode)
    return role, addr, ctrl_port, secret


def tester():
    while True:
        settings = form(tester_questions)
        try:
            return run_tester(*settings)
        except Back:
            continue


def run_tester(role, addr, ctrl_port, secret):
    with locked():
        install_engine()
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        if role == "1":
            cert = certificate(folder)
            der = ssl.PEM_cert_to_DER_cert(cert)
            secret = secrets.token_bytes(8)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(folder/"server.pem",folder/"server.key")
            with test_listener("0.0.0.0") as listener:
                ctrl_port = listener.getsockname()[1]
                for _ in range(32):
                    with test_listener("0.0.0.0") as candidate, socket.socket(type=socket.SOCK_DGRAM) as udp:
                        carrier_port = candidate.getsockname()[1]
                        try:
                            udp.bind(("",carrier_port))
                            break
                        except OSError:
                            continue
                else:
                    raise ValueError("No available TCP/UDP test port.")
                code = base64.b32encode(ctrl_port.to_bytes(2,"big")+secret).decode()
                page("Tester / Pair outside server")
                print("One-time code:", tone("-".join(code[i:i+4] for i in range(0,len(code),4)), "accent"))
                print(f"Allow inbound TCP {ctrl_port} and TCP/UDP {carrier_port} from the outside server.")
                print("Keep this screen open. Enter the code on the outside server within 3 minutes.",flush=True)
                if sys.stdin.isatty():
                    print("  0  Back", flush=True)
                end = time.monotonic()+180
                while time.monotonic()<end:
                    if sys.stdin.isatty():
                        ready, _, _ = select.select([listener, sys.stdin], [], [], max(0, end-time.monotonic()))
                        if sys.stdin in ready and number(sys.stdin.readline()) == "0":
                            raise Back
                        if listener not in ready:
                            continue
                    listener.settimeout(max(.1,end-time.monotonic()))
                    raw,_ = listener.accept()
                    with raw:
                        raw.settimeout(4)
                        try:
                            ctrl = ctx.wrap_socket(raw,server_side=True)
                        except OSError:
                            continue
                        with ctrl:
                            nonce = secrets.token_bytes(16)
                            try:
                                ctrl.sendall(nonce+hmac.digest(secret,b"server"+der+nonce,"sha256"))
                                if not hmac.compare_digest(read_exact(ctrl,32),hmac.digest(secret,b"client"+der+nonce,"sha256")):
                                    continue
                            except OSError:
                                continue
                            ctrl.settimeout(40)
                            test_session(ctrl,folder,hmac.digest(secret,nonce,"sha256"),True,"127.0.0.1",carrier_port)
                            return
                raise ValueError("Pairing expired.")
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            # Authenticate this ephemeral certificate with the pairing secret below.
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((addr,ctrl_port),timeout=8) as raw,ctx.wrap_socket(raw,server_hostname=addr) as ctrl:
                der = ctrl.getpeercert(binary_form=True)
                nonce = read_exact(ctrl,16)
                check(hmac.compare_digest(read_exact(ctrl,32),hmac.digest(secret,b"server"+der+nonce,"sha256")),
                      "Incorrect code or unexpected Iran endpoint.")
                ctrl.sendall(hmac.digest(secret,b"client"+der+nonce,"sha256"))
                ctrl.settimeout(40)
                test_session(ctrl,folder,hmac.digest(secret,nonce,"sha256"),False,addr)
            route_hops(addr)


def menu():
    check(os.geteuid()==0,"Run this manager with sudo.")
    check(shutil.which("systemctl") and Path("/run/systemd/system").is_dir(),"Requires Linux with systemd.")
    os.umask(0o077)
    shortcut_notice = install_shortcut()
    while True:
        page("Main menu")
        if shortcut_notice:
            print(shortcut_notice)
        items = (
            "Create a tunnel", "Manage tunnels", "Live server status", "View logs",
            "Restart a tunnel", "Stop and disable", "Start and enable", "Show pairing code",
            "Remove a tunnel", "Update TJ Tunnel", "Import a legacy TJ1 code", "Tester",
        )
        for index, label in enumerate(items, 1):
            print(tone(f"{index:>3}", "accent"), " ", label)
        print(tone("  0", "muted"), " ", "Exit")
        option = number(input("\nChoose an option: "))
        try:
            if option=="0":
                return
            if option=="3" and not server_dashboard():
                continue
            if option=="12":
                try:
                    tester()
                except KeyboardInterrupt:
                    print("\nTest cancelled.")
                pause()
                continue
            if option=="10":
                update_manager()
                pause()
                continue
            if option=="1":
                create_wizard()
                pause()
                continue
            if option=="2":
                while True:
                    page("Manage tunnels")
                    name = choose()
                    while (ROOT/name/"instance.json").exists():
                        try:
                            edit_tunnel(name)
                            pause()
                        except EditBack:
                            break
                        except Back:
                            continue
                continue
            if option=="11":
                spec,key,cert=unpack(field("Import legacy code", "Paste private pairing code (hidden): ", hidden=True).strip())
                page("Confirm legacy tunnel")
                print("Destination:",spec["host"],spec["port"],"via",spec["carrier"])
                print("Mappings (protocol, Iran port, local service port):",spec["rules"])
                if back_input("Create this instance? [y/N]: ").lower()=="y":
                    create(spec,"outside",key,cert)
                    pause()
                continue
            check(option in ("3","4","5","6","7","8","9"),"Choose a menu number.")
            while True:
                page("Select tunnel")
                try:
                    name = choose()
                except Back:
                    if option == "3" and server_dashboard():
                        continue
                    break
                try:
                    metadata = json.loads((ROOT/name/"instance.json").read_text())
                    local_label = metadata.get("label",name)
                    page(local_label)
                    svc=unit_name(name)
                    if option=="3":
                        tcp_details(metadata)
                        file = ROOT/name
                        cert = file/("server.pem" if (file/"server.pem").exists() else "ca.pem")
                        run("openssl","x509","-noout","-enddate","-in",cert)
                        run("systemctl","show",svc,"-p","ActiveState","-p","SubState","-p","NRestarts","-p","MemoryCurrent","-p","TasksCurrent","-p","LimitNOFILE")
                    elif option=="4":
                        subprocess.run(["journalctl","-u",svc,"--no-pager","-n","50"])
                    elif option=="8":
                        print((ROOT/name/"pairing").read_text() if (ROOT/name/"pairing").exists() else "Pairing codes are stored on the Iran endpoint.")
                    elif option=="9":
                        remove_tunnel(name,local_label)
                    else:
                        with locked():
                            cmd={"5":["restart"],"6":["disable","--now"],"7":["enable","--now"]}[option]
                            run("systemctl",*cmd,svc)
                    pause()
                except Back:
                    continue
            continue
        except Back:
            continue
        except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as err:
            print(tone(f"Error: {err}", "error"))
        pause()


if __name__=="__main__":
    try:
        if len(sys.argv)==6 and sys.argv[1] in ("--wss", "--http-connect", "--socks5"):
            sys.exit(asyncio.run(wss_service(sys.argv[2],sys.argv[3],port(sys.argv[4]),port(sys.argv[5]), sys.argv[1][2:])))
        if sys.argv[1:]==["--apply-update"]:
            sync_runtime()
        else:
            menu()
    except (EOFError,KeyboardInterrupt):
        print()
    except (ValueError,OSError) as exc:
        sys.exit(str(exc))
