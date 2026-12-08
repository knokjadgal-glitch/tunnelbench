#!/usr/bin/env python3
"""TJ Tunnel: named, supervised reverse port forwards for Ubuntu 22.04+."""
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
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

VERSION = "0.71.1"
DIGESTS = {
    "amd64": "1d9875210972a5d1a62b2dc4c48df45ab0af05d3ca1b5e494a014428259df803",
    "arm64": "8edf590b0c396fa42f9c147121a76af83cfc2002b08f5aef0ea1008c43482019",
}
ROOT = Path("/etc/tj-tunnel")
BIN = Path("/opt/tj-tunnel") / VERSION
UNITS = Path("/etc/systemd/system")
PROTOCOLS = ("tcp", "websocket", "wss", "quic", "kcp")
LOG = 'log.to = "console"\nlog.level = "info"\nlog.disablePrintColor = true\n'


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
    return dict(name=name, host=host(spec["host"]), carrier=carrier, port=control, rules=parsed)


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
    c = spec["carrier"]
    if role == "iran":
        ports = sorted({r for _,r,_ in spec["rules"]})
        common += f'bindAddr = "0.0.0.0"\nbindPort = {spec["port"]}\n'
        if c in ("quic", "kcp"):
            common += f'{c}BindPort = {spec["port"]}\n'
        force_tls = "true"
        if c=="wss":
            common = common.replace('bindAddr = "0.0.0.0"', 'bindAddr = "127.0.0.1"').replace(f'bindPort = {spec["port"]}', f'bindPort = {spec["inner"]}')
            common += 'proxyBindAddr = "0.0.0.0"\n'
            force_tls = "false"  # Outer TLS terminates before the loopback WebSocket listener.
        return common + (f'transport.tls.force = {force_tls}\ntransport.tls.certFile = "server.pem"\n'
                         'transport.tls.keyFile = "server.key"\ntransport.maxPoolCount = 16\nallowPorts = [' +
                         ", ".join("{ single = %d }" % n for n in ports) + "]\n")
    common += f'serverAddr = {json.dumps(spec["host"])}\nserverPort = {spec["port"]}\nloginFailExit = false\ntransport.protocol = "{c}"\ntransport.poolCount = {pool}\n'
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


def join_details(code, name, ctrl, password):
    check(code.startswith("TJ2.") and len(code) < 65536, "Paste the setup code from the new Iran endpoint.")
    packet = base64.b64decode(code[4:], altchars=b"-_", validate=True)
    tag, raw = packet[:32], packet[32:]
    spec, cert, salt_hex = json.loads(raw)
    check(isinstance(salt_hex, str) and re.fullmatch("[0-9a-f]{32}", salt_hex), "Invalid setup code.")
    key = password_key(password, bytes.fromhex(salt_hex))
    expected = hmac.digest(bytes.fromhex(key), b"TJ2:" + raw, "sha256")
    check(hmac.compare_digest(tag, expected), "Incorrect tunnel password or damaged setup code.")
    spec = connection(spec)
    check(spec["name"] == name and spec["port"] == ctrl, "Tunnel name and port must match the Iran endpoint.")
    ssl.PEM_cert_to_DER_cert(cert)
    return spec, key, cert


def menu_number(prompt):
    digits = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")
    return input(prompt).strip().translate(digits)


def create_wizard():
    print("\nWhich server are you on?\n  1  Iran\n  2  Outside Iran")
    while True:
        role = menu_number("Server role [1/2]: ")
        if role in ("1", "2"):
            break
        print("Enter one digit: 1 for Iran or 2 for outside Iran.")
    name = checked_name(input("Tunnel name: ").strip())
    answer = input("Tunnel port [auto]: " if role == "1" else "Tunnel port: ").strip()
    if not answer and role == "1":
        with socket.socket() as sock:
            sock.bind(("", 0))
            ctrl = sock.getsockname()[1]
        print("Tunnel port:", ctrl)
    else:
        ctrl = port(answer)
    password = getpass.getpass("Tunnel password (hidden): ")
    check(bool(password), "Enter a tunnel password.")
    if role == "2":
        code = input("Paste setup code from Iran: ").strip()
        spec, key, cert = join_details(code, name, ctrl, password)
        create(spec, "outside", key, cert)
        return
    entries = input("Forward ports (443,8080 or tcp:443:8443,both:8080:8080): ").split(",")
    maps = rules(",".join("tcp:{0}:{0}".format(x.strip()) if x.strip().isdigit() else x.strip() for x in entries))
    addr = host(input("Public Iran IP or hostname: ").strip())
    print("Available transports:", ", ".join(PROTOCOLS))
    carrier = input("Transport [wss]: ").strip().lower() or "wss"
    salt = secrets.token_bytes(16)
    spec = dict(name=name, host=addr, carrier=carrier, port=ctrl, rules=maps)
    create(spec, "iran", password_key(password, salt), salt=salt)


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


async def wss_service(engine, config_path, public, inner):
    """Terminate outer TLS before FRP's WebSocket dispatcher."""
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
            upstream, backend = await asyncio.open_connection("127.0.0.1",inner)
            tasks = [asyncio.create_task(pump(client,backend)),asyncio.create_task(pump(upstream,outbound))]
            await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
        except OSError:
            pass
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
            if backend:
                backend.close()
            outbound.close()

    server = await asyncio.start_server(accept,"0.0.0.0",public,ssl=tls,ssl_handshake_timeout=8)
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
    command = f"{BIN/binary} -c %d/config.toml"
    if role=="iran" and spec["carrier"]=="wss":
        credentials.append("relay.py")
        command = f'/usr/bin/python3 %d/relay.py --wss {BIN/binary} %d/config.toml {spec["port"]} {spec["inner"]}'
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
{lines}WorkingDirectory=%d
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


def check_ports(spec):
    wanted = listeners(spec)
    for n in instances():
        meta = json.loads((ROOT/n/"instance.json").read_text())
        if meta["role"]=="iran":
            check(not wanted.intersection(listeners(meta["spec"])),"Port conflict with TJ tunnel "+n)
    for kind,n in wanted:
        with socket.socket(type=socket.SOCK_STREAM if kind=="tcp" else socket.SOCK_DGRAM) as s:
            try:
                s.bind(("",n))
            except OSError as err:
                raise ValueError(f"{n}/{kind} unavailable: {err}") from err


@contextlib.contextmanager
def locked():
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    with (ROOT/".lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        yield


def create(spec, role, token, cert=None, salt=None):
    spec = connection(spec)
    dest = ROOT/spec["name"]
    service = unit_name(spec["name"])
    target = UNITS/service
    with locked():
        check(not dest.exists() and not target.exists(),"That instance name already exists.")
        if role=="iran":
            if spec["carrier"]=="wss":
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
                if spec["carrier"]=="wss":
                    shutil.copyfile(__file__,stage/"relay.py")
                cert = certificate(stage)
                (stage/"pairing").write_text(password_pairing(spec,token,cert,salt))
            else:
                (stage/"ca.pem").write_text(cert)
            (stage/"config.toml").write_text(config(spec,role,token))
            (stage/"instance.json").write_text(json.dumps(dict(role=role,spec=spec)))
            binary = BIN/("frps" if role=="iran" else "frpc")
            run(binary,"verify","-c","config.toml",cwd=stage)
            stage.rename(dest)
            owns_unit = False
            try:
                with target.open("x") as f:
                    owns_unit = True
                    f.write(unit(spec,role))
                run("systemctl","daemon-reload")
                run("systemctl","enable","--now",service)
            except BaseException:
                if owns_unit:
                    subprocess.run(["systemctl","disable","--now",service],check=False)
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
        print("Use Logs to confirm successful login and each proxy registration.")


def choose():
    names = instances()
    check(names,"No TJ tunnels on this server yet.")
    for i,name in enumerate(names,1):
        m=json.loads((ROOT/name/"instance.json").read_text())
        state=subprocess.run(["systemctl","is-active",unit_name(name)],capture_output=True,text=True).stdout.strip()
        print(f"  {i}. {name:<24} {m['role']:<8} {m['spec']['carrier']:<12} {state}")
    i=int(input("Instance number: "))
    check(1<=i<=len(names),"Unknown instance.")
    return names[i-1]


def menu():
    check(os.geteuid()==0,"Run this manager with sudo.")
    check(shutil.which("systemctl") and Path("/run/systemd/system").is_dir(),"Requires Linux with systemd.")
    os.umask(0o077)
    while True:
        print("\nTJ TUNNEL\n  1  Create tunnel\n  2  Import legacy TJ1 pairing code\n  3  Status and resources\n  4  Logs\n  5  Restart\n  6  Stop and disable\n  7  Start and enable\n  8  Show pairing code\n  9  Remove instance\n  0  Exit")
        option=menu_number("Main menu: ")
        try:
            if option=="0":
                return
            if option=="1":
                create_wizard()
                continue
            if option=="2":
                spec,key,cert=unpack(getpass.getpass("Paste private pairing code (hidden): ").strip())
                print("Destination:",spec["host"],spec["port"],"via",spec["carrier"])
                print("Mappings (protocol, Iran port, local service port):",spec["rules"])
                if input("Create this instance? [y/N]: ").lower()=="y":
                    create(spec,"outside",key,cert)
                continue
            check(option in ("3","4","5","6","7","8","9"),"Choose a menu number.")
            name=choose()
            svc=unit_name(name)
            if option=="3":
                file = ROOT/name
                cert = file/("server.pem" if (file/"server.pem").exists() else "ca.pem")
                run("openssl","x509","-noout","-enddate","-in",cert)
                run("systemctl","show",svc,"-p","ActiveState","-p","SubState","-p","NRestarts","-p","MemoryCurrent","-p","TasksCurrent","-p","LimitNOFILE")
            elif option=="4":
                subprocess.run(["journalctl","-u",svc,"--no-pager","-n","50"])
            elif option=="8":
                print((ROOT/name/"pairing").read_text() if (ROOT/name/"pairing").exists() else "Pairing codes are stored on the Iran endpoint.")
            elif option=="9":
                if input("Type the instance name to remove it: ")==name:
                    with locked():
                        run("systemctl","disable","--now",svc)
                        (UNITS/svc).unlink()
                        run("systemctl","daemon-reload")
                        shutil.rmtree(ROOT/name)
            else:
                with locked():
                    cmd={"5":["restart"],"6":["disable","--now"],"7":["enable","--now"]}[option]
                    run("systemctl",*cmd,svc)
        except (ValueError,OSError,KeyError,TypeError,subprocess.CalledProcessError) as err:
            print("Error:",err)


if __name__=="__main__":
    try:
        if sys.argv[1:2]==["--wss"] and len(sys.argv)==6:
            sys.exit(asyncio.run(wss_service(sys.argv[2],sys.argv[3],port(sys.argv[4]),port(sys.argv[5]))))
        menu()
    except (EOFError,KeyboardInterrupt):
        print()
    except (ValueError,OSError) as exc:
        sys.exit(str(exc))
