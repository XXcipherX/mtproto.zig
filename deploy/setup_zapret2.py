#!/usr/bin/python3 -I
"""Manage the optional host-only zapret2 service. Never edit proxy configuration."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

BASE = Path(__file__).resolve().parent
UNITS = Path("/etc/systemd/system")
UNIT = UNITS / "mtproto-zapret2.service"
OLD = UNITS / "nfqws-mtproto.service"
LIB = Path("/usr/local/lib/mtproto-zapret2")
IPT = Path("/etc/iptables")
PROXY = "mtproto-proxy.service"
TABLE = "mtproto_zapret2"
QUEUE = 45219
MARK = "0x40000000"
API = "https://api.github.com/repos/bol-van/zapret2/releases/latest"
TAG = r"v[0-9]+(?:\.[0-9]+){2,3}"
FILES = ("nfqws2", "zapret-lib.lua", "zapret-antidpi.lua", "setup_zapret2.py")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def output(*args, data=None):
    return subprocess.check_output(args, input=data, text=True, timeout=30).strip()


def systemctl(*args):
    subprocess.run(["systemctl", *args], check=True, timeout=90)


def prop(unit, key):
    return output("systemctl", "show", unit, "-p", key, "--value")


def enabled(unit):
    return prop(unit, "UnitFileState") == "enabled"


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            f"Refusing untrusted file {path}")


def publish(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(data)
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o644)
            os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def server_port(config):
    port, section = 443, ""
    for line in config.read_text().splitlines():
        line = line.partition("#")[0].partition(";")[0].strip()
        if line.startswith("["):
            section = line.replace(" ", "").replace("\t", "")
        key, sep, value = line.partition("=")
        if section == "[server]" and sep and key.strip() == "port":
            value = value.strip().strip('"')
            require(re.fullmatch(r"[0-9]{1,5}", value) and 1 <= int(value) <= 65535,
                    "Invalid [server].port")
            port = int(value)
    return port


def check_unit():
    regular(UNIT)
    require(prop(UNIT.name, "FragmentPath") == str(UNIT) and not prop(UNIT.name, "DropInPaths"),
            f"Refusing an overridden unit {UNIT}")


def queue_peer():
    try:
        lines = Path("/proc/net/netfilter/nfnetlink_queue").read_text().splitlines()
    except FileNotFoundError:
        return None
    for line in lines:
        fields = line.split()
        if int(fields[0]) == QUEUE:
            # A bound queue can still be waiting for NFQNL_COPY_PACKET.
            return int(fields[1]) if fields[3] == "2" else 0
    return None


def release(metadata):
    tag = metadata["tag_name"]
    require(metadata["draft"] is False and metadata["prerelease"] is False and re.fullmatch(TAG, tag),
            "Expected a stable zapret2 release")
    name = f"zapret2-{tag}.tar.gz"
    url = f"https://github.com/bol-van/zapret2/releases/download/{tag}/{name}"
    assets = [asset for asset in metadata["assets"] if asset["name"] == name]
    require(len(assets) == 1 and assets[0]["browser_download_url"] == url and assets[0]["state"] == "uploaded",
            f"Missing or ambiguous GitHub release asset {name}")
    digest = assets[0].get("digest") or ""
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "Missing GitHub release SHA-256")
    return tag, url, digest[7:]


def download(url, destination, limit):
    subprocess.run(["curl", "-q", "--fail", "--silent", "--show-error", "--location",
                    "--proto", "=https", "--proto-redir", "=https", "--max-filesize", str(limit),
                    "--connect-timeout", "10", "--max-time", "90", "--retry", "2",
                    "-o", str(destination), url], check=True, timeout=285)
    require(0 < destination.stat().st_size <= limit, "Unexpected download size")


def unpack(archive, digest, arch, directory):
    require(hashlib.sha256(archive.read_bytes()).hexdigest() == digest, "zapret2 SHA-256 mismatch")
    wanted = {f"binaries/linux-{arch}/nfqws2", "lua/zapret-lib.lua", "lua/zapret-antidpi.lua"}
    found = set()
    # Never extract paths, links, ownership, permissions or installer code from the archive.
    with tarfile.open(archive, mode="r:gz") as package:
        for entry in package:
            parts = Path(entry.name).parts
            key = "/".join(parts[-3:] if "binaries" in parts else parts[-2:])
            if key not in wanted:
                continue
            require(key not in found and ".." not in parts and not entry.name.startswith("/") and
                    len(parts) <= key.count("/") + 2 and entry.isfile() and 0 < entry.size <= 16 * 1024 * 1024,
                    f"Unexpected member {key}")
            dest = directory / parts[-1]
            with package.extractfile(entry) as src, dest.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            dest.chmod(0o755 if dest.name == "nfqws2" else 0o644)
            found.add(key)
    require(found == wanted, f"Missing archive members {sorted(wanted - found)}")


def listener_uid(port):
    """Require the wildcard listener owned by the proxy in this network namespace."""
    pid = int(prop(PROXY, "MainPID"))
    if not pid:
        # The host-network Compose wrapper is Type=oneshot.
        if prop(PROXY, "Type") != "oneshot":
            return None
        mode, value = output("docker", "inspect", "-f",
                             "{{.HostConfig.NetworkMode}} {{.State.Pid}}", "mtproto-proxy").split()
        require(mode == "host", "Only host-network Compose is supported")
        pid = int(value)
        if not pid:
            return None
    process = Path("/proc") / str(pid)
    require((process / "ns/net").samefile("/proc/self/ns/net"),
            "The proxy must be running in the host network namespace")
    owners = set()
    for family in ("tcp", "tcp6"):
        path = Path("/proc/net") / family
        if not path.exists():
            continue
        with path.open() as sockets:
            next(sockets)
            for line in sockets:
                fields = line.split()
                address, number = fields[1].split(":")
                if fields[3] == "0A" and int(number, 16) == port:
                    require(int(address, 16) == 0, "Port shared with a specific-address listener")
                    owners.add((int(fields[7]), fields[9]))
    if not owners:
        return None
    missing = {f"socket:[{inode}]" for _, inode in owners}
    for fd in (process / "fd").iterdir():
        with contextlib.suppress(FileNotFoundError):
            missing.discard(os.readlink(fd))
        if not missing:
            break
    require(not missing and len({uid for uid, _ in owners}) == 1, "Listener belongs to another process")
    return next(iter(owners))[0]


def wait_listener(port):
    # A running systemd unit or Compose container can precede listen(2).
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        uid = listener_uid(port)
        if uid is not None:
            return uid
        time.sleep(0.25)
    raise RuntimeError(f"Proxy is not listening on TCP/{port}")


def check_queues(port):
    require(not os.path.lexists(OLD) and not prop(OLD.name, "FragmentPath"),
            f"Existing {OLD.name} must be handled separately")
    require(queue_peer() is None, f"Queue {QUEUE} already bound")
    for item in json.loads(output("nft", "-j", "list", "ruleset"))["nftables"]:
        table = item.get("table", {})
        require((table.get("family"), table.get("name")) != ("inet", TABLE),
                f"Table inet {TABLE} already exists")
        for expr in item.get("rule", {}).get("expr", []):
            if "queue" not in expr:
                continue
            num = (expr["queue"] or {}).get("num", 0)
            if isinstance(num, int):
                require(num != QUEUE, f"Queue {QUEUE} referenced by nftables")
            else:
                bounds = num.get("range") if isinstance(num, dict) else None
                require(bounds and not bounds[0] <= QUEUE <= bounds[1],
                        "Conflicting or dynamic nftables queue")
    for family, snapshot in (("iptables", "rules.v4"), ("ip6tables", "rules.v6")):
        path = IPT / snapshot
        rules = path.read_text(errors="replace") if path.is_file() else ""
        for suffix in ("-save", "-legacy-save"):
            tool = family + suffix
            if shutil.which(tool):
                rules += "\n" + output(tool)
        require(not re.search(rf"^-A OUTPUT .*--sport {port} .*--queue-num 200(?: |$)", rules, re.M),
                "Existing legacy queue rule on this port must be handled separately")
        for start, end in re.findall(r"--queue-(?:num|balance)\s+(\d+)(?::(\d+))?", rules):
            require(not int(start) <= QUEUE <= int(end or start), f"Queue {QUEUE} referenced by {family}")


def hook_rules(port, uid, chain):
    # The SYN+ACK establishes nfqws2's server direction. Only the matching
    # TLS handshake prefix can enter Lua. No conntrack accounting sysctl.
    return f"""create table inet {TABLE}
add chain inet {TABLE} {chain} {{ type filter hook output priority -149; policy accept; }}
add chain inet {TABLE} mt_reply
add rule inet {TABLE} {chain} oifname != "lo" tcp sport {port} ct direction reply meta mark & {MARK} == 0 jump mt_reply
add rule inet {TABLE} mt_reply tcp flags & 0x12 == 0x12 meta skuid {uid} counter queue flags bypass to {QUEUE}
add rule inet {TABLE} mt_reply meta l4proto tcp @ih,0,16 0x1603 @ih,40,8 0x02 meta skuid {uid} counter queue flags bypass to {QUEUE}
"""


def table_state(invocation):
    require(re.fullmatch("[0-9a-f]{32}", invocation), "Missing systemd invocation ID")
    entries = json.loads(output("nft", "-ja", "list", "table", "inet", TABLE))["nftables"]
    handles = [e["table"]["handle"] for e in entries if "table" in e]
    chains = {e["chain"]["name"] for e in entries if "chain" in e}
    rules = [e["rule"] for e in entries if "rule" in e]
    require(len(handles) == 1 and chains == {"mt_" + invocation, "mt_reply"} and len(rules) == 3 and
            all(set(e) <= {"metainfo", "table", "chain", "rule"} for e in entries),
            f"Foreign or modified nft table {TABLE}")
    counters = [expr["counter"]["packets"] for rule in rules for expr in rule["expr"] if "counter" in expr]
    queues = [expr["queue"] for rule in rules for expr in rule["expr"] if "queue" in expr]
    require(len(counters) == len(queues) == 2 and
            all(q and q.get("num") == QUEUE and "bypass" in q.get("flags", []) for q in queues),
            "Unexpected nft queue rules")
    return handles[0], counters


def hook(action, port):
    # ExecStartPre/Post and ExecStopPost share one systemd invocation ID.
    invocation = os.environ["INVOCATION_ID"]
    require(re.fullmatch("[0-9a-f]{32}", invocation), "Invalid invocation ID")
    if action == "pre":
        check_queues(port)
    elif action == "up":
        pid = int(os.environ["MAINPID"])
        uid = wait_listener(port)
        for _ in range(100):
            if queue_peer() == pid:
                output("nft", "-f", "-", data=hook_rules(port, uid, "mt_" + invocation))
                table_state(invocation)
                return
            time.sleep(0.1)
        raise RuntimeError("nfqws2 queue did not become ready")
    elif f"table inet {TABLE}" in output("nft", "list", "tables").splitlines():
        handle, _ = table_state(invocation)
        output("nft", "delete", "table", "inet", "handle", str(handle))


def unit_text(tag, digest, generation, port):
    work = LIB / generation
    helper = f"+/usr/bin/python3 -I {work}/setup_zapret2.py --hook"
    command = (f"{work}/nfqws2 --qnum={QUEUE} --server --ctrack-timeouts=15:15:5 --fwmark={MARK} "
               f"--lua-init=@{work}/zapret-lib.lua --lua-init=@{work}/zapret-antidpi.lua "
               f"--filter-tcp={port} --payload=tls_server_hello --lua-desync=multisplit:pos=2")
    return f"""# mtproto.zig zapret2 {tag} {digest} {generation} {port}
[Unit]
Description=Optional mtproto.zig zapret2 server adapter
After=network-online.target netfilter-persistent.service nftables.service {PROXY}
PartOf={PROXY}
StartLimitIntervalSec=60
StartLimitBurst=3

[Service]
Type=exec
DynamicUser=yes
PrivateUsers=no
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
ExecStartPre={helper} pre {port}
ExecStartPre={command} --dry-run
ExecStart={command}
ExecStartPost={helper} up {port}
ExecStopPost={helper} down {port}
Restart=on-failure
RestartSec=3
TimeoutStartSec=30
TimeoutStopSec=10

[Install]
WantedBy={PROXY}
"""


def fingerprint(directory):
    require(not directory.is_symlink() and directory.is_dir() and directory.stat().st_uid == 0
            and not directory.stat().st_mode & 0o022, f"Untrusted directory {directory}")
    digest = hashlib.sha256()
    for name in FILES:
        path = directory / name
        regular(path)
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def installed():
    if not os.path.lexists(UNIT):
        require(not prop(UNIT.name, "FragmentPath") and not prop(UNIT.name, "DropInPaths"),
                f"Foreign systemd unit or override for {UNIT.name}")
        return None
    check_unit()
    data = UNIT.read_text()
    match = re.match(rf"# mtproto\.zig zapret2 ({TAG}) ([a-f0-9]{{64}}) ([a-f0-9]{{64}}) ([0-9]+)\n", data)
    require(match and data == unit_text(*match.groups()), f"Unrecognized or modified {UNIT}")
    tag, digest, generation, port = match.groups()
    require(not LIB.is_symlink() and LIB.stat().st_uid == 0 and not LIB.stat().st_mode & 0o022 and
            fingerprint(LIB / generation) == generation, "Installed zapret2 files changed")
    return tag, digest, generation, int(port)


def stage(old, port):
    arch = {"x86_64": "x86_64", "aarch64": "arm64"}.get(platform.machine())
    require(arch, "Supported Linux architectures are x86_64 and aarch64")
    if not os.path.lexists(LIB):
        LIB.mkdir(parents=True)
        LIB.chmod(0o755)
    require(not LIB.is_symlink() and LIB.stat().st_uid == 0 and not LIB.stat().st_mode & 0o022,
            f"Untrusted library path {LIB}")
    with tempfile.TemporaryDirectory(dir=LIB) as tmp:
        tmp = Path(tmp)
        info = tmp / "latest.json"
        download(API, info, 4 * 1024 * 1024)
        tag, url, digest = release(json.loads(info.read_bytes()))
        dest = tmp / "package"
        dest.mkdir()
        dest.chmod(0o755)
        if old and old[:2] == (tag, digest):
            for name in FILES[:-1]:
                shutil.copy(LIB / old[2] / name, dest / name)
        else:
            archive = tmp / "release.tar.gz"
            download(url, archive, 64 * 1024 * 1024)
            unpack(archive, digest, arch, dest)
        shutil.copyfile(__file__, dest / FILES[-1])
        (dest / FILES[-1]).chmod(0o644)
        generation = fingerprint(dest)
        target = LIB / generation
        if os.path.lexists(target):
            require(fingerprint(target) == generation, f"Conflict at {target}")
        else:
            dest.rename(target)
    return tag, digest, generation, port


def discard(generation):
    directory = LIB / generation
    if fingerprint(directory) == generation and {p.name for p in directory.iterdir()} == set(FILES):
        for name in FILES:
            (directory / name).unlink()
        directory.rmdir()


def report(current):
    tag, digest, _, port = current
    require(prop(UNIT.name, "ActiveState") == "active", f"{UNIT.name} is not active")
    pid = int(prop(UNIT.name, "MainPID"))
    require(pid and queue_peer() == pid, f"{UNIT.name} does not own queue {QUEUE}")
    require(listener_uid(port) is not None, f"Proxy is not listening on TCP/{port}")
    _, (syn, hello) = table_state(prop(UNIT.name, "InvocationID"))
    print(f"zapret2 {tag} ready on TCP/{port}, queue {QUEUE}, SHA-256 {digest}")
    print(f"Queue rule counters: SYN+ACK {syn}, ServerHello candidates {hello}")


def activate(old, candidate):
    was_enabled = old and enabled(UNIT.name)
    was_running = old and prop(UNIT.name, "ActiveState") == "active"
    if old == candidate and was_running and was_enabled:
        try:
            report(old)
            return
        except (RuntimeError, subprocess.CalledProcessError):
            pass  # Recreate missing runtime state after, for example, a firewall reload.
    if old:
        systemctl("stop", UNIT.name)
    try:
        publish(UNIT, unit_text(*candidate).encode())
        systemctl("daemon-reload")
        check_unit()
        if prop(UNIT.name, "ActiveState") == "failed":
            systemctl("reset-failed", UNIT.name)
        systemctl("start", UNIT.name)
        if not was_enabled:
            systemctl("enable", UNIT.name)
        report(candidate)
    except Exception:
        print("zapret2 activation failed, restoring previous configuration", file=sys.stderr)
        systemctl("stop", UNIT.name)
        if not was_enabled:
            systemctl("disable", UNIT.name)
        if old:
            publish(UNIT, unit_text(*old).encode())
        else:
            UNIT.unlink(missing_ok=True)
        systemctl("daemon-reload")
        if was_running:
            systemctl("reset-failed", UNIT.name)
            systemctl("start", UNIT.name)
        if not old or old[2] != candidate[2]:
            discard(candidate[2])
        raise
    if old and old[2] != candidate[2]:
        discard(old[2])


def configure(request):
    old = installed()
    if request == "false":
        if old:
            systemctl("disable", "--now", UNIT.name)
            UNIT.unlink()
            systemctl("daemon-reload")
            discard(old[2])
            with contextlib.suppress(OSError):
                LIB.rmdir()
        print("zapret2 disabled")
        return
    if request is None and not (old and enabled(UNIT.name)):
        print("zapret2 disabled")
        return

    require(not os.path.lexists(OLD), f"Existing {OLD.name} must be handled separately")
    require(Path("/proc/self/uid_map").read_text().split() == ["0", "0", "4294967295"],
            "zapret2 requires the initial user namespace")
    port = server_port(BASE / "config.toml")
    wait_listener(port)
    if not shutil.which("nft"):
        subprocess.run(["apt-get", "update", "-qq"], check=True, stdin=subprocess.DEVNULL)
        subprocess.run(["apt-get", "install", "-y", "--no-install-recommends", "nftables"],
                       env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"),
                       check=True, stdin=subprocess.DEVNULL)
    if not old:
        check_queues(port)
    activate(old, stage(old, port))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--status", action="store_true", help="check the listener, queue and nft counters")
    mode.add_argument("--remove", action="store_true", help="uninstall the managed service")
    mode.add_argument("--hook", nargs=2, help=argparse.SUPPRESS)
    args = parser.parse_args()
    require(os.geteuid() == 0, "Run as root")
    if args.hook:
        action, port = args.hook
        require(action in ("pre", "up", "down"), "Invalid systemd hook")
        return hook(action, int(port))

    request = os.environ.get("ENABLE_ZAPRET2")
    require(request in (None, "true", "false"), "ENABLE_ZAPRET2 must be true or false")
    if args.remove:
        request = "false"
    if (args.status or request != "true") and not os.path.lexists(UNIT):
        print("zapret2 disabled")
        return
    with open("/run/mtproto-zapret2.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.status:
            current = installed()
            if current:
                report(current)
            else:
                print("zapret2 disabled")
        else:
            configure(request)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, tarfile.TarError,
            subprocess.SubprocessError) as error:
        sys.exit(f"zapret2: {error}")
