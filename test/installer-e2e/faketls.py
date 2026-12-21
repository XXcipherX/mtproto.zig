"""Real FakeTLS relay through the installer profile, entirely inside two offline netns."""
import asyncio
from contextlib import contextmanager, ExitStack, nullcontext
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "zig-out/bin"
sys.path[:0] = [str(ROOT / "test"), "/opt/mtproto-proxy"]
import setup_zapret2 as zapret
from capacity_connections_probe import build_tls_auth_client_hello
from process_e2e import generate_obfuscated_handshake, stop_process, wait_for_proxy
from stress_protocol import ClientSession, FakeDatacenter, SECRET_HEX, TLS_DOMAIN

PORT = 443
TIMEOUT = 5
CLIENT = Path("/run/netns/mt-fake-client")
SERVER = Path("/run/netns/mt-fake-server")
ADDRESSES = ((socket.AF_INET, "198.18.1.1"), (socket.AF_INET6, "2001:db8:2::1"))


def require(ok, message):
    if not ok:
        raise AssertionError(message)


async def connect(family, address):
    # Only the socket belongs to the peer namespace. Never yield while switched.
    with CLIENT.open("rb") as peer, SERVER.open("rb") as server:
        os.setns(peer.fileno())
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
        finally:
            os.setns(server.fileno())
    try:
        sock.setblocking(False)
        await asyncio.get_running_loop().sock_connect(sock, (address, PORT))
        return sock
    except BaseException:
        sock.close()
        raise


@contextmanager
def consumer():
    # The installer has already verified the unit and generation. Reuse its
    # actual command and rule generator in a private queue namespace.
    command, = (line.removeprefix("ExecStart=") for line in zapret.UNIT.read_text().splitlines()
                if line.startswith("ExecStart="))
    caps = "-all,+net_admin,+net_raw"
    invocation = uuid.uuid4().hex
    require(zapret.queue_peer() is None, "test queue already bound")
    proc = subprocess.Popen([
        "setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs",
        f"--bounding-set={caps}", f"--inh-caps={caps}", f"--ambient-caps={caps}",
        *shlex.split(command),
    ])
    installed = False
    try:
        deadline = time.monotonic() + TIMEOUT
        while zapret.queue_peer() != proc.pid:
            require(proc.poll() is None and time.monotonic() < deadline, "nfqws2 did not bind the test queue")
            time.sleep(0.05)
        rules = zapret.hook_rules(PORT, os.getuid(), "mt_" + invocation)
        zapret.output("nft", "-f", "-", data=rules)
        installed = True
        yield invocation
        require(proc.poll() is None and zapret.queue_peer() == proc.pid, "lost nfqws2 queue ownership")
    finally:
        stop_process(proc)
        if installed:
            zapret.output("nft", "delete", "table", "inet", zapret.TABLE)
    require(zapret.queue_peer() is None, "nfqws2 did not release its queue")


def counters(invocation):
    entries = json.loads(zapret.output("nft", "-j", "list", "table", "inet", "observe"))["nftables"]
    marked, split = [expr["counter"]["packets"] for entry in entries
                     for expr in entry.get("rule", {}).get("expr", []) if "counter" in expr]
    syn, hello = zapret.table_state(invocation)[1] if invocation else (0, 0)
    return syn, hello, marked, split


async def check_rejection(family, address, hybrid):
    # Masking is disabled. A bad secret must be rejected before ServerHello.
    with await connect(family, address) as sock:
        hello = build_tls_auth_client_hello(b"\xff" * 16, TLS_DOMAIN, hybrid=hybrid)
        loop = asyncio.get_running_loop()
        await loop.sock_sendall(sock, hello)
        try:
            require(not await loop.sock_recv(sock, 1), "bad secret received a server response")
        except ConnectionResetError:
            pass


async def open_session(connection_id, family, address, hybrid, desync, invocation):
    nonce = generate_obfuscated_handshake(BIN / "e2e-obf-handshake-gen")
    before = counters(invocation)
    sock = await connect(family, address)
    try:
        session = await ClientSession.open(
            connection_id, 0, PORT, nonce, 192, TIMEOUT,
            connected_socket=sock, hybrid=hybrid, verify_server=True,
        )
    except BaseException:
        sock.close()
        raise
    try:
        # The client has received a validated response from the local DC.
        # Only one connection opens between the two counter snapshots.
        syn, hello, marked, split = (n - p for n, p in zip(counters(invocation), before))
        print(f"  synack={syn} hello={hello} marked={marked} split={split}")
        if invocation:
            require(syn > 0, "SYN+ACK missed the queue")
            if not desync:
                require(hello > 0 and marked >= 2, "no nfqws2 split")
        else:
            require(marked == 0, "unexpected marked output")
        if desync:
            require(split > 0, "missing native split continuation")
        await session.exchange_batch(2, 16000, TIMEOUT)
        return session
    except BaseException:
        session.close()
        raise


async def exercise(dc, desync):
    sessions = []
    with ExitStack() as cleanup:
        for phase in ("control", "enabled", "stopped", "restarted"):
            active = phase in ("enabled", "restarted")
            with (consumer() if active else nullcontext()) as invocation:
                if not active:
                    require(zapret.queue_peer() is None and
                            zapret.TABLE not in zapret.output("nft", "list", "tables"),
                            "control has a live queue or rules")
                # Existing TCP streams must survive each lifecycle transition.
                for session in sessions:
                    await session.exchange_batch(1, 512, TIMEOUT)
                for family, address in ADDRESSES:
                    for hybrid in (False, True):
                        label = f"{phase} desync={desync} {address} hybrid={hybrid}"
                        print(f"Opening {label}")
                        async with asyncio.timeout(10):
                            session = await open_session(
                                len(sessions) + 1, family, address, hybrid, desync, invocation,
                            )
                            cleanup.callback(session.close)
                            sessions.append(session)
                            if phase == "enabled":
                                await check_rejection(family, address, hybrid)
                        print(f"PASS {label}")
                if phase == "restarted":
                    for session in sessions:
                        await session.exchange_batch(1, 64, TIMEOUT, half_close=True)
                        require(session.saw_eof and not session.buffer, "missing EOF or trailing response data")
        expected = {s.connection_id: s.sequence for s in sessions}
        require(len(expected) == dc.accepted == 16 and dc.requests_by_id == dc.responses_by_id == expected,
                f"unexpected DC exchanges: {dc.requests_by_id}, {dc.responses_by_id}")
        require(not dc.protocol_errors and not dc.active_ids, f"DC failure: {dc.errors}")


async def run_mode(work, desync):
    dc = FakeDatacenter(work / "dc.log", slow_percent=0)
    dc_port = await dc.start()
    config = work / "config.toml"
    config.write_text(f"""[general]
use_middle_proxy = false
force_media_middle_proxy = false
[server]
port = {PORT}
public_ip = "127.0.0.1"
max_connections = 64
rate_limit_per_subnet = 0
graceful_shutdown_timeout_sec = 2
[censorship]
tls_domain = "{TLS_DOMAIN}"
mask = false
desync = {str(desync).lower()}
fast_mode = false
[access.users]
stress = "{SECRET_HEX}"
""")
    proxy = subprocess.Popen([BIN / "mtproto-proxy-e2e", config, f"--e2e-dc-port={dc_port}"])
    try:
        wait_for_proxy(proxy, PORT, 10)
        await exercise(dc, desync)
        require(proxy.poll() is None, "proxy exited unexpectedly")
    finally:
        stop_process(proxy)
        await dc.stop()
    require(proxy.returncode == 0, f"proxy shutdown failed: {proxy.returncode}")


async def main():
    require(os.environ.get("INSTALLER_E2E") == "1" and SERVER.samefile("/proc/self/ns/net"),
            "requires isolated installer E2E namespace")
    # These counters only observe output. Split-TLS sends 0x16 separately, so
    # the unmarked continuation starts with the record version (03 03).
    zapret.output("nft", "-f", "-", data=f"""create table inet observe
add chain inet observe watch {{ type filter hook output priority -140; policy accept; }}
add rule inet observe watch oifname "srv" tcp sport {PORT} meta mark & {zapret.MARK} != 0 counter
add rule inet observe watch oifname "srv" tcp sport {PORT} meta mark & {zapret.MARK} == 0 @ih,0,16 0x0303 counter
""")
    with tempfile.TemporaryDirectory() as work:
        for desync in (False, True):
            async with asyncio.timeout(60):
                await run_mode(Path(work), desync)
    print("FakeTLS zapret2 E2E passed")


if __name__ == "__main__":
    asyncio.run(main())
