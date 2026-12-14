#!/usr/bin/env python3
"""Run the real mtproto-proxy daemon and verify a FakeTLS handshake."""

from __future__ import annotations

import argparse
import hmac
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path


SECRET_HEX = "00112233445566778899aabbccddeeff"
# The daemon now validates the same deployable FQDN shape that FakeTLS expects.
# DNS is intentionally irrelevant here: the smoke client still connects to loopback.
TLS_DOMAIN = "smoke.example"


def fail(message: str, proc: subprocess.Popen[str] | None = None) -> None:
    if proc is not None:
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)

        output = ""
        if proc.stdout is not None:
            try:
                output = proc.stdout.read()
            except OSError:
                output = ""
        if output:
            print("daemon output:", file=sys.stderr)
            print(output[-4000:], file=sys.stderr)

    print(f"daemon smoke failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def wait_for_port(
    proc: subprocess.Popen[str],
    hosts: list[str],
    port: int,
    timeout_sec: float,
) -> socket.socket:
    deadline = time.time() + timeout_sec
    last_error: OSError | None = None

    while time.time() < deadline:
        if proc.poll() is not None:
            fail(f"daemon exited early with code {proc.returncode}", proc)

        for host in hosts:
            try:
                sock = socket.create_connection((host, port), timeout=0.2)
                sock.settimeout(1.0)
                return sock
            except OSError as err:
                last_error = err

        time.sleep(0.05)

    detail = f": {last_error}" if last_error is not None else ""
    fail(f"port {port} did not open in {timeout_sec:.1f}s{detail}", proc)


def recv_until(sock: socket.socket, size: int, timeout_sec: float) -> bytes:
    deadline = time.time() + timeout_sec
    data = b""

    while len(data) < size and time.time() < deadline:
        timeout = max(0.0, deadline - time.time())
        readable, _, _ = select.select([sock], [], [], timeout)
        if not readable:
            continue
        chunk = sock.recv(min(4096, size - len(data)))
        if not chunk:
            break
        data += chunk

    return data


def read_fake_tls_response(sock: socket.socket) -> bytes:
    got = recv_until(sock, 11, 1.0)
    if len(got) < 11:
        return got

    server_hello_len = int.from_bytes(got[3:5], "big")
    ccs_start = 5 + server_hello_len
    app_start = ccs_start + 6
    need = app_start + 5

    if len(got) < need:
        got += recv_until(sock, need - len(got), 1.0)
    if len(got) == need:
        got += recv_until(sock, int.from_bytes(got[-2:], "big"), 1.0)
    return got


def is_valid_fake_tls_response(got: bytes) -> bool:
    if len(got) < 11:
        return False
    if got[0:3] != b"\x16\x03\x03":
        return False

    server_hello_len = int.from_bytes(got[3:5], "big")
    ccs_start = 5 + server_hello_len
    app_start = ccs_start + 6
    need = app_start + 5
    if len(got) < need:
        return False

    ccs = got[ccs_start : ccs_start + 6]
    if ccs != b"\x14\x03\x03\x00\x01\x01":
        return False

    app_header = got[app_start : app_start + 5]
    if app_header[0:3] != b"\x17\x03\x03":
        return False
    return int.from_bytes(app_header[3:5], "big") > 0


def verify_fake_tls_response(got: bytes, hello: bytes, secret: bytes, *, hybrid: bool = False) -> None:
    if not is_valid_fake_tls_response(got):
        raise RuntimeError(f"invalid FakeTLS response: got {len(got)} bytes")
    group, size = (0x11EC, 1120) if hybrid else (0x001D, 32)
    end = 5 + int.from_bytes(got[3:5], "big")
    if (end != 95 + size or got[5] != 2 or int.from_bytes(got[6:9], "big") != end - 9 or
            got[9:11] != b"\x03\x03" or got[43:76] != hello[43:76] or
            got[76:78] != hello[78:80] or got[78] != 0):
        raise RuntimeError("incorrect ServerHello framing, session ID or cipher")
    extensions = struct.pack(">8H", 14 + size, 43, 2, 0x0304, 51, 4 + size, group, size)
    if got[79:95] != extensions:
        raise RuntimeError("incorrect ServerHello versions or key share")
    if len(got) != end + 11 + int.from_bytes(got[end + 9:end + 11], "big"):
        raise RuntimeError("incomplete or oversized FakeTLS application record")
    signed = hello[11:43] + got[:11] + bytes(32) + got[43:]
    if not hmac.compare_digest(got[11:43], hmac.digest(secret, signed, "sha256")):
        raise RuntimeError("incorrect FakeTLS response HMAC")


def verify_bad_secret_rejected(
    proc: subprocess.Popen[str],
    args: argparse.Namespace,
    build_tls_auth_client_hello,
) -> None:
    bad_secret = bytearray(bytes.fromhex(SECRET_HEX))
    bad_secret[0] ^= 0xFF

    with wait_for_port(
        proc,
        ["127.0.0.1", "::1"],
        args.port,
        args.startup_timeout_sec,
    ) as sock:
        hello = build_tls_auth_client_hello(bytes(bad_secret), TLS_DOMAIN)
        sock.sendall(hello)
        try:
            got = read_fake_tls_response(sock)
        except OSError:
            return
        if is_valid_fake_tls_response(got):
            raise RuntimeError("bad secret received a valid FakeTLS response")
    print("negative bad-secret smoke passed")


def verify_graceful_shutdown(
    proc: subprocess.Popen[str],
    args: argparse.Namespace,
    build_tls_auth_client_hello,
) -> None:
    with wait_for_port(
        proc,
        ["127.0.0.1", "::1"],
        args.port,
        args.startup_timeout_sec,
    ) as sock:
        hello = build_tls_auth_client_hello(bytes.fromhex(SECRET_HEX), TLS_DOMAIN)
        sock.sendall(hello)
        verify_fake_tls_response(read_fake_tls_response(sock), hello, bytes.fromhex(SECRET_HEX))

        started = time.monotonic()
        proc.terminate()
        try:
            proc.wait(timeout=0.35)
        except subprocess.TimeoutExpired:
            pass
        else:
            raise RuntimeError("daemon exited immediately instead of draining an active connection")

        try:
            return_code = proc.wait(timeout=args.shutdown_timeout_sec)
        except subprocess.TimeoutExpired as err:
            raise RuntimeError("daemon exceeded its graceful shutdown deadline") from err

        elapsed = time.monotonic() - started
        if return_code != 0:
            raise RuntimeError(f"daemon exited with code {return_code} during graceful shutdown")
        if elapsed < 0.75:
            raise RuntimeError(f"graceful shutdown deadline fired too early after {elapsed:.2f}s")

    output = proc.stdout.read() if proc.stdout is not None else ""
    for expected in (
        "graceful shutdown started",
        "graceful shutdown timeout reached",
    ):
        if expected not in output:
            raise RuntimeError(f"daemon output is missing {expected!r}")
    print("graceful SIGTERM drain smoke passed")


def write_smoke_config(path: Path, port: int) -> None:
    path.write_text(
        textwrap.dedent(
            f"""\
            [general]
            use_middle_proxy = false
            force_media_middle_proxy = false

            [server]
            port = {port}
            public_ip = "127.0.0.1"
            max_connections = 64
            idle_timeout_sec = 5
            handshake_timeout_sec = 5
            graceful_shutdown_timeout_sec = 1
            rate_limit_per_subnet = 0

            [censorship]
            tls_domain = "{TLS_DOMAIN}"
            mask = false
            desync = true

            [access.users]
            smoke = "{SECRET_HEX}"
            """
        ),
        encoding="utf-8",
    )


def verify_web_signals(binary: Path, config_path: Path, args: argparse.Namespace) -> None:
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    config_path.write_text(
        f'[server]\nport = {args.port}\n[censorship]\ntls_domain = "{TLS_DOMAIN}"\n'
        f'mask = true\nmask_port = 8443\n[access.users]\nsmoke = "{SECRET_HEX}"\n'
        f'[web]\nenabled = true\ndomain = "web.example"\nlisten = "127.0.0.1"\n'
        f'port = {port}\nmask_backend = "127.0.0.1:8444"\n',
        encoding="utf-8",
    )
    proc = subprocess.Popen([str(binary), "web-relay", str(config_path)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        with wait_for_port(proc, ["127.0.0.1"], port, args.startup_timeout_sec) as sock:
            proc.send_signal(signal.SIGHUP)
            sock.sendall(b"GET / HTTP/1.1\r\nHost: web.example\r\nConnection: close\r\n\r\n")
            if not recv_until(sock, 12, 2).startswith(b"HTTP/1.1 404"):
                fail("WEB relay did not serve HTTP after SIGHUP", proc)
        proc.terminate()
        output, _ = proc.communicate(timeout=args.shutdown_timeout_sec)
        if proc.returncode != 0 or "SIGHUP received" not in output or "web relay shutting down" not in output:
            fail(f"unexpected WEB signal handling (exit {proc.returncode})")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)


def main() -> int:
    if not sys.platform.startswith("linux"):
        print("daemon smoke is Linux-only", file=sys.stderr)
        return 77

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from capacity_connections_probe import build_tls_auth_client_hello

    parser = argparse.ArgumentParser(description="Real daemon FakeTLS smoke test")
    parser.add_argument("--binary", default="zig-out/bin/mtproto-proxy")
    parser.add_argument("--port", type=int, default=16543)
    parser.add_argument("--startup-timeout-sec", type=float, default=6.0)
    parser.add_argument("--shutdown-timeout-sec", type=float, default=3.0)
    parser.add_argument(
        "--launcher",
        nargs=argparse.REMAINDER,
        default=[],
        help="command and arguments prepended to the daemon; this option must be last",
    )
    args = parser.parse_args()

    binary = Path(args.binary)
    if not binary.exists():
        fail(f"binary not found: {binary}")

    with tempfile.TemporaryDirectory(prefix="mtproto-smoke-") as tmp:
        config_path = Path(tmp) / "config.toml"
        write_smoke_config(config_path, args.port)

        proc = subprocess.Popen(
            [*args.launcher, str(binary), str(config_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        try:
            with wait_for_port(
                proc,
                ["127.0.0.1", "::1"],
                args.port,
                args.startup_timeout_sec,
            ) as sock:
                hello = build_tls_auth_client_hello(bytes.fromhex(SECRET_HEX), TLS_DOMAIN, hybrid=True)
                sock.sendall(hello)
                verify_fake_tls_response(read_fake_tls_response(sock), hello, bytes.fromhex(SECRET_HEX), hybrid=True)
                print("positive FakeTLS handshake passed")
            verify_bad_secret_rejected(proc, args, build_tls_auth_client_hello)
            verify_graceful_shutdown(proc, args, build_tls_auth_client_hello)
        except Exception as err:  # noqa: BLE001 - this is a test harness.
            fail(str(err), proc)
        finally:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)

        if not args.launcher:
            verify_web_signals(binary, config_path, args)

    print("daemon smoke passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
