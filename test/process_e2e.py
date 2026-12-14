#!/usr/bin/env python3
"""Exercise a complete FakeTLS-to-direct-DC relay with real processes."""

from __future__ import annotations

import argparse
import os
import socket
import struct
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SECRET_HEX = "00112233445566778899aabbccddeeff"
TLS_DOMAIN = "e2e.example"
CLIENT_FRAME = struct.pack("<I", 192) + bytes(range(192))
DC_FRAME = struct.pack("<I", 48) + bytes((index * 17) & 0xFF for index in range(48))
DC_NONCE_SIZE = 64


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def recv_exact(sock: socket.socket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise ConnectionError(f"unexpected EOF after {len(result)} of {size} bytes")
        result.extend(chunk)
    return bytes(result)


def recv_tls_record(sock: socket.socket) -> tuple[int, bytes]:
    header = recv_exact(sock, 5)
    if header[1:3] != b"\x03\x03":
        raise AssertionError(f"unexpected TLS version {header[1:3].hex()}")
    length = struct.unpack(">H", header[3:5])[0]
    return header[0], recv_exact(sock, length)


def tls_record(record_type: int, payload: bytes) -> bytes:
    return bytes((record_type, 0x03, 0x03)) + struct.pack(">H", len(payload)) + payload


def generate_obfuscated_handshake(generator: Path) -> bytes:
    completed = subprocess.run(
        [str(generator), SECRET_HEX, "1", "intermediate"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            "obfuscated-handshake generator failed:\n"
            f"{completed.stdout}{completed.stderr}"
        )
    encoded = completed.stdout.strip()
    if len(encoded) != 128:
        raise AssertionError(f"generator returned {len(encoded)} hex characters")
    return bytes.fromhex(encoded)


class FakeDatacenter:
    def __init__(self) -> None:
        self.port = free_port()
        self.error: BaseException | None = None
        self.ready = threading.Event()
        self.response_sent = threading.Event()
        self.release = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self.thread.start()
        if not self.ready.wait(timeout=2):
            raise RuntimeError("fake DC did not start")
        if self.error is not None:
            raise RuntimeError("fake DC failed during startup") from self.error

    def _serve(self) -> None:
        from stress_crypto import dc_ciphers

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("127.0.0.1", self.port))
                listener.listen(1)
                listener.settimeout(5)
                self.ready.set()
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(5)
                    nonce = recv_exact(connection, DC_NONCE_SIZE)
                    receive, send = dc_ciphers(nonce)
                    try:
                        request = receive.apply(recv_exact(connection, len(CLIENT_FRAME)))
                        if request != CLIENT_FRAME:
                            raise AssertionError("fake DC received a corrupted C2S frame")
                        connection.sendall(send.apply(DC_FRAME))
                    finally:
                        receive.close()
                        send.close()
                    self.response_sent.set()
                    self.release.wait(timeout=5)
        except BaseException as error:  # noqa: BLE001 - report worker failures to the test thread.
            self.error = error
            self.ready.set()
            self.response_sent.set()

    def stop(self) -> None:
        self.release.set()
        self.thread.join(timeout=2)


def wait_for_proxy(proc: subprocess.Popen[str], port: int, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    last_error: OSError | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"proxy exited during startup with code {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError as error:
            last_error = error
            time.sleep(0.04)
    raise RuntimeError(f"proxy did not listen on port {port}: {last_error}")


def write_config(path: Path, port: int, workers: int) -> None:
    worker_line = f"workers = {workers}" if workers != 1 else ""
    path.write_text(
        textwrap.dedent(
            f"""\
            [general]
            use_middle_proxy = false
            force_media_middle_proxy = false

            [server]
            port = {port}
            {worker_line}
            public_ip = "127.0.0.1"
            max_connections = 64
            idle_timeout_sec = 30
            handshake_timeout_sec = 5
            graceful_shutdown_timeout_sec = 2
            rate_limit_per_subnet = 0
            unsafe_override_limits = true
            log_level = "debug"

            [censorship]
            tls_domain = "{TLS_DOMAIN}"
            mask = false
            desync = "invalid" # Warn during parsing and keep the default false.
            fast_mode = false

            [web]
            enabled = false
            only = true

            [access.users]
            e2e = "{SECRET_HEX}"
            """
        ),
        encoding="utf-8",
    )


def wait_for_reuseport_listeners(proc: subprocess.Popen[str], port: int, count: int) -> None:
    """Distinct live socket inodes on one address/port prove the kernel group exists."""
    deadline = time.monotonic() + 8
    groups: dict[tuple[str, str], set[str]] = {}
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"proxy exited during worker startup with code {proc.returncode}")
        owned: set[str] = set()
        for fd in Path(f"/proc/{proc.pid}/fd").iterdir():
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                owned.add(target[8:-1])
        groups = {}
        for table in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
            for row in table.read_text(encoding="ascii").splitlines()[1:]:
                fields = row.split()
                if (fields[3] == "0A" and int(fields[1].rsplit(":", 1)[1], 16) == port
                        and fields[9] in owned):
                    family_address = (table.name, fields[1])
                    groups.setdefault(family_address, set()).add(fields[9])
        if any(len(inodes) == count for inodes in groups.values()):
            return
        time.sleep(0.04)
    raise AssertionError(f"expected {count} live reuseport listeners on one address/port, found {groups}")


def stop_process(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2)


def main() -> int:
    if not sys.platform.startswith("linux"):
        print("process E2E is Linux-only; skipping")
        return 0

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy-bin", required=True)
    parser.add_argument("--obf-gen", required=True)
    parser.add_argument("--workers", type=int, default=1, choices=(1, 2))
    args = parser.parse_args()

    proxy_bin = Path(args.proxy_bin).resolve()
    obf_gen = Path(args.obf_gen).resolve()
    if not proxy_bin.is_file() or not obf_gen.is_file():
        parser.error("--proxy-bin and --obf-gen must name built executables")

    sys.path.insert(0, str(ROOT / "test"))
    from capacity_connections_probe import build_tls_auth_client_hello
    from daemon_smoke import verify_fake_tls_response
    from stress_crypto import client_ciphers

    fake_dc = FakeDatacenter()
    fake_dc.start()
    proxy_port = free_port()

    with tempfile.TemporaryDirectory(prefix="mtproto-process-e2e-") as temp_dir:
        config_path = Path(temp_dir) / "config.toml"
        log_path = Path(temp_dir) / "proxy.log"
        write_config(config_path, proxy_port, args.workers)

        with log_path.open("w", encoding="utf-8") as log_file:
            proc = subprocess.Popen(
                [
                    str(proxy_bin),
                    str(config_path),
                    f"--e2e-dc-port={fake_dc.port}",
                ],
                cwd=ROOT,
                stdout=subprocess.DEVNULL,
                stderr=log_file,
                text=True,
                env=os.environ.copy(),
            )

        try:
            wait_for_proxy(proc, proxy_port, 8)
            if args.workers > 1:
                wait_for_reuseport_listeners(proc, proxy_port, args.workers)
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=2) as client:
                client.settimeout(5)
                hello = build_tls_auth_client_hello(bytes.fromhex(SECRET_HEX), TLS_DOMAIN)
                client.sendall(hello)

                server_records = [recv_tls_record(client) for _ in range(3)]
                response = b"".join(tls_record(kind, body) for kind, body in server_records)
                verify_fake_tls_response(response, hello, bytes.fromhex(SECRET_HEX))

                handshake = generate_obfuscated_handshake(obf_gen)
                send, receive = client_ciphers(handshake, bytes.fromhex(SECRET_HEX))
                try:
                    encrypted = send.apply(CLIENT_FRAME)
                    # Split inside a CTR block to cover continuity across TLS records.
                    client.sendall(
                        tls_record(0x14, b"\x01")
                        + tls_record(0x17, handshake)
                        + tls_record(0x17, encrypted[:37])
                        + tls_record(0x17, encrypted[37:])
                    )
                    if not fake_dc.response_sent.wait(timeout=5):
                        raise AssertionError("fake DC did not receive the relayed client payload")
                    if fake_dc.error is not None:
                        raise RuntimeError(f"fake DC failed: {fake_dc.error}") from fake_dc.error

                    response = bytearray()
                    while len(response) < len(DC_FRAME):
                        record_type, chunk = recv_tls_record(client)
                        if record_type != 0x17 or not chunk:
                            raise AssertionError("invalid TLS application record in DC response")
                        response.extend(receive.apply(chunk))
                    if response != DC_FRAME:
                        raise AssertionError("client received a corrupted S2C frame")
                finally:
                    send.close()
                    receive.close()
            proc.terminate()
            proc.wait(timeout=5)
            if proc.returncode != 0:
                raise AssertionError(f"proxy did not complete graceful shutdown: {proc.returncode}")
            output = log_path.read_text(encoding="utf-8", errors="replace")
            markers = (
                "Waiting for connections...",
                "invalid config value for desync",
                "[web].only is ignored because [web].enabled=false",
                "MTProto workers:",
            )
            positions = [output.find(marker) for marker in markers]
            if -1 in positions or positions != sorted(positions):
                raise AssertionError("startup banner, config warnings, and worker logs are out of order on stderr")
        except BaseException as error:  # noqa: BLE001 - preserve complete process diagnostics.
            stop_process(proc)
            output = log_path.read_text(encoding="utf-8", errors="replace")
            print(output[-6000:], file=sys.stderr)
            print(f"process E2E failed: {error}", file=sys.stderr)
            return 1
        finally:
            fake_dc.stop()
            stop_process(proc)

    print(f"process E2E passed: workers={args.workers}, FakeTLS, obfuscation, direct C2S and S2C relay")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
