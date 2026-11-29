#!/usr/bin/env python3
"""
Connection stability harness: connection churn + idle pool pressure.

Designed for Linux VPS where mtproto-proxy is already running.
It fails when memory/threads/fds do not recover after
idle-connection pressure (leak-like behavior).
"""

from __future__ import annotations

import argparse
import errno
import math
import os
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Optional


@dataclass
class ProcStats:
    rss_kb: Optional[int]
    vms_kb: Optional[int]
    threads: Optional[int]
    fds: Optional[int]


class StabilityCheckError(RuntimeError):
    pass


def process_start_time(pid: int) -> Optional[int]:
    try:
        stat = Path(f"/proc/{pid}/stat").read_bytes()
        # comm is parenthesized and can contain spaces or parentheses. The first
        # field after it is state (3); starttime is field 22.
        end = stat.rfind(b")")
        fields = stat[end + 2 :].split()
        if end < 0 or len(fields) <= 19 or fields[0] in (b"Z", b"X"):
            return None
        return int(fields[19])
    except (OSError, ValueError):
        return None


def read_proc_stats(pid: int) -> ProcStats:
    status_path = f"/proc/{pid}/status"
    fd_path = f"/proc/{pid}/fd"

    rss_kb = None
    vms_kb = None
    threads = None
    fds = None

    try:
        with open(status_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss_kb = int(line.split()[1])
                elif line.startswith("VmSize:"):
                    vms_kb = int(line.split()[1])
                elif line.startswith("Threads:"):
                    threads = int(line.split()[1])
    except (FileNotFoundError, OSError):
        pass

    try:
        fds = len(os.listdir(fd_path))
    except (FileNotFoundError, OSError):
        pass

    return ProcStats(rss_kb=rss_kb, vms_kb=vms_kb, threads=threads, fds=fds)


def tcp_states(port: int) -> Optional[Dict[str, int]]:
    try:
        out = subprocess.check_output(["ss", "-tan"], text=True, timeout=5)
    except (subprocess.SubprocessError, OSError):
        return None

    suffix = f":{port}"
    states: Dict[str, int] = {}

    for line in out.splitlines():
        line = line.strip()
        if not line or line.startswith("State"):
            continue

        parts = line.split()
        if len(parts) < 5:
            continue

        state, local_addr, peer_addr = parts[0], parts[3], parts[4]
        if local_addr.endswith(suffix) or peer_addr.endswith(suffix):
            states[state] = states.get(state, 0) + 1

    return states


def print_snapshot(
    label: str, pid: Optional[int], port: int, expected_start_time: Optional[int]
) -> tuple[ProcStats, Dict[str, int]]:
    stats = (
        read_proc_stats(pid) if pid is not None else ProcStats(None, None, None, None)
    )
    states = tcp_states(port)
    print(
        f"[{label}] rss_kb={stats.rss_kb} vms_kb={stats.vms_kb} "
        f"threads={stats.threads} fds={stats.fds} states={states}"
    )
    if pid is not None:
        if expected_start_time is None or process_start_time(pid) != expected_start_time:
            raise StabilityCheckError(
                f"{label}: proxy PID {pid} exited, changed, or is unreadable"
            )
        if not has_stats(stats) or states is None:
            raise StabilityCheckError(f"{label}: proc or TCP snapshot is incomplete")
    return stats, states if states is not None else {}


def has_stats(stats: ProcStats) -> bool:
    return all(
        v is not None for v in (stats.rss_kb, stats.vms_kb, stats.threads, stats.fds)
    )


def open_idle_connections(
    host: str, port: int, count: int, timeout: float
) -> tuple[list[socket.socket], int]:
    conns: list[socket.socket] = []
    failed = 0

    for i in range(count):
        try:
            s = socket.create_connection((host, port), timeout=timeout)
            conns.append(s)
        except OSError as err:
            failed += 1
            if err.errno in (errno.EMFILE, errno.ENFILE):
                failed += count - i - 1
                break

    return conns, failed


def close_connections(conns: list[socket.socket]) -> None:
    for s in conns:
        try:
            s.close()
        except OSError:
            pass


def run_churn(
    host: str,
    port: int,
    total: int,
    concurrency: int,
    timeout: float,
    payload: bytes | Callable[[], bytes],
) -> tuple[int, int, float]:
    idx = 0
    lock = threading.Lock()
    ok = 0
    fail = 0
    ok_fail_lock = threading.Lock()

    def worker() -> None:
        nonlocal idx, ok, fail

        while True:
            with lock:
                if idx >= total:
                    return
                idx += 1

            try:
                with socket.create_connection((host, port), timeout=timeout) as s:
                    wire_payload = payload() if callable(payload) else payload
                    if wire_payload:
                        s.sendall(wire_payload)
                        s.settimeout(0.3)
                        try:
                            _ = s.recv(128)
                        except OSError:
                            pass
                with ok_fail_lock:
                    ok += 1
            except OSError:
                with ok_fail_lock:
                    fail += 1

    threads = [
        threading.Thread(target=worker, daemon=True) for _ in range(max(1, concurrency))
    ]
    start = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.time() - start
    return ok, fail, elapsed


def assert_threshold(
    name: str,
    value: Optional[int],
    baseline: Optional[int],
    delta_limit: int,
    failures: list[str],
) -> None:
    if value is None or baseline is None:
        failures.append(f"{name} is missing from a required snapshot")
        return
    if value > baseline + delta_limit:
        failures.append(
            f"{name} too high after settle: baseline={baseline}, now={value}, limit={baseline + delta_limit}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Connection memory/socket stability harness"
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument(
        "--pid", type=int, default=None, help="mtproto-proxy PID for /proc monitoring"
    )

    parser.add_argument("--idle-connections", type=int, default=6000)
    parser.add_argument("--idle-cycles", type=int, default=3)
    parser.add_argument("--idle-hold-seconds", type=int, default=30)
    parser.add_argument("--idle-settle-seconds", type=int, default=8)
    parser.add_argument("--connect-timeout", type=float, default=1.0)

    parser.add_argument("--churn-total", type=int, default=30000)
    parser.add_argument("--churn-concurrency", type=int, default=300)

    parser.add_argument("--rss-delta-mb", type=int, default=48)
    parser.add_argument("--threads-delta", type=int, default=64)
    parser.add_argument("--fds-delta", type=int, default=128)
    parser.add_argument("--close-wait-limit", type=int, default=128)

    args = parser.parse_args()

    if not 1 <= args.port <= 65535:
        parser.error("port must be in 1..65535")
    if args.pid is not None and args.pid <= 0:
        parser.error("pid must be > 0")
    if min(args.idle_connections, args.idle_cycles, args.churn_total, args.churn_concurrency) <= 0:
        parser.error(
            "idle-connections, idle-cycles, churn-total and churn-concurrency must be > 0"
        )
    if not math.isfinite(args.connect_timeout) or args.connect_timeout <= 0:
        parser.error("connect-timeout must be finite and > 0")
    try:
        return check_stability(args)
    except StabilityCheckError as exc:
        print(f"FAIL: {exc}")
        return 1


def check_stability(args: argparse.Namespace) -> int:
    start_time = process_start_time(args.pid) if args.pid is not None else None
    if args.pid is not None and start_time is None:
        raise StabilityCheckError(f"proxy PID {args.pid} is absent or unreadable")
    print("== stability check start ==")
    print(
        f"target={args.host}:{args.port} pid={args.pid} "
        f"idle={args.idle_connections}x{args.idle_cycles} hold={args.idle_hold_seconds}s "
        f"churn={args.churn_total}x{args.churn_concurrency}"
    )

    baseline, _ = print_snapshot("baseline", args.pid, args.port, start_time)

    settled: list[tuple[str, ProcStats, Dict[str, int]]] = []
    for cycle in range(1, args.idle_cycles + 1):
        conns, failed_open = open_idle_connections(
            args.host,
            args.port,
            args.idle_connections,
            args.connect_timeout,
        )
        try:
            print(f"idle_open[{cycle}]: opened={len(conns)} failed={failed_open}")
            if not conns:
                raise StabilityCheckError(f"idle cycle {cycle}: no connection opened")
            print_snapshot(f"idle_open_{cycle}", args.pid, args.port, start_time)
            time.sleep(max(0, args.idle_hold_seconds))
            print_snapshot(f"idle_hold_done_{cycle}", args.pid, args.port, start_time)
        finally:
            close_connections(conns)
        print(f"idle_close[{cycle}]: closed all sockets")
        time.sleep(max(0, args.idle_settle_seconds))
        stats, states = print_snapshot(
            f"after_idle_close_{cycle}", args.pid, args.port, start_time
        )
        settled.append((f"idle cycle {cycle}", stats, states))

    payload = b"GET / HTTP/1.1\r\nHost: test\r\n\r\n"
    ok, fail, elapsed = run_churn(
        args.host,
        args.port,
        args.churn_total,
        args.churn_concurrency,
        args.connect_timeout,
        payload,
    )
    print(f"churn_done: ok={ok} fail={fail} elapsed={elapsed:.2f}s")
    if ok == 0 or ok + fail != args.churn_total:
        raise StabilityCheckError("churn produced no successful connections or did not complete")

    time.sleep(2)
    stats, states = print_snapshot("after_churn", args.pid, args.port, start_time)
    settled.append(("churn", stats, states))
    try:
        with socket.create_connection((args.host, args.port), timeout=args.connect_timeout):
            pass
    except OSError as exc:
        raise StabilityCheckError(f"target unreachable after churn: {exc}") from exc
    if args.pid is not None and process_start_time(args.pid) != start_time:
        raise StabilityCheckError(f"proxy PID {args.pid} exited or changed after churn")

    if args.pid is None:
        print("PASS (load-only mode, no PID assertions)")
        return 0

    failures: list[str] = []
    rss_delta_kb = args.rss_delta_mb * 1024
    for phase, stats, states in settled:
        for name, value, initial, limit in (
            ("rss_kb", stats.rss_kb, baseline.rss_kb, rss_delta_kb),
            ("threads", stats.threads, baseline.threads, args.threads_delta),
            ("fds", stats.fds, baseline.fds, args.fds_delta),
        ):
            assert_threshold(f"{name}({phase})", value, initial, limit, failures)
        close_wait = states.get("CLOSE-WAIT", 0)
        if close_wait > args.close_wait_limit:
            failures.append(
                f"CLOSE-WAIT too high after {phase}: {close_wait} > {args.close_wait_limit}"
            )

    if failures:
        print("FAIL")
        for item in failures:
            print(f" - {item}")
        return 1

    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
