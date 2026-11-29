"""Offline regressions for measurement helpers; no proxy or network required."""

import errno
import unittest
from unittest.mock import MagicMock, call, patch

import capacity_connections_probe as capacity
import connection_stability_check as stability


class ProbeHelperTests(unittest.TestCase):
    def test_proc_stats_require_a_complete_snapshot(self):
        self.assertFalse(stability.has_stats(stability.ProcStats(1, None, 1, 1)))
        self.assertTrue(stability.has_stats(stability.ProcStats(1, 2, 3, 4)))

    def test_fd_exhaustion_stops_idle_open_loop(self):
        for error_number in (errno.EMFILE, errno.ENFILE):
            with self.subTest(error_number=error_number):
                with patch.object(
                    stability.socket,
                    "create_connection",
                    side_effect=OSError(error_number, "file descriptor exhaustion"),
                ) as connect:
                    sockets, failed = stability.open_idle_connections(
                        "localhost", 1, 10_000, 1
                    )
                self.assertEqual(sockets, [])
                self.assertEqual(failed, 10_000)
                self.assertEqual(connect.call_count, 1)

    def test_churn_builds_a_fresh_payload_for_each_connection(self):
        sock = MagicMock()
        sock.__enter__.return_value = sock
        payload_factory = MagicMock(side_effect=[b"first", b"second"])
        with patch.object(stability.socket, "create_connection", return_value=sock):
            ok, failed, _ = stability.run_churn(
                "localhost", 1, 2, 1, 1, payload_factory
            )
        self.assertEqual((ok, failed), (2, 0))
        self.assertEqual(payload_factory.call_count, 2)
        self.assertEqual(sock.sendall.call_args_list, [call(b"first"), call(b"second")])

    def test_realistic_tls_template_is_cached_by_hostname(self):
        capacity.build_realistic_client_hello.cache_clear()
        first = capacity.build_realistic_client_hello("example.com")
        self.assertIs(first, capacity.build_realistic_client_hello("example.com"))

    def test_capacity_refuses_occupied_auxiliary_port_before_launch(self):
        profile = capacity.Profile(
            "fixture", 16543, ["fixture"], [], additional_ports=(18888,)
        )
        with patch.object(capacity, "port_listeners", side_effect=["", "LISTEN"]) as sockets:
            with patch.object(capacity.subprocess, "Popen") as spawn:
                result = capacity.run_profile(profile, MagicMock(), MagicMock())
        self.assertEqual(result["error"], "port_in_use")
        self.assertEqual(result["port"], 18888)
        self.assertEqual(sockets.call_args_list, [call(16543), call(18888)])
        spawn.assert_not_called()

    def test_capacity_reaps_its_session_leader_after_group_signals(self):
        actions = MagicMock()
        leader = MagicMock(pid=12345, wait=actions.wait)
        with patch.object(capacity.os, "killpg", actions.killpg):
            with patch.object(capacity.time, "sleep", actions.sleep):
                capacity.stop_profile_group(leader)
        self.assertEqual(
            actions.mock_calls,
            [
                call.killpg(leader.pid, capacity.signal.SIGTERM),
                call.sleep(0.25),
                call.killpg(leader.pid, capacity.signal.SIGKILL),
                call.wait(timeout=5),
            ],
        )


if __name__ == "__main__":
    unittest.main()
