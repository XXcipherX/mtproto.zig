"""Offline release, ownership and rollback tests for the host installer."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("zapret2", ROOT / "deploy/setup_zapret2.py")
z = importlib.util.module_from_spec(spec)
spec.loader.exec_module(z)


def metadata(tag="v1.0.10"):
    name = f"zapret2-{tag}.tar.gz"
    return {
        "tag_name": tag, "prerelease": False, "draft": False,
        "assets": [{
            "name": name, "state": "uploaded", "digest": "sha256:" + "a" * 64,
            "browser_download_url": f"https://github.com/bol-van/zapret2/releases/download/{tag}/{name}",
        }],
    }


class InstallerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for key in ("UNIT", "LIB", "OLD", "IPT"):
            self.enter_patch(patch.object(z, key, self.root / key))

    def enter_patch(self, mock):
        result = mock.start()
        self.addCleanup(mock.stop)
        return result

    def test_fresh_default_and_false_require_no_host_operations(self):
        self.enter_patch(patch.object(os, "geteuid", return_value=0))
        self.enter_patch(patch.object(z.sys, "argv", ["setup_zapret2.py"]))
        configure = self.enter_patch(patch.object(z, "configure"))
        for env in ({}, {"ENABLE_ZAPRET2": "false"}):
            with patch.dict(os.environ, env, clear=True):
                z.main()
        configure.assert_not_called()
        for value in ("", "True", "0", "yes", " false"):
            with patch.dict(os.environ, ENABLE_ZAPRET2=value), self.assertRaises(RuntimeError):
                z.main()

    def test_latest_release_follows_new_tag_and_exact_asset(self):
        for version in ("v1.0.9", "v1.0.10", "v2.1.0"):
            data = metadata(version)
            data["assets"].insert(0, {"name": "other.tar.gz"})
            self.assertEqual(z.release(data), (version, data["assets"][1]["browser_download_url"], "a" * 64))

    def test_reject_unsafe_metadata(self):
        for change in ({"draft": True}, {"prerelease": True}, {"tag_name": "../other"},
                       {"assets": []}, {"assets": metadata()["assets"] * 2}):
            with self.assertRaises(RuntimeError):
                z.release({**metadata(), **change})
        for change in ({"digest": None}, {"digest": "sha256:a"}, {"state": "open"},
                       {"browser_download_url": "https://example.test/untrusted"}):
            data = metadata()
            data["assets"][0].update(change)
            with self.assertRaises(RuntimeError):
                z.release(data)

    def archive(self, arch, bad=None):
        path = self.root / "archive.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            binary = "zapret2/binaries/linux-" + arch + "/nfqws2"
            names = [binary, "zapret2/lua/zapret-lib.lua", "zapret2/lua/zapret-antidpi.lua",
                     "zapret2/install_easy.sh", "../../unrelated"]
            if bad == "duplicate":
                names.append(binary)
            if bad == "traversal":
                names[0] = "../binaries/linux-" + arch + "/nfqws2"
            for name in names:
                info = tarfile.TarInfo(name)
                if name == binary and bad == "link":
                    info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                else:
                    info.size = 4
                archive.addfile(info, io.BytesIO(b"data"))
        return path, hashlib.sha256(path.read_bytes()).hexdigest()

    def test_minimal_verified_extraction(self):
        for arch in ("x86_64", "arm64"):
            archive, digest = self.archive(arch)
            dest = self.root / arch
            dest.mkdir()
            with self.assertRaises(RuntimeError):
                z.unpack(archive, "0" * 64, arch, dest)
            self.assertEqual(list(dest.iterdir()), [])
            z.unpack(archive, digest, arch, dest)
            self.assertEqual({p.name for p in dest.iterdir()}, set(z.FILES[:-1]))
            self.assertEqual((dest / "nfqws2").stat().st_mode & 0o777, 0o755)
            self.assertFalse((self.root / "unrelated").exists())

    def test_missing_duplicate_link_and_unsafe_members(self):
        for bad in ("link", "duplicate", "traversal", "wrong_arch"):
            archive, digest = self.archive("arm64" if bad == "wrong_arch" else "x86_64", bad)
            dest = self.root / bad
            dest.mkdir()
            with self.assertRaises(RuntimeError):
                z.unpack(archive, digest, "x86_64", dest)

    def test_public_port_only(self):
        config = self.root / "config.toml"
        config.write_text('[server]\nport = 8443 # public\n[web]\nport = 8081\n')
        self.assertEqual(z.server_port(config), 8443)
        config.write_text("[web]\nport=8081\n")
        self.assertEqual(z.server_port(config), 443)
        for value in ("0", "65536", "443 invalid"):
            config.write_text("[server]\nport=" + value)
            with self.assertRaises(RuntimeError):
                z.server_port(config)

    def test_native_service_requires_actual_listener_ownership(self):
        with socket.socket() as listener:
            listener.bind(("0.0.0.0", 0))
            listener.listen()
            port = listener.getsockname()[1]
            with patch.object(z, "prop", return_value=str(os.getpid())):
                self.assertEqual(z.listener_uid(port), os.getuid())
                with patch.object(z.os, "readlink", return_value="socket:[0]"):
                    with self.assertRaisesRegex(RuntimeError, "another process"):
                        z.listener_uid(port)

    def test_listener_can_become_ready_after_the_service(self):
        with patch.object(z, "listener_uid", side_effect=[None, 0]), patch.object(z.time, "sleep"):
            self.assertEqual(z.wait_listener(443), 0)

    def test_conflicts_are_read_only(self):
        self.enter_patch(patch.object(z, "prop", return_value=""))
        self.enter_patch(patch.object(z, "queue_peer", return_value=None))
        self.enter_patch(patch.object(z.shutil, "which", return_value=None))
        execute = self.enter_patch(patch.object(z, "output"))
        for item in ({"table": {"family": "inet", "name": z.TABLE}},
                     {"rule": {"expr": [{"queue": {"num": z.QUEUE}}]}},
                     {"rule": {"expr": [{"queue": {"num": {"range": [45000, 46000]}}}]}}):
            execute.return_value = json.dumps({"nftables": [item]})
            with self.assertRaises(RuntimeError):
                z.check_queues(443)
        execute.return_value = '{"nftables":[{"rule":{"expr":[{"queue":null}]}}]}'
        z.IPT.mkdir()
        rules = z.IPT / "rules.v6"
        rules.write_text("-A OUTPUT -j NFQUEUE --queue-num 45219 --queue-bypass\n")
        with self.assertRaises(RuntimeError):
            z.check_queues(443)
        rules.write_text("-A OUTPUT -j NFQUEUE --queue-num 300 --queue-bypass\n")
        z.check_queues(443)
        z.OLD.write_text("external")
        with self.assertRaises(RuntimeError):
            z.check_queues(443)
        self.assertEqual(z.OLD.read_text(), "external")
        self.assertIn("300", rules.read_text())

    def test_stop_only_deletes_the_current_invocations_table_by_handle(self):
        owner = "b" * 32
        deletes = []

        def read(*args):
            if args == ("nft", "list", "tables"):
                return "table inet " + z.TABLE
            if args[:4] == ("nft", "-ja", "list", "table"):
                queue = {"rule": {"expr": [{"counter": {"packets": 0}},
                                           {"queue": {"num": z.QUEUE, "flags": "bypass"}}]}}
                return json.dumps({"nftables": [
                    {"table": {"handle": 123}}, {"chain": {"name": "mt_" + owner}},
                    {"chain": {"name": "mt_reply"}}, {"rule": {"expr": []}}, queue, queue,
                ]})
            if args[:3] == ("nft", "delete", "table"):
                deletes.append(args)
                return ""
            self.fail(f"unexpected operation {args}")

        with patch.dict(os.environ, INVOCATION_ID="a" * 32), patch.object(z, "output", read):
            with self.assertRaises(RuntimeError):
                z.hook("down", 443)
            self.assertFalse(deletes)
            owner = os.environ["INVOCATION_ID"]
            z.hook("down", 443)
            self.assertEqual(deletes, [("nft", "delete", "table", "inet", "handle", "123")])

    def test_failed_upgrade_restores_previous_unit(self):
        old = ("v1.0.9", "a" * 64, "b" * 64, 443)
        new = ("v1.0.10", "c" * 64, "d" * 64, 443)
        z.UNIT.write_text(z.unit_text(*old))
        systemctl = self.enter_patch(patch.object(z, "systemctl"))
        self.enter_patch(patch.object(z, "enabled", return_value=True))
        self.enter_patch(patch.object(z, "prop", return_value="active"))
        self.enter_patch(patch.object(z, "check_unit"))
        self.enter_patch(patch.object(z, "publish", side_effect=lambda path, data: path.write_bytes(data)))
        self.enter_patch(patch.object(z, "report", side_effect=RuntimeError("queue unavailable")))
        discard = self.enter_patch(patch.object(z, "discard"))
        with self.assertRaisesRegex(RuntimeError, "queue unavailable"):
            z.activate(old, new)
        self.assertEqual(z.UNIT.read_text(), z.unit_text(*old))
        self.assertEqual(systemctl.call_args.args, ("start", z.UNIT.name))
        discard.assert_called_once_with(new[2])
