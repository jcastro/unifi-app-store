"""Offline checks for the opt-in NetBird package and the stable store boundary."""
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1])]
import build
import session
from gateway import updates


class TestPreview(unittest.TestCase):
    def test_servers(self):
        self.assertEqual(session.management_url(""), session.CLOUD)
        for host in ("vpn.example.org", "vpn.example.org:443", "[2001:db8::1]:8443"):
            url = "https://" + host
            self.assertEqual(session.management_url(url + "/"), url)
        for arg in ("http://example.org", "https://a@b", "https://host/path",
                    "https://host?x", "https://bad:0", "https://bad:65536",
                    "https://bad:abc", "https://[::1", "https://host\n", "--flag"):
            with self.subTest(arg=arg), self.assertRaises(session.Refused):
                session.management_url(arg)

    def test_busy_port_is_left_alone(self):
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            with socket.socket(socket.AF_INET, kind) as sock:
                sock.bind(("127.0.0.1", 0))
                if kind == socket.SOCK_STREAM:
                    sock.listen()
                addr = sock.getsockname()
                with patch.object(session, "PORTS", [(*addr, kind)]):
                    with self.assertRaises(session.Refused):
                        session.check_ports()
                self.assertEqual(sock.getsockname(), addr)
        self.assertNotIn(53, (p for _, p, _ in session.PORTS))

    def test_roles_and_key_lifetime(self):
        for routing in (False, True):
            for fail in (True, False):
                with self.subTest(routing=routing, fail=fail), tempfile.TemporaryDirectory() as d:
                    home = Path(d)
                    value = os.urandom(16).hex()
                    with patch.object(session, "HOME", home), patch.object(session, "setup_key", return_value=value):
                        agent = session.Agent(home / "netbird")
                        key = home / "setup"

                        def invoke(*args, **kwargs):
                            self.assertEqual(key.read_text(), value)
                            self.assertNotIn(value, repr((args, kwargs, agent.env)))
                            self.assertEqual(args[args.index("--setup-key-file") + 1], str(key))
                            for switch in ("--disable-dns", "--disable-client-routes", "--allow-server-ssh=false",
                                           "--allow-remote-jobs=false", "--allow-server-vnc=false", "127.0.0.1:15053"):
                                self.assertIn(switch, args)
                            self.assertEqual("--disable-server-routes" in args, not routing)
                            self.assertEqual("--block-inbound=true" in args, not routing)
                            if fail:
                                raise session.Refused("Test failure")

                        agent.cli = invoke
                        if fail:
                            with self.assertRaises(session.Refused):
                                agent.join(session.CLOUD, routing)
                        else:
                            agent.join(session.CLOUD, routing)
                        self.assertFalse(key.exists())

    def test_sandbox(self):
        with patch.object(session.sp, "run") as run:
            session.sandbox(Path("/data/example/preview.zip"))
            args = run.call_args.args[0]
            for option in ("DynamicUser=yes", "CapabilityBoundingSet=", "NoNewPrivileges=yes",
                           "RuntimeMaxSec=3600s", "MemoryMax=176M", "KillMode=control-group",
                           "RuntimeDirectoryMode=0700", "--collect", "--wait", "--pty"):
                self.assertIn(option, args)
            self.assertNotIn("--enable", args)

    def test_never_an_update_candidate(self):
        tag = "netbird-v" + session.BUILD
        stable = dict(tag_name="v1.7.10", prerelease=False, draft=False)
        for flag in (True, False):
            beta = dict(tag_name=tag, prerelease=flag, draft=False)
            with patch.object(updates, "get", return_value=json.dumps([beta, stable]).encode()):
                self.assertEqual(updates.release_info(), stable)
                self.assertIsNone(updates.release_info(preview=True))
            with patch.object(updates, "get", return_value=json.dumps([beta]).encode()):
                self.assertIsNone(updates.release_info())

    def test_pinned_zip(self):
        bundle = Path(os.environ["NETBIRD_PREVIEW_ZIP"])
        self.assertEqual(bundle.name, build.NAME)
        launcher = (HERE / "install.sh").read_text().splitlines()
        self.assertIn("tag=netbird-v" + session.BUILD, launcher)
        self.assertIn("name=" + bundle.name, launcher)
        digest = build.digest(bundle.read_bytes())
        self.assertIn("sha=" + digest, launcher)
        self.assertEqual(Path(str(bundle) + ".sha256").read_text(), f"{digest}  {bundle.name}\n")
        with zipfile.ZipFile(bundle) as z:
            names = ["__main__.py", "selector.py", "compat.py", "README.md",
                     "LICENSE-NetBird.txt", "client.tar.gz"]
            self.assertEqual(z.namelist(), names + ["SHA256SUMS"])
            self.assertEqual(z.read("__main__.py"), (HERE / "session.py").read_bytes())
            self.assertEqual(z.read("SHA256SUMS"), "".join(
                f"{build.digest(z.read(name))}  {name}\n" for name in names).encode())
        with tempfile.TemporaryDirectory() as d:
            exe = session.unpack(bundle, Path(d))
            self.assertEqual(list(Path(d).iterdir()), [exe])
            self.assertEqual(exe.stat().st_mode & 0o777, 0o700)
            self.assertEqual(build.digest(exe.read_bytes()), session.CLIENT_SHA)


if __name__ == "__main__":
    unittest.main()
