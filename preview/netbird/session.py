"""One disposable NetBird session for a UniFi Cloud Gateway Fiber."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess as sp
import sys
import tarfile
import termios
import time
from urllib.parse import urlsplit
import zipfile

BUILD = "0.1.0-beta.1"
CLIENT = "0.86.1"
ARCHIVE_SHA = "7715a3e396af81231412bfe63dbbd5ce6d1121532b8a56d0302f8a811da5b065"
CLIENT_SHA = "4a593f232fa5906bd0858459ceb7a51c966f172d1148ff3cc37f69332f05d7df"
UNIT = "uas-netbird-preview"
HOME = Path("/run") / UNIT
CLOUD = "https://api.netbird.io:443"
PORTS = (
    ("127.0.0.1", 11080, socket.SOCK_STREAM),
    ("0.0.0.0", 51831, socket.SOCK_DGRAM),
    ("127.0.0.1", 15053, socket.SOCK_DGRAM),
    ("127.0.0.1", 15053, socket.SOCK_STREAM),
)
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


class Refused(Exception):
    """Only these messages are safe to display."""


def require(ok, message):
    if not ok:
        raise Refused(message)


def management_url(raw):
    if not raw:
        return CLOUD
    invalid = "Enter an HTTPS origin such as https://netbird.example.org with an optional port."
    require(len(raw) <= 300 and raw.isascii() and all(32 < ord(c) < 127 for c in raw), invalid)
    require(not any(c in raw for c in "@?#%\\"), invalid)
    try:
        parts = urlsplit(raw)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise Refused(invalid) from None
    require(
        parts.scheme == "https"
        and host
        and parts.path in ("", "/")
        and not parts.netloc.endswith(":")
        and (port is None or 1 <= port <= 65535),
        invalid,
    )
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        require(
            len(host) <= 253
            and not re.fullmatch(r"[.0-9]+", host)
            and all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in host.split(".")
            ),
            invalid,
        )
    else:
        if address.version == 6:
            host = f"[{host}]"
    return "https://" + host + (f":{port}" if port is not None else "")


def check_ports():
    for ip, port, kind in PORTS:
        with socket.socket(socket.AF_INET, kind) as probe:
            try:
                if kind == socket.SOCK_STREAM:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind((ip, port))
                if kind == socket.SOCK_STREAM:
                    probe.listen(1)
            except OSError:
                raise Refused(
                    f"Port {port} is busy. The existing listener was left alone."
                ) from None


def preflight():
    require(
        sys.platform == "linux"
        and platform.machine() in ("arm64", "aarch64")
        and os.geteuid() == 0
        and Path("/run/systemd/system").is_dir()
        and Path("/data").is_dir(),
        "Use the administrator terminal on a UCG Fiber running UniFi OS.",
    )
    require(
        all(shutil.which(x) for x in ("ubnt-device-info", "systemctl", "systemd-run")),
        "Missing UniFi or systemd tools.",
    )
    model = sp.check_output(["ubnt-device-info", "model"], timeout=5, text=True)
    name = re.sub("[^A-Z0-9]", "", model.upper()).removeprefix("UNIFI")
    require(name in ("UCGFIBER", "CLOUDGATEWAYFIBER"), "This build is limited to the UCG Fiber.")
    require(not os.path.lexists(HOME), "A preview may still be running. Do not start a second one.")
    for comm in Path("/proc").glob("[0-9]*/comm"):
        try:
            live = comm.read_bytes().strip()
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
        if live == b"netbird":
            try:
                local = (comm.parent / "ns/net").samefile("/proc/self/ns/net")
            except (FileNotFoundError, ProcessLookupError):
                continue
            require(not local, "A NetBird client is already running. No change was made.")
    for unit in ("netbird", UNIT):
        state = sp.run(["systemctl", "is-active", unit], capture_output=True, timeout=4, text=True)
        require(
            state.stdout.strip() in ("inactive", "unknown", "failed"),
            "An existing NetBird service may be active.",
        )
    ram = next(
        (
            int(s.split()[1])
            for s in Path("/proc/meminfo").read_text().splitlines()
            if s.startswith("MemAvailable:")
        ),
        0,
    )
    require(
        ram >= 280 * 1024 and shutil.disk_usage("/run").free >= 96 * 1024**2,
        "Allow 280 MiB of available memory and 96 MiB of free space in /run.",
    )
    check_ports()


def sandbox(bundle):
    # The transient unit owns both the executable and state. No service is enabled at boot.
    require(
        re.fullmatch(r"/[A-Za-z0-9_./-]+", str(bundle)), "Use a simple absolute path for the ZIP."
    )
    restrictions = [
        "DynamicUser=yes",
        "RuntimeDirectory=" + UNIT,
        "RuntimeDirectoryMode=0700",
        "WorkingDirectory=" + str(HOME),
        "UMask=0077",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "ProtectKernelModules=yes",
        "ProtectKernelTunables=yes",
        "ProtectControlGroups=yes",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
        "ProtectProc=invisible",
        "RestrictNamespaces=yes",
        "RestrictSUIDSGID=yes",
        "TasksMax=48",
        "MemoryMax=176M",
        "RuntimeMaxSec=3600s",
        "TimeoutStopSec=8s",
        "LimitCORE=0",
        "KillMode=control-group",
        "InaccessiblePaths=-/data/ucg-fiber -/run/ucg-fiber -/run/ucgf-stopliga -/var/lib/netbird -/etc/netbird",
        "BindReadOnlyPaths=" + str(bundle) + ":/tmp/uas-test.zip",
    ]
    args = ["systemd-run", "--unit=" + UNIT, "--quiet", "--collect", "--wait", "--pty"]
    for entry in restrictions:
        args += ["-p", entry]
    args += ["/usr/bin/python3", "-IBu", "/tmp/uas-test.zip", "--session"]
    return sp.run(args, check=False).returncode


def unpack(bundle, folder):
    archive = folder / "client.tar.gz"
    exe = folder / "netbird"

    def copy_checked(src, dst, digest, size):
        h = hashlib.sha256()
        with dst.open("xb") as out:
            while data := src.read(262144):
                size -= len(data)
                require(size >= 0, "Unexpected client size.")
                h.update(data)
                out.write(data)
        require(size == 0 and h.hexdigest() == digest, "NetBird checksum mismatch.")

    try:
        with zipfile.ZipFile(bundle) as z, z.open("client.tar.gz") as source:
            copy_checked(source, archive, ARCHIVE_SHA, 15218100)
        with tarfile.open(archive, "r:gz") as tg:
            entry = tg.getmember("netbird")
            require(entry.isfile(), "Expected an ordinary executable.")
            with tg.extractfile(entry) as source:
                copy_checked(source, exe, CLIENT_SHA, 41877666)
        exe.chmod(0o700)
    finally:
        archive.unlink(missing_ok=True)
    return exe


def ink(text, style="plain"):
    styles = {
        "accent": "1;36",
        "title": "1;37",
        "green": "32",
        "gold": "33",
        "danger": "1;37;41",
        "error": "31",
        "band": "7",
        "focus": "1;7",
        "muted": "2",
    }
    if (
        style not in styles
        or os.getenv("NO_COLOR") is not None
        or os.getenv("TERM") in ("dumb", "", None)
    ):
        return text
    return "\033[" + styles[style] + "m" + text + "\033[0m"


def pick(title, labels, default=1, danger=()):
    import selector

    print("\n" + ink(title, "accent"))
    try:
        answer = selector.menu_picker(labels, default, {}, ink, destructive=danger)
    except selector.BackRequested:
        return len(labels)
    if answer is not None:
        return answer
    for i, label in enumerate(labels, 1):
        print(f"  {i}  {label}")
    while True:
        reply = input("Choose a number or q to go back > ").strip()
        if reply in ("q", ""):
            return len(labels)
        if reply in [str(i) for i in range(1, len(labels) + 1)]:
            return int(reply)


def setup_key():
    # A missing TTY must never trigger a plaintext fallback.
    fd = sys.stdin.fileno()
    flags = termios.tcgetattr(fd)
    hidden = flags[:]
    hidden[3] &= ~(termios.ECHO | termios.ECHONL)
    termios.tcsetattr(fd, termios.TCSAFLUSH, hidden)
    try:
        print("One-time setup key (hidden) > ", end="", flush=True)
        value = sys.stdin.readline(300).strip()
    finally:
        termios.tcsetattr(fd, termios.TCSAFLUSH, flags)
        print()
    require(re.fullmatch(r"[a-zA-Z0-9._-]{8,256}", value), "No valid setup key provided.")
    return value


class Agent:
    def __init__(self, exe):
        self.socket = HOME / "client.sock"
        self.proc = None
        self.command = [
            str(exe),
            "--daemon-addr",
            "unix://" + str(self.socket),
            "--log-file",
            "console",
            "--log-level",
            "error",
        ]
        self.env = dict(
            PATH=PATH,
            HOME=str(HOME),
            NB_STATE_DIR=str(HOME),
            NB_RUNTIME_DIR=str(HOME),
            NB_LAZY_CONN="off",
            NB_USE_NETSTACK_MODE="true",
            NB_ENABLE_LOCAL_FORWARDING="false",
            NB_DISABLE_NAT_MAPPER="true",
            NB_DISABLE_EBPF_WG_PROXY="true",
            NB_DISABLE_SSH_CONFIG="true",
            NB_DISABLE_SLEEP_DETECTOR="true",
            NB_SOCKS5_LISTENER_ADDRESS="127.0.0.1",
            NB_SOCKS5_LISTENER_PORT="11080",
            GOMEMLIMIT="64MiB",
            GOMAXPROCS="2",
        )

    def start(self):
        require(self.proc is None, "Already started.")
        check_ports()
        self.socket.unlink(missing_ok=True)
        self.proc = sp.Popen(
            self.command
            + [
                "service",
                "run",
                "--config",
                str(HOME / "default.json"),
                "--disable-profiles",
                "--disable-update-notifications",
            ],
            env=self.env,
            stdin=sp.DEVNULL,
            stdout=sp.DEVNULL,
            stderr=sp.DEVNULL,
        )
        for _ in range(80):
            if self.proc.poll() is not None:
                break
            if self.socket.is_socket():
                return
            time.sleep(0.1)
        self.stop()
        raise Refused("The temporary client did not start.")

    def stop(self):
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(6)
            except sp.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(3)
        self.proc = None

    def cli(self, *args, timeout=10):
        require(self.proc is not None and self.proc.poll() is None, "The temporary client stopped.")
        result = sp.run(
            self.command + list(args),
            env=self.env,
            stdin=sp.DEVNULL,
            stdout=sp.PIPE,
            stderr=sp.DEVNULL,
            timeout=timeout,
            check=False,
        )
        require(
            result.returncode == 0,
            "NetBird could not complete the request. Check the URL, certificate and one-off key.",
        )
        return result.stdout

    def join(self, url, routing):
        key = HOME / "setup"
        value = setup_key()
        try:
            with key.open("x") as f:
                f.write(value)
            del value
            print("Connecting…", flush=True)
            args = [
                "up",
                "--no-browser",
                "--management-url",
                url,
                "--hostname",
                "unifi-netbird-preview",
                "--setup-key-file",
                str(key),
                "--disable-dns",
                "--disable-client-routes",
                "--allow-server-ssh=false",
                "--allow-server-vnc=false",
                "--allow-remote-jobs=false",
                "--network-monitor=false",
                "--wireguard-port",
                "51831",
                "--dns-resolver-address",
                "127.0.0.1:15053",
            ]
            if not routing:
                args += ["--disable-server-routes", "--block-inbound=true"]
            self.cli(*args, timeout=35)
        finally:
            key.unlink(missing_ok=True)

    def state(self):
        if self.proc is None:
            return "Paused"
        info = json.loads(self.cli("status", "--json"))
        if info["management"]["connected"]:
            n = int(info["peers"]["connected"])
            with socket.socket() as test:
                test.settimeout(1)
                if test.connect_ex(("127.0.0.1", 11080)) != 0:
                    return "Controller connected · local proxy not ready"
            return "Connected · peers online: " + str(n)
        if info["daemonStatus"] in ("NeedsLogin", "LoginFailed", "SessionExpired"):
            return "Not linked or approval needed"
        return "Reconnecting"


def session(bundle):
    require(
        os.geteuid() != 0 and Path.cwd() == HOME and HOME.stat().st_uid == os.geteuid(),
        "Use the preview launcher.",
    )
    cap = next(
        s for s in Path("/proc/self/status").read_text().splitlines() if s.startswith("CapEff:")
    )
    require(int(cap.split()[1], 16) == 0, "Unexpected privileges.")
    print(ink("UniFi App Store  /  NetBird " + BUILD, "title"))
    print("Temporary session · up to 60 minutes. Keep this terminal open.")
    print("No changes to UniFi DNS, DHCP or firewall rules.")
    print("Local SOCKS proxy on 127.0.0.1:11080. WireGuard uses UDP 51831.")
    mode = pick("What would you like to test?", ["Client only", "Routing peer", "Back"])
    if mode == 3:
        return
    while True:
        try:
            url = management_url(input("Management URL [Enter for NetBird Cloud] > ").strip())
            break
        except Refused as e:
            print(e)
    print("Server · " + url)
    if mode == 2:
        print(ink("The controller can grant access through this gateway.", "gold"))
        print("Check routing and exit policies first. Use an isolated test group.")
    else:
        print("Outbound via the local proxy. Subnet forwarding is off.")
    if pick("Start NetBird " + CLIENT + "?", ["Start test", "Cancel"], default=2) != 1:
        return
    agent = Agent(unpack(bundle, HOME))
    try:
        agent.start()
        agent.join(url, mode == 2)
        print("Peer · unifi-netbird-preview")
        if mode == 2:
            print("Assign resources or an exit node and an access policy in NetBird.")
        while True:
            state = agent.state()
            print(ink("NetBird · " + state, "green" if state.startswith("Connected ·") else "gold"))
            choice = pick(
                "Test session",
                ["Refresh status", "Resume" if not agent.proc else "Pause", "Stop and remove"],
                danger=(3,),
            )
            if choice == 3:
                return
            if choice == 2:
                if agent.proc is not None:
                    agent.stop()
                else:
                    try:
                        agent.start()
                    except Refused as err:
                        print(err)
    finally:
        agent.stop()
        print("Remove the test peer in NetBird if it still appears there.")


def main(args):
    os.umask(0o077)
    require(sys.version_info >= (3, 9), "Python 3.9 or later is required.")
    require(args in ([], ["--check"], ["--session"]), "Use the launcher or --check.")
    bundle = Path(sys.argv[0]).resolve(strict=True)
    if args == ["--session"]:
        require(sys.stdin.isatty() and sys.stdout.isatty(), "An interactive terminal is required.")
        session(bundle)
        return 0
    os.environ["PATH"] = PATH
    preflight()
    if args == ["--check"]:
        print("Gateway and ports ready. No client started.")
        return 0
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Open a terminal with a TTY.")
    code = sandbox(bundle)
    if code == 0:
        print("Preview finished. Temporary client and local identity removed.")
    return code


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (KeyboardInterrupt, EOFError):
        print("\nCanceled.")
        sys.exit(1)
    except Refused as exc:
        print("Stopped. " + str(exc))
        sys.exit(1)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        tarfile.TarError,
        zipfile.BadZipFile,
        sp.SubprocessError,
        StopIteration,
    ):
        print(
            "Preview stopped. Check the firmware, controller and certificate. Do not post private logs."
        )
        sys.exit(1)
