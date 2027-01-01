#!/usr/bin/env python3
"""Local UniFi gateway manager. Requires Python >= 3.9, OpenSSH and htpasswd."""
from __future__ import annotations

import argparse
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
import getpass
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess as sp
import sys
import tarfile
import tempfile
from compat import (AGH, TS, NB, NB_SHA256, netbird_asset, APP_TEMPLATES, NETWORK_APPS, REGISTRY, PRIVATE, PLATFORMS, Facts, advertised, artifacts, check_binary,
                    choose_ports, lan, port, sha256_file, source, validate_lans)
import panel_access
from profile_import import load_profile, merge, enabled_ids

ROOT = Path(__file__).resolve().parent
CACHE = ROOT / ".cache"
GATEWAY = ROOT / "gateway"
VERSION = "1.8.25"
generated_password = None
HELPER_SHA = PLATFORMS["arm64"].helper_digest
FILTERS = [
    (1, "AdGuard DNS filter"),
    (24, "1Hosts (Lite)"),
    (5, "OISD Blocklist Small"),
    (33, "Steven Black's List"),
]
SOURCES = artifacts("arm64")
REMOTE = "/data/ucg-fiber/current/manage"


def sources_for(arch):
    return SOURCES if arch == "arm64" else artifacts(arch)


def verified(file, pin):
    if sha256_file(file) != pin:
        raise ValueError(f"SHA-256 mismatch for {file.name}. Execution blocked.")


_shown = ContextVar('shown', default=None)


@contextmanager
def interactive(*, brief=False):
    """Only fold repeated informational lines inside one interactive session."""
    token = _shown.set({"brief": brief})
    try:
        yield
    finally:
        _shown.reset(token)


def report(key, *parts, force=False):
    """Always show new or changed details and all error messages."""
    last = _shown.get()
    if not force and last and last.get('brief'):
        if (key in ('local-panel','listeners','clients','filters','panel','memory','ts-default','planned')
                or isinstance(key,tuple) and key[0]=='lan'):
            return
    if force or last is None or last.get(key) != parts:
        print(*parts, flush=True)
    if last is not None:
        last[key] = parts


def selected_sources(arch, apps):
    selected_apps = REGISTRY.members(apps)
    owners = {'AdGuardHome':'adguard', 'tailscale':'tailscale', 'tailscaled':'tailscale'}
    selected = {}
    for key, artifact in sources_for(arch).items():
        app = {owners.get(binary) for binary in artifact[2]}
        if None in app or len(app) != 1:
            raise ValueError('Unidentified app package')
        if app.pop() in selected_apps:
            selected[key] = artifact
    if 'netbird' in selected_apps:
        name, url = netbird_asset(arch, NB)
        selected[name] = (url, NB_SHA256, {'netbird':'netbird'})
    return selected


def dashboard_helper(arch):
    """Fetch only the pinned HTTPS helper when adding AdGuard from the local menu."""
    name = f"ucg-{arch}"
    bundled = ROOT / "helper" / name
    if bundled.is_file() or (ROOT / "helper").is_dir():
        return bundled
    # A standalone installation has no reason to carry an AdGuard binary.
    pin = PLATFORMS[arch].helper_digest
    cached = CACHE / name
    if not cached.exists():
        url = f"https://raw.githubusercontent.com/jcastro/unifi-app-store/v{VERSION}/helper/{name}"
        with tempfile.TemporaryDirectory(dir=CACHE) as d:
            temp = Path(d) / name
            sp.run(["curl", "-q", "--proto", "=https", "--proto-redir", "=https",
                    "-fsSL", "--max-time", "120", "--max-filesize", "16777216",
                    "--retry", "1", "-o", str(temp), url], check=True)
            verified(temp, pin)
            temp.replace(cached)
    return cached


def fetch(arch="arm64", apps="both"):
    sources = selected_sources(arch, apps)
    if not sources:
        return
    CACHE.mkdir(mode=0o700, exist_ok=True)
    for name, (url, pin, _) in sources.items():
        path = CACHE / name
        if not path.exists():
            with tempfile.TemporaryDirectory(dir=CACHE) as d:
                temp = Path(d) / name
                sp.run(["curl", "-q", "--proto", "=https", "--proto-redir", "=https",
                        "-fsSL", "--max-time", "180", "--max-filesize", str(96 << 20),
                        "--retry", "2", "-o", str(temp), url],
                       check=True)
                verified(temp, pin)
                temp.replace(path)
        else:
            verified(path, pin)
        report(('checksum',name),f"SHA-256 OK · {name}")


def linux_bcrypt(password):
    """Use libxcrypt on UniFi OS. No password is passed in the argument list."""
    import ctypes as ct
    try:
        lib=ct.CDLL('libcrypt.so.1')
        salt=ct.create_string_buffer(128)
        lib.crypt_gensalt_rn.argtypes=[ct.c_char_p,ct.c_ulong,ct.c_char_p,ct.c_int,ct.c_char_p,ct.c_int]
        lib.crypt_gensalt_rn.restype=ct.c_char_p
        lib.crypt.argtypes=[ct.c_char_p,ct.c_char_p]
        lib.crypt.restype=ct.c_char_p
        if not lib.crypt_gensalt_rn(b'$2b$',11,os.urandom(16),16,salt,len(salt)):
            raise ValueError('The router does not support bcrypt via libxcrypt')
        digest=lib.crypt(password.encode(),salt.value)
        if not digest or not re.fullmatch(rb'\$2[aby]\$11\$[./a-zA-Z0-9]{53}',digest):
            raise ValueError('Could not prepare the AdGuard password')
        return digest.decode('ascii')
    except (OSError,AttributeError) as err:
        raise ValueError('Requires libxcrypt with bcrypt or htpasswd. You can install from your computer.') from err

def credentials(trial, temporary=None):
    tool = shutil.which("htpasswd") or "/usr/sbin/htpasswd"
    if trial:
        pw = temporary or secrets.token_urlsafe(32)
    elif generated_password is not None:
        pw=generated_password
    else:
        if not sys.stdin.isatty():
            raise ValueError("Open an interactive terminal to choose the AdGuard password")
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter('error',getpass.GetPassWarning)
            try:
                pw = getpass.getpass("New AdGuard Home password for admin (12–72 bytes) · ")
                if not 12 <= len(pw.encode()) <= 72 or any(c in pw for c in '\r\n\0'):
                    raise ValueError("Invalid password")
                if pw != getpass.getpass("Repeat password · "):
                    raise ValueError("Passwords do not match")
            except getpass.GetPassWarning:
                raise ValueError("Use a private terminal with hidden input for the password.") from None
            except EOFError:
                raise ValueError("Password entry canceled.") from None
    if not os.path.isfile(tool):
        if sys.platform.startswith("linux"):return linux_bcrypt(pw)
        raise ValueError("Missing htpasswd on this computer (apache2-utils on Debian)")
    raw = sp.run([tool, "-niB", "-C", "11", "admin"], input=(pw + "\n").encode(),
                 stdout=sp.PIPE, check=True).stdout.decode().strip()
    if not re.fullmatch(r"admin:\$2[aby]\$11\$[./a-zA-Z0-9]{53}", raw):
        raise ValueError("htpasswd did not return a valid bcrypt hash")
    return raw.split(":", 1)[1]


def config(password_hash, address=None, trial=False, zones=(), full=False, exercise=False,
           ports=(1053, 13000, 13443), extra=(), origins=(), upstreams=(), gateway_ips=()):
    hosts = ["127.0.0.1"]
    clients = ["127.0.0.0/8" if exercise else "127.0.0.1/32"]
    addresses = ([address] if address else []) + list(extra)
    validate_lans(addresses)
    hosts.extend(str(a.ip) for a in addresses)
    if origins:
        for origin in origins:
            n = ipaddress.IPv4Network(origin, strict=True)
            selected = [a for a in addresses if n.subnet_of(a.network)]
            if len(selected) != 1 or n.prefixlen < 16:
                raise ValueError("DNS client must be on a listening LAN with a prefix of /16 or longer")
            clients.append(source(origin, selected[0]))
    else:
        if any(a.network.prefixlen < 16 for a in addresses):
            raise ValueError("Specify --dns-from to restrict DNS on LANs larger than /16")
        clients.extend(str(a.network) for a in addresses)
    ups = list(upstreams) or ["https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query"]
    own = set(hosts).union(map(str, gateway_ips))
    for entry in ups:
        match = re.fullmatch(r"https://([0-9.]+)/dns-query", entry)
        target = ipaddress.IPv4Address(match[1] if match else entry)
        if str(target) in own or target.is_loopback or target.is_link_local or target.is_multicast or not (
                target.is_global or any(target in n for n in PRIVATE)):
            raise ValueError("Choose an upstream DNS server independent of the gateway")
    if exercise:
        ups = ["https://127.0.0.1:5533/dns-query"]
    for entry in zones:
        domain, _, resolver = entry.partition("=")
        labels = domain.split(".")
        if len(domain) > 253 or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", l)
                                         for l in labels):
            raise ValueError("Use --zone domain.local=IP")
        target = ipaddress.IPv4Address(resolver)
        if not any(target in n for n in PRIVATE) or str(target) in own:
            raise ValueError("Internal DNS must be a private IP distinct from the UCG")
        ups.append(f"[/{domain}/]{target}")
    filters = [] if trial and not exercise else [{
        "enabled": True, "id": fid, "name": name,
        "url": f"https://adguardteam.github.io/HostlistsRegistry/assets/filter_{fid}.txt",
    } for fid, name in (FILTERS if full or exercise else FILTERS[:1])]
    # YAML flow syntax for lists. Avoid a YAML dependency on the gateway.
    probe = "  - '||ucg-allow.test^$dnsrewrite=NOERROR;A;192.0.2.123'\n" if trial else ""
    return f"""http:
  address: 127.0.0.1:{ports[1]}
users:
  - name: admin
    password: {json.dumps(password_hash)}
auth_attempts: 5
block_auth_min: 15
language: en
log:
  enabled: true
  verbose: false
dns:
  bind_hosts: {json.dumps(hosts)}
  port: {ports[0]}
  allowed_clients: {json.dumps(clients)}
  upstream_dns: {json.dumps(ups)}
  serve_plain_dns: true
  use_private_ptr_resolvers: false
  cache_size: 4194304
  ratelimit: 50
  ratelimit_subnet_len_ipv4: 32
  ratelimit_subnet_len_ipv6: 128
querylog:
  ignored: [dns-healthcheck.test]
  ignored_enabled: true
  enabled: true
  file_enabled: false
  size_memory: 500
statistics:
  ignored: [dns-healthcheck.test]
  ignored_enabled: true
  enabled: true
  interval: 24h
filtering:
  protection_enabled: true
  filtering_enabled: true
  blocking_mode: default
  filters_update_interval: {0 if exercise else 24}
filters: {json.dumps(filters)}
user_rules:
  - '||dns-healthcheck.test^'
{probe}dhcp:
  enabled: false
schema_version: 35
""".encode()


def seed_list(fid, out):
    """Only download built-in public lists. Never follow URLs from an imported profile here."""
    if fid not in {i for i,_ in FILTERS}:
        raise ValueError("Unexpected filter ID")
    url=f"https://adguardteam.github.io/HostlistsRegistry/assets/filter_{fid}.txt"
    with tempfile.TemporaryDirectory() as d:
        f=Path(d)/'filter.txt'
        sp.run(["curl","-q","--proto","=https","--proto-redir","=https","-fsSL",
                "--max-time","60","--retry","1","--max-filesize","33554432",
                "-o",str(f),url],check=True)
        return add_list(out, f'initial-filters/{fid}.txt', f, seed=True)


def add_list(out, name, path, *, seed=False):
    """Bound memory independently of list size. Use one file handle throughout."""
    with path.open('rb') as src:
        size = os.fstat(src.fileno()).st_size
        low, high = (1024, 32 << 20) if seed else (1000, 16 << 20)
        if not low <= size <= high:
            raise ValueError("Invalid filter size")
        if seed:
            lines = 0
            remaining = size
            while remaining:
                chunk = src.read(min(128 * 1024, remaining))
                if not chunk or b'\0' in chunk or (remaining == size and b'<html' in chunk[:512].lower()):
                    raise ValueError("Invalid filter contents")
                lines += chunk.count(b'\n')
                remaining -= len(chunk)
            if lines < 100:
                raise ValueError("Invalid filter contents")
            src.seek(0)
        info = tarfile.TarInfo(name)
        info.size, info.mode = size, 0o600
        out.addfile(info, src)
        return size


class CheckedBinary:
    """Validate the ELF header and hash the same bounded chunks tarfile copies."""
    def __init__(self, stream, arch, name):
        self.stream, self.arch, self.name = stream, arch, name
        self.digest = hashlib.sha256()
        self.seen = 0

    def read(self, size):
        data = self.stream.read(size)
        if not self.seen:
            check_binary(data, self.arch, self.name)
        self.seen += len(data)
        self.digest.update(data)
        return data


def manager_source():
    """Only compiled-in app IDs enter the manager, never answers or commands."""
    source = (GATEWAY / "manage").read_bytes()
    marker = b"LOCAL_KEYS=()"
    if marker not in source:
        # The installed, hash-checked copy already contains the allowlist.
        return source
    return source.replace(marker, b"LOCAL_KEYS=(" + ' '.join(REGISTRY.local).encode('ascii') + b")", 1)


def app_profile(value):
    REGISTRY.members(value)
    return value


def local_payload(apps, answers, *, update=False):
    checked = REGISTRY.settings(apps, answers)
    for card in REGISTRY.cards:
        key = card.key
        if key not in NETWORK_APPS or not REGISTRY.has(apps, key):
            continue
        if key not in checked and not update:
            raise ValueError(f'Use the {card.name} wizard to choose services and networks')
        module, unit = ((ROOT/'gateway'/name).read_bytes() for name in APP_TEMPLATES[key])
        # Credentials never enter the package or the app selection record.
        initial = {'active': checked[key]} if not update and key not in ('stopliga','netbird') else None
        config = json.dumps(initial, sort_keys=True).encode()+b'\n'
        yield key, card.version, module, unit, config
    for key, values in checked.items():
        if key in NETWORK_APPS:
            continue
        service = REGISTRY.local[key]
        body = service.source(ROOT)
        template = (ROOT / 'gateway' / 'local.service').read_bytes()
        unit = template.replace(b'@APP@',key.encode('ascii'))
        yield key, service.card.version, body, unit, json.dumps(values,sort_keys=True).encode()+b'\n'


class LocalPayload:
    """Write the same regular files directly inside the gateway's private staging folder."""
    def __init__(self, path):
        self.path = path
        self.checks = {}

    def addfile(self, info, src):
        # The paths come from the compiled app catalog, never from upstream tar names.
        if (not info.isreg() or not re.fullmatch(r'[a-zA-Z0-9_./-]+', info.name)
                or any(part in ('', '.', '..') for part in info.name.split('/'))):
            raise ValueError('Invalid staging path')
        dst = self.path / info.name
        dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if dst.parent.resolve() != dst.parent:
            raise ValueError('Unexpected staging directory link')
        # CheckedBinary hashes the bytes during read. Do not feed the same
        # input to SHA-256 twice. The staged file is checked again on disk.
        digest = None if isinstance(src, CheckedBinary) else hashlib.sha256()
        with dst.open('xb') as f:
            os.fchmod(f.fileno(), info.mode)
            remaining = info.size
            while remaining:
                chunk = src.read(min(128 * 1024, remaining))
                if not chunk:
                    raise ValueError('Truncated local file')
                f.write(chunk)
                if digest is not None:
                    digest.update(chunk)
                remaining -= len(chunk)
        self.checks[info.name] = (src.digest if digest is None else digest).hexdigest()

    def verify(self):
        # The archive checksum normally protects untracked inputs such as init.yaml.
        # Cover those inputs and the manifest as well as the executable files.
        if not {'manage', 'SHA256SUMS'}.issubset(self.checks):
            raise ValueError('Incomplete local package')
        for name, digest in self.checks.items():
            path = self.path / name
            if path.resolve() != path or not path.is_file():
                raise ValueError('Local staging file changed')
            verified(path, digest)


CORE_FILES = ("manage", "on-boot", "updates.py", "updates.service")


def menu_files():
    """Only passive setup files. Never include a live daemon, identity or user configuration."""
    yield from ('install.sh','router.py','wizard.py','selector.py','panel_access.py','compat.py',
                'profile_import.py','ucg.py','gateway/manage','gateway/__init__.py')
    for templates in APP_TEMPLATES.values():
        for name in templates:
            yield 'gateway/'+name
    if REGISTRY.local:
        yield 'gateway/local.service'
        for key in REGISTRY.local:
            yield f'apps/{key}.py'


def add_offline_menu(add, selected, existing):
    """Only persistent packages need shortcuts and the rest of the catalog."""
    # Keep the original offline entry point for existing shortcuts.
    opener = (GATEWAY / 'open').read_bytes()
    for entry in ('open', 'abrir'):
        add(entry, opener, 0o700)
    # A 1.7 updater cannot stage a future app's passive templates.
    # Omit only a completely absent, unselected NetBird pair on an older menu.
    omit = set()
    if existing and 'netbird' not in selected and ROOT.name == 'ui':
        pair = {'gateway/' + name for name in APP_TEMPLATES['netbird']}
        if all(not os.path.lexists(ROOT / name) for name in pair):
            omit = pair
    for file in menu_files():
        if file in omit:
            continue
        body = (REGISTRY.local[Path(file).stem].source(ROOT) if file.startswith('apps/')
                else (ROOT / file).read_bytes())
        add('ui/' + file, body)


def package(destination, initial=None, address=None, panel=None, lists=None, *,
            arch="arm64", ports=(1053, 13000, 13443), extra=(), origins=(), expected=(),
            apps="both", seed=False, settings=None, update=False, existing=None, trial=False):
    """Build only from checked regular members, never unpack upstream paths."""
    selected = REGISTRY.members(apps)
    if trial and (existing is not None or update):
        raise ValueError("An isolated test cannot update or extend an installation")
    if existing is not None:
        if len(selected) != 1 or update:
            raise ValueError("Add one new app at a time")
        REGISTRY.encode((*REGISTRY.members(existing), *selected))
    payload = list(local_payload(apps, {} if settings is None else settings, update=update))
    if 'adguard' not in selected and any([initial,address,panel,lists,extra,origins,expected]):
        raise ValueError("Package does not include AdGuard")
    fetch(arch, apps)
    hashes = []
    with (nullcontext(destination) if isinstance(destination, LocalPayload)
          else tarfile.open(destination, "w:gz", compresslevel=2)) as out:
        def add(name, body, mode=0o600, track=True):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(body), mode
            out.addfile(info, io.BytesIO(body))
            if track:
                hashes.append(hashlib.sha256(body).hexdigest() + "  " + name + "\n")

        def add_executable(name, stream, size, pin=None):
            if not 52 <= size <= 128 << 20:
                raise ValueError(f"Unrecognized contents · {name}")
            info = tarfile.TarInfo(name)
            # NetBird runs as an unprivileged user in a private bind mount.
            info.size, info.mode = size, 0o755 if name == 'netbird' else 0o700
            binary = CheckedBinary(stream, arch, name)
            out.addfile(info, binary)
            if binary.seen != size:
                raise ValueError(f"Incomplete executable · {name}")
            digest = binary.digest.hexdigest()
            if pin is not None and digest != pin:
                raise ValueError("HTTPS helper checksum mismatch")
            hashes.append(digest + "  " + name + "\n")

        for file, (_, pin, members) in selected_sources(arch, apps).items():
            verified(CACHE/file,pin)
            expected_paths = {path.removeprefix("./"): name for name, path in members.items()}
            found = set()
            with tarfile.open(CACHE/file, mode="r|gz", bufsize=65536) as src:
                for member in src:
                    name = expected_paths.get(member.name.removeprefix("./"))
                    if name is None:
                        continue
                    if name in found or not member.isreg():
                        raise ValueError(f"Unrecognized contents · {name}")
                    with src.extractfile(member) as stream:
                        add_executable(name, stream, member.size)
                    found.add(name)
                if found != set(members):
                    raise ValueError(f"Missing executables in {file}")
        # Trial workers run in a disposable directory and never install services.
        files = ["manage"] if trial else list(CORE_FILES)
        versions = [f"UniFi Gateway {VERSION}", arch]
        if 'adguard' in selected:
            files.extend(APP_TEMPLATES['adguard'])
            versions.append(f"AdGuard Home {AGH}")
            with dashboard_helper(arch).open("rb") as helper:
                add_executable("ucg-helper", helper, os.fstat(helper.fileno()).st_size,
                               PLATFORMS[arch].helper_digest)
        if 'tailscale' in selected:
            files.extend(APP_TEMPLATES['tailscale'])
            versions.append(f"Tailscale {TS}")
        for key, version, body, unit, config_json in payload:
            versions.append(f"NetBird {version}" if key=='netbird' else f"Local {key} {version}")
            add(f"local/{key}.py", body)
            add(f"local/{key}.service", unit)
            if not update:
                add(f"init-{key}.json", config_json, track=False)
        for file in files:
            base = GATEWAY if file in CORE_FILES else ROOT / "gateway"
            add(file, manager_source() if file=="manage" else (base / file).read_bytes(), 0o700 if "." not in file else 0o600)
        if not trial:
            add_offline_menu(add, selected, existing)
        add("architecture", (arch + "\n").encode())
        add("components", (apps + "\n").encode())
        add("versions", (" · ".join(versions)+"\n").encode())
        add("SHA256SUMS", "".join(hashes).encode(), track=False)
        if existing is not None:
            add("existing-apps",(existing+"\n").encode(),track=False)
        if initial:
            add("init.yaml", initial, track=False)
            add("ports.conf", (" ".join(map(str, ports)) + "\n").encode(), track=False)
            if expected:
                if seed:
                    for fid in expected:
                        size=seed_list(fid,out)
                        print(f"Filter {fid} downloaded over HTTPS · {size//1024} KiB")
                add("expected-lists", "".join(f"{fid}\n" for fid in expected).encode(), track=False)
            if extra:
                add("extra-lans", "".join(str(a) + "\n" for a in extra).encode(), track=False)
            if origins:
                add("allowed-dns", "".join(str(ipaddress.IPv4Network(a)) + "\n" for a in origins).encode(), track=False)
        if address:
            add("address", (str(address)+"\n").encode(), track=False)
        if panel:
            add("panel.conf", (" ".join(panel)+"\n").encode(), track=False)
        if lists:
            add("exercise", (GATEWAY / "exercise").read_bytes(), 0o700, track=False)
            for fid, _ in FILTERS:
                add_list(out, f"list-{fid}.txt", lists / f"{fid}.txt")


def transport(ssh,cmd):
    # Only an explicitly empty list selects the local router. Missing SSH
    # arguments must never make a desktop invocation run a root command locally.
    if ssh==[]:return cmd
    if not ssh:raise ValueError('Connection not configured')
    return [*ssh,shlex.join(cmd)]

def sharing_view(ssh,facts,records):
    """Keep ambiguous host records out of the picker without changing other apps."""
    from dataclasses import replace
    from gateway.ts_options import standalone_hosts,subnet_inventory
    try:
        if standalone_hosts(records):
            from gateway.lan import service_hosts
            def read(*args):
                return sp.check_output(transport(ssh,list(args)),stderr=sp.DEVNULL,timeout=8)
            records=service_hosts(records,read=read)
        lans,_=subnet_inventory(records)
    except (ValueError,RecursionError):
        # A partial address record must not become a positive routing decision.
        return replace(facts,zones={},sharing_view=None,routed_choices=None)
    unresolved=[(d,a.network) for d,a in lans if a.network.prefixlen>30]
    zones=facts.zones.copy()
    for dev,addr in lans:
        if addr.network.prefixlen<=30 and any(other==dev or net.overlaps(addr.network) for other,net in unresolved):
            zones.pop(dev,None)
    return replace(facts,zones=zones,sharing_view=None,
                   routed_choices=lambda:routed_choices(ssh,facts,records))


def routed_choices(ssh,facts,records=None):
    """Only request routing data when opening Tailscale setup."""
    from gateway.ts_options import route_choices
    try:
        table=sp.check_output(transport(ssh,['ip','-4','-j','route','show','table','all']),
                              stderr=sp.DEVNULL,timeout=8)
        if records is None:
            records=[(d,a) for a,devs in facts.addresses.items() for d in devs]
        return route_choices(json.loads(table),records,facts.zones)
    except (ValueError,OSError,sp.SubprocessError,KeyError,TypeError,RecursionError):
        return {}

def ts_info(output):
    obj=json.loads(output)
    if (not isinstance(obj,dict) or set(obj)-{'control_url','routed'}!={'state','hostname','incoming','exit_node','subnets','protected'}
        or not isinstance(obj['hostname'],str) or not re.fullmatch('[a-z0-9-]{0,63}',obj['hostname'])
        or not isinstance(obj['state'],str)
        or obj['state'] not in ('Stopped','Starting','Running','NeedsMachineAuth','NeedsLogin','NoState')
        or not isinstance(obj['subnets'],list) or not all(isinstance(s,str) for s in obj['subnets'])
        or not all(type(obj[k]) is bool for k in ('incoming','exit_node','protected'))):
        raise ValueError('Unrecognized node response')
    advertised(obj['subnets'])
    if 'routed' in obj:
        from gateway.ts_options import via_paths
        paths=via_paths(obj['routed'])
        advertised(set(obj['subnets'])|set(paths))
    if 'control_url' in obj:
        from gateway.ts_options import control_server
        obj['control_url']=control_server(obj['control_url'])
    return obj


def read_headscale_key():
    import warnings
    from gateway.ts_options import headscale_key
    with warnings.catch_warnings():
        warnings.simplefilter('error',getpass.GetPassWarning)
        try:
            raw=getpass.getpass('  Headscale pre-authentication key (hidden) > ')
        except getpass.GetPassWarning:
            raise ValueError('Use a private terminal with hidden input for the key.') from None
    if raw in ('','\x1b'):raise ValueError('Sign-in canceled. No settings changed.')
    return headscale_key(raw.encode())


def run_enrollment(ssh,cmd,key):
    """Close the pipe on cancellation so the gateway can restore its active profile."""
    command=transport(ssh,[*cmd,'session'])
    with sp.Popen(command,stdin=sp.PIPE,start_new_session=ssh==[]) as process:
        try:
            if key:
                process.stdin.write(key+b'\n')
                process.stdin.flush()
            status=process.wait(timeout=1000)
        except (KeyboardInterrupt,sp.TimeoutExpired):
            process.stdin.close()
            try:process.wait(timeout=55)
            except sp.TimeoutExpired:process.terminate()
            raise
        if status:raise sp.CalledProcessError(status,command)


def execute(ssh, action, args=(), data=None, *, status_view=None, capture_errors=False):
    cmd = ["bash", "-s", "--", "doctor", *args] if action == "doctor" else [REMOTE, action, *args]
    if action=='lan-on' and args and args[0]=='--resume-from=none':
        proc=sp.run(transport(ssh,cmd),stdout=sp.PIPE)
        revisions=[]
        for line in proc.stdout.decode(errors='replace').splitlines():
            if line.startswith('UCG_DNS_REVISION='):revisions.append(line.partition('=')[2])
            else:print(line,flush=True)
        proc.check_returncode()
        if len(revisions)!=1 or not re.fullmatch('[a-f0-9]{64}',revisions[0]):
            raise ValueError('Could not confirm the active DNS settings. Reopen AdGuard Home.')
        return revisions[0]
    if action=='wg-dns-set':
        # The menu maps known failures to actions. Never replay a failed write.
        sp.run(transport(ssh,cmd),check=True,stderr=sp.PIPE)
        return
    if action=='ts-enroll':
        return run_enrollment(ssh,cmd,data)
    if action=='updates-check' and args:
        output=sp.check_output(transport(ssh,cmd),text=True,timeout=140)
        version=r'v?[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}'
        reports=[line for line in output.splitlines() if line.startswith(args[0]+' · ')]
        match=re.fullmatch(re.escape(args[0])+rf' · local ({version}) · stable ({version}) · (update available|up to date)',
                           reports[0]) if len(reports)==1 else None
        if not match:
            raise ValueError('Could not confirm the app update status.')
        installed,latest,result=match.groups()
        print('Installed · '+installed+'   Latest stable · '+latest,flush=True)
        return result=='update available'
    if action=='manager-check':
        output=sp.check_output(transport(ssh,cmd),text=True,timeout=140)
        match=re.search(r'^Stable manager update available · ([0-9]+\.[0-9]+\.[0-9]+)$',output,re.M)
        if not match and not re.search(r'^(?:No newer stable version|No stable version published yet|Manager [0-9.]+ requires manual review)\.$',output,re.M):
            raise ValueError('Could not confirm the store update status.')
        print(output,end='',flush=True)
        return match[1] if match else None
    if action=='ts-check':
        result=json.loads(sp.check_output(transport(ssh,cmd),timeout=30))
        if (not isinstance(result,dict) or set(result)!={'settings','online','primary','exit_ready'}
                or type(result['online']) is not bool or type(result['exit_ready']) is not bool
                or not isinstance(result['primary'],list)):
            raise ValueError('Invalid Tailscale check response.')
        settings=ts_info(json.dumps(result['settings']))
        if any(route not in settings['subnets'] for route in result['primary']):
            raise ValueError('Unexpected primary network.')
        return result
    if action=='ts-info':
        return ts_info(sp.check_output(transport(ssh,cmd),stderr=sp.PIPE,timeout=30))
    if action=='status' and status_view is not None:
        # Only the read-only status command is buffered. Login and error streams stay live.
        proc=sp.run(transport(ssh,cmd),input=data,stdout=sp.PIPE,
                    **({'stderr':sp.STDOUT} if capture_errors else {}))
        output=proc.stdout.decode(errors='replace')
        if proc.returncode:
            if not capture_errors:print(output,end='',flush=True)
            proc.check_returncode()
        return status_view(output)
    if action in ("repair", "uninstall", "purge"):
        # A fresh installer must be able to repair an interrupted older
        # release with the recovery logic that came in the verified ZIP.
        cmd = ["bash", "-s", "--", action]
        data = manager_source()
    if action == "doctor":
        proc = sp.run(transport(ssh,cmd), input=data, stdout=sp.PIPE)
        output = proc.stdout.decode(errors="replace")
        for line in output.splitlines():
            failed = bool(proc.returncode)
            if line.startswith("UCG_LAN="):
                report(('lan',line[8:]),"Available LAN ·",line[8:],force=failed)
            elif line.startswith("UCG_"):
                continue
            elif (line in ("· Existing installation. Use status, update or repair.",
                           "· Additional recovery available with UniFi Common",
                           "· Offline recovery · checks installed services after startup")
                  or re.fullmatch(r"· .+ · Linux \w+ · (?:UniFi OS [0-9.]+ · Network [0-9.]+|Firmware [0-9.]+ · Network external)",line)):
                report(('platform',line),line,force=failed)
            elif re.fullmatch(r"· Available space · \d+ MiB in /data and \d+ MiB RAM",line):
                # The preflight still checks memory on each run and reports low resources separately.
                if failed or _shown.get() is None or 'memory' not in _shown.get():
                    report('memory',line,force=failed)
            else:
                print(line)
        if proc.returncode:
            # The same read runs before setup and after changes, including Repair.
            if ssh and proc.returncode == 255:
                proc.check_returncode()
            raise ValueError("Gateway checks failed. Review the previous message and try again.")
        facts = Facts.parse(output)
        if 'UCG_TS_ROUTED=1' in output.splitlines():
            facts.routed_choices=lambda:routed_choices(ssh,facts)
            records=[line[8:].split(' ',1) for line in output.splitlines() if line.startswith('UCG_LAN=')]
            if any(raw.endswith(('/31','/32')) for _,raw in records):
                facts.sharing_view=lambda:sharing_view(ssh,facts,records)
        report('compatibility','Gateway ·',facts.compatibility)
        if facts.link:
            status = "OK" if facts.link[1]=='yes' else "unconfirmed"
            if facts.external_controller:
                report('site',"External Network controller · Internet HTTPS",status)
            else:
                report('site',"Site Manager · TCP 8883 connection", "detected" if facts.link[0]=='yes' else "unconfirmed",
                      "· HTTPS", status)
        if facts.custom:
            print("This gateway uses custom rules. Automatic updates are blocked.")
        return facts
    sp.run(transport(ssh,cmd), input=data, check=True)


def upload(ssh, action, archive, *, retire_filter=False):
    if action not in ("trial", "install", "add", "update", "exercise"):
        raise ValueError("Unknown upload operation")
    if retire_filter and action!='update':
        raise ValueError('Legacy removal is only available during a confirmed upgrade')
    # Only the confirmed interactive upgrade may retire a legacy gateway redirect.
    if isinstance(archive, LocalPayload):
        if ssh != [] or action == 'exercise':
            raise ValueError('Direct staging is only available on the gateway')
        archive.verify()
        sp.run(['sha256sum', '--quiet', '-c', 'SHA256SUMS'], cwd=archive.path, check=True)
        args = ['', 'retire-filter'] if retire_filter else []
        sp.run(['./manage', action, *args], cwd=archive.path, stdin=sp.DEVNULL, check=True)
        return
    suffix=" '' retire-filter" if retire_filter else ''
    verified_sum=sha256_file(archive)
    run = f"""set -eu
umask 077
cd /data
dir=$(mktemp -d /data/.ucgf-test.XXXXXXXX)
trap 'cd /data; rm -r -- "$dir"' EXIT
trap 'exit 1' INT HUP TERM
cd "$dir"
cat > payload.tgz
echo "{verified_sum}  payload.tgz" | sha256sum --check --status
tar -xzf payload.tgz
rm payload.tgz
sha256sum --quiet -c SHA256SUMS
./manage {action}{suffix}
"""
    with archive.open('rb') as f:
        sp.run(transport(ssh,["bash","-c",run]),stdin=f,check=True)


def main(argv=None, connection=None):
    from compat import restore_child_status
    restore_child_status()
    p = argparse.ArgumentParser(description="UniFi App Store for supported UniFi gateways")
    p.add_argument("--host", default="192.168.1.1", help="private LAN IP of the gateway (default 192.168.1.1)")
    p.add_argument("--ssh-port", type=int, default=22, help="console SSH port")
    p.add_argument("--identity", type=Path, help="local private key for SSH")
    p.add_argument("--apps", type=app_profile, default="both", help="both or a selection of catalog IDs")
    actions = p.add_subparsers(dest="action", required=True, title="Commands")
    for action, description in (

        ("doctor", "check requirements without making changes"),
        ("trial", "run an isolated test before installation without signing in"),
        ("status", "check status and DNS"),

        ("dns-off", "remove optional DNS redirection"),
        ("repair", "restore services from /data without downloading"),
        ("update", "update from the verified package in this folder"),
        ("rollback", "restore the previous release and DNS settings"),
        ("uninstall", "disable services and keep data"),
        ("ts-check", "check local advertisements and Tailscale approval signals"),
        ("ts-info", "show Tailscale node preferences only"),
        ("ts-pause", "pause Tailscale and keep the node identity"),
        ("ts-resume", "resume Tailscale with the saved settings"),
        ("updates-check", "check for stable versions without installing"),
        ("updates-apply", "check for and install verified app updates"),
        ("updates-on", "enable daily stable updates for the store and all apps"),
        ("updates-off", "disable automatic updates for the store and all apps"),
        ("manager-on", "alias of updates-on for the store and all apps"),
        ("manager-off", "alias of updates-off for the store and all apps"),
    ):
        sub=actions.add_parser(action, help=description)
        if action=='update':
            sub.add_argument('--retire-legacy-filter',action='store_true',help=argparse.SUPPRESS)
        if action=='trial':
            sub.add_argument('--app-settings', type=json.loads, default={})
            sub.add_argument('--repeat',action='store_true',help='allow an isolated test alongside an active installation')
    fetcher = actions.add_parser("fetch", help="download and verify binaries without contacting the gateway")
    fetcher.add_argument("--arch", choices=PLATFORMS.keys(), default="arm64")
    tunnel = actions.add_parser("panel", help="tunnel to the local AdGuard Home dashboard")
    tunnel.add_argument("--web-port", type=port, help="gateway HTTP port")
    tunnel.add_argument("--local-port", type=port, default=13000)
    for act, help_text in (("install", "install selected services"),
                           ("add", "add one app and keep existing settings"),
                           ("plan", "validate the proposed settings without making changes")):
        inst = actions.add_parser(act, help=help_text)
        inst.add_argument("--app-settings", type=json.loads, default={})
        inst.add_argument("--lan", type=lambda v: v if v == "auto" else lan(v), help="LAN IP/prefix or auto")
        inst.add_argument("--extra-lan", type=lan, action="append", default=[], help="additional LAN IP/prefix for DNS")
        inst.add_argument("--dns-from", action="append", default=[], help="limit DNS to this IP or subnet, repeatable")
        inst.add_argument("--zone", action="append", default=[], help="domain.local=IP for private forwarding")
        inst.add_argument("--upstream", action="append", default=[], help="IPv4 upstream DNS or https://IP/dns-query")
        filtering = inst.add_mutually_exclusive_group()
        filtering.add_argument("--four-lists", action="store_true", help="AdGuard, 1Hosts Lite, OISD Small and Steven Black")
        filtering.add_argument("--import-adguard", type=Path, help="copy only filter lists, rewrites and custom rules (schema 35)")
        inst.add_argument("--panel-from", help="comma-separated IPs or networks allowed to access the HTTPS dashboard")
        inst.add_argument("--local-dns", action="store_true", help="keep DNS on localhost with LAN dashboard access")
        inst.add_argument("--dns-port", type=port, help="AdGuard UDP/TCP port (automatic from 1053)")
        inst.add_argument("--panel-port", type=port, help="HTTPS port (automatic from 13443)")
        inst.add_argument("--web-port", type=port, help="internal HTTP port (automatic from 13000)")
    login = actions.add_parser("login", help="link this Tailscale node without advertising routes")
    login.add_argument("--hostname", default="ucg-fiber", help="Tailscale device name")
    login.add_argument('--login-server',help='Headscale HTTPS address or tailscale for the official server')
    login.add_argument('--preauth-key',action='store_true',help='prompt privately for a Headscale pre-authentication key')
    login.add_argument('--switch-from',help='switch a linked node from this HTTPS address or tailscale')
    bench = actions.add_parser("exercise", help="temporary installation and load test with four local lists")
    bench.add_argument("--lists", type=Path, required=True, help="directory with 1.txt, 24.txt, 5.txt and 33.txt")
    bench.add_argument("--lan", type=lan, required=True)
    bench.add_argument("--panel-from", required=True, help="specific IP of the test Mac")
    dns = actions.add_parser("dns-on", help="redirect only selected clients querying the gateway itself")
    dns.add_argument("--lan", type=lan, required=True)
    dns.add_argument("--from", type=str, dest="client", required=True, help="client IP or subnet")
    for action in ('lan-on','lan-preview'):
        scoped=actions.add_parser(action,help="multiple DNS networks, one --scope IP/prefix=source per network")
        scoped.add_argument('--scope',action='append',required=True)
        scoped.add_argument('--shared-listener',action='store_true',
                            help='use the management IP as the local destination for all selected networks')
    routes = actions.add_parser("routes", help="replace Tailscale route advertisements for this node")
    routes.add_argument("--subnet", action="append", default=[])
    routes.add_argument("--exit-node", action="store_true")
    routes.add_argument("--allow-incoming", action="store_true",
                        help="allow incoming tailnet connections subject to access policies")
    ts_opts=actions.add_parser('ts-options',help='set the node name, incoming connections, subnets and exit node')
    ts_opts.add_argument('--hostname',default='')
    ts_opts.add_argument('--subnet',action='append',default=[])
    ts_opts.add_argument('--exit-node',action='store_true')
    ts_opts.add_argument('--via',action='append',default=[],help='pin a selected route to CIDR=LAN_GATEWAY@DEVICE')
    ts_opts.add_argument('--allow-incoming',action='store_true')
    ts_opts.add_argument('--expect-server',help='only apply settings on this control server')
    actions.add_parser("purge", help="also delete data and keys").add_argument("--confirm", required=True, choices=["DELETE"])
    opts = p.parse_args(argv)
    action = opts.action
    apps = opts.apps
    settings = REGISTRY.settings(apps,getattr(opts,"app_settings",{}))
    if not REGISTRY.has(apps,"adguard") and action in ("plan","install","add") and any(
            vars(opts).get(x) for x in ("lan","extra_lan","dns_from","zone","upstream","four_lists",
                                         "import_adguard","panel_from","local_dns","dns_port","panel_port","web_port")):
        raise ValueError("Remove AdGuard options when AdGuard is not selected")
    if action=="exercise" and apps!="both":
        raise ValueError("The advanced load test uses both services")
    if action == "fetch":
        return fetch(opts.arch, apps)
    host = ipaddress.IPv4Address(opts.host)
    if not any(host in n for n in PRIVATE):
        raise ValueError("Use a private UCG address as the destination")
    if not 1 <= opts.ssh_port <= 65535:
        raise ValueError("Invalid SSH port")
    ssh = ["ssh", "-p", str(opts.ssh_port), "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=20",
           "-o", "StrictHostKeyChecking=ask", "-o", "ForwardAgent=no", "-o", "ForwardX11=no"]
    if opts.identity:
        ssh += ["-o", "IdentitiesOnly=yes", "-i", str(opts.identity)]
    ssh += ["root@" + str(host)]
    if connection is not None:
        ssh = connection
    if action == "panel":
        saved = CACHE / f"ports-{host}"
        target = opts.web_port or (port(saved.read_text().split()[0]) if saved.exists() else 13000)
        print(f"Open http://127.0.0.1:{opts.local_port} during this session. Press Ctrl+C to close.", flush=True)
        return sp.run([*ssh[:-1], "-N", "-o", "ExitOnForwardFailure=yes",
                       "-L", f"127.0.0.1:{opts.local_port}:127.0.0.1:{target}", ssh[-1]], check=True)
    if action in ("install", "add", "plan", "trial", "update", "doctor", "exercise"):
        address = getattr(opts, "lan", None)
        extra = getattr(opts, "extra_lan", [])
        panel = None
        allow = getattr(opts, "panel_from", None)
        local = getattr(opts, "local_dns", False)
        if allow:
            if not address or (address != "auto" and address.ip != host):
                raise ValueError("The dashboard requires --lan and the same router IP as --host")
            if allow != "local" and not all("." in v for v in allow.split(",")):
                raise ValueError("Specify a dashboard IP or CIDR")
            if address != "auto" and action=="exercise":
                normalized = source(allow, address)
                if not normalized.endswith("/32"):
                    raise ValueError("Only one Mac is allowed during the test")
        if local and not allow:
            raise ValueError("With --local-dns, specify dashboard access using --panel-from and --lan")
        if (extra or getattr(opts, "dns_from", [])) and (not address or local):
            raise ValueError("Enable LAN DNS before configuring additional LANs or clients")
        requested = tuple(getattr(opts, key, None) for key in ("dns_port", "web_port", "panel_port"))
        choose_ports(requested, set(), bool(allow))
        facts = execute(ssh, "doctor", (apps,), data=manager_source())
        if action == "doctor":
            return facts
        if action == "update":
            if facts.custom:
                raise ValueError("Custom rules for this installation have been preserved")
            if facts.legacy_filter != opts.retire_legacy_filter:
                raise ValueError("Check the old DNS redirect in the installer before updating.")
            apps=facts.apps
            settings=REGISTRY.settings(apps,{})
        if facts.existing and (action in ("install", "exercise") or (action=="trial" and not opts.repeat)):
            raise ValueError("Existing installation found. Use status, repair or update")
        if action == "add":
            if not facts.existing or facts.custom or not facts.gateway_python or len(REGISTRY.members(apps))!=1:
                raise ValueError("Adding an app requires a managed installation and one new app")
            REGISTRY.encode((*REGISTRY.members(facts.apps),apps))
        if action == "update" and not facts.existing:
            raise ValueError("No installation to update")
        if address:
            address = facts.resolve(address, host)
        extra = [facts.resolve(a, host) for a in extra]
        if allow:
            if action == "exercise":
                policy = source(allow, address)
                if not policy.endswith("/32"):
                    raise ValueError("Only one Mac is allowed during the test")
            else:
                if not facts.gateway_python:
                    raise ValueError("The dashboard requires Python 3.9 or later on the gateway")
                policy = panel_access.encode(facts, address, allow)
            panel = (str(address), policy)
        if local or action == "exercise":
            address = None
        ports = (1053, 13000, 13443)
        first = None
        expected=[]
        if settings and not facts.gateway_python:
            raise ValueError("Local services require Python 3.9 or later")
        if action == "plan":
            for key, version, *_ in local_payload(apps,settings):
                scope = {'netbird': 'private userspace client, local DNS and routes unchanged',
                         'movistar': 'applies selected TV and phone networks until cleared or removed',
                         'stopliga': 'syncs affected IPs to a visible UniFi VPN policy'}.get(key, 'no network access')
                report(("service",key),f"{REGISTRY.labels[key]} · {version} · {scope}")
        if not REGISTRY.has(apps, "adguard"):
            if REGISTRY.has(apps, "tailscale"):
                report("ts-default","Tailscale · Incoming connections blocked, advertised routes ignored, Tailscale firewall off.")
            if action=="plan":
                report("planned","Dry run completed without changes.")
                return facts
        elif action in ("install", "add", "plan"):
            ports = choose_ports(requested, facts.busy, bool(panel))
            profile = load_profile(opts.import_adguard) if opts.import_adguard else None
            expected = enabled_ids(profile) if profile else [fid for fid, _ in (FILTERS if opts.four_lists else FILTERS[:1])]
            # Validate everything before requesting any credentials or writing the bundle.
            def build_config(pw):
                base = config(pw, address, zones=opts.zone, full=opts.four_lists, ports=ports,
                              extra=extra, origins=opts.dns_from, upstreams=opts.upstream,
                              gateway_ips=[host, *(lan(k).ip for k in facts.addresses)])
                return merge(base, profile) if profile else base
            build_config("preview")
            listeners = ["127.0.0.1"] + ([str(address.ip)] if address else []) + [str(x.ip) for x in extra]
            report('listeners',f"DNS over UDP and TCP · {', '.join(listeners)} · port {ports[0]}")
            access = opts.dns_from or [str(a.network) for a in ([address] if address else []) + extra]
            report('clients',"DNS clients · " + (", ".join(access) if access else "gateway only"))
            report('filters',f"Active filters · {len(expected)}" + (" · Tailscale not linked" if REGISTRY.has(apps,"tailscale") else ""))
            if profile:
                print("Only filter lists, rewrites and custom rules will be imported.")
                print(f"Rewrites · {len(profile['filtering']['rewrites'])} · Custom rules · {len(profile['user_rules'])}")
                print("Clients, networking, limits and other settings come from the new setup.")
            report('local-panel',f"Internal dashboard · 127.0.0.1:{ports[1]}")
            if panel:
                report('panel',f"HTTPS dashboard · https://{host}:{ports[2]} · source {allow}")
            if action == "plan":
                if facts.existing and REGISTRY.has(facts.apps, "adguard"):
                    print("An existing installation requires the Add or Update action.")
                report("planned","Dry run completed without changes.")
                return facts
            first = build_config(credentials(False))
        elif action == "exercise":
            if ports[2] in facts.busy:
                raise ValueError("The isolated test requires port 13443 to be available")
            first = config(credentials(False), trial=True, exercise=True)
        elif action == "trial":
            first = config(credentials(True), trial=True)
        with tempfile.TemporaryDirectory() as d:
            # router.py sets tempfile.tempdir to a private directory on /data.
            # Remote installs and the isolated exercise retain the archive protocol.
            filename = (LocalPayload(Path(d).resolve()) if ssh == [] and action != "exercise"
                        else Path(d) / "bundle.tar.gz")
            package(filename, first, address, panel=panel, lists=getattr(opts, "lists", None),
                    arch=facts.arch, ports=ports, extra=extra, origins=getattr(opts, "dns_from", ()),
                    expected=expected if action in ("install","add") else (), apps=apps,
                    existing=facts.apps if action=="add" else None,
                    settings=settings, update=action=="update", trial=action=="trial",
                    seed=action in ("install","add") and REGISTRY.has(apps,"adguard") and not opts.import_adguard)
            if action=='update' and opts.retire_legacy_filter:
                upload(ssh,action,filename,retire_filter=True)
            else:
                upload(ssh, action, filename)
        if action in ("install","add") and REGISTRY.has(apps,"adguard"):
            try:
                meta = CACHE / f"ports-{host}"
                meta.write_text(f"{ports[1]} {ports[2] if panel else 0}\n")
            except OSError:
                print("Installation complete. Could not save the local menu preference.")
        return facts

    args = []
    if action == "login":
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", opts.hostname):
            raise ValueError("Invalid Tailscale name. Use lowercase letters, digits or hyphens")
        args = [opts.hostname]
        if opts.login_server is not None or opts.preauth_key or opts.switch_from is not None:
            from gateway.ts_options import OFFICIAL,control_server
            def address(value):
                return OFFICIAL if value=='tailscale' else control_server(value)
            server=address(opts.login_server)
            previous='new' if opts.switch_from is None else address(opts.switch_from)
            if previous==server:raise ValueError('This control server is already selected.')
            if opts.preauth_key and server==OFFICIAL:
                raise ValueError('Choose a Headscale server to use a pre-authentication key.')
            data=read_headscale_key() if opts.preauth_key else None
            return execute(ssh,'ts-enroll',[opts.hostname,server,'key' if data else 'link',previous],data=data)
    if action == "dns-on":
        args = [str(opts.lan), source(opts.client, opts.lan)]
    if action in ('lan-on','lan-preview'):
        subnets=[]
        if opts.shared_listener:args.append('--shared-listener')
        for entry in opts.scope:
            left,sep,right=entry.partition('=')
            if not sep or not right:
                raise ValueError('Use --scope IP/prefix=source')
            addr=lan(left)
            subnets.append(addr)
            args.append(f'{addr}={source(right,addr)}')
        validate_lans(subnets)
    if action in ("routes","ts-options"):
        if len(opts.subnet)>16:
            raise ValueError("Up to 16 networks")
        if (opts.subnet or opts.exit_node) and not opts.allow_incoming:
            raise ValueError("Check tailnet permissions. Add --allow-incoming to advertise routes")
        if action=="routes" and opts.allow_incoming and not (opts.subnet or opts.exit_node):
            raise ValueError("To withdraw all advertisements, use routes without arguments")
        args = [advertised(opts.subnet), str(opts.exit_node).lower()]
        if action=='ts-options':
            if opts.hostname and not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", opts.hostname):
                raise ValueError("Invalid Tailscale name")
            args.extend([str(opts.allow_incoming).lower(),opts.hostname])
            if opts.expect_server is not None:
                from gateway.ts_options import control_server
                args.append(control_server(opts.expect_server))
            if opts.via:
                from gateway.ts_options import via_paths,OFFICIAL
                paths=via_paths(dict(v.split('=',1) for v in opts.via))
                if len(paths)!=len(opts.via) or not set(paths)<=set(opts.subnet):
                    raise ValueError('Each via option must match one selected subnet.')
                if opts.expect_server is None:args.append(OFFICIAL)
                args.append(json.dumps(paths,separators=(',',':'),sort_keys=True))
    result=execute(ssh, action, args)
    if action in ('ts-info','ts-check') and connection is None:
        print(json.dumps(result,ensure_ascii=False))
    return result


if __name__ == "__main__":
    try:
        main()
    except sp.CalledProcessError as e:
        print(f"Operation interrupted in {e.cmd[0]} (exit code {e.returncode}). Check the previous message.", file=sys.stderr)
        sys.exit(1)
    except (ValueError, OSError, tarfile.TarError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
