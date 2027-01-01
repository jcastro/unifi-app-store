"""Compatibility rules and pinned artifacts. No remote operations."""
from __future__ import annotations

from collections import Counter
from typing import Callable
from dataclasses import dataclass, field
import hashlib
import ipaddress
import re

TS = "1.106.6"
NB = "0.86.1"
NB_SHA256 = "7715a3e396af81231412bfe63dbbd5ce6d1121532b8a56d0302f8a811da5b065"
VENDORS = frozenset(('adguard', 'tailscale', 'netbird'))
AGH = "v1.0.3"
# The updater reads this JSON line without importing downloaded code.
BUNDLED_VERSIONS = {"movistar": "0.2.6", "stopliga": "0.1.12"}
# Passive setup files in the local menu. Only a selected app gets a live unit.
APP_TEMPLATES = {
    'adguard': ('adguard.service', 'dns.service', 'panel.service', 'panel.socket', 'lan.py'),
    'tailscale': ('tailscale.service', 'ts_options.py'),
    'movistar': ('movistar.py', 'movistar.service'),
    'stopliga': ('stopliga.py', 'stopliga.service'),
    'netbird': ('netbird.py', 'netbird.service'),
}
# Reference versions for display and the 1.4 updater protocol, never a runtime gate.
OS_VERSION = "6.0.19"
NETWORK_VERSION = "11.1.61"
EXTERNAL_MODELS = frozenset(('UXGFIBER', 'GATEWAYFIBER', 'NEXTGENGATEWAYFIBER', 'UXGA6AA', 'UXGF'))
PRIVATE = tuple(map(ipaddress.ip_network, ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]))


@dataclass(frozen=True)
class App:
    """Static app metadata. An entry cannot provide a URL, a command or a hook."""
    key: str
    name: str
    category: str
    version: str
    description: str


# The wizard starts with no selection. Profile names are stable CLI aliases.
# Adding a checkbox must never silently expand an installed profile.
BUILTINS = (
    App('adguard', 'AdGuard Home', 'DNS', AGH.lstrip('v'), 'Block ads and manage local DNS records.'),
    App('tailscale', 'Tailscale', 'VPN', TS, 'Connect to your home network remotely using Tailscale.'),
    App('movistar', 'Movistar Triple VLAN', 'ISP', BUNDLED_VERSIONS['movistar'], 'TV and phone for Spain. Based on research by Heriberto (@ghosthvj).'),
    App('stopliga', 'StopLiga', 'VPN', BUNDLED_VERSIONS['stopliga'], 'Route affected IPs via a UniFi VPN. By Jonatan Castro (@jcastro).'),
    App('netbird', 'NetBird', 'VPN', NB, 'Connect to NetBird Cloud or a self-hosted server.'),
)
# A store installed for a beta has no stable apps. This is a profile marker,
# never a selectable app or a member of a bundle.
STORE_ONLY = '@store'
# Previews and installable betas live outside every stable profile.
BETA_APPS = {
    'store': App('store', 'Store and installer', 'Store', '1.8', 'Try a separate copy of the setup wizard with sample devices. No network or live settings.'),
    'technitium': App('technitium', 'Technitium', 'DNS', '0.1', 'Filter DNS on selected networks with automatic fallback to UniFi.'),
    'zerotier': App('zerotier', 'ZeroTier', 'VPN', '0.1', 'Join a private ZeroTier network. Sharing a LAN service is optional.'),
}


def restore_child_status():
    """Keep subprocess return codes reliable when launched by UniFi Debug."""
    import signal
    # Inheriting SIG_IGN makes waitpid lose the exit status. Leave real
    # handlers alone and never change the process on a library import.
    if hasattr(signal, 'SIGCHLD') and signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN:
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)


def beta_apps(arch, model):
    if arch == 'arm64' and model in ('UCGFIBER', 'CLOUDGATEWAYFIBER'):
        return BETA_APPS
    return {}


NETWORK_APPS = frozenset(BUNDLED_VERSIONS) | {'netbird'}
BUNDLES = {'both': ('adguard', 'tailscale')}
DEFAULT_PROFILE = 'both'


def profiles(catalog=BUILTINS, bundles=BUNDLES):
    """Build the public profile labels, keeping old CLI aliases stable."""
    entries = {item.key: item for item in catalog}
    if not entries or len(entries) != len(catalog) or set(bundles) & set(entries):
        raise ValueError('The catalog is empty or contains duplicate keys.')
    keys = [*bundles, *entries]
    if not all(re.fullmatch(r'[a-z][a-z0-9_-]{0,40}', name) for name in keys):
        raise ValueError('Invalid internal app name.')
    if len({item.name.casefold() for item in catalog}) != len(catalog):
        raise ValueError('Two apps have the same name.')
    output, grouped = {}, set()
    for key, members in bundles.items():
        group = frozenset(members)
        if (len(group) < 2 or len(group) != len(members) or
                group in grouped or not group.issubset(entries)):
            raise ValueError('Incompatible app selection.')
        grouped.add(group)
        titles = [entries[member].name for member in members]
        output[key] = ', '.join(titles[:-1]) + ' and ' + titles[-1]
    output.update((app.key, app.name) for app in catalog)
    # Resolve each CLI key, name and number to exactly one profile. Pager keys
    # are reserved even when the catalog fits in a single screen.
    aliases = {key: key for key in keys}
    if any(app.name.isdecimal() for app in catalog):
        raise ValueError('Reserved app name.')
    for app in catalog:
        for text in (app.name, app.version, app.category, app.description):
            if (not isinstance(text, str) or not text or text.strip()!=text
                    or not text.isprintable()):
                raise ValueError('Invalid app text.')
        if ',' in app.name or app.name.startswith('/'):
            raise ValueError('Reserved app name.')
    for key, label in output.items():
        name = label.casefold()
        if (aliases.setdefault(name, key) != key or
                {key, name} & {'n', 'p', 'q', 'quit', '*'}):
            raise ValueError('Duplicate or reserved catalog alias.')
    return output


@dataclass(frozen=True)
class Question:
    """A non-secret choice. The stable value, never the translated label, is stored."""
    key: str
    title: str
    choices: tuple[tuple[str, str], ...]
    default: str
    advanced: bool = False

    def __post_init__(self):
        if (not re.fullmatch('[a-z][a-z0-9_]{0,39}', self.key)
                or not self.choices or len(self.choices) > 20
                or len(dict(self.choices)) != len(self.choices)
                or self.default not in dict(self.choices)
                or not all(re.fullmatch('[a-z0-9_-]{1,40}', k) for k, _ in self.choices)
                or not all(t.isprintable() and t.strip() == t and t
                           for t in (self.title, *(v for _, v in self.choices)))):
            raise ValueError('Invalid app question.')


@dataclass(frozen=True)
class LocalService:
    """Only trusted, bundled Python services with the shared restricted unit."""
    card: App
    questions: tuple[Question, ...] = ()
    requires: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()

    def __post_init__(self):
        if (not re.fullmatch(r'[a-z][a-z0-9_-]{0,40}', self.card.key)
                or not re.fullmatch(r'(?:0|[1-9][0-9]{0,3})(?:[.](?:0|[1-9][0-9]{0,3})){2}', self.card.version)
                or len(self.questions) > 20
                or len({q.key for q in self.questions}) != len(self.questions)):
            raise ValueError('Invalid version or questions for '+self.card.key+'.')

    def source(self, root):
        path = root / 'apps' / (self.card.key+'.py')
        if (not path.is_file() or path.resolve() != path or path.stat().st_size > 256*1024):
            raise ValueError('Missing or invalid app file · '+self.card.key)
        body = path.read_bytes()
        if not body.strip():
            raise ValueError('Empty app · '+self.card.key)
        compile(body, str(path), 'exec', dont_inherit=True)
        return body

    def settings(self, answers):
        fields = {q.key: q for q in self.questions}
        if (not isinstance(answers, dict) or answers.keys() - fields.keys()
                or any(not isinstance(v, str) or v not in dict(fields[k].choices)
                       for k, v in answers.items())):
            raise ValueError('Invalid settings for '+self.card.name+'.')
        return {k: answers.get(k, q.default) for k, q in fields.items()}


class Registry:
    """One linear catalog. Persist a canonical ID, display in catalog order."""
    def __init__(self, services=(), *, builtins=BUILTINS):
        services = tuple(services)
        self.cards = tuple(builtins) + tuple(service.card for service in services)
        self.labels = profiles(self.cards)
        self.local = {service.card.key: service for service in services}
        self.keys = tuple(card.key for card in self.cards)
        if 'technitium' in self.keys:
            raise ValueError('Technitium is reserved for its reviewed beta.')
        if 'zerotier' in self.keys:
            raise ValueError('ZeroTier is reserved for its reviewed beta.')
        for key, service in self.local.items():
            refs = (*service.requires, *service.conflicts)
            if (key in refs or len(set(refs)) != len(refs)
                    or not set(refs).issubset(self.keys)):
                raise ValueError('Invalid requirements or conflicts for '+key+'.')

    def encode(self, ids):
        ids = tuple(ids)
        chosen = set(ids)
        if not chosen or len(chosen) != len(ids) or not chosen.issubset(self.keys):
            raise ValueError('Invalid app selection.')
        for key, service in self.local.items():
            if key not in chosen:
                continue
            for other in service.requires:
                if other not in chosen:
                    raise ValueError(f'{service.card.name} requires {self.labels[other]}.')
            for other in service.conflicts:
                if other in chosen:
                    raise ValueError(f'{service.card.name} conflicts with {self.labels[other]}.')
        for alias, members in BUNDLES.items():
            if chosen == set(members):
                return alias
        return '+'.join(sorted(chosen))

    def members(self, profile):
        if profile == STORE_ONLY and not self.local:
            return ()
        ids = BUNDLES.get(profile, profile.split('+'))
        if self.encode(ids) != profile:
            raise ValueError('Noncanonical app selection.')
        chosen = set(ids)
        return tuple(k for k in self.keys if k in chosen)

    def has(self, profile, *keys):
        return set(keys).issubset(self.members(profile))

    def label(self, profile):
        if profile == STORE_ONLY and not self.local:
            return 'UniFi App Store'
        return self.labels.get(profile) or ', '.join(self.labels[k] for k in self.members(profile))

    def settings(self, profile, answers):
        selected = [k for k in self.members(profile) if k in self.local or k in NETWORK_APPS]
        if not isinstance(answers, dict) or answers.keys() - set(selected):
            raise ValueError('Settings supplied for an unselected app.')
        result = {k: self.local[k].settings(answers.get(k, {})) for k in selected if k in self.local}
        if 'netbird' in selected:
            if answers.get('netbird', {}) != {}:
                raise ValueError('Link NetBird from the private prompt after installation.')
            result['netbird'] = {}
        if 'movistar' in answers:
            from gateway.movistar import validate
            result['movistar'] = validate(answers['movistar'])
        if 'stopliga' in answers:
            from gateway.stopliga import validate
            result['stopliga'] = validate(answers['stopliga'])
        return result


# Inert example used only by --demo-wizard 3 and tests.
SAMPLE_SERVICE = LocalService(
    App('summary', 'Local summary', 'Example', '1.0.0', 'Log system load at regular intervals.'),
    (Question('interval', 'Summary interval', (('60', 'Every minute'), ('300', 'Every 5 minutes')), '300'),),
)

# Register reviewed services here. Never infer them from the contents of a directory.
LOCAL_SERVICES = ()
REGISTRY = Registry(LOCAL_SERVICES)
APPLICATIONS = REGISTRY.cards
INSTALL_PROFILES = {**BUNDLES, **{key: (key,) for key in REGISTRY.keys}}


def checked_profiles(catalog=APPLICATIONS, bundles=BUNDLES):
    labels = profiles(catalog,bundles)
    for key in labels:
        if INSTALL_PROFILES.get(key) != bundles.get(key, (key,)):
            raise ValueError('Missing installer for selection '+key+'.')
    if DEFAULT_PROFILE not in labels:
        raise ValueError('Missing default catalog option.')
    return labels


@dataclass(frozen=True)
class Platform:
    agh_arch: str
    bits: int
    machine: int
    agh_digest: str
    ts_digest: str
    helper_digest: str


PLATFORMS = {
    "arm64": Platform("arm64", 64, 183,
        "87ccc0d235f4d6b1746ca173d4df9e6badda0a03ff91c499c4bf6d2df78cee45",
        "76acc25127c51ea02241030e996e986144d8b9e1097140bba84bd37853ed0c28",
        "d5e2fe3c0ea89d880e47fe5a2980756c768e04cc6b3632f83fd57f9f5b3a5baf"),
    "amd64": Platform("amd64", 64, 62,
        "a0c599480f511178abec1fe1c05a7a7656a9772611618f1968243bd62ccabd2e",
        "c5913f5e0ffe507759df6bdc318c6668b808dd798dd48ccdb085403c3b702eb7",
        "ae25bb35a91ae18624df676509e3db526d912f9bed475cde82ba6ca28d4aedef"),
    "arm": Platform("armv7", 32, 40,
        "08616f8bc62a696c9b7fc0514a217fbdfcf6114c194f7e6ce2e009c2367e37b7",
        "ea9d0c86cc5018233ad4a0669e0ddda5de9b38c97d86782ff59cbfee04d620fc",
        "bcd6585d1b5a63be61ca8fab9f106ebf5330268a8051c5e03e8d99cd90c280c5"),
}


def netbird_asset(arch, version):
    if arch != 'arm64':
        raise ValueError('NetBird requires an ARM64 gateway.')
    name = f'netbird_{version}_linux_arm64.tar.gz'
    return name, f'https://github.com/netbirdio/netbird/releases/download/v{version}/{name}'


def artifacts(arch):
    target = PLATFORMS[arch]
    ag = f"AdGuardHome_linux_{target.agh_arch}.tar.gz"
    ts = f"tailscale_{TS}_{arch}"
    return {
        ag: (f"https://github.com/AdguardTeam/AdGuardHome/releases/download/{AGH}/{ag}",
             target.agh_digest, {"AdGuardHome": "AdGuardHome/AdGuardHome"}),
        ts + ".tgz": (f"https://pkgs.tailscale.com/stable/{ts}.tgz", target.ts_digest,
                      {k: f"{ts}/{k}" for k in ("tailscale", "tailscaled")}),
    }


def sha256_file(path):
    """Reuse a single small buffer for large vendor binaries on Python 3.9+."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        buffer = memoryview(bytearray(64 * 1024))
        while (used := stream.readinto(buffer)):
            digest.update(buffer[:used])
    return digest.hexdigest()


def check_binary(body, arch, name):
    target = PLATFORMS[arch]
    header = b"\x7fELF" + bytes([2 if target.bits == 64 else 1, 1])
    if len(body) < 52 or not body.startswith(header) or int.from_bytes(body[18:20], "little") != target.machine:
        raise ValueError(f"{name} is not a compatible Linux {arch} executable")


def valid_choice(item, count):
    """Match the displayed one-based decimal labels without expanding a menu."""
    return (0 < len(item) <= len(str(count)) and item[0] != '0'
            and item.isascii() and item.isdecimal() and int(item) <= count)


def unique_interfaces(addresses):
    """Match one address to one device, including aliases in unknown zones."""
    counts = Counter(dev for devices in addresses.values() for dev in devices)
    return {addr: devices[0] for addr, devices in addresses.items()
            if len(devices) == 1 and counts[devices[0]] == 1}


def lan(value):
    a = ipaddress.IPv4Interface(value)
    if not any(a.network.subnet_of(n) for n in PRIVATE) or a.network.prefixlen > 30:
        raise ValueError("Enter a private IPv4 LAN with a valid address and prefix")
    if a.ip in (a.network.network_address, a.network.broadcast_address):
        raise ValueError("Enter the gateway IP. Network and broadcast addresses are invalid")
    return a


def source(value, address):
    n = ipaddress.IPv4Network(value, strict=True)
    if not n.subnet_of(address.network):
        raise ValueError("The source must belong to the specified LAN")
    if n.prefixlen < 16:
        raise ValueError("Limit access to one IP or a subnet of /16 or smaller")
    if n.prefixlen == 32 and n.network_address in (
        address.ip, address.network.network_address, address.network.broadcast_address
    ):
        raise ValueError("Choose a client IP. The router, network and broadcast addresses are invalid")
    return str(n)


def advertised(values):
    nets = [ipaddress.IPv4Network(v, strict=True) for v in values]
    if any(n.prefixlen < 16 or not any(n.subnet_of(p) for p in PRIVATE) for n in nets):
        raise ValueError("Only private IPv4 routes with a prefix of /16 or longer can be advertised")
    for i, n in enumerate(nets):
        if any(n.overlaps(other) for other in nets[:i]):
            raise ValueError("Duplicate or overlapping routes")
    return ",".join(map(str, nets))


def port(value):
    if not re.fullmatch(r"[1-9][0-9]{0,4}", str(value)) or not 1024 <= int(value) <= 65535:
        raise ValueError("Port must be between 1024 and 65535")
    return int(value)


def choose_ports(requested, busy, panel):
    # Reserve manually selected ports first. A conflict with an explicit request
    # fails visibly, and a conflict with a default uses the first free alternative.
    selected = [port(p) if p is not None else None for p in requested]
    explicit = [p for p in selected if p is not None]
    if len(set(explicit)) != len(explicit):
        raise ValueError("Services must use different ports")
    occupied = set(busy)
    if occupied.intersection(explicit):
        raise ValueError(f"Requested ports in use · {sorted(occupied.intersection(explicit))}")
    if not panel and selected[2] is not None:
        raise ValueError("--panel-port requires --panel-from")
    occupied.update(explicit)
    for i, start in enumerate((1053, 13000, 13443)):
        if selected[i] is None:
            for n in range(start, start + 128):
                if n not in occupied:
                    selected[i] = n
                    occupied.add(n)
                    break
            else:
                raise ValueError("No free ports in the automatic range")
    return tuple(selected)


@dataclass
class Facts:
    arch: str
    addresses: dict
    busy: set
    existing: bool
    apps: str = 'both'
    peer: str = ''
    link: tuple = ()
    custom: bool = False
    zones: dict = field(default_factory=dict)
    ts_options: bool = False
    gateway_python: bool = True
    updates: bool = False
    legacy_filter: bool = False
    panel_access: bool = False
    neighbours: tuple = ()
    can_add: bool = False
    manager_updates: bool = False
    manager_auto: bool = False
    saved_only: bool = False
    os_version: str = ''
    network_version: str = ''
    compatibility: str = 'Compatible'
    app_auto: bool = False
    remove_one: bool = False
    app_update: bool = False
    movistar_mode: str = "active"
    stopliga_mode: str = "active"
    unified_updates: bool = False
    model: str = ''
    beta_catalog: bool = False
    ipv6_dns: bool = False
    wg_dns: bool = False
    wg_dns_saved: bool = False
    netbird_mode: str = 'unlinked'
    technitium_beta: str = ''
    zerotier_beta: str = ''  # Older managers can only run a temporary store preview.

    routed_choices: Callable[[],dict[str,str]] | None = field(default=None,repr=False,compare=False)
    # Prepare a separate Tailscale view only when the sharing picker opens.
    sharing_view: Callable[[],Facts] | None = field(default=None,repr=False,compare=False)
    # Dashboard-only inventory. Never publish tunnels as LANs or DNS sources.
    teleport: tuple = ()
    panel_read_only: bool = False
    update_pending: bool = False
    panel_wireguard: tuple = field(default=(), repr=False)

    @property
    def automatic(self):
        return self.app_auto and self.manager_auto

    @property
    def external_controller(self):
        return self.arch == 'arm64' and self.model in EXTERNAL_MODELS and self.network_version == 'external'

    @classmethod
    def parse(cls, output):
        # Keep the neighbour table out of repeated field lookups.
        # Order and duplicates matter for both clients and LAN diagnostics.
        lines, neighbours = [], []
        client = "UCG_PANEL_CLIENT="
        for line in output.splitlines():
            if line.startswith(client):
                neighbours.append(line[len(client):])
            elif line.startswith("UCG_"):
                lines.append(line)
        def values(name):
            prefix = "UCG_" + name + "="
            return [line[len(prefix):] for line in lines if line.startswith(prefix)]
        def one(name, default=''):
            records=values(name)
            if len(records)>1:
                raise ValueError(f"Ambiguous {name} diagnostics")
            return records[0] if records else default
        arch = values("ARCH")
        if len(arch) != 1 or arch[0] not in PLATFORMS:
            raise ValueError("Cannot determine the gateway architecture")
        def software(name):
            parts=values(name)
            if len(parts)!=1 or not re.fullmatch(r'[0-9]{1,5}(?:\.[0-9]{1,5}){2}',parts[0]):
                raise ValueError("Could not verify both UniFi versions")
            return parts[0]
        os_version=software('OS')
        model=one('MODEL')
        external=model in EXTERNAL_MODELS
        if external:
            if arch!=['arm64'] or values('NETWORK')!=['external']:
                raise ValueError("Cannot verify the external Network controller mode")
            network_version='external'
        else:
            network_version=software('NETWORK')
        verified=(model in ('UCGFIBER','CLOUDGATEWAYFIBER') and arch==['arm64']
                  and (os_version,network_version)==(OS_VERSION,NETWORK_VERSION))
        if values("EXISTS") not in (["0"], ["1"]) or len(values("BUSY")) != 1:
            raise ValueError("Incomplete diagnostics")
        interfaces = {}
        for record in values("LAN"):
            dev, raw = record.split(" ", 1)
            if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", dev):
                raise ValueError("Invalid interface")
            try:
                addr = lan(raw)
            except ValueError:
                continue
            interfaces.setdefault(str(addr), []).append(dev)
        busy = values("BUSY")[0].split()
        if any(not p.isascii() or not p.isdecimal() or not 1 <= int(p) <= 65535 for p in busy):
            raise ValueError("Invalid port inventory")
        apps=values("APPS") or ["both"]
        if len(apps)!=1:
            raise ValueError("Unrecognized gateway app selection")
        REGISTRY.members(apps[0])
        peer=one("PEER")
        if peer:
            try: peer=str(ipaddress.IPv4Address(peer))
            except ValueError: peer=""
        link=tuple(one("LINK").split())
        if link and (len(link)!=4 or not all(v in ("yes","unknown") for v in link[:2])):
            raise ValueError("Incomplete connectivity check")
        zones={}
        for record in values("ZONE"):
            dev,_,zone=record.partition(" ")
            if not re.fullmatch(r"UBIOS_(?:LAN|GUEST|CUSTOM[0-9]+)_LOCAL_USER",zone):
                raise ValueError("Unknown local zone")
            # Older gateway managers emitted iptables prefix patterns as devices.
            if re.fullmatch(r"[a-zA-Z0-9_.-]{0,14}\+",dev):
                continue
            if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}",dev):
                raise ValueError("Unknown local zone")
            if re.fullmatch(r"wgsrv[0-9]{1,10}", dev):
                continue
            zones[dev]=zone if dev not in zones else None
        return cls(arch[0], interfaces, set(map(int,busy)), values("EXISTS") == ["1"],
                   apps[0], peer, link, bool(values("CUSTOM")),zones,values("TS_OPTIONS")==["1"],
                   values("PYTHON") in ([],["1"]),values("UPDATES")==["1"],
                   values("LEGACY_FILTER")==["1"],values("PANEL_ACCESS")==["1"], tuple(neighbours),
                   values("CAN_ADD")==["1"],values("MANAGER_UPDATES")==["1"],values("MANAGER_AUTO")==["1"],
                   values("SAVED_ONLY")==["1"],os_version,network_version,
                   'Experimental' if external else 'Verified' if verified else 'Compatible',app_auto=values("APP_AUTO")==["1"],
                   remove_one=values("REMOVE_ONE")==["1"],app_update=values("APP_UPDATE")==["1"],
                   movistar_mode=one("MOVISTAR","legacy"),
                   stopliga_mode=one("STOPLIGA","active"),
                   unified_updates=values("UNIFIED_UPDATES")==["1"],
                   model=model,
                   teleport=tuple(values('PANEL_TELEPORT')),
                   panel_wireguard=tuple(values('PANEL_WIREGUARD')),
                   panel_read_only=values('PANEL_ACCESS')==['read-only'],
                   update_pending=values('UPDATE_PENDING')==['1'],
                   ipv6_dns=values("IPV6_DNS")==["1"],
                   wg_dns=values("WG_DNS")==["1"],
                   wg_dns_saved=values("WG_DNS_SAVED")==["1"],
                   netbird_mode=one("NETBIRD","unlinked"),
                   technitium_beta={('0',):'available', ('1',):'installed'}.get(tuple(values('TECHNITIUM_BETA')), ''),
                   zerotier_beta={('0',):'available', ('1',):'installed'}.get(tuple(values('ZEROTIER_BETA')), ''),
                   beta_catalog=(values('BETA_CATALOG') == ['1'] or
                                 (not values('BETA_CATALOG') and values('BETA_RELEASES') == ['1'])))

    def resolve(self, value, host):
        if value == "auto":
            found = [a for a in map(lan, self.addresses) if a.ip == host]
            if len(found) != 1:
                raise ValueError("No unique LAN prefix for the management IP. Specify --lan IP/prefix")
            value = found[0]
        if len(self.addresses.get(str(value), [])) != 1:
            raise ValueError(f"LAN {value} is missing or ambiguous on this gateway")
        return value


def validate_lans(addresses):
    for i, addr in enumerate(addresses):
        if any(addr.network.overlaps(other.network) for other in addresses[:i]):
            raise ValueError("Duplicate or overlapping LANs")
