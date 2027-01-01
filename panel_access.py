"""HTTPS dashboard. Access is independent of DNS scope."""
from __future__ import annotations

import array
import errno
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import select
import shlex
import socket
import subprocess as sp
import sys
import tempfile
import time

from compat import PRIVATE, lan, source, unique_interfaces, valid_choice

D = Path('/data/ucg-fiber')
PROC = Path('/proc')
UNIT = 'ucgf-panel.service'
GUEST = 'UBIOS_GUEST_LOCAL_USER'
TELEPORT = re.compile(r'(?:tlprt|teleport)[0-9]{0,7}')
SUFFIX = ',teleport@'


def tunnel_zone(dev, rules):
    """Require one unambiguous UniFi binding for this WireGuard interface."""
    zones = []
    for line in rules.splitlines():
        rule = shlex.split(line)
        if rule[:2] != ['-A', 'UBIOS_INPUT_USER_HOOK']:
            continue
        fields = rule[2:]
        if fields[:1] != ['-i'] or len(fields) < 4:
            return False
        match = fields[1]
        if not (dev.startswith(match[:-1]) if match.endswith('+') else match == dev):
            continue
        if fields[2:5] == ['-m', 'comment', '--comment']:
            fields = fields[:2] + fields[6:]
        if match not in (dev, 'tlprt+', 'teleport+') or fields[2:3] != ['-j'] or len(fields) != 4:
            return False
        zones.append(fields[3])
    return len(zones) == 1 and bool(re.fullmatch(r'UBIOS_(?:LAN|VPN|CUSTOM[0-9]+)_LOCAL_USER', zones[0]))


def detect_teleport():
    """Read only live tunnel addresses. Never infer a whole pool from a single peer."""
    def read(*args):
        return sp.check_output(args, text=True, timeout=3, stderr=sp.DEVNULL)

    devices = {d for d in read('wg', 'show', 'interfaces').split() if TELEPORT.fullmatch(d)}
    if not devices:
        return []
    hooks = read('iptables', '-w', '2', '-S', 'UBIOS_INPUT_USER_HOOK')
    routes = read('ip', '-4', '-o', 'route', 'show', 'table', 'all', 'exact', '0.0.0.0/0')
    wan = set(re.findall(r'\bdev\s+([^@\s]+)', routes))
    result = []
    for item in json.loads(read('ip', '-j', '-4', 'addr', 'show', 'up')):
        dev = item['ifname']
        if dev not in devices or dev in wan or not tunnel_zone(dev, hooks):
            continue
        records = [a for a in item['addr_info'] if a['family'] == 'inet' and a['scope'] == 'global']
        if len(records) != 1:
            continue
        addr = ip.IPv4Interface(f"{records[0]['local']}/{records[0]['prefixlen']}")
        if 16 <= addr.network.prefixlen <= 30:
            result.append(f'{dev} {lan(str(addr))}')
        elif addr.network.prefixlen == 32:
            # Only individual, directly routed peers qualify on point-to-point links.
            paths = read('ip', '-j', '-4', 'route', 'show', 'dev', dev, 'scope', 'link')
            for path in json.loads(paths):
                if 'gateway' in path or path.get('type', 'unicast') != 'unicast':
                    continue
                peer = ip.IPv4Interface(path['dst'])
                if peer.network.prefixlen == 32 and peer.ip != addr.ip:
                    result.append(f'{dev} {peer}')
    return result


def tunnel_address(value):
    """Apply the same address rules to live peers and saved, offline peers."""
    addr = ip.IPv4Interface(value)
    if addr.network.prefixlen != 32:
        addr = lan(value)
    if (value != str(addr) or addr.network.prefixlen < 16 or
            not any(addr.network.subnet_of(n) for n in PRIVATE)):
        raise ValueError('Invalid Teleport address')
    return addr


def tunnel_networks(facts):
    """Keep ambiguous tunnels out of the picker and out of the socket list."""
    local = [lan(a).network for a in facts.addresses]
    rows = []
    for line in facts.teleport:
        dev, _, value = line.partition(' ')
        if not TELEPORT.fullmatch(dev) or dev in facts.zones:
            continue
        try:
            addr = tunnel_address(value)
        except ValueError:
            continue
        rows.append((dev, addr))
    if len(rows) > 64:
        return []
    return [(dev, a) for dev, a in rows if not any(a.network.overlaps(n) for n in local)
            and sum(a.network.overlaps(b.network) for _, b in rows) == 1]


def tunnel_source(net, addr):
    if addr.network.prefixlen == 32:
        if ip.IPv4Network(net) != addr.network:
            raise ValueError('Choose the exact Teleport client address')
        return str(addr.network)
    return source(net, addr)


def edit_policy(facts, primary, current, values):
    """An explicit Teleport choice adds one source and retains local access."""
    if values == 'local':
        return encode(facts, primary, values)
    local = []
    extra = ''
    tunnels = tunnel_networks(facts)
    for value in values.split(','):
        net = ip.IPv4Network(value)
        match = next(((dev, addr) for dev, addr in tunnels if net.subnet_of(addr.network)), None)
        if not match:
            local.append(value)
            continue
        if extra:
            raise ValueError('Choose a single Teleport IP or subnet')
        dev, addr = match
        extra = f'{SUFFIX}{dev}@{addr}@{tunnel_source(net, addr)}'
    base = encode(facts, primary, ','.join(local)) if local else current.partition(SUFFIX)[0]
    if extra:
        check_local(facts, primary, base)
        interfaces(primary, base + extra, facts.addresses[str(primary)][0])
    return base + extra


def available(facts, *, include_guest=False):
    """Only unique, non-overlapping local LAN interfaces."""
    # Even untrusted or ambiguous interfaces must invalidate an overlapping
    # management network. Preserve discovery order for the numbered menu.
    parsed = {addr: lan(addr) for addr in facts.addresses}
    unique = unique_interfaces(facts.addresses)
    longest, end = None, -1
    for addr in sorted(parsed, key=lambda k: int(parsed[k].network.network_address)):
        net = parsed[addr].network
        # The furthest-reaching preceding range also covers nested subnets.
        if int(net.network_address) <= end:
            unique.pop(longest, None)
            unique.pop(addr, None)
        if int(net.broadcast_address) > end:
            longest, end = addr, int(net.broadcast_address)
    result = []
    for addr, dev in unique.items():
        zone = facts.zones.get(dev) or ''
        if (include_guest and zone == GUEST) or re.fullmatch(r'UBIOS_(?:LAN|CUSTOM[0-9]+)_LOCAL_USER', zone):
            result.append(parsed[addr])
    return result


def selection(raw, networks):
    """Numbers denote entire detected networks. IPs denote individual clients."""
    entries = raw.split(',')
    if len(entries) > 64:
        raise ValueError('Choose up to 64 devices or networks')
    result = []
    for item in entries:
        item = item.strip()
        if item.isascii() and item.isdecimal():
            if not valid_choice(item, len(networks)):
                raise ValueError('This network number is not in the list')
            item = str(networks[int(item) - 1].network)
        try:
            n = ip.IPv4Network(item, strict=True)
        except ValueError:
            raise ValueError('Enter network numbers or IPv4 addresses separated by commas') from None
        candidates = [a for a in networks if n.subnet_of(a.network)]
        if len(candidates) != 1:
            raise ValueError(f'{item} does not belong to an available management LAN')
        if candidates[0].network.prefixlen == 32:
            tunnel_source(n, candidates[0])
        else:
            source(str(n), candidates[0])
        if any(prev.overlaps(n) for prev in result):
            raise ValueError(f'{item} is already included or overlaps another selection')
        result.append(n)
    return result


def local_networks(facts):
    return sorted((a for a in available(facts, include_guest=True) if a.network.prefixlen >= 16),
                  key=lambda a: int(a.ip))


def encode(facts, primary, values, *, pinned=None):
    local = values == 'local'
    networks = local_networks(facts) if local else available(facts)
    if local and pinned is not None:
        # Check aliases and overlaps against the whole live inventory first.
        # A saved local policy covers only the LANs approved at that time.
        networks = [a for a in networks if str(a.network) in pinned]
    if primary not in networks or facts.zones.get(facts.addresses[str(primary)][0]) == GUEST:
        raise ValueError('The management LAN is unavailable or overlaps another network')
    if local:
        # Pin the interface, LAN and source together. Never bind a wildcard.
        if len(networks) > 16:
            raise ValueError('Choose advanced access for a large or ambiguous network.')
        return 'local,' + ','.join(f'{facts.addresses[str(a)][0]}@{a}@{a.network}' for a in networks)
    rows = []
    devs = {facts.addresses[str(primary)][0]}
    for n in selection(values, networks):
        a = next(a for a in networks if n.subnet_of(a.network))
        dev = facts.addresses[str(a)][0]
        devs.add(dev)
        rows.append((dev, a, n))
    if len(devs) > 16:
        raise ValueError('Up to 16 interfaces including the management interface')
    if len(rows) == 1 and rows[0][1] == primary:
        return str(rows[0][2])  # compatible with the previous manager format
    return ','.join(f'{dev}@{a}@{n}' for dev, a, n in rows)


def origins(policy):
    return ','.join(row.split('@')[-1] for row in policy.removeprefix('local,').split(','))


def describe(policy):
    base, _, extra = policy.partition(SUFFIX)
    text = ', '.join(n.removesuffix('/32') for n in origins(base).split(','))
    if extra:
        text += ' + Teleport ' + extra.split('@')[-1].removesuffix('/32')
    return text


def read_config():
    f = D/'panel.conf'
    if f.is_symlink() or not f.is_file() or f.stat().st_size > 8192:
        raise ValueError('Managed HTTPS dashboard missing')
    raw = f.read_bytes()
    addr, policy = raw.decode('ascii').split()
    return lan(addr), policy, hashlib.sha256(raw).hexdigest()


def check_local(facts, primary, policy):
    if policy.startswith('local,'):
        expected = encode(facts, primary, 'local', pinned=set(origins(policy).split(',')))
    else:
        expected = encode(facts, primary, origins(policy))
    if expected != policy:
        raise ValueError('Networks have changed. Review dashboard access in the menu.')
    return facts.addresses[str(primary)][0]


def live_access(primary, policy, *, require_tunnel):
    from compat import Facts
    raw = sp.check_output([str(D/'current/manage'), 'panel-inventory'], text=True, timeout=12)
    facts = Facts.parse(raw)
    base, sep, extra = policy.partition(SUFFIX)
    dev = check_local(facts, primary, base)
    if sep:
        # Validate the canonical source and interface limit even when offline.
        # The LAN policy is already checked. Only the exact live tunnel remains.
        interfaces(primary, policy, dev)
        tunnel, addr, _ = extra.split('@')
        if (tunnel, ip.IPv4Interface(addr)) not in tunnel_networks(facts):
            if require_tunnel:
                raise ValueError('Teleport is unavailable or has changed. Reconnect and select it again.')
            return dev, base
    return dev, policy


def validate_live(primary, policy):
    return live_access(primary, policy, require_tunnel=True)[0]


def recover_tunnel(port):
    """Rebind just the HTTPS worker when UniFi recreates a selected interface."""
    primary, policy, digest = read_config()
    extra = policy.partition(SUFFIX)[2]
    if not extra or not 1024 <= port <= 65535:
        return
    dev = extra.split('@', 1)[0]
    if not TELEPORT.fullmatch(dev):
        raise ValueError('Invalid Teleport device')
    if dev not in dict(socket.if_nameindex()).values():
        return
    bound = sp.check_output(['ss', '-H', '-4', '-ltn'], text=True, timeout=4)
    endpoints = {parts[3] for row in bound.splitlines()
                 if len(parts := row.split()) >= 5 and parts[0] == 'LISTEN'}
    if f'{primary.ip}%{dev}:{port}' in endpoints:
        return
    # Never restart to compensate for a missing or reassigned peer, an
    # ambiguous hook, a changed LAN policy, or an unexpected socket format.
    local, verified = live_access(primary, policy, require_tunnel=False)
    if (verified == policy and f'{primary.ip}%{local}:{port}' in endpoints
            and read_config()[2] == digest):
        restart()


def save(primary, policy):
    with tempfile.NamedTemporaryFile(dir=D, delete=False) as tmp:
        tmp.write(f'{primary} {policy}\n'.encode('ascii'))
        tmp.flush()
        os.fsync(tmp.fileno())
    try:
        os.replace(tmp.name, D/'panel.conf')
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def restart():
    sp.run(['systemctl', 'restart', UNIT], check=True, timeout=42)
    wait_ready()


def wait_ready():
    # Type=simple can be active while the launcher is still binding sockets.
    for _ in range(50):
        pid = sp.check_output(['systemctl', 'show', '-p', 'MainPID', '--value', UNIT],
                              text=True, timeout=5).strip()
        if pid == '0':
            break
        try:
            if Path('/proc', pid, 'exe').samefile(D/'current/ucg-helper'):
                time.sleep(.35)
                if Path('/proc', pid, 'exe').samefile(D/'current/ucg-helper'):
                    return
        except FileNotFoundError:
            pass
        time.sleep(.1)
    raise ValueError('The HTTPS service failed to start')


def change(digest, policy):
    primary, old, current = read_config()
    if current != digest:
        raise ValueError('Access changed while the menu was open. Select again.')
    dev = validate_live(primary, policy)
    if old == policy and SUFFIX not in policy:
        return
    try:
        save(primary, policy)
        restart()
        if SUFFIX in policy:
            validate_live(primary, policy)
            pid = sp.check_output(['systemctl', 'show', '-p', 'MainPID', '--value', UNIT],
                                  text=True, timeout=5).strip()
            args = Path('/proc', pid, 'cmdline').read_bytes().split(b'\0')
            if len(args) < 4 or args[1] != b'panel' or len(args[3].split(b';')) != len(interfaces(primary, policy, dev)):
                raise ValueError('Teleport listener did not start')
    except (Exception, KeyboardInterrupt):
        save(primary, old)
        print('Previous dashboard settings restored.', file=sys.stderr)
        restart()
        raise


def interfaces(primary, policy, dev):
    groups = {dev: []}
    policy, sep, extra = policy.partition(SUFFIX)
    for record in policy.removeprefix('local,').split(','):
        if '@' in record:
            device, addr, net = record.split('@')
            if (device == dev) != (lan(addr) == primary):
                raise ValueError('Incorrect management interface')
        else:
            device, addr, net = dev, str(primary), record
        groups.setdefault(device, []).append(source(net, lan(addr)))
    if sep:
        device, addr, net = extra.split('@')
        if not TELEPORT.fullmatch(device) or device in groups:
            raise ValueError('Invalid Teleport device')
        saved = tunnel_source(net, tunnel_address(addr))
        if net != saved:
            raise ValueError('Invalid Teleport source')
        groups[device] = [saved]
    if len(groups) > 16:
        raise ValueError('Too many dashboard interfaces')
    return groups


def additional_listeners(groups, address, *, optional_tunnel=None):
    """Bind only the validated secondary interfaces, before privileges are dropped."""
    sockets = []
    try:
        for device in list(groups)[1:]:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sockets.append(sock)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + b'\0')
            except OSError as exc:
                # UniFi can remove Teleport after inventory. Keep every LAN
                # mandatory and never bind the unscoped socket.
                if device != optional_tunnel or exc.errno != errno.ENODEV:
                    raise
                sockets.pop().close()
                continue
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(address)
            sock.listen(128)
        return sockets
    except BaseException:
        for sock in sockets:
            sock.close()
        raise


def prepare(dev, port):
    primary, policy, _ = read_config()
    if SUFFIX in policy:
        bound, policy = live_access(primary, policy, require_tunnel=False)
    else:
        bound = validate_live(primary, policy)
    if bound != dev:
        raise ValueError('Management interface changed')
    if not 1024 <= port <= 65535:
        raise ValueError('Invalid dashboard port')
    tunnel = policy.partition(SUFFIX)[2].partition('@')[0]
    sockets = additional_listeners(interfaces(primary, policy, dev), (str(primary.ip), port),
                                   optional_tunnel=tunnel)
    if not sockets:
        return
    try:
        # The Fiber's 5.4 kernel requires privilege even for the first
        # SO_BINDTODEVICE. Hand the sockets to PID 1 from ExecStartPre.
        target = os.environ.get('NOTIFY_SOCKET', '')
        if not target:
            raise ValueError('Missing systemd notification socket')
        if target.startswith('@'):
            target = '\0' + target[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
            notify.settimeout(5)
            notify.connect(target)
            rights = socket.SOL_SOCKET, socket.SCM_RIGHTS
            notify.sendmsg([b'FDSTORE=1'], [(*rights, array.array('i', [s.fileno() for s in sockets]))])
            # Wait for acknowledgement before the pre-start process exits.
            r, w = os.pipe()
            try:
                try:
                    notify.sendmsg([b'BARRIER=1'], [(*rights, array.array('i', [w]))])
                finally:
                    os.close(w)
                if not select.select([r], [], [], 5)[0] or os.read(r, 1):
                    raise ValueError('Dashboard socket handoff timed out')
            finally:
                os.close(r)
    finally:
        for sock in sockets:
            sock.close()


def listeners(primary, policy, dev, address):
    """Match by bound device, never by the order of the stored descriptors."""
    groups = interfaces(primary, policy, dev)
    if SUFFIX in policy and os.environ.get('LISTEN_FDS') == str(len(groups) - 1):
        # ExecStartPre skipped an absent tunnel. Every local descriptor must still match.
        groups = interfaces(primary, policy.partition(SUFFIX)[0], dev)
    if os.environ.get('LISTEN_FDS') != str(len(groups)):
        raise ValueError('Missing or unexpected dashboard listeners')
    sockets = []
    sources = []
    for num in range(3, 3 + len(groups)):
        sock = socket.socket(fileno=num)
        sockets.append(sock)
        device = sock.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 32).rstrip(b'\0').decode('ascii')
        if (sock.getsockname() != address or device not in groups or
                (num == 3) != (device == dev) or not sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
            raise ValueError('Unexpected dashboard socket or interface')
        sources.append(','.join(groups.pop(device)) or '-')
    return sockets, ';'.join(sources)


def same_lan_worker(port, upstream):
    """Keep an unchanged LAN proxy only when the running process and sockets agree."""
    primary, policy, digest = read_config()
    if SUFFIX in policy or not all(1024 <= p <= 65535 for p in (port, upstream)):
        return False
    dev = validate_live(primary, policy)
    groups = interfaces(primary, policy, dev)
    status = sp.check_output(['systemctl', 'show', '-p', 'MainPID', '-p',
                              'ExecMainStartTimestampMonotonic', UNIT], text=True, timeout=5)
    props = dict(line.split('=', 1) for line in status.splitlines())
    pid = props.get('MainPID', '')
    if not pid.isdecimal() or int(pid) <= 1:
        return False
    started = int(props.get('ExecMainStartTimestampMonotonic', '0')) / 1_000_000
    now = time.monotonic()
    if not 0 < started <= now:
        return False
    # A config or certificate written since startup might require a rebind.
    cutoff = time.time() - (now - started) - 1
    for path in ('panel.conf', 'ports.conf', 'tls/key.pem', 'tls/cert.pem'):
        f = D/path
        if f.is_symlink() or not f.is_file() or f.stat().st_ctime >= cutoff:
            return False
    proc = PROC/pid
    helper = D/'current/ucg-helper'
    if not (proc/'exe').samefile(helper):
        return False
    args = (proc/'cmdline').read_bytes().decode('ascii').split('\0')
    if (len(args) != 7 or args[:3] != [str(helper), 'panel', f'{primary.ip}:{port}'] or
            args[4:] != [str(D/'tls/cert.pem'), str(D/'tls/key.pem'), '']):
        return False
    # systemd hands off the primary socket first, then secondary sockets in
    # arbitrary order. Preserve the ACL grouping for each individual listener.
    expected = [','.join(sources) or '-' for sources in groups.values()]
    actual = args[3].split(';')
    if actual[0] != expected[0] or sorted(actual[1:]) != sorted(expected[1:]):
        return False
    env = (proc/'environ').read_bytes().split(b'\0')
    if f'UCG_WEB_PORT={upstream}'.encode() not in env or f'LISTEN_FDS={len(groups)}'.encode() not in env:
        return False
    rows = sp.check_output(['ss', '-H', '-4', '-ltnp'], text=True, timeout=4)
    bound = []
    for row in rows.splitlines():
        if f'pid={pid},fd=' in row:
            parts = row.split()
            if len(parts) < 5 or parts[0] != 'LISTEN':
                return False
            bound.append(parts[3])
    required = [f'{primary.ip}%{device}:{port}' for device in groups]
    return (sorted(bound) == sorted(required) and read_config()[2] == digest and
            (proc/'exe').samefile(helper))


def serve(endpoint, dev, cert, key):
    if os.environ.get('LISTEN_PID') != str(os.getpid()):
        raise ValueError('Missing systemd socket')
    primary, policy, _ = read_config()
    host, port = endpoint.split(':')
    if str(primary.ip) != host:
        raise ValueError('Dashboard address changed')
    opened, groups = listeners(primary, policy, dev, (host, int(port)))
    for num in range(3, 3 + len(opened)):
        os.set_inheritable(num, True)
    os.environ['LISTEN_FDS'] = str(len(opened))
    helper = str(D/'current/ucg-helper')
    os.execv(helper, [helper, 'panel', endpoint, groups, cert, key])


if __name__ == '__main__':
    try:
        action, *args = sys.argv[1:]
        if action == 'serve':
            serve(*args)
        elif action == 'teleport':
            for record in detect_teleport():
                print('UCG_PANEL_TELEPORT=' + record)
        elif action == 'check':
            prepare(args[0], int(args[1]))
        elif action == 'validate':
            live_access(*read_config()[:2], require_tunnel=False)
        elif action == 'keep-lan':
            if not same_lan_worker(int(args[0]), int(args[1])):
                sys.exit(1)
        elif action == 'recover-tunnel':
            recover_tunnel(int(args[0]))
        elif action == 'ready':
            wait_ready()
        elif action == 'set':
            change(*args)
        else:
            raise ValueError('Unsupported operation')
    except (OSError, ValueError, sp.SubprocessError) as exc:
        sys.exit('HTTPS dashboard · ' + str(exc))
