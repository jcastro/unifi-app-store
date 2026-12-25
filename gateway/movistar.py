#!/usr/bin/python3
"""Movistar Spain integration. Independent implementation informed by
Heriberto (@ghosthvj), https://github.com/ghosthvj/unifi_triple_vlan.
Only an explicit install or Apply enables network services.
"""
from __future__ import annotations

import fcntl
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import select
import shlex
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time
from contextlib import contextmanager

ROOT = Path('/data/ucg-fiber')
CONFIG = ROOT / 'apps/movistar.json'
RUN = Path('/run/ucgf-movistar')
# /run is mounted noexec on UniFi OS, so udhcpc cannot run a script there.
LEASE = Path('/tmp/ucgf-movistar-lease')
UNIT = 'ucgf-app-movistar.service'
SCRIPT = ROOT / 'current/local/movistar.py'
TV = 'wan-mstv'
VOICE = 'wan-msphone'
RANGES = {TV: ('10.128.0.0/9', '172.23.96.0/21', '172.26.22.0/26',
               '172.26.23.0/27', '172.26.80.0/21'), VOICE: ('10.31.0.0/16',)}
TAGS = {TV: 2, VOICE: 3}
TABLE = {TV: '20602', VOICE: '20603'}
PRIVATE = tuple(map(ip.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
PROXIES = ('improxy', 'igmpproxy')
MARK = 'ucgf-movistar-'
IPT = ['iptables', '-w', '3']
RECONCILE = 10
NET = Path('/sys/class/net')
PORT = re.compile(r'(?:eth|en|sfp)[A-Za-z0-9_-]{1,12}')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def private_host(cidr):
    require(isinstance(cidr, str) and '/' in cidr, 'Enter the address with its prefix, e.g. 10.64.1.2/10')
    host = ip.IPv4Interface(cidr)
    require(8 <= host.network.prefixlen <= 30 and
            any(host.network.subnet_of(n) for n in PRIVATE) and
            host.ip not in (host.network.network_address, host.network.broadcast_address),
            'Use a private host address and its actual subnet mask')
    return host


def pair(cidr, gateway):
    host = private_host(cidr)
    require(isinstance(gateway, str), 'Enter a gateway address')
    via = ip.IPv4Address(gateway)
    require(via in host.network and via not in
            (host.ip, host.network.network_address, host.network.broadcast_address),
            'The gateway must be a different host on the provider subnet')
    return str(host), str(via)


def validate(data):
    require(isinstance(data, dict) and 'parent' in data and
            set(data) <= {'parent', 'tv', 'voice'} and len(data) >= 2,
            'Choose TV, phone or both')
    parent = data['parent']
    require(isinstance(parent, str) and PORT.fullmatch(parent)
            and len(parent) <= 15, 'Select a physical Internet port')
    result = {'parent': parent}
    networks = {}
    for key in ('tv', 'voice'):
        if key not in data:
            continue
        service = data[key]
        fields = {'lans', 'address', 'gateway'} if key == 'tv' else {'lans'}
        require(isinstance(service, dict) and set(service) == fields, 'Unexpected service settings')
        lans = service['lans']
        require(isinstance(lans, dict) and 1 <= len(lans) <= 16, 'Choose at least one LAN')
        result[key] = {'lans': {}}
        for name, addr in lans.items():
            require(isinstance(name, str) and re.fullmatch(r'br[0-9]{1,5}', name), 'Invalid LAN bridge')
            host = private_host(addr)
            require(name not in networks or networks[name] == host, 'Inconsistent LAN selection')
            require(not any(host.network.overlaps(h.network) for k, h in networks.items() if k != name),
                    'Overlapping LANs')
            networks[name] = host
            result[key]['lans'][name] = str(host)
        if key == 'tv':
            addr, via = pair(service['address'], service['gateway'])
            result[key].update(address=addr, gateway=via)
    return result


def devices(config):
    return {dev: config[key] for key, dev in (('tv', TV), ('voice', VOICE)) if key in config}


def command(args, *, check=True, timeout=8):
    return sp.run(args, text=True, stdout=sp.PIPE, stderr=sp.PIPE, timeout=timeout, check=check)


def read(*args):
    return command(list(args)).stdout


def links():
    return json.loads(read('ip', '-j', '-d', 'link', 'show'))


def routes():
    return json.loads(read('ip', '-j', '-4', 'route', 'show', 'table', 'all'))


def default_devices(table):
    """Include every interface on a multipath default, even with no top-level dev."""
    devices = set()
    for row in table:
        if row.get('dst') not in ('default', '0.0.0.0/0'):
            continue
        if row.get('dev'):
            devices.add(row['dev'])
        hops = row.get('nexthops', [])
        require(isinstance(hops, list), 'Cannot verify the default route')
        for hop in hops:
            require(isinstance(hop, dict) and isinstance(hop.get('dev'), str) and hop['dev'],
                    'Cannot verify a default route interface')
            devices.add(hop['dev'])
    return devices


def physical(name):
    """Offer only supported WAN ports, including Fiber switch ports."""
    if not isinstance(name, str) or not PORT.fullmatch(name) or len(name) > 15:
        return False
    port = NET / name
    if any((port / flag).exists() for flag in ('master', 'bridge', 'bonding')):
        return False
    # A bridge, bond or ordinary VLAN may also have a lower_* with a device.
    return (port / 'device').exists() or any(
        (lower / 'device').exists() and
        (re.fullmatch(r'lower_switch[0-9]+', lower.name) or (port / 'dsa').exists())
        for lower in port.glob('lower_*'))


def inventory():
    """Only invoked after selecting this app. Never run other installers."""
    rows = links()
    addrs = json.loads(read('ip', '-j', '-4', 'addr', 'show'))
    table = routes()
    rules = json.loads(read('ip', '-j', '-4', 'rule', 'show'))
    active = {r['ifname'] for r in rows if 'UP' in r.get('flags', ())}
    # A configured backup port can be administratively up with its cable out.
    # Do not require LOWER_UP on platforms that omit the carrier flags.
    uplinks = {r['ifname'] for r in rows if r['ifname'] in active
               and 'NO-CARRIER' not in r.get('flags', ()) and r.get('operstate') != 'DOWN'
               and not r.get('master') and r.get('linkinfo', {}).get('info_kind') not in ('bridge', 'bond')}
    tagged = [(r['ifname'], r.get('link'), r['linkinfo']['info_data']['id']) for r in rows
              if r.get('linkinfo', {}).get('info_kind') == 'vlan']
    # Keep inactive VLANs for collision checks, even when they cannot carry WAN traffic.
    vlans = [(p, tag) for _, p, tag in tagged]
    parents = sorted({p for name, p, tag in tagged if tag == 6 and name in uplinks
                      and p in uplinks and physical(p)})
    default = default_devices(table)
    addresses = {r['ifname']: [f"{a['local']}/{a['prefixlen']}" for a in r.get('addr_info', ())
                               if a.get('scope') == 'global'] for r in addrs}
    bridges = {r['ifname'] for r in rows if r.get('linkinfo', {}).get('info_kind') == 'bridge'}
    lans = {}
    for name in sorted((bridges & active) - default):
        if not re.fullmatch(r'br[0-9]{1,5}', name) or len(addresses.get(name, [])) != 1:
            continue
        try:
            lans[name] = str(private_host(addresses[name][0]))
        except ValueError:
            continue
    tools = [tool for tool in (*PROXIES, 'udhcpc', 'iptables', 'iptables-save') if shutil.which(tool)]
    if 'udhcpc' not in tools and shutil.which('busybox') and 'udhcpc' in read('busybox', '--list').splitlines():
        tools.append('busybox')
    proxies = {name.encode() for name in (*PROXIES, 'pimd', 'mcproxy')}
    proxy_busy = False
    for path in Path('/proc').glob('[0-9]*/comm'):
        try:
            if path.read_bytes().strip() in proxies:
                proxy_busy = True
                break
        except OSError:
            continue
    firewall = read('iptables-save') if 'iptables-save' in tools else ''
    return dict(parents=parents, lans=lans, vlans=vlans, links=[r['ifname'] for r in rows],
                addresses=addresses, tools=tools, proxy_busy=proxy_busy,
                sip=all((Path('/sys/module') / m).is_dir() for m in ('nf_nat_sip', 'nf_conntrack_sip')),
                defaults=sorted(str(d) for d in default if d),
                forwarding=Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() == '1',
                conflicts=[d for d in TAGS if d in firewall or MARK+str(TAGS[d])+'-' in firewall],
                tables=[str(r.get('table')) for r in table+rules],
                priorities=[r.get('priority') for r in rules],
                routes=[r['dst'] for r in table if r.get('dst') not in (None, 'default', '0.0.0.0/0')])


def check_pair(address, gateway, state):
    host, via = pair(address, gateway)
    for items in state['addresses'].values():
        for cidr in items:
            net = ip.IPv4Interface(cidr).network
            require(ip.IPv4Interface(host).ip not in net and ip.IPv4Address(via) not in net,
                    f'Provider address or gateway conflicts with {net}')
    return host, via


def check(config, state):
    require(config['parent'] in state['parents'] and state['defaults'],
            'Verify a working Internet connection on VLAN 6 and the selected physical WAN')
    require(state['forwarding'], 'IPv4 forwarding must already be enabled')
    require({'iptables', 'iptables-save'} <= set(state['tools']), 'Missing IPv4 firewall tools')
    for dev, service in devices(config).items():
        tag = TAGS[dev]
        require(dev not in state['links'] and not any(p == config['parent'] and n == tag
                for p, n in state['vlans']), f'VLAN {tag} or {dev} is already in use')
        require(dev not in state['conflicts'], f'Existing firewall rules for {dev}')
        require(TABLE[dev] not in state['tables'] and int(TABLE[dev]) not in state['priorities'],
                f'Policy routing slot {TABLE[dev]} is in use')
        for name, addr in service['lans'].items():
            require(state['lans'].get(name) == addr, f'LAN {name} has changed or is unavailable')
        protected = tuple(map(ip.IPv4Network, RANGES[dev]))
        for dst in state['routes']:
            net = ip.IPv4Network(dst, strict=False)
            require(not any(net.overlaps(n) for n in protected),
                    f'An existing route to {net} overlaps VLAN {tag} destinations')
    if 'tv' in config:
        require(not state['proxy_busy'], 'Another multicast proxy is active. Keep its configuration intact')
        require(set(PROXIES).intersection(state['tools']), 'Missing improxy or igmpproxy')
        check_pair(config['tv']['address'], config['tv']['gateway'], state)
    if 'voice' in config:
        require({'udhcpc', 'busybox'}.intersection(state['tools']), 'Missing the udhcpc DHCP client')
        require(state['sip'], 'SIP connection tracking and NAT must already be enabled in UniFi')


def proxy_config(service, proxy, interfaces):
    if proxy == 'improxy':
        lines = ['igmp enable version 2', 'mld disable', 'quickleave disable', 'upstream '+TV]
        lines.extend('downstream '+name for name in service['lans'])
    else:
        lines = [f'phyint {TV} upstream ratelimit 0 threshold 1']
        lines.extend('  altnet '+dst for dst in RANGES[TV])
        lines.extend('phyint '+name+' downstream ratelimit 0 threshold 1' for name in service['lans'])
        for name in sorted(set(interfaces) - set(service['lans']) - {TV, 'lo'}):
            require(re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', name), 'Unsupported interface name')
            lines.append('phyint '+name+' disabled')
    return '\n'.join(lines)+'\n'


def write(path, data, mode=0o600):
    stream = tempfile.NamedTemporaryFile(dir=path.parent, prefix='.'+path.name+'-', delete=False)
    tmp = Path(stream.name)
    try:
        with stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data if isinstance(data, bytes) else data.encode())
            if path == CONFIG:
                stream.flush()
                os.fsync(stream.fileno())
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def prepare(config, state, folder):
    """Render a reviewable plan. No netlink, DHCP or firewall writes."""
    check(config, state)
    plan = {'parent': config['parent'], 'services': {}}
    for dev, service in devices(config).items():
        plan['services'][dev] = dict(service, vlan=TAGS[dev], table=TABLE[dev], destinations=RANGES[dev])
    if 'tv' in config:
        proxy = next(name for name in PROXIES if name in state['tools'])
        plan['proxy'] = proxy
        others = state['links'] + ([VOICE] if 'voice' in config else [])
        write(folder/'proxy.conf', proxy_config(config['tv'], proxy, others))
    if 'voice' in config:
        # The service owns a private temporary directory. systemd removes
        # it when the unit stops, including after a forced stop.
        plan['dhcp'] = ['udhcpc'] if 'udhcpc' in state['tools'] else ['busybox', 'udhcpc']
        write(LEASE, f'#!/bin/sh\nexec /usr/bin/python3 -IB {SCRIPT} lease "$1"\n', 0o700)
        require(os.access(LEASE, os.X_OK),
                'Phone DHCP requires executable private temporary storage')
    write(folder/'plan.json', json.dumps(plan, indent=2)+'\n')
    return plan


def settings(raw):
    """1.6.0 saved a bare plan. An upgrade must never turn that plan on."""
    data = json.loads(raw)
    if data is None:
        return 'empty', None
    if isinstance(data, dict) and set(data) == {'active'}:
        return 'active', validate(data['active'])
    return 'saved', validate(data)


def read_settings():
    require(CONFIG.is_file() and not CONFIG.is_symlink(), 'Missing or unsafe Movistar settings')
    raw = CONFIG.read_bytes()
    try:
        mode, values = settings(raw)
    except (ValueError, KeyError, TypeError):
        # A broken file can still be explicitly cleared, never activated.
        mode, values = 'invalid', None
    return raw, dict(mode=mode, settings=values, revision=hashlib.sha256(raw).hexdigest())


def snapshot():
    return read_settings()[1]


def stop():
    command(['systemctl', 'stop', UNIT], timeout=110)
    # A failed ExecStopPost can leave the journal even if stop returned success.
    if (RUN/'state.json').exists():
        down()
    require(not (RUN/'state.json').exists(), 'Cleanup incomplete. Review Movistar status')


def start():
    # A user can edit several times in seconds. Reset only this unit's
    # startup counter on a manual apply, never in the recovery loop.
    command(['systemctl', 'reset-failed', UNIT])
    command(['systemctl', 'start', UNIT], timeout=210)
    command(['systemctl', 'is-active', '--quiet', UNIT])


def change(request, *, clear=False):
    """Called under the manager lock. Stop only our unit and keep the last good settings."""
    expected = {'revision'} if clear else {'revision', 'new'}
    require(isinstance(request, dict) and set(request) == expected, 'Invalid configuration request')
    before, old = read_settings()
    require(request['revision'] == old['revision'], 'Settings changed. Reopen Movistar')
    values = None if clear else validate(request['new'])
    stop()
    written = False
    try:
        if not clear:
            check(values, inventory())
        # A nonempty sentinel keeps the generic app inventory intact when idle.
        write(CONFIG, 'null\n' if clear else json.dumps({'active': values}, sort_keys=True)+'\n')
        written = True
        start()
    except Exception as exc:
        if written and clear:
            raise ValueError('Settings cleared. Check the idle Movistar service') from exc
        if written:
            # Never reactivate over network objects that could not be retired.
            try:
                stop()
            finally:
                write(CONFIG, before)
        if old['mode'] != 'invalid':
            try:
                start()
            except Exception as restore:
                raise ValueError('Previous settings restored but offline. Review Movistar status') from restore
        raise ValueError(f'Could not apply Movistar. Previous settings kept. {exc}') from exc


def lease_pair(env):
    """BusyBox option 121 can supply the next hop, never the route set."""
    require(env.get('interface') == VOICE, 'Unexpected DHCP interface')
    mask = env.get('subnet') or env.get('mask')
    require(mask and env.get('ip'), 'Incomplete voice lease')
    fields = env.get('staticroutes', '').split()
    require(len(fields) % 2 == 0, 'Invalid classless routes')
    hops = set()
    allowed = ip.IPv4Network(RANGES[VOICE][0])
    for dest, via in zip(fields[::2], fields[1::2]):
        network = ip.IPv4Network(dest)
        if network.subnet_of(allowed):
            hops.add(via)
    if not hops:
        hops.update(env.get('router', '').split())
    require(len(hops) == 1, 'No unique voice gateway in the DHCP lease')
    return pair(env['ip']+'/'+mask, hops.pop())


def flows(dev, service):
    """Match only the provider service and explicitly selected LANs."""
    if dev == VOICE:
        yield ('filter', 'INPUT', ['-i', dev, '-p', 'udp', '--sport', '67', '--dport', '68'], ['ACCEPT'])
    else:
        yield ('filter', 'INPUT', ['-i', dev, '-p', 'igmp', '-d', '224.0.0.0/4'], ['ACCEPT'])
    for name, addr in service['lans'].items():
        net = str(ip.IPv4Interface(addr).network)
        if dev == TV:
            yield ('filter', 'INPUT', ['-i', name, '-s', net, '-p', 'igmp', '-d', '224.0.0.0/4'], ['ACCEPT'])
        else:
            yield ('raw', 'PREROUTING', ['-i', name, '-s', net, '-d', '10.31.255.134',
                                            '-p', 'udp', '--dport', '5070'], ['CT', '--helper', 'sip'])
        for dst in RANGES[dev]:
            outgoing = ['-s', net, '-d', dst, '-o', dev]
            incoming = ['-i', dev, '-s', dst, '-o', name]
            yield ('nat', 'POSTROUTING', outgoing, ['MASQUERADE'])
            yield ('filter', 'FORWARD', ['-i', name]+outgoing, ['ACCEPT'])
            yield ('filter', 'FORWARD', incoming+['-d', net, '-m', 'conntrack',
                                                      '--ctstate', 'ESTABLISHED,RELATED'], ['ACCEPT'])
            if dev == TV:
                yield ('filter', 'FORWARD', incoming+['-p', 'udp', '-d', '224.0.0.0/4'], ['ACCEPT'])

def chains(dev, marker):
    suffix = marker.rsplit('-', 1)[-1]
    return {chain: f'UAS{TAGS[dev]}{chain[0]}_{suffix}' for chain in ('INPUT', 'FORWARD')}


def forwarding(dev, service, marker, *, legacy=False):
    """Keep 1.7.2 cleanup reproducible, including its partially installed prefixes."""
    def rule(table, chain, args, action, op='-I'):
        return IPT + ['-t', table, op, chain] + args + ['-m', 'comment', '--comment', marker, '-j'] + action
    hooks = [('INPUT', '-i'), ('FORWARD', '-i'), ('FORWARD', '-o')]
    if legacy:
        for chain, flag in hooks:
            yield rule('filter', chain, [flag, dev], ['DROP'])
        for entry in flows(dev, service):
            yield rule(*entry)
        return
    # A RETURN only passes our guard. UniFi still decides whether to permit
    # the packet. Never grant a blanket exception at the top of a native chain.
    gates = chains(dev, marker)
    for name in gates.values():
        yield IPT + ['-t', 'filter', '-N', name]
    for table, chain, args, action in flows(dev, service):
        if table != 'filter':
            yield rule(table, chain, args, action)
        elif dev in args:
            yield rule(table, gates[chain], args, ['RETURN'], '-A')
    for name in gates.values():
        yield rule('filter', name, [], ['DROP'], '-A')
    for chain, flag in hooks:
        yield rule('filter', chain, [flag, dev], [gates[chain]])
    # A missing rule or expired lease can select the Internet default. Keep
    # these private destinations inside the guard even on that wrong path.
    for name, addr in service['lans'].items():
        source = str(ip.IPv4Interface(addr).network)
        for dst in RANGES[dev]:
            yield rule('filter', 'FORWARD', ['-i', name, '-s', source, '-d', dst, '!', '-o', dev], ['DROP'])


def firewall_key(table, spec):
    """Normalize the field order and implicit modules used by iptables-save."""
    chain, *tokens = spec
    if '!' in tokens:
        index = tokens.index('!')
        require(tokens[index:index+2] == ['!', '-o'], 'Unexpected Movistar firewall negation')
        tokens[index:index+2] = ['!-o']
    key = []
    for option, value in zip(tokens[::2], tokens[1::2]):
        if option == '-m' and value in ('udp', 'tcp'):
            continue
        if option in ('-s', '-d'):
            value = str(ip.IPv4Network(value, strict=False))
        elif option == '--ctstate':
            value = ','.join(sorted(value.split(',')))
        elif option == '-p' and value == '2':
            value = 'igmp'
        key.append((option, value))
    require(len(tokens) % 2 == 0, 'Unexpected Movistar firewall arguments')
    return table, chain, tuple(sorted(key))


def firewall_tokens(line, marker):
    """Fast path for our own rules. iptables-save normally quotes only the owner tag."""
    bare = line.replace(f' --comment "{marker}" ', f' --comment {marker} ', 1)
    if bare.isascii() and '"' not in bare and "'" not in bare and '\\' not in bare:
        return bare.split()
    return shlex.split(line)


def verify_firewall(dev, item, lines):
    marker = item['marker']
    gates = set(chains(dev, marker).values())
    expected = list(forwarding(dev, item['service'], marker))
    error = f'Firewall rules changed for {dev}'
    require(item['firewall'] == len(expected), error)
    wanted, actual = {}, {}
    for args in expected:
        if args[5] == '-N':
            continue
        key = firewall_key(args[4], args[6:])
        group = wanted.setdefault(key[:2], [])
        if args[5] == '-I':
            group.insert(0, key)
        else:
            group.append(key)
    table = ''
    for line in lines:
        if line.startswith('*'):
            table = line[1:]
        elif line.startswith('-A ') and (marker in line or any(name in line for name in gates)):
            spec = firewall_tokens(line, marker)
            require(marker in spec, error)
            key = firewall_key(table, spec[1:])
            actual.setdefault(key[:2], []).append(key)
    require(actual == wanted, error)


def policies(dev, service):
    for name, addr in service['lans'].items():
        for dst in RANGES[dev]:
            yield ['ip', '-4', 'rule', 'add', 'priority', TABLE[dev], 'iif', name,
                   'from', str(ip.IPv4Interface(addr).network), 'to', dst, 'lookup', TABLE[dev]]


def save(state):
    write(RUN/'state.json', json.dumps(state))


def alias(dev):
    return (NET / dev / 'ifalias').read_text().strip()


def owner(dev, record, *, created=False):
    current = next((row for row in links() if row['ifname'] == dev), None)
    if current is None:
        return False
    info = current.get('linkinfo', {})
    require(current.get('link') == record['parent'] and info.get('info_kind') == 'vlan'
            and info.get('info_data', {}).get('id') == TAGS[dev], 'Interface ownership changed. Leaving '+dev+' alone')
    if created:
        require(not alias(dev), 'New VLAN already has an owner')
        record['index'] = current['ifindex']
        command(['ip', 'link', 'set', 'dev', dev, 'alias', record['marker']])
    require(alias(dev) == record['marker'] and current['ifindex'] == record.get('index', current['ifindex']),
            'Interface ownership changed. Leaving '+dev+' alone')
    return True


def set_address(dev, state, new):
    record = state[dev]
    require(owner(dev, record), 'Service VLAN disappeared')
    old = record.get('lease')
    if old == new:
        return
    if old:
        # Only the address and exact provider routes change on renewal.
        for dst in RANGES[dev]:
            command(['ip', '-4', 'route', 'del', dst, 'via', old[1], 'dev', dev, 'table', TABLE[dev]])
        command(['ip', '-4', 'addr', 'del', old[0], 'dev', dev])
        record.pop('lease')
        save(state)
    if new:
        command(['ip', '-4', 'addr', 'add', new[0], 'dev', dev, 'noprefixroute'])
        for dst in RANGES[dev]:
            command(['ip', '-4', 'route', 'add', dst, 'via', new[1], 'dev', dev, 'onlink', 'table', TABLE[dev]])
        record['lease'] = new
        save(state)


def create(dev, config, state):
    parent = config['parent']
    marker = MARK+str(TAGS[dev])+'-'+secrets.token_hex(8)
    record = state[dev] = dict(parent=parent, marker=marker, service=config['tv' if dev == TV else 'voice'],
                               firewall=0, policies=0, gates=True)
    save(state)
    command(['ip', 'link', 'add', 'link', parent, 'name', dev, 'type', 'vlan', 'id', str(TAGS[dev])])
    require(owner(dev, record, created=True), 'Cannot verify the new VLAN')
    for key, entries in [('firewall', forwarding(dev, record['service'], marker)),
                         ('policies', policies(dev, record['service']))]:
        for args in entries:
            record[key] += 1
            save(state)
            try:
                command(args)
            except sp.CalledProcessError:
                # A failed creation never owns a same-named foreign chain.
                if args[5] == '-N':
                    record[key] -= 1
                    save(state)
                raise
    # Only these two new interfaces are IPv4-only. Ignore IPv6 router advertisements.
    ipv6 = Path('/proc/sys/net/ipv6/conf') / dev / 'disable_ipv6'
    if ipv6.is_file():
        ipv6.write_text('1')
    command(['ip', 'link', 'set', 'dev', dev, 'up'])
    if dev == TV:
        set_address(dev, state, [config['tv']['address'], config['tv']['gateway']])


@contextmanager
def locked():
    with (RUN/'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def down():
    """Don't discard the journal until all our network objects have been removed."""
    if not RUN.exists():
        return
    with locked():
        for name in ('lease', 'lease-error', 'proxy.conf', 'plan.json', 'state.tmp', 'plan.tmp', 'proxy.tmp', 'lease.tmp'):
            (RUN/name).unlink(missing_ok=True)
        path = RUN/'state.json'
        if not path.exists():
            return
        state = json.loads(path.read_text())
        errors = []
        for dev in reversed(list(state)):
            record = state[dev]
            service = record['service']
            failures = len(errors)
            # Retire the owned link before removing its firewall guards.
            try:
                if owner(dev, record):
                    command(['ip', 'link', 'del', 'dev', dev])
            except (ValueError, OSError, sp.SubprocessError) as exc:
                errors.append(str(exc))
                continue
            owned = list(policies(dev, service))[:record['policies']]
            if record.get('gates') and owned:
                # Deleting by a subset of selectors can match a replacement
                # with an extra mark. Skip entries that are no longer ours.
                try:
                    live = {tuple(line.split()) for line in read('ip', '-4', 'rule').splitlines()}
                    owned = [spec for spec in owned if rule_key(dev, spec) in live]
                except (OSError, sp.SubprocessError) as exc:
                    errors.append(str(exc))
                    owned = []
            for args in reversed(owned):
                args[3] = 'del'
                try:
                    result = command(args, check=False)
                    require(not result.returncode or 'No such' in result.stderr, 'Check routing policy '+TABLE[dev])
                except (ValueError, OSError, sp.SubprocessError) as exc:
                    errors.append(str(exc))
            specs = forwarding(dev, service, record['marker'], legacy=not record.get('gates'))
            for args in reversed(list(specs)[:record['firewall']]):
                args[5] = '-X' if args[5] == '-N' else '-D'
                try:
                    result = command(args, check=False)
                    if result.returncode:
                        absent = ('Bad rule' in result.stderr or 'No chain/target/match' in result.stderr
                                  or 'does not exist' in result.stderr or 'No such file' in result.stderr)
                        require(absent, 'Check firewall rule '+record['marker'])
                except (ValueError, OSError, sp.SubprocessError) as exc:
                    errors.append(str(exc))
            if record.get('gates') and record['firewall'] and failures == len(errors):
                # A changed rule can look absent when deleted by its original
                # arguments. Keep the journal rather than deleting by comment.
                try:
                    require(record['marker'] not in read('iptables-save'),
                            'Check remaining firewall rules for '+dev)
                except (ValueError, OSError, sp.SubprocessError) as exc:
                    errors.append(str(exc))
            if failures == len(errors):
                del state[dev]
                save(state)
        if errors:
            raise ValueError('Cleanup needs review. '+' / '.join(dict.fromkeys(errors)))
        path.unlink()


def lease(event, env):
    require(env.get('interface') == VOICE, 'Unexpected DHCP interface')
    if event not in ('bound', 'renew', 'deconfig', 'nak'):
        return
    with locked():
        state = json.loads((RUN/'state.json').read_text())
        require(VOICE in state, 'Phone service has stopped')
        new = list(lease_pair(env)) if event in ('bound', 'renew') else None
        if new and new != state[VOICE].get('lease'):
            addresses = json.loads(read('ip', '-j', '-4', 'addr', 'show'))
            check_pair(*new, {'addresses': {r['ifname']: [f"{a['local']}/{a['prefixlen']}"
                        for a in r.get('addr_info', ())] for r in addresses if r['ifname'] != VOICE}})
        set_address(VOICE, state, new)


def start_programs(plan):
    if 'proxy' in plan:
        args = ['improxy', '-c'] if plan['proxy'] == 'improxy' else ['igmpproxy', '-n']
        yield args+[str(RUN/'proxy.conf')]
    if 'dhcp' in plan:
        yield plan['dhcp']+['-f', '-R', '-i', VOICE, '-s', str(LEASE), '-O', 'staticroutes']


def rule_key(dev, spec):
    return (TABLE[dev]+':', 'from', spec[9], 'to', spec[11], 'iif', spec[7], 'lookup', TABLE[dev])


class MissingPolicies(ValueError):
    pass


def missing_policies(state, lines):
    """Match complete selectors once. Never write into a reused priority or lookup table."""
    slots = {TABLE[dev] for dev in state}
    expected = {}
    for dev, item in state.items():
        specs = list(policies(dev, item['service']))
        require(len(specs) == item['policies'], 'Incomplete Movistar policy journal')
        for spec in specs:
            expected[rule_key(dev, spec)] = spec
    for line in lines:
        tokens = tuple(line.split())
        if not tokens:
            continue
        if tokens in expected:
            del expected[tokens]
            continue
        require(tokens[0].rstrip(':') not in slots and
                not any(a in ('lookup', 'table') and b in slots for a, b in zip(tokens, tokens[1:])),
                'Conflicting or duplicate Movistar policy. Check UniFi routing')
    return list(expected.values())


def restore_policies(config):
    """Repair only a running, intact installation after a routing refresh."""
    with locked():
        path = RUN/'state.json'
        if not path.exists():
            return False
        state = json.loads(path.read_text())
        require(set(state) == set(devices(config)), 'Service selection changed')
        missing = missing_policies(state, read('ip', '-4', 'rule').splitlines())
        if not missing:
            return False
        verify_network(config, state)
        for spec in missing:
            command(spec)
        require(not missing_policies(state, read('ip', '-4', 'rule').splitlines()),
                'UniFi routing refresh still in progress')
        return True


def rule_listener():
    """Subscribe only to Linux IPv4 policy events (RTMGRP_IPV4_RULE)."""
    try:
        listener = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    except (AttributeError, OSError):
        return None
    try:
        listener.bind((0, 0x80))
        listener.setblocking(False)
    except OSError:
        listener.close()
        return None
    return listener


def watch(config, children, listener):
    """Coalesce bursts. A missed notification or unsupported kernel still gets a periodic check."""
    retry = time.monotonic() + 60
    warning = ''
    try:
        while True:
            require(all(p.poll() is None for p in children), 'A Movistar service stopped unexpectedly')
            if listener is None:
                time.sleep(RECONCILE)
            else:
                try:
                    if select.select([listener], [], [], 2)[0]:
                        time.sleep(0.15)
                        for _ in range(64):
                            try:
                                listener.recv(65536)
                            except BlockingIOError:
                                break
                    elif time.monotonic() < retry:
                        continue
                except OSError:
                    listener.close()
                    listener = None
            try:
                restore_policies(config)
                warning = ''
            except (OSError, ValueError, KeyError, sp.SubprocessError) as exc:
                # A lease may be changing. Let the independent recovery timer
                # handle structural problems without tearing down live TV here.
                if str(exc) != warning:
                    print('Movistar ·', exc, flush=True)
                warning = str(exc)
            retry = time.monotonic() + (RECONCILE if warning else 60)
    finally:
        if listener is not None:
            listener.close()


def external_rules(lines):
    """Ignore only exact policies in our journal when comparing UniFi connectivity."""
    path = RUN/'state.json'
    own = set()
    if path.exists():
        for dev, item in json.loads(path.read_text()).items():
            for spec in list(policies(dev, item['service']))[:item['policies']]:
                own.add(rule_key(dev, spec))
    for line in lines:
        tokens = tuple(line.split())
        if tokens in own:
            own.remove(tokens)
        else:
            yield line


def verify_network(config, state):
    """Require the original VLANs, bridges, filters and next hops before restoring policy."""
    require(set(state) == set(devices(config)), 'Service selection changed')
    require(not (RUN/'lease-error').exists(), 'Check voice DHCP')
    fw = read('iptables-save').splitlines()
    table = routes()
    uplinks = default_devices(table)
    addresses = {r['ifname']: [f"{a['local']}/{a['prefixlen']}" for a in r.get('addr_info', ())]
                 for r in json.loads(read('ip', '-j', '-4', 'addr', 'show'))}
    for dev, service in devices(config).items():
        record = state[dev]
        require(record['service'] == service and record['parent'] == config['parent'] and owner(dev, record),
                f'Check VLAN {TAGS[dev]} and its settings')
        require(all(lan not in uplinks and addr in addresses.get(lan, ()) for lan, addr in service['lans'].items()),
                'A selected LAN changed')
        lease_data = record.get('lease')
        require(lease_data and lease_data[0] in addresses.get(dev, ()), f'No valid address on {dev}')
        verify_firewall(dev, record, fw)
        actual = [(row.get('dev'), row.get('dst'), row.get('gateway'))
                  for row in table if str(row.get('table')) == TABLE[dev]]
        require(len(actual) == len(RANGES[dev]) and
                set(actual) == {(dev, dst, lease_data[1]) for dst in RANGES[dev]},
                f'Provider routes changed for {dev}')


def verify_paths(config):
    """Ask the kernel which interface would carry each sample. No packets are sent."""
    batch = []
    expected = []
    for dev, service in devices(config).items():
        for lan, cidr in service['lans'].items():
            host = ip.IPv4Interface(cidr)
            source = next(addr for addr in host.network.hosts() if addr != host.ip)
            for dst in RANGES[dev]:
                target = {'10.31.0.0/16': '10.31.255.134', '172.26.23.0/27': '172.26.23.3'}.get(dst)
                target = target or str(ip.IPv4Network(dst)[1])
                batch.append(f'route get {target} from {source} iif {lan}\n')
                expected.append((dev, lan, dst))
    result = sp.run(['ip', '-4', '-o', '-batch', '-'], input=''.join(batch), text=True,
                    stdout=sp.PIPE, stderr=sp.PIPE, timeout=8)
    lines = result.stdout.splitlines()
    require(result.returncode == 0 and len(lines) == len(expected), 'Unable to verify Movistar routing decisions')
    for line, (dev, lan, dst) in zip(lines, expected):
        words = line.split()
        require(('dev', dev) in zip(words, words[1:]),
                f'Another policy directs {lan} traffic for {dst} away from VLAN {TAGS[dev]}')


def verify_live(config):
    """Check selected networks, ownership, DHCP and the installed routing and firewall rules."""
    with locked():
        journal = RUN/'state.json'
        require(journal.is_file(), 'Movistar is not running. Reapply settings or use Repair')
        state = json.loads(journal.read_text())
        verify_network(config, state)
        if missing_policies(state, read('ip', '-4', 'rule').splitlines()):
            raise MissingPolicies('Routing policies changed')
        verify_paths(config)


def ready(message):
    target = os.environ['NOTIFY_SOCKET']
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.sendto(('READY=1\nSTATUS='+message).encode(), '\0'+target[1:] if target.startswith('@') else target)


def serve():
    """Supervise the proxy, DHCP and routing. systemd stops them before cleanup."""
    mode, config = settings(CONFIG.read_bytes())
    require(not (RUN/'state.json').exists(), 'Previous cleanup incomplete. Review the service journal')
    if mode != 'active':
        ready('No active Movistar configuration')
        return
    state = {}
    plan = prepare(config, inventory(), RUN)
    for dev in devices(config):
        create(dev, config, state)
    children = [sp.Popen(args, stdin=sp.DEVNULL) for args in start_programs(plan)]
    deadline = time.monotonic()+35
    while True:
        time.sleep(0.25)
        require(all(p.poll() is None for p in children), 'A Movistar service stopped during startup')
        require(not (RUN/'lease-error').exists(), 'DHCP lease rejected')
        if 'voice' not in config or json.loads((RUN/'state.json').read_text())[VOICE].get('lease'):
            break
        require(time.monotonic() < deadline, 'No valid phone lease')
    listener = rule_listener()
    try:
        try:
            verify_live(config)
        except MissingPolicies:
            restore_policies(config)
            verify_live(config)
        ready('Movistar network configuration applied')
    except BaseException:
        if listener is not None:
            listener.close()
        raise
    watch(config, children, listener)


def main(args):
    if args == ['inspect']:
        print(json.dumps(inventory()))
    elif args == ['down']:
        down()
    elif args == ['external-rules']:
        sys.stdout.writelines(external_rules(sys.stdin))
    elif len(args) == 2 and args[0] == 'lease':
        try:
            lease(args[1], os.environ)
        except Exception:
            (RUN/'lease-error').touch()
            raise
    elif len(args) == 2 and args[0] in ('--check', 'check'):
        mode, config = settings(Path(args[1]).read_bytes())
        if args[0] == 'check':
            require(mode == 'active', 'Choose Movistar services before installation')
            check(config, inventory())
    elif args == ['serve']:
        serve()
    elif args in (['edit'], ['clear']):
        change(json.loads(sys.stdin.buffer.read(16384)), clear=args == ['clear'])
    elif args == ['info']:
        print(json.dumps(snapshot()))
    elif args == ['mode']:
        print(snapshot()['mode'])
    elif args == ['check']:
        mode, config = settings(CONFIG.read_bytes())
        if mode == 'active':
            try:
                verify_live(config)
            except MissingPolicies:
                # A manual check or the recovery timer may race a UniFi bulk delete.
                # Give the owner a chance to finish without mutating from check.
                for delay in (0.4, 0.6, 2, 3, 5):
                    time.sleep(delay)
                    try:
                        verify_live(config)
                        break
                    except MissingPolicies:
                        if delay == 5:
                            raise
        elif mode == 'saved':
            check(config, inventory())
        else:
            require(not (RUN/'state.json').exists(), 'Incomplete cleanup')
    else:
        raise ValueError('Unknown Movistar action')


if __name__ == '__main__':
    os.umask(0o077)
    try:
        main(sys.argv[1:])
    except KeyboardInterrupt:
        sys.exit(130)
    except (ValueError, KeyError, OSError, sp.SubprocessError) as exc:
        sys.exit('Movistar · '+str(exc))
