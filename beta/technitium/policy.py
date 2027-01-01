"""Technitium beta. Only a reviewed adapter can introduce a resolver."""
from __future__ import annotations

import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess as sp
import tempfile
import time

import lan

VERSION = '0.1.0-beta.15'
STORE = Path('/data/ucg-fiber')
ROOT = STORE / 'beta-technitium'
PORT = 8053
PANEL = 15443
BLOCK = 'dns-healthcheck.example.org'
ALLOW = 'dns-positive.test'
CONTROL = ('192.0.2.123', '2001:db8::123')
TRANSIT = ('192.0.2.2', 'fd27:dc9:481::2')
FAILURES = lan.V6_FAILURES


class Refused(ValueError):
    """A message safe to display. Never forward vendor errors or responses."""


def require(ok, message):
    if not ok:
        raise Refused(message)


def run(*cmd, timeout=15, data=None):
    return sp.run(cmd, check=True, input=data, stdout=sp.PIPE, stderr=sp.DEVNULL,
                  timeout=timeout).stdout.decode()


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for part in iter(lambda: f.read(262144), b''):
            h.update(part)
    return h.hexdigest()


def trusted(path, directory=False, public=False):
    mode = stat.S_ISDIR if directory else stat.S_ISREG
    try:
        s = path.lstat()
        return mode(s.st_mode) and not s.st_uid and not (s.st_mode & (0o022 if public else 0o077)) and (
            directory or s.st_nlink == 1)
    except FileNotFoundError:
        return False


def write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)


def encode(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True).encode()


def selected(rows, v6):
    peers = lan.validate(rows)
    require(all(set(r) == {'dev','addr','src','zone'} and lan.ipv6_bridge(r['dev'])
                and r['zone'] != 'UBIOS_GUEST_LOCAL_USER' and str(a) == r['addr']
                and a.network == n and str(n) == r['src'] for r, (a, n) in zip(rows, peers)),
            'Choose directly connected private LANs. Guest networks are excluded.')
    devices = {r['dev'] for r in rows}
    require(isinstance(v6, list), 'Check the IPv6 selection.')
    if v6:
        require(all(r['dev'] in devices and not ip.IPv6Interface(r['address']).network.overlaps(
            ip.IPv6Network(TRANSIT[1] + '/64', strict=False)) for r in lan.ipv6_validate(v6)),
            'IPv6 selection conflicts with the private transport.')


def selection(path):
    require(trusted(path) and path.stat().st_size <= 8192,
            'Check the protected network selection.')
    data = json.loads(path.read_bytes())
    require(set(data) == {'rows', 'v6'}, 'Invalid network selection.')
    selected(data['rows'], data['v6'])
    return data['rows'], data['v6']


def receipt(*, bound=False):
    require(trusted(ROOT, True), 'Check the protected network directory.')
    rows, v6 = selection(ROOT / 'networks.json')
    if not bound:
        return rows, v6
    current, ready = selection(ROOT / 'bound.json')
    require(current == rows and all(record in v6 for record in ready),
            'The active selection does not match the saved networks.')
    return current, ready


def service_id():
    token = ROOT / 'instance'
    require(trusted(ROOT, True) and trusted(token) and token.stat().st_size == 16,
            'Cannot confirm ownership of Technitium.')
    value = token.read_text('ascii')
    require(re.fullmatch(r'[0-9a-f]{16}', value), 'Invalid Technitium service identifier.')
    return value


def unit(instance, watcher=False):
    return ('uas-td-watch-' if watcher else 'uas-td-') + instance


def active(instance, watcher=False, *, pid=False):
    name = unit(instance, watcher)
    found = run('systemctl','show',name+'.service','-p',
                'LoadState,ActiveState,Transient,Description,RuntimeDirectory,MainPID')
    state = dict(line.split('=',1) for line in found.splitlines() if '=' in line)
    if state.get('LoadState') == 'not-found':
        return False
    require(state.get('Transient') == 'yes' and state.get('RuntimeDirectory') == name and
            state.get('Description') == 'UniFi App Store Technitium beta ' + name,
            'Another service owns this unit.')
    if pid:
        value = state.get('MainPID','')
        return int(value) if value.isdecimal() and int(value)>1 else None
    return state.get('ActiveState') != 'inactive'


def enabled():
    return (trusted(STORE, True) and trusted(STORE / 'owner') and
            (STORE / 'owner').read_bytes() == b'# ucg-fiber-tools v1\n' and
            trusted(STORE / 'enabled') and trusted(STORE / 'beta-releases')
            and not os.path.lexists(STORE / 'site-dns'))


def free_dns():
    # A disabled AdGuard selection (lan-paused.json) is never reactivated here.
    return not any(os.path.lexists(STORE / key) for key in
                   ('lan.json','scope','lan6.json','tsdns.json',
                    'dns-previous','dns-accepted','ipv6-pending'))


def gateway(row):
    return str(ip.IPv4Interface(row['addr']).ip)


def probe(host, port, tcp, *, positive=False):
    """Require one exact local answer. NXDOMAIN and a blanket sinkhole both fail."""
    v6 = ':' in host
    name = ALLOW if positive else BLOCK
    address = CONTROL[v6] if positive else ('::' if v6 else '0.0.0.0')
    expected = ip.ip_address(address).packed
    qtype = 28 if v6 else 1
    question = b''.join(bytes([len(c)])+c.encode('ascii') for c in name.split('.'))
    question += b'\x00' + struct.pack('!HH', qtype, 1)
    xid = os.urandom(2)
    query = xid + bytes.fromhex('01000001000000000000') + question
    with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET,
                       socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        deadline = time.monotonic() + 1.3
        sock.settimeout(1.3)
        sock.connect((host, port))
        if tcp:
            sock.sendall(struct.pack('!H', len(query)) + query)
            size = int.from_bytes(lan.read_dns_frame(sock, 2, deadline), 'big')
            require(len(query)+12+len(expected) <= size <= 1024, 'Invalid DNS answer size.')
            answer = lan.read_dns_frame(sock, size, deadline)
        else:
            sock.sendall(query)
            answer = sock.recv(1025)
    require(lan.marker_answer(query, answer, expected),
            'The local DNS record did not resolve.' if positive else 'Blocking check failed.')


def both(host, port, tcp):
    probe(host, port, tcp, positive=True)
    probe(host, port, tcp)
