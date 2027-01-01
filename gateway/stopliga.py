#!/usr/bin/python3
"""Independent UniFi App Store implementation of StopLiga by Jonatan Castro.
Reference: https://github.com/jcastro/stopliga. Python 3.9+, standard library only.
"""
from __future__ import annotations

import codecs
import datetime as dt
import fcntl
import gzip
import hashlib
import http.client
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import socket
import ssl
import sys
import time
import zlib
from contextlib import contextmanager

ROOT = Path('/data/ucg-fiber')
CONFIG = ROOT / 'apps/stopliga.json'
RUN = Path('/run/ucgf-stopliga')
WORK = ROOT / 'stopliga'
HOST = 'hayahora.futbol'
FEED = '/estado/data.json'
MAX_BYTES = 16 * 1024 * 1024
MAX_RECORD = 256 * 1024
NATIVE_UTC_SUFFIX = sys.version_info >= (3, 11)
MAX_HOSTS = 16384
MAX_AGE = 20 * 60
SENTINELS = {'188.114.96.5', '188.114.97.5'}
INTERVAL = 300
STARTUP_GRACE = 15


class Problem(ValueError):
    """An error message safe to display. Never include remote text or credentials."""


class Denied(Problem):
    """UniFi explicitly rejected the request before applying a change."""


class ExpiredFeed(Problem):
    """The feed can expire while Network reads or verifies a policy."""


def check_age(updated, now):
    if not -300 <= now - updated <= MAX_AGE:
        raise ExpiredFeed('Feed expired or gateway clock is incorrect')


def require(ok, message):
    if not ok:
        raise Problem(message)


def feed_time(value, parse=dt.datetime.fromisoformat):
    if type(value) is not str or len(value) > 40:
        raise Problem('Missing feed timestamp')
    try:
        if not NATIVE_UTC_SUFFIX and value.endswith('Z'):
            value = value[:-1] + '+00:00'
        moment = parse(value)
        if moment.tzinfo is None:
            raise Problem('Missing time zone')
        return moment
    except (ValueError, OverflowError, OSError):
        raise Problem('Invalid feed timestamp') from None


def timestamp(value, *, precise=False):
    result = feed_time(value).timestamp()
    return result if precise else int(result)


class Stream:
    """Read one JSON value at a time without retaining the history array."""

    def __init__(self, source):
        self.source = source
        self.decoder = json.JSONDecoder()
        self.utf8 = codecs.getincrementaldecoder('utf-8')()
        self.text = ''
        self.pos = self.size = 0
        self.done = False

    def fill(self):
        require(not self.done, 'Incomplete feed')
        # A short read need not end a JSON value, or even a UTF-8 character.
        # Coalesce fragments so we retry a partial decode once per block.
        size = min(65536, MAX_BYTES - self.size + 1)
        data = self.source.read(size)
        if 0 < len(data) < size:
            data = bytearray(data)
            while len(data) < size:
                more = self.source.read(size - len(data))
                if not more:
                    break
                data.extend(more)
        self.size += len(data)
        require(self.size <= MAX_BYTES, 'Feed exceeds the size limit')
        self.done = len(data) < size
        self.text = self.text[self.pos:] + self.utf8.decode(data, final=self.done)
        self.pos = 0

    def peek(self):
        while True:
            pos, text = self.pos, self.text
            while pos < len(text) and text[pos] in ' \r\n\t':
                pos += 1
            self.pos = pos
            if pos < len(text):
                return text[pos]
            if self.done:
                return ''
            self.fill()

    def take(self, char):
        require(self.peek() == char, 'Unexpected feed format')
        self.pos += 1

    def rows(self):
        """Consume exactly one separator between records, even across chunks."""
        self.take('[')
        if self.peek() != ']':
            while True:
                yield self.value()
                token = self.peek()
                if token == ']':
                    break
                if token != ',':
                    raise Problem('Unexpected feed format')
                self.pos += 1
        self.pos += 1

    def value(self):
        self.peek()
        while True:
            try:
                result, end = self.decoder.raw_decode(self.text, self.pos)
                require(end - self.pos <= MAX_RECORD, 'Oversized feed record')
                self.pos = end
                return result
            except json.JSONDecodeError:
                require(len(self.text) - self.pos <= MAX_RECORD, 'Invalid or oversized feed record')
                self.fill()
            except RecursionError:
                raise Problem('Feed record is nested too deeply') from None


def public_host(text):
    require(isinstance(text, str) and len(text) <= 45 and '%' not in text, 'Invalid destination')
    try:
        addr = ip.ip_address(text)
    except ValueError:
        raise Problem('Expected an individual IP address') from None
    require(addr.is_global and not (addr.is_multicast or addr.is_reserved or addr.is_loopback
            or addr.is_link_local or addr.is_unspecified)
            and (addr.version == 4 or addr in GLOBAL6), 'Non-public destination in feed')
    return str(addr)


GLOBAL6 = ip.ip_network('2000::/3')


def provider(value):
    require(isinstance(value, str) and len(value) <= 60 and value.isprintable(), 'Invalid ISP')
    return ' '.join(value.split()).casefold()


def remember_report(latest, addr, report):
    """Keep one tuple per address until a second provider actually reports it."""
    group = latest.get(addr)
    if group is None:
        latest[addr] = report
        return
    name, changed, active, cloudflare = report
    if isinstance(group, tuple) and group[0] != name:
        group = latest[addr] = {group[0]: group}
    previous = group if isinstance(group, tuple) else group.get(name)
    if previous is not None:
        if changed < previous[1]:
            return
        if changed == previous[1]:
            if previous[2] == active and previous[3] == cloudflare:
                return
            report = (name, changed, None, False)
    if isinstance(group, tuple):
        latest[addr] = report
    else:
        group[name] = report


def parse_feed(source, now, isp='', *, preview=False):
    """Only keep candidates from the last day. All ISPs contribute to the global threshold."""
    stream = Stream(source)
    chosen = provider(isp)
    meta, seen, providers, latest = {}, set(), {}, {}
    names, known = {}, {}
    # Keep only adjacent values. Cache size is independent of feed length.
    last_time = last_ip = last_converted = last_report = None
    cutoff = dt.datetime.fromtimestamp(now - 86400 - MAX_AGE, dt.timezone.utc)
    updated = None
    count = 0
    stream.take('{')
    while True:
        key = stream.value()
        require(isinstance(key, str) and key not in seen and len(seen) < 16, 'Invalid feed fields')
        seen.add(key)
        stream.take(':')
        if key == 'lastUpdate':
            # Stop reading a stale response as soon as its timestamp arrives.
            updated = timestamp(stream.value())
            check_age(updated, now)
        elif key != 'data':
            require(key in ('isBlocked', 'blocked', 'state'), 'Unsupported feed fields')
            meta[key] = stream.value()
        else:
            for row in stream.rows():
                count += 1
                require(isinstance(row, dict) and count <= 100000, 'Invalid feed row')
                value = row.get('isp', '')
                # Most history rows repeat the same handful of provider labels.
                # Bound raw spellings separately from the normalized ISP limit.
                require(isinstance(value, str), 'Invalid ISP')
                name = known.get(value)
                if name is None:
                    name = provider(value)
                    name = names.setdefault(name, name)
                    require(len(names) <= 256, 'Too many providers')
                    if name and re.fullmatch(r'[\w .+-]{1,40}', value.strip()):
                        providers.setdefault(name, value.strip())
                    if len(known) < 256:
                        known[value] = name
                changes = row.get('stateChanges')
                require(isinstance(changes, list) and changes, 'Missing status history')
                # Entries can arrive out of order. Parse every date, but only
                # convert the newest instant per row to Unix time. It also
                # bounds every other entry for the future-date check.
                newest, active = None, False
                for item in changes:
                    if type(item) is not dict or type(item.get('state')) is not bool:
                        raise Problem('Invalid blocking status')
                    raw = item.get('timestamp')
                    if last_time is None or raw != last_time:
                        moment = feed_time(raw)
                        last_time = raw
                    if newest is None or moment > newest:
                        newest, active = moment, item['state']
                    elif moment == newest and item['state'] != active:
                        # Do not let array order decide whether to route traffic.
                        # A strictly newer report can still resolve the conflict.
                        active = None
                # Most rows are historical. Avoid converting expired dates or
                # keeping their addresses, even if metadata follows the rows.
                if newest < cutoff:
                    continue
                if newest is not last_converted:
                    changed = newest.timestamp()
                    require(changed <= now + 300, 'Future status in feed')
                    last_converted = newest
                # Status rows can repeat across pages or arrive out of order.
                # Retain only the most recent report for each IP and ISP.
                raw_ip = row.get('ip')
                if last_ip is None or raw_ip != last_ip:
                    # Providers may send separate batches. Only canonical
                    # addresses validated in this feed can be keys in latest.
                    addr = raw_ip if isinstance(raw_ip, str) and raw_ip in latest else public_host(raw_ip)
                    last_ip = raw_ip
                # One provider can publish the same observation for thousands
                # of IPs at once. Share the immutable value, never the IP state.
                report = (name, changed, active, row.get('description') == 'Cloudflare')
                if report != last_report:
                    last_report = report
                remember_report(latest, addr, last_report)
        if stream.peek() == '}':
            break
        stream.take(',')
    stream.take('}')
    require(not stream.peek() and count > 0, 'Empty or incomplete feed')
    require(updated is not None, 'Missing feed timestamp')
    require(not chosen or chosen in providers, 'Selected ISP is missing from the feed')
    flags = [meta[k] for k in ('blocked', 'isBlocked', 'state') if k in meta]
    require(all(type(f) is bool and f == flags[0] for f in flags), 'Inconsistent feed status')
    counts = dict.fromkeys(providers.values(), 0) if preview else {}
    hosts = []
    sentinels = confirmed = 0
    # lastUpdate may appear after the data array. Use the same window for
    # block detection, the installer's counts and the policy destinations.
    while latest:
        addr, by_name = latest.popitem()
        matches = sentinel = False
        confirmations = 0
        reports = (by_name,) if isinstance(by_name, tuple) else by_name.values()
        for name, changed, active, cloudflare in reports:
            if changed < updated - 86400:
                continue
            require(active is not None, 'Contradictory status reports in feed')
            if not active:
                continue
            if cloudflare:
                sentinel = addr in SENTINELS
                if name:
                    confirmations += 1
            if not chosen or name == chosen:
                matches = True
            if preview and name in providers:
                counts[providers[name]] += 1
        if matches:
            hosts.append(addr)
            require(len(hosts) <= MAX_HOSTS, 'Too many destinations')
        sentinels += sentinel
        confirmed += confirmations >= 3
    blocked = flags[0] if flags else (sentinels == len(SENTINELS) or confirmed >= 11)
    if blocked:
        hosts.sort()
    result = {'updated': updated, 'blocked': blocked, 'hosts': hosts if blocked else [], 'records': count}
    if preview:
        result['providers'] = counts if blocked else dict.fromkeys(counts, 0)
    return result


ETAG = re.compile(r'(?:W/)?"[\x21\x23-\x7e]{1,160}"')


def download(isp, cached=None, *, preview=False):
    """Fixed HTTPS origin, verified TLS, no redirects, no proxy or controller credentials."""
    headers = {'Accept-Encoding': 'gzip', 'User-Agent': 'UniFi-App-Store/StopLiga'}
    if cached and cached.get('etag') and 0 <= time.time() - cached['updated'] < MAX_AGE:
        headers['If-None-Match'] = cached['etag']
    conn = http.client.HTTPSConnection(HOST, timeout=12)
    try:
        conn.request('GET', FEED, headers=headers)
        response = conn.getresponse()
        now = int(time.time())
        if response.status == 304 and 'If-None-Match' in headers:
            check_age(cached['updated'], now)
            return cached
        require(response.status == 200 and (response.length is None or response.length <= MAX_BYTES),
                'Cannot retrieve the public feed')
        encoding = response.getheader('Content-Encoding', 'identity').lower()
        require(encoding in ('gzip', 'identity'), 'Unsupported feed encoding')
        stream = gzip.GzipFile(fileobj=response) if encoding == 'gzip' else response
        result = parse_feed(stream, now, isp, preview=preview)
        require(response.length in (None, 0), 'Incomplete feed download')
        # A long response or clock correction can invalidate a previously
        # fresh feed between receiving its headers and using its routes.
        check_age(result['updated'], int(time.time()))
        etag = response.getheader('ETag', '')
        if ETAG.fullmatch(etag):
            result['etag'] = etag
        return result
    finally:
        conn.close()


def atomic(path, value):
    tmp = path.with_suffix('.tmp')
    # Credential and policy changes are rare. Persist the journal before a
    # controller write. The frequently updated feed and status live in tmpfs.
    durable = path.parent != RUN
    try:
        with tmp.open('w') as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(value, stream, sort_keys=True, separators=(',', ':'))
            stream.write('\n')
            if durable:
                stream.flush()
                os.fsync(stream.fileno())
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)
    if durable:
        sync_directory(path.parent)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read(path, missing=None):
    if not path.exists():
        return missing
    require(not path.is_symlink() and path.is_file(), 'Invalid file in StopLiga data')
    return json.loads(path.read_bytes())


def runtime_data(name):
    """Only these two disposable files may be rebuilt after an interrupted write."""
    path = RUN / name
    try:
        if not path.exists() or path.stat().st_size > (1024 * 1024 if name == 'feed.json' else 4096):
            return None
        data = read(path)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or type(data.get('checked')) is not int:
        return None
    return data


def cached_feed(profile, now):
    old = runtime_data('feed.json')
    if not old or old.get('profile') != profile:
        return None
    hosts = old.get('hosts')
    etag = old.get('etag')
    if (type(old.get('updated')) is not int or old['updated'] > now + 300
            or type(old.get('blocked')) is not bool
            or not isinstance(hosts, list) or len(hosts) > MAX_HOSTS
            or (hosts and not old['blocked'])
            or (etag is not None and (not isinstance(etag, str) or not ETAG.fullmatch(etag)))):
        return None
    # Canonical destinations are strictly increasing. Check this in one pass
    # without allocating a second list and a set of up to 16,384 addresses.
    previous = ''
    try:
        for host in hosts:
            if public_host(host) != host or host <= previous:
                return None
            previous = host
    except Problem:
        return None
    return old


@contextmanager
def locked():
    RUN.mkdir(mode=0o700, exist_ok=True)
    require(not RUN.is_symlink() and RUN.is_dir(), 'Unsafe runtime directory')
    with (RUN/'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


NAME = 'StopLiga'
PREFIX = '/proxy/network'
ID = re.compile(r'[A-Za-z0-9_-]{1,80}')
DIGEST = re.compile('[a-f0-9]{64}')
MAC = re.compile(r'[0-9a-f]{2}(?::[0-9a-f]{2}){5}')
COLLECTIONS = ('/v2/api/site/{}/trafficroutes', '/api/s/{}/rest/trafficroute')


def client_mac(value):
    return (isinstance(value, str) and MAC.fullmatch(value) and
            not int(value[:2], 16) & 1 and value != '00:00:00:00:00:00')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def digest(obj):
    """Match existing journal hashes without buffering a whole large policy."""
    entries = obj.get('ip_addresses') if isinstance(obj, dict) else None
    if not isinstance(entries, list) or len(entries) <= 256:
        return hashlib.sha256(canonical(obj)).hexdigest()

    # Keep the canonical JSON encoder for keys, values and each array batch.
    # Only the outer separators and brackets cross batch boundaries.
    result = hashlib.sha256(b'{')
    for index, key in enumerate(sorted(obj)):
        if index:
            result.update(b',')
        result.update(canonical(key))
        result.update(b':')
        if key != 'ip_addresses':
            result.update(canonical(obj[key]))
            continue
        result.update(b'[')
        for start in range(0, len(entries), 256):
            if start:
                result.update(b',')
            result.update(memoryview(canonical(entries[start:start + 256]))[1:-1])
        result.update(b']')
    result.update(b'}')
    return result.hexdigest()


def key_value(text):
    require(isinstance(text, str) and re.fullmatch('[!-~]{12,1024}', text), 'Enter a local UniFi API key')
    return text


def identifier(value):
    require(isinstance(value, str) and ID.fullmatch(value), 'Unsupported UniFi identifier')
    return value


EXTERNAL = ('controller', 'site_id', 'gateway')
PRIVATE = tuple(map(ip.ip_network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7')))


def private_address(address):
    require(any(address in net for net in PRIVATE), 'Use a private controller address on your LAN or VPN')


def controller_url(value):
    """Canonical HTTPS origin. /api explicitly selects direct Network instead of the OS proxy."""
    from urllib.parse import urlsplit
    error = 'Enter https:// plus the controller host and optional port, without a login or page path'
    require(isinstance(value, str) and 0 < len(value) <= 300 and value.isascii()
            and value.isprintable() and not re.search(r'[\s@\\?#%]', value), error)
    try:
        parts = urlsplit(value)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise Problem(error) from None
    require(parts.scheme == 'https' and host and parts.path in ('', '/', '/proxy/network', '/proxy/network/',
            '/api', '/api/') and port != 0, error)
    try:
        address = ip.ip_address(host)
    except ValueError:
        labels = host.split('.')
        require(len(host) <= 253 and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', item)
                for item in labels) and re.search('[a-z]', labels[-1])
                and not re.fullmatch(r'(?:0x[a-f0-9]+|\d+)(?:\.(?:0x[a-f0-9]+|\d+))*', host)
                and labels[-1] != 'localhost', error)
    else:
        private_address(address)
        host = f'[{address}]' if address.version == 6 else str(address)
    require(parts.netloc.lower() == host + (f':{port}' if port else ''), error)
    return 'https://' + host + (f':{port}' if port and port != 443 else '') + (
        '/api' if parts.path.rstrip('/') == '/api' else '')


def private_socket(address, timeout, source_address, *, preferred=None):
    """Keep the original TLS hostname, but only connect to a checked DNS result."""
    candidates = socket.getaddrinfo(*address, type=socket.SOCK_STREAM)
    require(candidates and source_address is None, 'Cannot resolve the external controller')
    for _, _, _, _, peer in candidates:
        private_address(ip.ip_address(peer[0]))
    # Prefer the last verified peer only if it is still in this DNS answer.
    # Reserve an attempt for the other family even with many A or AAAA records.
    candidates = list(dict.fromkeys(candidates))
    if preferred:
        candidates.sort(key=lambda result: result[-1] != preferred)
    for index, result in enumerate(candidates):
        if result[0] != candidates[0][0]:
            candidates.insert(1, candidates.pop(index))
            break
    candidates = candidates[:4]
    deadline = time.monotonic() + timeout
    for index, (family, kind, proto, _, peer) in enumerate(candidates):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            sock = socket.socket(family, kind, proto)
        except OSError:
            # A private AAAA answer can coexist with a disabled IPv6 stack.
            continue
        try:
            # A silent first address must leave time for the rest. TLS and
            # HTTP keep their normal timeout once a TCP connection succeeds.
            sock.settimeout(remaining / (len(candidates) - index))
            sock.connect(peer)
            sock.settimeout(timeout)
            return sock
        except OSError:
            sock.close()
    raise Problem('Cannot reach the controller over HTTPS. Check its address and port')


def connect_controller(controller='', pin='', *, preferred=None):
    """A first visit to an external controller fetches the certificate only."""
    host, port = '127.0.0.1', 443
    if controller:
        from urllib.parse import urlsplit
        parsed = urlsplit(controller_url(controller))
        host, port = parsed.hostname, parsed.port or 443
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(host, port, context=context, timeout=8)
    if controller:
        if preferred:
            from functools import partial
            conn._create_connection = partial(private_socket, preferred=preferred)
        else:
            conn._create_connection = private_socket
    try:
        conn.connect()
        conn.auto_open = False
        cert = conn.sock.getpeercert(binary_form=True)
        require(cert, 'Missing UniFi certificate')
        fingerprint = hashlib.sha256(cert).hexdigest()
        require(not pin or fingerprint == pin,
                'Controller certificate changed. Verify the fingerprint and reconnect the API key' if controller
                else 'Local certificate changed. Verify the gateway and reconnect the API key')
        return conn, fingerprint
    except BaseException:
        conn.close()
        raise


def mac_address(value):
    if isinstance(value, str):
        value = value.lower().replace('-', ':')
        if re.fullmatch('[a-f0-9]{12}', value):
            value = ':'.join(value[i:i+2] for i in range(0, 12, 2))
        if client_mac(value):
            return value
    raise Problem('Could not verify the gateway MAC address')


def gateway_mac():
    """Read the hardware identity before installation or service startup, never an interface alias."""
    import subprocess
    for args in (['ubnt-device-info', 'summary'], ['ubnt-tools', 'hwaddr']):
        try:
            raw = subprocess.check_output(args, timeout=4, stderr=subprocess.DEVNULL, text=True)
        except (OSError, subprocess.SubprocessError, UnicodeError):
            continue
        if args[0] == 'ubnt-tools':
            return mac_address(raw.strip())
        matches = re.findall(r'^[ \t]*(?:Default |Base )?MAC(?: address)?[ \t]*:[ \t]*(\S+)[ \t]*$',
                             raw, re.MULTILINE | re.IGNORECASE)
        if matches:
            values = {mac_address(item) for item in matches}
            require(len(values) == 1, 'Multiple gateway identities. Check the device in UniFi')
            return values.pop()
    raise Problem('Cannot read the gateway hardware MAC. Check the gateway model')


def validate(data):
    fields = {'site', 'vpn', 'clients', 'isp', 'pin', 'existing'}
    require(isinstance(data, dict) and set(data) in (fields, fields.union(EXTERNAL)),
            'Incomplete StopLiga settings')
    if 'controller' in data:
        require(controller_url(data['controller']) == data['controller'], 'Invalid controller address')
        identifier(data['site_id'])
        require(client_mac(data['gateway']), 'Invalid gateway identity')
    identifier(data['site'])
    identifier(data['vpn'])
    require(isinstance(data['pin'], str) and DIGEST.fullmatch(data['pin']), 'Invalid controller certificate')
    require(isinstance(data['isp'], str) and re.fullmatch(r'[\w .+-]{0,40}', data['isp']), 'Invalid ISP')
    addresses = data['clients']
    require(isinstance(addresses, list) and len(addresses) <= 64
            and all(client_mac(m) for m in addresses)
            and len(addresses) == len(set(addresses)), 'Invalid or duplicate client MAC address')
    existing = data['existing']
    if existing is not None:
        require(isinstance(existing, dict) and set(existing) == {'id', 'signature'}
                and isinstance(existing['signature'], str) and DIGEST.fullmatch(existing['signature']),
                'Invalid existing route details')
        identifier(existing['id'])
    return dict(data, clients=sorted(addresses), isp=data['isp'].strip())


class Unsupported(Exception):
    """Only these explicit HTTP responses permit trying another API."""


class RetiredCollection(Unsupported):
    """Network explicitly rejected the retired trafficroute collection."""


class Controller:
    """Only send credentials on the TLS connection whose certificate was checked."""

    def __init__(self, key, pin='', controller=''):
        self._key = key_value(key)
        if controller:
            require(isinstance(pin, str) and DIGEST.fullmatch(pin), 'Verify the controller certificate first')
            require(controller_url(controller) == controller, 'Invalid controller address')
        self.controller = controller
        self.peer = None
        self.prefix = '' if controller.endswith('/api') else PREFIX
        self.pin = pin
        self.csrf = ''

    def request(self, method, path, body=None, *, updated=None):
        require(path.startswith(('/api/', '/v2/api/')) and '..' not in path, 'Invalid UniFi endpoint')
        conn, self.pin = connect_controller(self.controller, self.pin, preferred=self.peer)
        try:
            if self.controller:
                self.peer = conn.sock.getpeername()
            headers = {'Accept': 'application/json', 'X-API-Key': self._key, 'Authorization': 'Bearer ' + self._key}
            if self.csrf:
                headers['X-CSRF-Token'] = self.csrf
            if body is not None:
                headers['Content-Type'] = 'application/json'
            payload = None if body is None else json.dumps(body, separators=(',', ':')).encode()
            # TLS setup and encoding a large policy can outlast the feed.
            # Only raise ExpiredFeed before handing the request to HTTP.
            if updated is not None:
                check_age(updated, int(time.time()))
            conn.request(method, self.prefix + path, payload, headers)
            del payload
            response = conn.getresponse()
            if response.status in (401, 403):
                raise Denied('UniFi rejected the key or its permissions. Check the local integration')
            # Network 11.1.65 returns this exact reply for the retired legacy
            # collection. It is not evidence that the v2 inventory is empty.
            if (response.status == 400 and method == 'GET'
                    and re.fullmatch(r'/api/s/[A-Za-z0-9_-]{1,80}/rest/trafficroute', path)):
                raw = response.read(1025)
                if (len(raw) <= 1024 and response.length in (None, 0)
                        and json.loads(raw) == {'meta': {'rc': 'error', 'msg': 'api.err.InvalidObject'}, 'data': []}):
                    raise RetiredCollection
            if method == 'GET' and response.status in (404, 405, 501):
                raise Unsupported
            require(response.status in (200, 201, 204), f'UniFi returned HTTP {response.status}')
            self.csrf = response.getheader('X-CSRF-Token', self.csrf)
            raw = response.read(8 * 1024 * 1024 + 1)
            require(len(raw) <= 8 * 1024 * 1024 and response.length in (None, 0), 'Incomplete UniFi response')
            if not raw and method != 'GET':
                return None
            obj = json.loads(raw)
            if isinstance(obj, dict):
                meta = obj.get('meta', {})
                require(isinstance(meta, dict) and meta.get('rc') in (None, 'ok'), 'UniFi rejected the request')
            return obj
        finally:
            conn.close()

    def records(self, path):
        data = self.request('GET', path)
        if isinstance(data, dict):
            rows = data.get('data')
            for source in (data, data.get('meta', {}), data.get('pagination', {})):
                require(isinstance(source, dict), 'Invalid UniFi metadata')
                for name in ('total', 'totalCount', 'total_count'):
                    if name in source:
                        require(isinstance(rows, list) and type(source[name]) is int
                                and source[name] == len(rows), 'Partial UniFi inventory')
                require(not any(source.get(k) for k in ('next', 'nextPage', 'nextPageToken', 'hasMore',
                                                         'has_more', 'offset')),
                        'Partial UniFi inventory')
        else:
            rows = data
        require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows), 'Invalid UniFi inventory')
        return rows


def record_id(row):
    require(not row.get('_id') or not row.get('id') or row['_id'] == row['id'],
            'Conflicting UniFi resource IDs. Check the policy table')
    return identifier(row.get('_id') or row.get('id'))


def named(row):
    return any(isinstance(v, str) and v.strip().casefold() == NAME.casefold()
               for v in (row.get('description'), row.get('name'), row.get('desc')))


def find_route(api, site, expected=None, *, missing=False, absent_from=None, idle=None):
    """Never infer absence from an API error or lose a saved route identity."""
    first = None
    checked = set()
    for template in COLLECTIONS:
        path = template.format(identifier(site))
        # Only an unbound idle check can skip the retired fallback, and only
        # after a complete v2 read in this call. Never cache a route inventory.
        if (first and template == COLLECTIONS[1] and idle is not None
                and idle.get('instance') and network_instance() == idle['instance']):
            idle['reused'] = True
            break
        try:
            rows = api.records(path)
        except RetiredCollection:
            if first and idle is not None:
                idle['retired'] = True
            continue
        except Unsupported:
            continue
        checked.add(path)
        first = first or path
        candidates = [r for r in rows if named(r) or (expected and expected in (r.get('_id'), r.get('id')))]
        require(len(candidates) <= 1, 'Multiple StopLiga routes found. Check the UniFi policy table')
        if candidates:
            row = candidates[0]
            require(named(row) and (not expected or record_id(row) == expected),
                    'The StopLiga route changed identity. No route changes made')
            return path, row
    require(first, 'No supported UniFi policy route API found')
    require(not absent_from or absent_from in checked, 'Cannot confirm removal on the previous UniFi API')
    require(not expected or missing, 'Saved StopLiga route missing. Check the UniFi policy table')
    return first, None


def vpn_clients(api, site):
    rows = api.records('/api/s/' + identifier(site) + '/rest/networkconf')
    clients = {}
    for row in rows:
        if row.get('purpose') != 'vpn-client':
            continue
        uid = record_id(row)
        require(uid not in clients, 'Duplicate VPN client ID')
        # Some Network versions only return the administrative flag. Any
        # explicit negative connection signal takes precedence over that flag.
        positive = {'true', '1', 'yes', 'on', 'enabled', 'connected', 'up', 'online', 'active'}
        flags = [str(row[k]).strip().lower() for k in ('enabled', 'connected', 'is_connected') if k in row]
        states = {re.sub(r'[ _-]+', '_', str(row[k]).strip().lower()) for k in ('status', 'state') if k in row}
        negative = {'disconnected', 'disconnecting', 'connecting', 'reconnecting', 'disabled', 'offline',
                    'down', 'failed', 'error', 'stopped', 'inactive', 'false', '0', 'off', 'no',
                    'not_connected', 'not_running', 'unavailable', 'paused', 'pending'}
        # all([]) is true. An ID and name alone are not evidence of availability.
        available = (bool(flags or states & positive) and all(f in positive for f in flags)
                     and not states & negative)
        clients[uid] = {'name': label(row.get('name'), uid), 'available': available}
    return clients


def label(value, fallback):
    if not isinstance(value, str) or not value.isprintable() or not value.strip():
        return fallback
    return value.strip()[:58]


def make_route(config, hosts, enabled):
    require(0 < len(hosts) <= MAX_HOSTS, 'A policy route needs at least one valid destination')
    entries = [destination(public_host(addr)) for addr in hosts]
    return policy(config, ordered_destinations(entries), enabled)


def destination(addr):
    return dict(ip_or_subnet=addr, ip_version='v6' if ':' in addr else 'v4', ports=[], port_ranges=[])


def ordered_destinations(entries):
    entries.sort(key=lambda e: e['ip_or_subnet'])
    previous = None
    for entry in entries:
        addr = entry['ip_or_subnet']
        require(addr != previous, 'Repeated destinations in StopLiga policy')
        previous = addr
    return entries


def policy(config, entries, enabled):
    targets = [{'type': 'CLIENT', 'client_mac': mac} for mac in config['clients']]
    return dict(description=NAME, enabled=enabled, network_id=config['vpn'], matching_target='IP',
                ip_addresses=entries, target_devices=targets or [{'type': 'ALL_CLIENTS'}],
                kill_switch_enabled=False, next_hop='', domains=[], ip_ranges=[], regions=[])


def normalize(row):
    """Only plain IP policies are eligible. Do not edit linked lists or custom rules."""
    require(isinstance(row, dict) and row.get('description') == NAME and row.get('matching_target') == 'IP'
            and all(row.get(k) in (None, '', NAME) for k in ('name', 'desc'))
            and type(row.get('enabled')) is bool and not row.get('kill_switch_enabled')
            and not any(row.get(k) for k in ('domains', 'ip_ranges', 'regions', 'next_hop', 'destination',
                                              'destinations', 'schedule', 'ports', 'port_ranges'))
            and not any('matchinglist' in k.lower().replace('_', '') and v for k, v in row.items()),
            'Unsupported or customized StopLiga policy. Check UniFi first')
    clients = []
    targets = row.get('target_devices')
    require(isinstance(targets, list) and 0 < len(targets) <= 64, 'Unsupported policy targets')
    if not (len(targets) == 1 and isinstance(targets[0], dict) and targets[0].get('type') == 'ALL_CLIENTS'):
        for target in targets:
            require(isinstance(target, dict) and target.get('type') == 'CLIENT'
                    and isinstance(target.get('client_mac'), str) and client_mac(target['client_mac'].lower()),
                    'Unsupported policy targets')
            clients.append(target['client_mac'].lower())
    entries = row.get('ip_addresses')
    require(isinstance(entries, list) and 0 < len(entries) <= MAX_HOSTS, 'Unsupported route destinations')
    normalized = []
    for entry in entries:
        require(isinstance(entry, dict) and not entry.get('ports') and not entry.get('port_ranges'),
                'Port-specific policies cannot be managed')
        addr = public_host(entry.get('ip_or_subnet'))
        canonical = destination(addr)
        require(entry.get('ip_version') in (None, canonical['ip_version']),
                'Unexpected address family in StopLiga policy')
        # Reuse an incoming entry only when every field matches our payload.
        # Never forward controller metadata or change the original list order.
        normalized.append(entry if entry == canonical else canonical)
    require(len(set(clients)) == len(clients), 'Repeated clients in StopLiga policy')
    config = {'vpn': identifier(row.get('network_id')), 'clients': sorted(clients)}
    return policy(config, ordered_destinations(normalized), row['enabled'])


def clients(api, site):
    result = {}
    for device in api.records('/api/s/' + identifier(site) + '/stat/sta'):
        mac = str(device.get('mac', '')).lower()
        if client_mac(mac):
            result[mac] = label(device.get('name') or device.get('hostname'), 'Device')
    return result


def preview():
    feed = download('', preview=True)
    return {'blocked': feed['blocked'], 'count': len(feed['hosts']), 'providers': feed['providers']}


def local_site(api):
    sites = api.records('/api/self/sites')
    require(len(sites) == 1, 'Expected one local UniFi console site')
    return identifier(sites[0].get('name'))


def controller_sites(api):
    rows = api.records('/api/self/sites')
    require(rows and len(rows) <= 512, 'Use an API key scoped to the gateway site')
    sites, names, ids = [], set(), set()
    for row in rows:
        site, uid = identifier(row.get('name')), record_id(row)
        require(site not in names and uid not in ids, 'Duplicate UniFi site. Check the controller')
        names.add(site)
        ids.add(uid)
        sites.append(dict(site=site, site_id=uid, name=label(row.get('desc'), site)))
    return sites


def target(config):
    """Certificate rotation must preserve the controller, API mode, site ID and hardware."""
    return {k: config[k] for k in EXTERNAL} if 'controller' in config else {}


def external_api(key, data):
    require(isinstance(data.get('controller'), str) and data['controller']
            and controller_url(data['controller']) == data['controller'], 'Invalid controller address')
    return Controller(key, data['pin'], data['controller'])


def verify_gateway(api, data):
    site, uid = identifier(data['site']), identifier(data['site_id'])
    require(any(s['site'] == site and s['site_id'] == uid for s in controller_sites(api)),
            'The selected site changed or is unavailable. Check the controller and API key')
    mac = data['gateway']
    require(client_mac(mac), 'Invalid gateway identity')
    # Scope the inventory read to the adopted hardware, even on a single-site controller.
    prefix = '/api/s/' + site + '/stat/'
    try:
        rows = api.records(prefix + 'device/' + mac)
    except Unsupported:
        rows = api.records(prefix + 'device-basic')
    matches = []
    for row in rows:
        try:
            found = mac_address(row.get('mac'))
        except Problem:
            continue
        if found == mac:
            matches.append(row)
    error = 'This site does not have the selected gateway online and adopted. Check the site and devices'
    require(len(matches) == 1, error)
    row = matches[0]
    require(row.get('type') in ('ugw', 'uxg') and row.get('adopted') is True
            and row.get('disabled', False) is False and row.get('site_id', uid) == uid
            and type(row.get('state')) is int and row['state'] == 1, error)
    if 'model' in row:
        require(isinstance(row['model'], str) and re.fullmatch(
            r'(?:UNIFI[-_ ]?)?(?:(?:UXG|(?:NEXT[-_ ]?GEN[-_ ]?)?GATEWAY)[-_ ]?FIBER|UXGA6AA|UXGF)',
            row['model'], re.ASCII | re.IGNORECASE), error)


def discover(key, pin='', site='', *, managed=False, external=None, reconnect=False):
    info = {}
    if external is not None:
        info = dict(controller=external['controller'], site_id=identifier(external['site_id']), gateway=gateway_mac())
        require(external.get('gateway', info['gateway']) == info['gateway'], 'Gateway hardware changed')
        api = external_api(key, external)
        verify_gateway(api, dict(info, site=site))
    else:
        api = Controller(key, pin)
    if external is None and (not site or reconnect):
        site = local_site(api)
    if reconnect:
        return dict(info, site=site, pin=api.pin)
    vpns = vpn_clients(api, site)
    require(any(v['available'] for v in vpns.values()), 'Connect a VPN client in UniFi Network before setup')
    path, row = find_route(api, site)
    existing = None
    if row:
        route = normalize(row)
        require(managed or not route['enabled'], 'Stop your old sync and disable its StopLiga route in UniFi first')
        existing = dict(id=record_id(row), signature=digest(route))
    return {**info, 'pin': api.pin, 'site': site, 'vpns': vpns, 'existing': existing,
            'api': 'v2' if path.startswith('/v2/') else 'legacy'}


def settings(raw):
    obj = json.loads(raw)
    if obj is None:
        return None
    require(isinstance(obj, dict) and set(obj) == {'active', 'key'}, 'Invalid StopLiga configuration')
    return {'active': validate(obj['active']), 'key': key_value(obj['key'])}


def saved():
    require(CONFIG.is_file() and not CONFIG.is_symlink() and CONFIG.stat().st_mode & 0o077 == 0,
            'Missing or unsafe StopLiga configuration')
    return settings(CONFIG.read_bytes())


def binding():
    path = WORK/'route.json'
    if not path.exists() and not path.is_symlink():
        return None
    require(not path.is_symlink(), 'Unsafe policy record. Review StopLiga before continuing')
    owner = read(path)
    error = 'Incomplete policy record. Review StopLiga before continuing'
    require(isinstance(owner, dict) and {'original', 'id', 'site', 'verified'} <= owner.keys(), error)
    identifier(owner['site'])
    if owner['verified'] is not None:
        require(owner['id'] is not None and isinstance(owner['verified'], str)
                and DIGEST.fullmatch(owner['verified']), error)
    if 'pending' in owner:
        require(isinstance(owner['pending'], str) and DIGEST.fullmatch(owner['pending']), error)
    require(owner['verified'] or owner.get('pending'), error)
    if owner['id'] is not None:
        identifier(owner['id'])
    return owner


def remember(state):
    if state is None:
        (WORK/'route.json').unlink(missing_ok=True)
        sync_directory(WORK)
    else:
        atomic(WORK/'route.json', state)


def revision():
    return hashlib.sha256(CONFIG.read_bytes()).hexdigest()


def snapshot():
    cfg = saved()
    owner = binding()
    return dict(revision=revision(), settings=cfg['active'] if cfg else None,
                route=owner.get('id') if owner else None, adopted=bool(owner and owner.get('original')),
                status=runtime_data('status.json') or {})


def current(api, config, *, removing=False, idle=None):
    """Match both ID and last verified contents before any policy write."""
    owner = binding()
    if owner:
        require(owner.get('site') == config['site'], 'The configured site changed')
        require(owner.get('target', {}) == target(config), 'The policy belongs to a different controller')
        require(owner.get('path') in tuple(template.format(config['site']) for template in COLLECTIONS),
                'Invalid saved policy endpoint. Review StopLiga before continuing')
        # A partial journal must never turn an imported policy into a route
        # that the application is allowed to delete.
        prior = config.get('existing')
        original = owner['original']
        if prior or original is not None:
            require(prior and prior['id'] == owner['id'] and isinstance(original, dict)
                    and original.get('enabled') is False and digest(original) == prior['signature'],
                    'Original policy record does not match the reviewed import. No changes made')
        require(owner.get('id') or removing, 'Unconfirmed creation. Inspect StopLiga in UniFi before retrying')
    path, row = find_route(api, config['site'], owner['id'] if owner else None, missing=removing,
                           absent_from=owner.get('path') if removing and owner else None,
                           idle=None if owner or removing or config.get('existing') else idle)
    if not owner:
        require(not config.get('existing'), 'Original policy record missing. Check the UniFi policy table')
        require(row is None, 'A StopLiga route already exists. Review it in the wizard')
        return path, None, None
    if row is None:
        require(not owner.get('original'), 'Original route is missing. Check UniFi first')
        return path, None, owner
    require(owner.get('id'), 'Unconfirmed creation. Review the disabled policy in UniFi before removing it')
    route = normalize(row)
    del row
    signature = digest(route)
    require(signature in (owner['verified'], owner.get('pending')),
            'Policy changed outside StopLiga. Review it in UniFi before continuing')
    if 'pending' in owner or owner.get('path') != path:
        owner.pop('pending', None)
        owner.update(verified=signature, path=path)
        remember(owner)
    return path, route, owner


def verify_write(api, config, owner):
    path, observed = find_route(api, config['site'], owner['id'])
    observed = normalize(observed)
    signature = digest(observed)
    require(signature == owner['pending'], 'Policy readback differs. Check the StopLiga route in UniFi')
    owner.update(verified=owner.pop('pending'), path=path)
    remember(owner)


def verify_external_write(api, owner):
    """Recheck the adopted gateway and the policy before an external mutation."""
    if 'target' not in owner:
        return
    verify_gateway(api, dict(owner['target'], site=owner['site']))
    # Site and device discovery require separate HTTPS requests. A policy
    # may have appeared or changed while waiting for those replies.
    path, row = find_route(api, owner['site'], owner['id'])
    require(path == owner['path'], 'UniFi policy API changed. Retry after Network is ready')
    if owner['id'] is None:
        require(row is None, 'A StopLiga policy appeared. Review it in UniFi before continuing')
    else:
        require(digest(normalize(row)) == owner['verified'],
                'Policy changed outside StopLiga. Review it in UniFi before continuing')


def write_policy(api, method, path, owner, body, updated):
    """Journal a write and cancel only a known unsent, expired request."""
    verify_external_write(api, owner)
    if updated is None:
        # Disabling or restoring a policy never requires a live feed.
        remember(owner)
        return api.request(method, path, body)
    check_age(updated, int(time.time()))
    remember(owner)
    try:
        check_age(updated, int(time.time()))
        return api.request(method, path, body, updated=updated)
    except ExpiredFeed:
        # No request was sent. Restore the verified journal, or remove the
        # placeholder for a creation that never reached the controller.
        owner.pop('pending')
        remember(owner if owner['id'] is not None else None)
        raise


def put(api, config, owner, desired, *, updated=None):
    # Save both valid hashes around the PUT. A lost reply can be reconciled
    # without replaying writes blindly or trusting a different controller.
    owner['pending'] = digest(desired)
    write_policy(api, 'PUT', owner['path'] + '/' + identifier(owner['id']), owner, desired, updated)
    verify_write(api, config, owner)


def create(api, config, path, desired, *, updated):
    # Never POST an enabled policy. Verify the new ID and full policy first.
    initial = dict(desired, enabled=False)
    owner = dict(site=config['site'], path=path, id=None, original=None, verified=None, pending=digest(initial))
    if 'controller' in config:
        owner['target'] = target(config)
    try:
        response = write_policy(api, 'POST', path, owner, initial, updated)
    except Denied:
        # A 401/403 is a definitive refusal. A timeout or lost reply still
        # leaves the pending record in place to prevent a duplicate POST.
        remember(None)
        raise
    if isinstance(response, dict) and 'data' in response:
        response = response['data']
    if isinstance(response, list) and len(response) == 1:
        response = response[0]
    require(isinstance(response, dict), 'Creation not confirmed. Inspect UniFi before retrying')
    owner['id'] = record_id(response)
    del response
    remember(owner)
    verify_write(api, config, owner)
    return owner


def reconcile(api, config, hosts, *, updated=None):
    path, row, owner = current(api, config)
    if hosts:
        # current() has validated and normalized every address and verified
        # the policy against the journal. Reuse those entries only on an
        # exact match, still comparing the VPN, clients and enabled state.
        entries = row['ip_addresses'] if row else ()
        if len(entries) == len(hosts) and all(e['ip_or_subnet'] == h for e, h in zip(entries, hosts)):
            desired = policy(config, entries, True)
        else:
            del entries  # Let del row release the old destinations before PUT and readback.
            desired = make_route(config, hosts, True)
        if not owner:
            owner = create(api, config, path, desired, updated=updated)
    elif row and row['enabled']:
        desired = dict(row, enabled=False)
    else:
        return False
    changed = desired != row
    if changed:
        del row
        put(api, config, owner, desired, updated=updated)
    # Inventory and readback can outlast the feed even without a new PUT.
    if hosts and updated is not None:
        check_age(updated, int(time.time()))
    return changed


def relinquish(api, config):
    """Restore a reviewed import. Delete only a route created by this installation."""
    if not binding():
        # If cleanup stopped after restoring an import, accept only an exact
        # match for the original disabled policy. Never guess its prior state.
        prior = config.get('existing')
        if prior:
            _, row = find_route(api, config['site'], prior['id'])
            require(digest(normalize(row)) == prior['signature'], 'Cannot confirm the original policy in UniFi')
        else:
            # Do not silently leave a live policy behind if its file vanished.
            _, row = find_route(api, config['site'])
            require(row is None, 'StopLiga policy without a saved ID. Review it in UniFi before removing the app')
        return
    _, row, owner = current(api, config, removing=True)
    if row and owner['original']:
        original = normalize(owner['original'])
        if row != original:
            put(api, config, owner, original)
    elif row:
        if row['enabled']:
            put(api, config, owner, dict(row, enabled=False))
        # The disable readback can discover a different supported API.
        path = owner['path']
        verify_external_write(api, owner)
        api.request('DELETE', path + '/' + identifier(owner['id']))
        _, after = find_route(api, config['site'], owner['id'], missing=True, absent_from=path)
        require(after is None, 'UniFi did not confirm removal. Retry before uninstalling')
    remember(None)


def client(obj, *, scheduled=False):
    config = obj['active']
    if 'controller' not in config:
        return Controller(obj['key'], config['pin'])
    # The sandbox cannot run ubnt-device-info. Its ExecCondition checks the
    # hardware on startup. A manual operation must repeat that check itself.
    if not scheduled:
        require(gateway_mac() == config['gateway'], 'Gateway hardware changed. Check the saved site')
    api = external_api(obj['key'], config)
    verify_gateway(api, config)
    return api


def discard_uncommitted_import():
    # An interrupted first setup may have saved the disabled original before
    # committing a credential. No controller writes are possible at this point.
    owner = binding()
    if owner:
        original = owner.get('original')
        require(isinstance(original, dict) and original.get('enabled') is False and 'pending' not in owner
                and owner.get('verified') == digest(original), 'Unresolved policy. Review the saved state first')
        remember(None)


def configure(request):
    """The installer sends the key via stdin after confirmation, never in the payload archive."""
    require(isinstance(request, dict) and request.get('revision') == revision(),
            'Settings changed. Reopen StopLiga')
    old = saved()
    new = validate(request['new'])
    if old:
        previous = old['active']
        require(target(previous) == target(new) and previous['site'] == new['site'],
                'Remove the existing configuration before changing controller or site')
        require(previous['pin'] == new['pin'] or
                (request.get('reconnect') is True and request.get('key')),
                'Verify the controller certificate and reconnect the API key')
    key = key_value(request.get('key') or (old or {}).get('key'))
    obj = dict(active=new, key=key)
    api = client(obj)
    if request.get('reconnect') is True:
        # Keep cleanup possible even when the previous VPN has been removed.
        require(old and new == dict(old['active'], pin=new['pin'])
                and ('controller' in new or local_site(api) == new['site']),
                'Reconnecting cannot change the site or policy')
        atomic(CONFIG, obj)
        return
    if not old and not binding():
        (WORK/'removing').unlink(missing_ok=True)
    require(not (WORK/'removing').exists(), 'Finish removing the previous configuration first')
    vpns = vpn_clients(api, new['site'])
    require(vpns.get(new['vpn'], {}).get('available'), 'Your selected UniFi VPN is unavailable')
    if old:
        require(new['site'] == old['active']['site'] and new['existing'] == old['active']['existing'],
                'Changing the managed route requires clearing the previous configuration')
        current(api, new)
    else:
        discard_uncommitted_import()
        path, row = find_route(api, new['site'])
        prior = new['existing']
        if prior:
            require(row and record_id(row) == prior['id'], 'The selected policy changed. Reopen StopLiga')
            original = normalize(row)
            require(not original['enabled'] and digest(original) == prior['signature'],
                    'Existing policy is active or changed. Review it first')
            owner = dict(site=new['site'], path=path, id=prior['id'], original=original, verified=digest(original))
            if 'controller' in new:
                owner['target'] = target(new)
            remember(owner)
        else:
            require(row is None, 'A StopLiga policy appeared. Reopen setup to review it')
    try:
        atomic(CONFIG, obj)
    except Exception:
        if not old and not saved():
            remember(None)
        raise
    (RUN/'feed.json').unlink(missing_ok=True)
    (RUN/'status.json').unlink(missing_ok=True)


def clear(request=None, *, keep=False):
    if request is not None:
        require(request.get('revision') == revision(), 'Settings changed. Reopen StopLiga')
    obj = saved()
    if obj:
        if keep:
            # Missing local ownership is not proof that the policy is off.
            reconcile(client(obj), obj['active'], [])
            (RUN/'suspended').touch(mode=0o600)
        else:
            # A power loss after DELETE must not make the worker recreate the policy.
            marker = WORK/'removing'
            atomic(marker, True)
            relinquish(client(obj), obj['active'])
            atomic(CONFIG, None)
    else:
        discard_uncommitted_import()
    if not keep:
        (WORK/'removing').unlink(missing_ok=True)
        sync_directory(WORK)
    for item in ('feed.json', 'status.json'):
        (RUN/item).unlink(missing_ok=True)


def message(exc):
    if isinstance(exc, Problem):
        return str(exc)
    if isinstance(exc, Unsupported):
        return 'UniFi Network API unavailable. Check the controller address, API path and Network version'
    return 'Connection or response error. Check Network and the local API key'


ERRORS = (OSError, EOFError, zlib.error, http.client.HTTPException, ValueError, TypeError, KeyError, Unsupported,
          OverflowError, RecursionError)


def completed_check(feed, now, grace=STARTUP_GRACE):
    """Return a recent status only when the matching policy check finished."""
    if (not feed or not 0 <= now - feed['checked'] < grace
            or not -300 <= now - feed['updated'] <= MAX_AGE):
        return None
    status = runtime_data('status.json')
    if (status is not None and 'warning' not in status and
            isinstance(feed.get('cycle'), str) and status.get('cycle') == feed['cycle'] and
            status['checked'] == feed['checked'] and status.get('updated') == feed['updated'] and
            status.get('blocked') is feed['blocked'] and type(status.get('routed')) is int and
            status['routed'] == len(feed['hosts'])):
        return status


def network_instance():
    """Optional systemd hint. Older gateways keep the full discovery path."""
    try:
        token = os.readlink('/run/systemd/units/invocation:unifi.service')
    except OSError:
        return None
    return token if re.fullmatch('[0-9a-f]{32}', token) and token != '0' * 32 else None


def idle_check(api, config, previous, status):
    """Keep reading the policy table without logging a known invalid object every 20 minutes."""
    if 'controller' in config:
        # A local systemd invocation cannot identify a remote Network restart.
        current(api, config)
        return
    now = status['checked']
    previous = previous or {}
    absent = previous.get('absent')
    instance = network_instance()
    retired = previous.get('legacy_checked')
    if previous.get('network_run') != instance:
        absent = None
    if not (instance and type(retired) is int and type(absent) is int
            and 0 <= retired <= absent <= previous['checked'] <= now < retired + 86400):
        retired = None
    if type(absent) is not int or not 0 <= now - absent < MAX_AGE:
        hint = {'instance': instance if retired is not None else None}
        current(api, config, idle=hint)
        require(network_instance() == instance,
                'Network restarted during the policy check. Retry after Network is ready')
        absent = now
        if not hint.get('reused'):
            retired = now if hint.get('retired') and instance else None
    status['absent'] = absent
    if instance:
        status['network_run'] = instance
    if retired is not None:
        status['legacy_checked'] = retired


def sync(force=False):
    if (WORK/'removing').exists():
        return 'Removal pending. Check the policy and retry Remove configuration'
    obj = saved()
    if not obj:
        return 'Not configured'
    config = obj['active']
    now = int(time.time())
    status = dict(checked=now, routed=None)
    old = None
    try:
        api = client(obj, scheduled=True) if 'controller' in config and not force else client(obj)
        try:
            path = RUN/'feed.json'
            profile = digest(config)
            old = cached_feed(profile, now)
            # The worker already sleeps between checks. Only merge back-to-back
            # startup requests so a manual sync cannot skip the next full cycle.
            if not force and completed_check(old, now):
                return summary()
            feed = download(config['isp'], old)
            require(not old or feed['updated'] >= old['updated'], 'Feed timestamp moved backwards')
            # Two manual checks may share a second. A crash between writing
            # the feed and committing the policy must invalidate the old status.
            status['cycle'] = os.urandom(8).hex()
            atomic(path, dict(feed, profile=profile, checked=now, cycle=status['cycle']))
            hosts = feed['hosts']
            status.update(blocked=feed['blocked'], updated=feed['updated'])
        except ERRORS:
            hosts = []
            status['warning'] = 'Feed unavailable, invalid or stale'
        if hosts:
            try:
                vpns = vpn_clients(api, config['site'])
            except ERRORS:
                # Network can deny access to the VPN inventory while still
                # allowing the app to turn off its own verified route.
                hosts = []
                status['warning'] = 'Cannot verify the VPN client. Check Network and the key'
            else:
                if not vpns.get(config['vpn'], {}).get('available'):
                    hosts = []
                    status['warning'] = 'VPN client disabled, missing or offline'
        if hosts:
            try:
                status['changed'] = reconcile(api, config, hosts, updated=feed['updated'])
            except ExpiredFeed:
                hosts = []
                status['warning'] = 'Feed unavailable, invalid or stale'
        if not hosts:
            if config.get('existing') or binding():
                # Re-read the policy even after a late expiry. A concurrent
                # manual edit must still prevent us from disabling it.
                status['changed'] = reconcile(api, config, hosts)
            else:
                # A missing journal can mean either a new installation or a lost
                # policy ID. Only reuse a recent absence across complete idle ticks.
                # Always check again on manual sync, edit or an interrupted write.
                previous = None if force or 'warning' in status else completed_check(old, now, INTERVAL + 120)
                idle_check(api, config, previous if previous and not old['hosts'] else None, status)
        status['routed'] = len(hosts)
    except ERRORS as exc:
        status['warning'] = message(exc)
    atomic(RUN/'status.json', status)
    return summary()


def summary():
    if (WORK/'removing').exists():
        return 'Removal pending. Check the policy and retry Remove configuration'
    status = runtime_data('status.json')
    if not status:
        return 'Waiting for first check' if saved() else 'Not configured'
    if not 0 <= int(time.time()) - status['checked'] <= INTERVAL + 120:
        return 'Last check out of date. Review the StopLiga service'
    when = time.strftime('%H:%M:%S', time.localtime(status['checked']))
    routed = status.get('routed')
    invalid = 'Incomplete last check. Run Sync now'
    if 'warning' in status:
        if not isinstance(status['warning'], str) or not status['warning'].isprintable():
            return invalid
        action = 'Routing off' if type(routed) is int and routed == 0 else 'Routing unconfirmed'
        return f"{action} · {status['warning']} · {when}"
    if (type(routed) is not int or not 0 <= routed <= MAX_HOSTS or type(status.get('blocked')) is not bool
            or (routed and not status['blocked'])):
        return invalid
    noun = 'destination' if routed == 1 else 'destinations'
    return (f'{routed} {noun} · VPN policy active' if routed
            else 'No matching destinations · policy off' if status['blocked'] else 'No active blocks · policy off'
            ) + ' · ' + when


def scheduled_sync():
    """Retry a tick that landed inside the manager's switch or rollback."""
    import signal
    for delay in (0, 3, 6, 12, 24):
        if delay:
            # Never keep the policy lock while waiting for the manager.
            time.sleep(delay)
        with locked():
            if ((RUN/'suspended').exists() or not (ROOT/'enabled').is_file()
                    or (WORK/'removing').exists()):
                return
            if not (ROOT/'pending').exists():
                if delay:
                    signal.alarm(105)
                sync(False)
                return
    # An interrupted upgrade needs Repair. Leave the policy alone and let
    # the service resume its regular schedule instead of polling forever.


def main(args):
    import signal
    signal.alarm(105)
    if args == ['certificate']:
        controller = controller_url(json.loads(sys.stdin.buffer.read(1024))['controller'])
        conn, pin = connect_controller(controller)
        conn.close()
        print(json.dumps(dict(controller=controller, pin=pin)))
    elif args == ['sites']:
        params = json.loads(sys.stdin.buffer.read(8192))
        api = external_api(params['key'], params)
        print(json.dumps(dict(sites=controller_sites(api))))
    elif args == ['inspect']:
        params = json.loads(sys.stdin.buffer.read(8192))
        key = key_value(params['key'])
        external = any(k in params for k in (*EXTERNAL, 'site', 'pin'))
        if external:
            require({'controller', 'site', 'site_id', 'pin'} <= params.keys(),
                    'Incomplete external controller settings')
        print(json.dumps(discover(key, site=params['site'] if external else '',
                                  external=params if external else None, reconnect=params.get('reconnect') is True)))
    elif args == ['devices']:
        params = json.loads(sys.stdin.buffer.read(8192))
        if params.get('key'):
            if any(k in params for k in EXTERNAL):
                require('controller' in params, 'Incomplete external controller settings')
            api = client(dict(active=params, key=params['key']))
            site = params['site']
        else:
            obj = saved()
            api, site = client(obj), obj['active']['site']
        print(json.dumps(clients(api, site)))
    elif args == ['preview']:
        print(json.dumps(preview()))
    elif len(args) in (2, 3) and args[0] == '--identity' and args[1] in ('local', 'external'):
        obj = settings(Path(args[2]).read_bytes()) if len(args) == 3 else saved()
        if obj:
            external = args[1] == 'external'
            require(('controller' in obj['active']) == external,
                    'StopLiga settings do not match this gateway management mode')
            if external:
                require(obj['active']['gateway'] == gateway_mac(),
                        'StopLiga settings do not belong to this external gateway')
    elif len(args) == 2 and args[0] == '--check':
        settings(Path(args[1]).read_bytes())
    elif args == ['status']:
        print('StopLiga · ' + summary())
    elif args == ['tick']:
        scheduled_sync()
    else:
        with locked():
            if args == ['info']:
                print(json.dumps(snapshot()))
            elif args == ['options']:
                obj = saved()
                require(obj, 'Configure StopLiga first')
                data = obj['active']
                print(json.dumps(discover(obj['key'], data['pin'], data['site'], managed=True,
                                          external=data if 'controller' in data else None)))
            elif args == ['edit']:
                configure(json.loads(sys.stdin.buffer.read(16384)))
                print('StopLiga · ' + sync(True))
            elif args == ['clear']:
                clear(json.loads(sys.stdin.buffer.read(1024)))
            elif args in (['remove'], ['suspend']):
                clear(keep=args == ['suspend'])
            elif args == ['sync']:
                print('StopLiga · ' + sync(True))
            else:
                raise Problem('Unknown StopLiga action')


if __name__ == '__main__':
    os.umask(0o077)
    try:
        main(sys.argv[1:])
    except KeyboardInterrupt:
        sys.exit(130)
    except ERRORS as exc:
        sys.exit('StopLiga · ' + message(exc))
