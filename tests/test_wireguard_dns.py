"""Offline IPv4 WireGuard server tests with synthetic links, rules and AdGuard data."""
import base64
from contextlib import redirect_stdout
from copy import deepcopy
import io
import ipaddress
import json
from pathlib import Path
import shlex
import tempfile
import unittest
from unittest.mock import patch

from gateway import lan, movistar


PRIMARY = '10.86.0.1'
SERVER = '10.97.1.1'
PORT = 12553
LAN = dict(dev='br0', addr=PRIMARY + '/24', src='10.86.0.0/24', zone='UBIOS_LAN_LOCAL_USER')
PROFILE = b"""http:
  address: 127.0.0.1:13000
users: []
dns:
  bind_hosts:
    - 127.0.0.1
    - 10.86.0.1
  port: 12553
  allowed_clients:
    - 127.0.0.1/32
    - 10.86.0.0/24
  disallowed_clients: []
  serve_plain_dns: true
  upstream_dns:
    - 127.0.0.1:40599
filtering:
  protection_enabled: true
user_rules:
  - '||dns-healthcheck.test^'
schema_version: 35
"""


def link(device, host, kind='wireguard'):
    flags = ['UP', 'POINTOPOINT'] if kind == 'wireguard' else ['UP', 'BROADCAST']
    return dict(ifname=device, flags=flags, linkinfo={'info_kind': kind},
                addr_info=[dict(family='inet', local=host, prefixlen=24)])


def public_key(index):
    return base64.b64encode(bytes([index]) * 32).decode()


class Gateway:
    """A small in-memory firewall. Reject unexpected reads and any change to UniFi chains."""

    def __init__(self):
        self.links = [link('br0', PRIMARY, 'bridge'), link('wgsrv1', SERVER)]
        self.keys = {'wgsrv1': public_key(1)}
        self.routes = [dict(dst='default', dev='eth9')]
        self.listeners = {(p, endpoint) for p in lan.PROTOS
                          for endpoint in ('0.0.0.0:53', f'{PRIMARY}:{PORT}')}
        self.filter = {'INPUT': [['-j', 'UBIOS_INPUT_JUMP']],
                       'UBIOS_INPUT_JUMP': [['-j', lan.HOOK]],
                       lan.HOOK: [['-i', 'br0', '-j', LAN['zone']],
                                  ['-i', 'wgsrv+', '-j', lan.WG_ZONE]],
                       lan.WG_ZONE: [['-j', 'ACCEPT']]}
        self.nat = {'PREROUTING': [['-j', 'UBIOS_PREROUTING_JUMP']]}
        self.changes = []
        self.failure = None

    def add_server(self):
        self.links.append(link('wgsrv2', '10.97.2.1'))
        self.keys['wgsrv2'] = public_key(2)

    @property
    def guards(self):
        return [r for r in self.filter['INPUT'] if r[-1] == 'DROP']

    @property
    def redirects(self):
        return [r for r in self.nat['PREROUTING'] if 'DNAT' in r]

    def command(self, *args, **kwargs):
        if args == ('ip', '-j', '-d', '-4', 'addr', 'show'):
            return json.dumps(self.links)
        if args == ('ip', '-j', '-4', 'route', 'show', 'table', 'all'):
            return json.dumps(self.routes)
        if len(args) == 4 and args[:2] == ('wg', 'show') and args[3] == 'public-key':
            return self.keys[args[2]] + '\n'
        if args == ('ss', '-H', '-4', '-lntu'):
            return '\n'.join(f'{p} LISTEN 0 64 {endpoint} *:*' for p, endpoint in self.listeners)
        if args == ('systemctl', '--no-block', 'try-restart', 'ucgf-adguard.service'):
            return ''
        raise AssertionError(args)

    def ipt(self, table, action, *args, absent=False):
        rules = {'filter': self.filter, 'nat': self.nat}[table]
        if action == '-S':
            return '\n'.join(shlex.join(['-A', chain, *rule])
                             for chain, rows in rules.items() if not args or args == (chain,)
                             for rule in rows)
        chain, *fields = args
        if action == '-C' and absent:
            return '' if fields in rules[chain] else None
        if (table, chain) not in (('nat', 'PREROUTING'), ('filter', 'INPUT')):
            raise AssertionError((table, action, args))
        if self.failure and self.failure(table, action, fields):
            raise RuntimeError('Simulated rule error')
        self.changes.append((table, action, fields))
        if action == '-I':
            rules[chain].insert(0, fields)
        elif action == '-A':
            rules[chain].append(fields)
        elif action == '-D':
            rules[chain].remove(fields)
        else:
            raise AssertionError(action)
        return ''


class WireGuardCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.config = self.root / 'agh/AdGuardHome.yaml'
        self.config.parent.mkdir(mode=0o700)
        self.scope = self.root / 'wg-dns.json'
        self.journal = self.root / 'wg-dns-pending'
        self.fw = Gateway()
        self.mock(lan, 'D', self.root)
        self.mock(lan, 'FILE', self.root / 'lan.json')
        self.mock(lan.sp, 'run', side_effect=AssertionError('No host commands'))
        self.mock(lan.socket, 'socket', side_effect=AssertionError('No network access'))
        self.command = self.mock(lan, 'command', side_effect=self.fw.command)
        self.ipt = self.mock(lan, 'ipt', side_effect=self.fw.ipt)
        self.retire = self.mock(lan, 'retire_udp')
        lan.write_private(self.config, PROFILE)
        lan.write_private(lan.FILE, json.dumps([LAN]).encode())
        lan.write_private(self.root / 'address', LAN['addr'].encode())
        lan.write_private(self.root / 'ports.conf', f'{PORT} 13000 13443\n'.encode())
        self.row = lan.wg_inventory()[0]
        self.command.reset_mock()

    def mock(self, *args, **kwargs):
        ctx = patch.object(*args, **kwargs)
        self.addCleanup(ctx.stop)
        return ctx.start()

    def apply(self, selection):
        plan = json.dumps(selection)
        lan.wg_settings('check', plan)
        lan.wg_settings('stage', plan)
        lan.wg_settings('verify')
        lan.wg_settings('commit')

    def cli(self, operation, *args):
        with redirect_stdout(io.StringIO()) as output:
            lan.wg_command('wg-dns-' + operation, args)
        return output.getvalue().strip()

    def start(self, rows=None):
        rows = [self.row] if rows is None else rows
        self.apply(rows)
        self.cli('guard')
        state = lan.wg_watch(rows, None, True)
        self.assertEqual(state[2], {r['id'] for r in rows})
        return state


class Discovery(WireGuardCase):
    def test_no_server_skips_firewall_sockets_and_key_reads(self):
        self.fw.links.pop()
        self.assertEqual(json.loads(self.cli('info'))['servers'], [])
        self.command.assert_called_once_with('ip', '-j', '-d', '-4', 'addr', 'show')
        self.ipt.assert_not_called()

    def test_server_name_kind_and_flags_are_all_required(self):
        for name in ('wgclt1', 'wg0', 'tlprt0', 'wgsrv', 'wgsrv1x', 'wgsrv+', 'wgsrv12345678901'):
            with self.subTest(name=name):
                self.fw.links[1] = link(name, SERVER)
                self.assertEqual(lan.wg_inventory(), [])
        for changes in (dict(flags=['UP']), dict(flags=['POINTOPOINT']), dict(flags='UP,POINTOPOINT'),
                        dict(linkinfo={'info_kind': 'bridge'}), dict(linkinfo={})):
            with self.subTest(changes=changes):
                self.fw.links[1] = dict(link('wgsrv1', SERVER), **changes)
                self.assertEqual(lan.wg_inventory(), [])

    def test_only_single_address_on_distinct_network_with_live_lan_owner(self):
        br, wg = self.fw.links
        for links in ([wg], [br, wg, dict(br, ifname='br4')],
                      [dict(br, flags=[]), wg], [link('br0', PRIMARY), wg],
                      [br, wg, link('br2', '10.97.1.30', 'bridge')],
                      [br, dict(wg, addr_info=[])], [br, dict(wg, addr_info=wg['addr_info'] * 2)]):
            with self.subTest(links=links):
                self.fw.links = links
                self.assertEqual(lan.wg_inventory(), [])
        self.fw.links = [br, wg, wg]
        with self.assertRaises(ValueError):
            lan.wg_inventory()

    def test_every_default_route_and_multipath_hop_is_checked(self):
        for dev in ('wgsrv1', 'br0'):
            for route in (dict(dst='default', dev=dev, table=234),
                          dict(dst='0.0.0.0/0', nexthops=[dict(dev='eth9'), dict(dev=dev)]),
                          dict(dst='default', multipath=[dict(dev=dev), dict(dev='eth9')])):
                with self.subTest(route=route):
                    self.fw.routes = [route]
                    self.assertEqual(lan.wg_inventory(), [])
        self.fw.routes = [dict(dst='default', multipath=[dict(dev='eth8'), dict(dev='eth9')])]
        self.assertEqual(lan.wg_inventory(), [self.row])

    def test_incomplete_forwarding_route_is_not_evidence_of_a_safe_server(self):
        for route in (dict(dst='default'), dict(dst='default', nhid=7),
                      dict(dst='default', nexthops=[]),
                      dict(dst='default', nexthops=[dict(dev='eth9'), {}])):
            with self.subTest(route=route):
                self.fw.routes = [route]
                self.assertEqual(lan.wg_inventory(), [])
        self.fw.routes = [dict(dst='default', type=t)
                          for t in ('prohibit', 'unreachable', 'blackhole', 'throw')]
        self.assertEqual(lan.wg_inventory(), [self.row])

    def test_only_public_identity_is_read_and_it_is_not_logged_or_exported(self):
        raw = self.cli('info')
        self.assertNotIn(self.fw.keys['wgsrv1'], raw)
        key_calls = [c.args for c in self.command.call_args_list if c.args[0] == 'wg']
        self.assertEqual(key_calls, [('wg', 'show', 'wgsrv1', 'public-key')])
        self.fw.keys['wgsrv1'] = public_key(3)
        self.assertNotEqual(lan.wg_inventory()[0]['id'], self.row['id'])
        for key in ('', '(none)', 'unavailable', public_key(1) + '\nextra'):
            self.fw.keys['wgsrv1'] = key
            self.assertEqual(lan.wg_inventory(), [])

    def test_saved_records_reject_ambiguous_names_scopes_and_extra_fields(self):
        for addr in ('10.97.1.1/15', '10.97.1.1/31', '10.97.1.1/32', '10.97.1.255/24',
                     '10.97.1.0/24', '192.0.2.1/24', 'fd12::1/64', '10.97.1.1/255.255.255.0'):
            with self.subTest(addr=addr), self.assertRaises(ValueError):
                lan.wg_decode(json.dumps([dict(self.row, addr=addr)]))
        other = dict(self.row, dev='wgsrv2', id='b' * 64, addr='10.97.2.1/24')
        for record in (dict(other, extra=True), dict(other, dev='wgclt1'), dict(other, id='A' * 64),
                       dict(other, dev=self.row['dev']), dict(other, id=self.row['id']),
                       dict(other, addr='10.97.1.129/25')):
            with self.subTest(record=record), self.assertRaises(ValueError):
                lan.wg_decode(json.dumps({'paused': [self.row, record]}))
        values = json.dumps([self.row])
        for raw in ('[]', 'null', '{"paused":[]}', '{"paused":' + values + ',"paused":' + values + '}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                lan.wg_decode(raw)


class Selection(WireGuardCase):
    def test_failed_connection_tracking_check_stops_activation_before_writes(self):
        revision = lan.wg_report()['revision']
        self.retire.side_effect = ValueError('Connection tracking unavailable')
        with self.assertRaises(ValueError):
            lan.wg_plan(revision, self.row['id'])
        self.assertFalse(self.fw.changes or self.scope.exists() or self.journal.exists())
        self.assertEqual(self.config.read_bytes(), PROFILE)

    def test_preview_is_read_only_and_checks_the_native_udp_transition(self):
        report = lan.wg_report()
        plan = self.cli('plan', report['revision'], self.row['id'])
        self.assertEqual(json.loads(plan), [self.row])
        self.assertEqual(self.cli('added', plan), self.row['id'])
        self.retire.assert_called_once_with(ipaddress.IPv4Network('10.97.1.0/24'),
                                            SERVER, SERVER, 53, check=True)
        self.assertEqual(self.config.read_bytes(), PROFILE)
        self.assertFalse(self.scope.exists())
        self.assertFalse(self.fw.changes)

    def test_reject_unknown_duplicate_unchanged_or_multiple_changes(self):
        self.fw.add_server()
        first, second = lan.wg_inventory()
        revision = lan.wg_report()['revision']
        for ids in ((), ('f' * 64,), (first['id'], first['id']), (first['id'], second['id'])):
            with self.subTest(ids=ids), self.assertRaises(ValueError):
                lan.wg_plan(revision, *ids)
        self.apply([first])
        revision = lan.wg_report()['revision']
        with self.assertRaises(ValueError):
            lan.wg_plan(revision, second['id'])
        self.retire.assert_not_called()

    def test_revision_invalidated_by_rekey_and_policy_change(self):
        revision = lan.wg_report()['revision']
        self.fw.keys['wgsrv1'] = public_key(3)
        with self.assertRaisesRegex(ValueError, 'changed'):
            lan.wg_plan(revision, self.row['id'])
        self.fw.keys['wgsrv1'] = public_key(1)
        self.fw.filter[lan.WG_ZONE].insert(0, ['-j', 'DROP'])
        with self.assertRaisesRegex(ValueError, 'changed'):
            lan.wg_plan(revision, self.row['id'])
        with self.assertRaises(ValueError):
            lan.wg_plan(lan.wg_report()['revision'], self.row['id'])
        self.retire.assert_not_called()

    def test_disconnected_server_remains_removable_with_local_dns_off(self):
        lan.FILE.unlink()
        with self.assertRaises(ValueError):
            lan.wg_plan(lan.wg_report()['revision'], self.row['id'])
        self.apply([self.row])
        self.fw.links.pop()
        report = lan.wg_report()
        server, = report['servers']
        self.assertTrue(server['selected'])
        self.assertFalse(server['active'] or server['available'])
        self.assertEqual(lan.wg_plan(report['revision']), '[]')
        self.assertEqual(self.cli('added', '[]'), '')
        self.retire.assert_not_called()

    def test_new_opt_in_cannot_resume_a_server_paused_at_startup(self):
        self.fw.add_server()
        first, second = lan.wg_inventory()
        self.apply({'paused': [first]})
        report = lan.wg_report()
        self.assertTrue(report['enabled'])
        self.assertFalse(report['servers'][1]['available'])
        with self.assertRaises(ValueError):
            lan.wg_plan(report['revision'], first['id'], second['id'])
        self.assertFalse(lan.wg_saved())
        self.retire.assert_not_called()

    def test_remove_one_paused_server_keeps_the_other_paused(self):
        self.fw.add_server()
        rows = lan.wg_inventory()
        self.apply({'paused': rows})
        lan.FILE.unlink()
        revision = lan.wg_report()['revision']
        plan = lan.wg_plan(revision, self.row['id'])
        self.assertEqual(json.loads(plan), {'paused': [self.row]})
        self.assertEqual(self.cli('added', plan), '')
        self.assertEqual(self.config.read_bytes(), PROFILE)

    def test_status_requires_both_adguard_listeners_and_all_rules(self):
        self.start()
        self.cli('verify', self.row['id'])
        for proto in lan.PROTOS:
            endpoint = (proto, f'{PRIMARY}:{PORT}')
            self.fw.listeners.remove(endpoint)
            with self.subTest(proto=proto), self.assertRaises(ValueError):
                self.cli('verify', self.row['id'])
            self.fw.listeners.add(endpoint)
        self.fw.nat['PREROUTING'].pop()
        with self.assertRaises(ValueError):
            self.cli('verify', self.row['id'])

    def test_unselected_partial_rule_needs_review(self):
        _, rules = lan.wg_rules(self.row, PORT, ['127.0.0.1', PRIMARY])
        self.fw.nat['PREROUTING'].append(list(rules[0][3:]))
        self.assertFalse(lan.wg_report()['servers'][0]['available'])
        self.assertFalse(self.fw.changes)


class InputPolicy(WireGuardCase):
    chains = ('INPUT', 'UBIOS_INPUT_JUMP', lan.WG_ZONE)

    def tor_chain(self,name='TOR'):
        fw=self.fw.filter
        fw['INPUT'][:0]=[['-j','TOR'],['-j','ALIEN']]
        fw['TOR']=[['-m','set','--match-set',name,'src','-j','TORLOGNDROP']]
        fw['TORLOGNDROP']=[['-m','set','--match-set','TOR_WHITELIST_DST','dst','-j','RETURN'],['-j','DROP']]
        return fw

    def test_tor_sources_never_change_destination(self):
        fw=self.tor_chain()
        with patch.object(lan,'set_type',return_value='hash:ip'):
            state=self.start()
            for rule in self.fw.redirects:
                self.assertIn('-m set ! --match-set TOR src',' '.join(rule))
            self.assertTrue(lan.wg_report()['servers'][0]['active'])
            fw['TOR'].append(['-j','DROP'])
            state=lan.wg_watch([self.row],state,True)
            self.assertFalse(self.fw.redirects)
            fw['TOR'].pop()
            lan.wg_watch([self.row],state,True)
            self.assertEqual(len(self.fw.redirects),2)
            fw['INPUT'].remove(['-j','TOR'])
            lan.wg_cleanup([self.row])
            self.assertFalse(self.fw.redirects)
            self.assertEqual(fw['TORLOGNDROP'][-1],['-j','DROP'])

    def test_tor_requires_verified_source_and_zone(self):
        fw=self.tor_chain()
        for kind in ('','bitmap:port','hash:ip,port'):
            with patch.object(lan,'set_type',return_value=kind):
                self.assertFalse(lan.wg_report()['servers'][0]['available'])
        with patch.object(lan,'set_type',return_value='hash:ip'):
            for index,value in ((3,'other'),(4,'dst'),(6,'other')):
                with patch.dict(fw,{'TOR':deepcopy(fw['TOR'])}):
                    fw['TOR'][0][index]=value
                    self.assertFalse(lan.wg_report()['servers'][0]['available'])
            fw[lan.WG_ZONE]=[['-j','DROP']]
            self.assertFalse(lan.wg_report()['servers'][0]['available'])

    def test_tor_reprovision_replaces_only_exact_redirects(self):
        state=self.start()
        fw=self.tor_chain('TOR4')
        with patch.object(lan,'set_type',return_value='hash:net'):
            for _ in range(3):state=lan.wg_watch([self.row],state,True)
            self.assertEqual(len(self.fw.redirects),2)
            self.assertTrue(all('TOR4' in r for r in self.fw.redirects))
            fw['INPUT'].remove(['-j','TOR'])
            for _ in range(3):state=lan.wg_watch([self.row],state,True)
            self.assertEqual(len(self.fw.redirects),2)
            self.assertFalse(any('TOR4' in r for r in self.fw.redirects))

    def test_external_input_hook_and_geoip_are_rechecked(self):
        fw = self.fw.filter
        fw['INPUT'][:0] = [['-j', 'ts-input'], ['-j', 'ALIEN']]
        fw['ts-input'] = [shlex.split(rule) for rule in (
            '-s 100.100.0.1/32 -i lo -j ACCEPT',
            '-s 100.115.92.0/23 ! -i tailscale0 -j RETURN',
            '-s 100.64.0.0/10 ! -i tailscale0 -j DROP',
            '-i tailscale0 -j ACCEPT',
            '-p udp -m udp --dport 41641 -j ACCEPT')]
        fw['UBIOS_INPUT_JUMP'][:0] = [['-j', 'UBIOS_INPUT_GEOIP_PRECHK'], ['-j','UBIOS_DNS_PBR_JUMP']]
        fw['UBIOS_INPUT_GEOIP_PRECHK'] = [['-i','eth8','-j','UBIOS_GEOIP']]
        state = self.start()
        self.assertEqual(len(self.fw.redirects), 2)
        for key in ('ts-input','UBIOS_INPUT_GEOIP_PRECHK'):
            fw[key].append(['-p','udp','-m','udp','--dport','53','-j','DROP'])
            state = lan.wg_watch([self.row], state, True)
            self.assertFalse(self.fw.redirects)
            fw[key].pop()
            state = lan.wg_watch([self.row], state, True)
            self.assertEqual(len(self.fw.redirects), 2)

    def test_unverified_pre_hooks_cannot_authorize_dns(self):
        fw = self.fw.filter
        fw['INPUT'].insert(0,['-j','private_chain'])
        for text in ('-j ACCEPT','-j private_chain','-j nested','-i wgsrv+ -j UNKNOWN',
                     '-p tcp -m tcp --dport 53 -j ACCEPT', '-j DROP'):
            fw['private_chain'] = [shlex.split(text)]
            row, = lan.wg_report()['servers']
            self.assertFalse(row['available'], text)
            self.assertNotIn('private_chain', row['reason'])

    def honeypot(self):
        destination = '10.86.0.17/32'
        self.fw.filter.update({
            'UBIOS_INPUT_JUMP': [['-j', 'UBIOS_HONEYPOT_FILTER'], ['-j', 'UBIOS_DNS_PBR_JUMP'],
                                 ['-j', lan.HOOK]],
            'UBIOS_HONEYPOT_FILTER': [['-j', 'HONEYPOT_INPUT']],
            'HONEYPOT_INPUT': [
                ['-d', destination, '-p', 'udp', '-m', 'udp', '--dport', '53', '-j', 'ACCEPT'],
                ['-d', destination, '-p', 'tcp', '-m', 'multiport', '--dports',
                 '23,21,1433,25,110,8000,2222,445', '-j', 'ACCEPT'],
                ['-d', destination, '-j', 'DROP'],
            ],
        })
        self.fw.nat.update({
            'UBIOS_PREROUTING_JUMP': [['-j', 'UBIOS_HONEYPOT_NAT']],
            'UBIOS_HONEYPOT_NAT': [['-j', 'HONEYPOT_PREROUTING']],
            'HONEYPOT_PREROUTING': [
                ['-d', destination, '-p', 'tcp', '-m', 'tcp', '--dport', port,
                 '-j', 'DNAT', '--to-destination', '10.86.0.17:' + translated]
                for port, translated in (('22', '2222'), ('80', '8000'))
            ],
        })

    def test_native_honeypot_is_preserved_including_its_own_dns_listener(self):
        self.honeypot()
        original = deepcopy((self.fw.filter, self.fw.nat))
        server, = json.loads(self.cli('info'))['servers']
        self.assertTrue(server['available'], server['reason'])
        self.assertFalse(self.fw.changes)
        self.start()
        self.assertEqual(len(self.fw.redirects), 2)
        self.cli('clear')
        self.assertEqual((self.fw.filter, self.fw.nat), original)

    def test_child_only_honeypot_changes_invalidate_a_warm_watcher(self):
        self.honeypot()
        rows = [self.row]
        state = self.start()
        guards = deepcopy(self.fw.guards)
        for rule in self.fw.filter['HONEYPOT_INPUT']:
            for dest in (SERVER, PRIMARY):
                with self.subTest(rule=rule, dest=dest):
                    state = lan.wg_watch(rows, state, True)
                    self.assertIs(lan.wg_watch(rows, state, True), state)
                    original = rule[1]
                    rule[1] = dest + '/32'
                    state = lan.wg_watch(rows, state, True)
                    self.assertFalse(state[2] or self.fw.redirects)
                    self.assertEqual(self.fw.guards, guards)
                    rule[1] = original
                    state = lan.wg_watch(rows, state, True)
                    self.assertEqual(len(self.fw.redirects), 2)
        self.assertFalse(any('ACCEPT' in rule for _, _, rule in self.fw.changes))

    def test_missing_ambiguous_or_overlapping_honeypot_is_unavailable(self):
        self.honeypot()
        for chain, rules in (
            ('UBIOS_HONEYPOT_FILTER', []),
            ('UBIOS_HONEYPOT_FILTER', [['-j', 'OTHER']]),
            ('UBIOS_HONEYPOT_FILTER', [['-j', 'HONEYPOT_INPUT'], ['-j', 'DROP']]),
            ('HONEYPOT_INPUT', []),
            ('HONEYPOT_INPUT', [['-j', 'DROP']]),
            ('HONEYPOT_INPUT', [['!', '-d', '10.86.0.17/32', '-j', 'DROP']]),
            ('HONEYPOT_INPUT', [['-d', '10.86.0.16/28', '-j', 'DROP']]),
            ('HONEYPOT_INPUT', [['-d', '10.97.1.9/32', '-j', 'DROP']]),
            ('HONEYPOT_INPUT', [['-d', '10.86.0.17/32', '-j', 'OTHER']]),
            ('HONEYPOT_INPUT', [['-d', 'unknown', '-j', 'DROP']]),
        ):
            with self.subTest(chain=chain, rules=rules), patch.dict(self.fw.filter, {chain: rules}):
                row, = json.loads(self.cli('info'))['servers']
                self.assertFalse(row['available'])
                self.assertIn('input policy', row['reason'])
                self.assertNotIn('10.', row['reason'])
        self.assertFalse(self.fw.changes)

    def test_native_dns_translation_still_takes_priority_under_honeypot(self):
        self.honeypot()
        rule = ['-d', SERVER + '/32', '-p', 'udp', '-m', 'udp', '--dport', '53',
                '-j', 'DNAT', '--to-destination', '10.86.0.17:53']
        state = self.start()
        self.fw.nat['HONEYPOT_PREROUTING'].append(rule)
        state = lan.wg_watch([self.row], state, True)
        self.assertFalse(self.fw.redirects or state[2])
        self.assertEqual(self.fw.nat['HONEYPOT_PREROUTING'].pop(), rule)
        lan.wg_watch([self.row], state, True)
        self.assertEqual(len(self.fw.redirects), 2)

    def test_zone_logging_options_do_not_replace_a_real_grant(self):
        hooks = self.fw.filter[lan.HOOK]
        hooks.insert(0, shlex.split('-j NFLOG --nflog-group 12 --nflog-prefix "Zone counter"'))
        hooks.insert(1, shlex.split('-i wgsrv+ -j LOG --log-prefix "WireGuard"'))
        hooks.insert(2, shlex.split('! -d 224.0.0.0/4 -i br8 -m set --match-set UBIOS_guard src -j DROP'))
        row, = json.loads(self.cli('info'))['servers']
        self.assertTrue(row['available'], row['reason'])
        for rule in ('! -i br8 -j OTHER', '! -d 224.0.0.0/4 -i wgsrv+ -j OTHER',
                     '-i wgsrv+ -j UNKNOWN', '-j RETURN'):
            with self.subTest(rule=rule), patch.dict(self.fw.filter, {lan.HOOK: [*hooks, shlex.split(rule)]}):
                row, = json.loads(self.cli('info'))['servers']
                self.assertFalse(row['available'])
        hooks.pop()
        row, = json.loads(self.cli('info'))['servers']
        self.assertFalse(row['available'])
        self.assertFalse(self.fw.changes)

    def test_native_observers_and_unrelated_traffic_leave_dns_available(self):
        examples = (
            '-j LOG --log-prefix "VPN input " --log-level 6',
            '-j NFLOG --nflog-prefix "-j"',
            '-j LOG --log-prefix "-g"',
            '-m limit --limit 3/min --limit-burst 4 -j NFLOG --nflog-group 4 --nflog-prefix "Client log"',
            '-i lo -j ACCEPT',
            '-p udp -m udp --sport 68 --dport 67 -j ACCEPT',
            '-p icmp -m icmp --icmp-type 8 -j ACCEPT',
            '-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT',
            '-m state --state RELATED,ESTABLISHED -j ACCEPT',
            '-s 10.97.1.15/32 -j REJECT --reject-with icmp-port-unreachable',
            '-m set --match-set UBIOS_quarantine src -j DROP',
            '! -d 224.0.0.0/4 -m set --match-set UBIOS_guard src -j DROP',
            '-i wgsrv2 -j SECOND_VPN',
            '-s 10.97.1.0/24 -d 10.86.0.1/32 -i br+ -j OTHER_ZONE',
            '! -d 224.0.0.0/4 -i br8 -m set --match-set UBIOS_guard src -j DROP',
            '! -s 10.86.0.0/24 ! -d 224.0.0.0/4 -i br8 -j OTHER_ZONE',
            '-s 10.97.1.0/24 -d 10.86.0.1/32 -i wan-mstv -j UAS2I_0123456789abcdef',
        )
        for chain in self.chains:
            for text in examples:
                with self.subTest(chain=chain, rule=text):
                    rules = self.fw.filter[chain]
                    with patch.dict(self.fw.filter, {chain: [shlex.split(text), *rules]}):
                        row, = json.loads(self.cli('info'))['servers']
                        self.assertTrue(row['available'], row['reason'])
        self.assertFalse(self.fw.changes)
        self.retire.assert_not_called()

    def test_movistar_hooks_and_client_blocks_survive_activation_and_cleanup(self):
        # Exercise the actual generated INPUT hooks, including their ownership tags.
        for device in (movistar.TV, movistar.VOICE):
            marker = movistar.MARK + str(movistar.TAGS[device]) + '-0123456789abcdef'
            prefix = movistar.IPT + ['-t', 'filter', '-I', 'INPUT']
            hook, = [cmd[len(prefix):] for cmd in movistar.forwarding(device, {'lans': {}}, marker)
                     if cmd[:len(prefix)] == prefix]
            self.fw.filter['INPUT'].insert(0, hook)
        self.fw.filter['UBIOS_INPUT_JUMP'][:0] = [
            ['-m', 'conntrack', '--ctstate', 'RELATED,ESTABLISHED', '-j', 'ACCEPT'],
            ['-j', 'UBIOS_DNS_PBR_JUMP'],
        ]
        self.fw.filter[lan.WG_ZONE][:0] = [
            ['-j', 'NFLOG', '--nflog-prefix', 'Quarantine'],
            ['!', '-d', '224.0.0.0/4', '-m', 'set', '--match-set', 'UBIOS_guard', 'src', '-j', 'DROP'],
            ['-s', '10.97.1.7/32', '-j', 'DROP'],
        ]
        before = deepcopy((self.fw.filter, self.fw.nat))
        report = json.loads(self.cli('info'))
        self.assertTrue(report['servers'][0]['available'], report['servers'][0]['reason'])
        self.assertEqual(json.loads(self.cli('plan', report['revision'], self.row['id'])), [self.row])
        self.start()
        self.cli('verify', self.row['id'])
        self.assertEqual(len(self.fw.redirects), 2)
        self.cli('clear')
        self.assertEqual((self.fw.filter, self.fw.nat), before)
        for table, _, rule in self.fw.changes:
            self.assertTrue(lan.ipv6_label(rule).startswith('ucgfw-'))
            self.assertEqual(rule[rule.index('-j') + 1], 'DROP' if table == 'filter' else 'DNAT')

    def test_uncertain_or_translation_dependent_rules_still_stop_selection(self):
        examples = (
            '-i wg+ -j CUSTOM', '-i wgsrv1+ -j CUSTOM', '-i wgsrv1 -j CUSTOM',
            '-s 10.97.1.0/24 -d 10.86.0.1/32 -i wgsrv+ -j UAS2I_0123456789abcdef',
            '! -i wan-mstv -j UAS2I_0123456789abcdef',
            '! -d 224.0.0.0/4 ! -i br8 -j OTHER_ZONE',
            '! -d 10.86.0.1/32 -m set --match-set UBIOS_guard src -j DROP',
            '-p tcp -m tcp ! --dport 53 -j ACCEPT',
            '-p udp -m udp --dport 53 -j ACCEPT',
            '-p tcp -m multiport --dports 53 -j ACCEPT',
            f'-p udp -m udp --dport {PORT} -j ACCEPT',
            f'-p tcp -m multiport --dports 443,{PORT} -j ACCEPT',
            f'-d {PRIMARY}/32 -j ACCEPT',
            '-m conntrack --ctstate DNAT -j ACCEPT',
            '-m conntrack --ctstate ESTABLISHED,SNAT -j ACCEPT',
            '-m mark --mark 0x10/0x10 -j ACCEPT',
            '-j UNKNOWN', '-j UAS2I_0123456789abcdef', '-j RETURN',
            '-p udp -m udp --dport 53 -j DROP',
            f'-p tcp -m tcp --dport {PORT} -j REJECT',
        )
        for chain in self.chains:
            for text in examples:
                with self.subTest(chain=chain, rule=text):
                    rules = self.fw.filter[chain]
                    with patch.dict(self.fw.filter, {chain: [shlex.split(text), *rules]}):
                        report = json.loads(self.cli('info'))
                        row, = report['servers']
                        self.assertFalse(row['available'] or row['active'])
                        with self.assertRaises(ValueError):
                            self.cli('plan', report['revision'], self.row['id'])
        self.assertFalse(self.fw.changes)
        self.retire.assert_not_called()

    def test_running_watcher_withdraws_redirects_when_a_native_rule_changes(self):
        self.fw.add_server()
        rows = lan.wg_inventory()
        state = self.start(rows)
        guards = deepcopy(self.fw.guards)
        for chain in self.chains:
            with self.subTest(chain=chain):
                rules = self.fw.filter[chain]
                dhcp = ['-p', 'udp', '-m', 'udp', '--dport', '67', '-j', 'ACCEPT']
                jump = ['-s', '10.97.0.0/16', '-i', 'wgsrv1', '-j', 'FIRST_VPN']
                deny = ['-p', 'udp', '-m', 'udp', '--dport', '53', '-j', 'REJECT']
                with patch.dict(self.fw.filter, {chain: [*rules[:-1], dhcp, rules[-1]]}):
                    state = lan.wg_watch(rows, state, True)
                    self.assertEqual(len(self.fw.redirects), 4)
                    self.fw.filter[chain][-2] = jump
                    state = lan.wg_watch(rows, state, True)
                    self.assertEqual(state[2], {rows[1]['id']})
                    self.assertEqual(len(self.fw.redirects), 2)
                    self.assertTrue(all('wgsrv2' in r for r in self.fw.redirects))
                    self.fw.filter[chain][-2] = deny.copy()
                    state = lan.wg_watch(rows, state, True)
                    self.assertFalse(state[2] or self.fw.redirects)
                    self.assertEqual(self.fw.guards, guards)
                    self.assertEqual(self.fw.filter[chain][-2], deny)
                state = lan.wg_watch(rows, state, True)
                self.assertEqual(len(self.fw.redirects), 4)
        self.assertFalse(any('ACCEPT' in rule for _, _, rule in self.fw.changes))

    def test_safe_exceptions_never_replace_a_native_vpn_grant(self):
        self.fw.filter[lan.WG_ZONE] = [
            ['-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'],
            ['-p', 'icmp', '-j', 'ACCEPT'], ['-i', 'lo', '-j', 'ACCEPT'],
            ['-j', 'LOG', '--log-level', '4'],
        ]
        row, = json.loads(self.cli('info'))['servers']
        self.assertFalse(row['available'])
        self.assertFalse(self.fw.changes)

    def test_rejection_identifies_the_first_rule_without_disclosing_its_contents(self):
        first = ['-s', '10.97.1.47/32', '-j', 'DROP']
        bad = ['-s', '10.97.1.9/32', '-d', PRIMARY + '/32', '-i', 'wgsrv1',
               '-m', 'set', '--match-set', 'UBIOS_personal', 'src',
               '-m', 'comment', '--comment', 'Private office', '-j', 'PRIVATE_POLICY']
        for chain in self.chains:
            with self.subTest(chain=chain):
                rules = [first, bad, ['-j', 'RETURN'], *self.fw.filter[chain]]
                with patch.dict(self.fw.filter, {chain: rules}):
                    row, = json.loads(self.cli('info'))['servers']
                    self.assertFalse(row['available'])
                    reason = row['reason']
                    self.assertIn(chain + ' rule 2', reason)
                    self.assertTrue(reason.isprintable())
                    self.assertLessEqual(len(reason), 256)
                    for private in ('10.97.', PRIMARY, 'wgsrv1', 'personal', 'office', 'private_policy'):
                        self.assertNotIn(private.lower(), reason.lower())
        self.assertFalse(self.fw.changes)


class Firewall(WireGuardCase):
    def ready(self):
        lan.wg_ready(self.row, PORT, PRIMARY, lan.wg_firewall(), lan.wg_sockets())

    def test_direct_or_wildcard_zone_requires_a_unique_unbroken_path(self):
        hook = self.fw.filter[lan.HOOK]
        self.ready()
        hook[-1][1] = 'wgsrv1'
        self.ready()
        for rule in (['-i', 'wgsrv+', '-j', lan.WG_ZONE],
                     ['-i', 'wg+', '-j', LAN['zone']], ['-j', 'RETURN']):
            hook.insert(0, rule)
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                self.ready()
            hook.pop(0)
        self.fw.filter['UBIOS_INPUT_JUMP'] = []
        with self.assertRaises(ValueError):
            self.ready()
        self.fw.filter['INPUT'] = [['-j', lan.HOOK]]
        self.ready()
        hook[-1][-1] = LAN['zone']
        with self.assertRaises(ValueError):
            self.ready()

    def test_client_quarantines_and_unrelated_services_remain_untouched(self):
        client = '10.97.1.20/32'
        rules = [['-s', client, '-j', 'DROP'],
                 ['-i', 'wgsrv1', '-s', client, '-j', 'REJECT'],
                 ['-s', client, '-i', 'wgsrv1', '-j', 'REJECT', '--reject-with', 'icmp-port-unreachable'],
                 ['-m', 'set', '--match-set', 'UBIOS_blocked_clients', 'src', '-j', 'DROP'],
                 ['-p', 'tcp', '--dport', '443', '-j', 'DROP'],
                 ['-i', 'wgclt1', '-j', 'DROP'], ['-j', 'LOG'], ['-j', 'ACCEPT']]
        self.fw.filter[lan.WG_ZONE] = [rule[:] for rule in rules]
        self.start()
        self.assertEqual(self.fw.filter[lan.WG_ZONE], rules)
        self.assertFalse(any('ACCEPT' in rule for _, _, rule in self.fw.changes))

    def test_uncertain_denies_and_dns_only_grants_never_widen_access(self):
        for rule in (['-p', 'udp', '--dport', '53', '-j', 'DROP'],
                     ['-p', 'tcp', '--dport', str(PORT), '-j', 'REJECT'],
                     ['-s', '10.97.1.20/32', '-p', 'udp', '--dport', '53',
                      '-j', 'REJECT', '--reject-with', 'icmp-port-unreachable'],
                     ['-s', '10.97.1.20/32', '-d', SERVER, '-j', 'DROP'],
                     ['!', '-d', PRIMARY, '-j', 'DROP'],
                     ['-m', 'set', '--match-set', 'UBIOS_group', 'dst', '-j', 'DROP'],
                     ['-p', 'udp', '--dport', '53', '-j', 'ACCEPT'],
                     ['-j', 'CUSTOM'], ['-j', 'RETURN']):
            self.fw.filter[lan.WG_ZONE] = [rule, ['-j', 'ACCEPT']]
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                self.ready()
        self.fw.filter[lan.WG_ZONE] = []
        with self.assertRaises(ValueError):
            self.ready()
        self.assertFalse(self.fw.changes)

    def test_native_dns_must_cover_both_protocols_and_this_interface(self):
        self.fw.listeners = {(p, f'{SERVER}%wgsrv1:53') for p in lan.PROTOS}
        self.ready()
        self.fw.listeners.remove(('tcp', f'{SERVER}%wgsrv1:53'))
        for endpoint in ('0.0.0.0%br0:53', f'{PRIMARY}:53', '127.0.0.1:53'):
            self.fw.listeners.add(('tcp', endpoint))
        with self.assertRaises(ValueError):
            self.ready()

    def test_native_dns_paths_always_win_including_nested_chains(self):
        self.fw.nat['UBIOS_PREROUTING_JUMP'] = [['-j', 'VPN_POLICY']]
        for fields in (['-p', 'udp', '--dport', '53'], ['-d', SERVER + '/32'],
                       ['-m', 'mark', '--mark', '0x0/0x10'], ['-m', 'mark', '!', '--mark', '0x1']):
            self.fw.nat['VPN_POLICY'] = [[*fields, '-j', 'REDIRECT']]
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.ready()
        for fields in (['-m', 'mark', '--mark', '0x10/0x10'], ['-i', 'wgclt1'],
                       ['-p', 'tcp', '--dport', '80'], ['-d', PRIMARY + '/32']):
            self.fw.nat['VPN_POLICY'] = [[*fields, '-j', 'REDIRECT']]
            self.ready()

    def test_unknown_nat_order_or_a_similar_label_does_not_establish_ownership(self):
        native = ['-j', 'UBIOS_PREROUTING_JUMP']
        for rows in ([], [native, native], [['-j', 'RETURN'], native], [native, ['-j', 'ACCEPT']],
                     [native, ['-i', 'wgsrv1', '-m', 'comment', '--comment',
                               'ucgfw-n0000000000000000', '-j', 'RETURN']]):
            self.fw.nat['PREROUTING'] = rows
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.ready()
        self.assertFalse(self.fw.changes)

    def test_only_server_dns_is_translated_and_secondary_sockets_are_protected(self):
        hosts = ['127.0.0.1', PRIMARY, '10.86.2.1']
        guards, redirects = lan.wg_rules(self.row, PORT, hosts)
        self.assertEqual(len(redirects), 2)
        self.assertEqual(len({rule[2] for rule in guards + redirects}), len(guards + redirects))
        for proto in lan.PROTOS:
            redirect, = [r for r in redirects if proto in r]
            for option, value in (('-i', 'wgsrv1'), ('-s', '10.97.1.0/24'), ('-d', SERVER + '/32'),
                                  ('--dport', '53'), ('--mark', '0'), ('-j', 'DNAT'),
                                  ('--to-destination', f'{PRIMARY}:{PORT}')):
                self.assertEqual(redirect[redirect.index(option) + 1], value)
            policies = [r for r in guards if proto in r]
            self.assertTrue(all(r[:2] == ('filter', 'INPUT') and r[-1] == 'DROP' and
                                r[r.index('--dport') + 1] == str(PORT) for r in policies))
            self.assertTrue(any(hosts[2] + '/32' in r for r in policies))
            for option, value in (('-i', 'wgsrv1'), ('--ctstate', 'DNAT'),
                                  ('--ctorigdst', SERVER), ('--ctorigdstport', '53')):
                self.assertTrue(any(PRIMARY + '/32' in r and option in r and
                                    r[r.index(option) - 1:r.index(option) + 2] == ('!', option, value)
                                    for r in policies))

    def test_canonical_listing_avoids_per_rule_processes_without_trusting_labels(self):
        def canonical(rule):
            _, chain, _, *args = rule
            # iptables -S emits addresses before interfaces and explicit protocol modules.
            if '-i' in args:
                i = args.index('-i')
                start = i - 1 if i and args[i - 1] == '!' else i
                interface = args[start:i + 2]
                del args[start:i + 2]
                args[args.index('-p'):args.index('-p')] = interface
            if '--mark' in args:
                args[args.index('--mark') + 1] = '0x0'
            i = args.index('--dport')
            args[i:i] = ['-m', args[args.index('-p') + 1]]
            return ['-A', chain, *args]

        rows = [dict(dev=f'wgsrv{i}', addr=f'10.97.{i}.1/24', id=f'{i:064x}') for i in range(1, 9)]
        hosts = ['127.0.0.1'] + [f'10.86.{i}.1' for i in range(16)]
        pairs = [lan.wg_rules(row, PORT, hosts) for row in rows]
        guards = [canonical(r) for rules, _ in pairs for r in rules]
        redirects = [canonical(r) for _, rules in pairs for r in rules]
        lan.wg_protect(rows, PORT, hosts, guards, apply=False)
        for row in rows:
            self.assertTrue(lan.wg_redirects(row, PORT, hosts, redirects))
        self.ipt.assert_not_called()
        for rule in (guards[0], redirects[0]):
            rule[rule.index('--dport') + 1] = '4567'
        with self.assertRaises(ValueError):
            lan.wg_protect(rows, PORT, hosts, guards, apply=False)
        with self.assertRaises(ValueError):
            lan.wg_redirects(rows[0], PORT, hosts, redirects)
        self.assertFalse(self.fw.changes)


class Supervisor(WireGuardCase):
    def watch(self, state, healthy=True):
        return lan.wg_watch([self.row], state, healthy)

    def test_lan_only_watcher_checks_for_vpn_selection_once_without_reading_it(self):
        self.mock(lan, 'healthy')
        policy = self.mock(lan, 'check_policy')
        self.mock(lan.os, 'umask')
        exists = self.mock(lan.os.path, 'lexists', wraps=lan.os.path.lexists)
        read = self.mock(lan, '_ag6_read')
        ticks = []
        def tick(seconds):
            ticks.append(seconds)
            if len(ticks) == 3:
                lan.FILE.unlink()
        self.mock(lan.time, 'sleep', side_effect=tick)
        lan.main('watch')
        self.assertEqual(policy.call_count, 3)
        self.assertEqual(sum(c.args == (self.scope,) for c in exists.call_args_list), 1)
        read.assert_not_called()
        self.command.assert_not_called()
        self.ipt.assert_not_called()

    def test_healthy_cache_does_not_extend_deadline_or_ignore_profile_changes(self):
        state = self.start()
        self.fw.changes.clear()
        self.retire.reset_mock()
        with patch.object(lan.time, 'monotonic', return_value=100) as clock:
            state = self.watch(state)
            with patch.object(lan, 'wg_settings', wraps=lan.wg_settings) as verify:
                self.fw.listeners.add(('udp', '127.0.0.1:49157'))
                clock.return_value += lan.FULL_CHECK_SECONDS - 1
                state = self.watch(state)
                verify.assert_not_called()
                clock.return_value += 1
                state = self.watch(state)
                verify.assert_called_once_with('verify')
            self.assertFalse(self.fw.changes)
            self.retire.assert_not_called()
            self.config.write_bytes(self.config.read_bytes().replace(b'12553', b'12554'))
            self.watch(state)
            self.assertFalse(self.fw.redirects)
            self.assertTrue(self.fw.guards)

    def test_lost_guards_are_repaired_on_two_identical_reloads(self):
        state = self.start()
        expected = len(self.fw.guards)
        self.assertGreater(expected, 0)
        for _ in range(2):
            self.fw.filter['INPUT'] = [['-j', 'UBIOS_INPUT_JUMP']]
            state = self.watch(state)
            self.assertEqual(len(self.fw.guards), expected)
            self.assertEqual(len(self.fw.redirects), 2)

    def test_lost_guards_and_unreadable_inventory_fall_back_together(self):
        state = self.start()
        expected = len(self.fw.guards)
        self.fw.filter['INPUT'] = [['-j', 'UBIOS_INPUT_JUMP']]
        with patch.object(lan, 'wg_inventory', side_effect=RuntimeError('Transient link error')):
            self.watch(state)
        self.assertEqual(len(self.fw.guards), expected)
        self.assertFalse(self.fw.redirects)
        self.assertFalse(any(c.args[0] == 'systemctl' for c in self.command.call_args_list))

    def test_unrepairable_guard_requests_a_nonblocking_pre_bind_check(self):
        state = self.start()
        self.fw.filter['INPUT'].pop(0)
        self.fw.failure = lambda table, action, fields: action == '-I'
        with redirect_stdout(io.StringIO()), self.assertRaises(lan.WireGuardRestart):
            self.watch(state)
        self.command.assert_any_call('systemctl', '--no-block', 'try-restart', 'ucgf-adguard.service')

    def test_startup_rolls_back_partial_guards_without_exposing_a_redirect(self):
        self.apply([self.row])
        self.fw.failure = lambda table, action, fields: action == '-I' and self.fw.guards
        with self.assertRaises(RuntimeError):
            self.cli('guard')
        self.assertFalse(self.fw.guards or self.fw.redirects)
        self.assertEqual(self.fw.filter['INPUT'], [['-j', 'UBIOS_INPUT_JUMP']])

    def test_displaced_guard_is_replaced_under_a_temporary_drop(self):
        state = self.start()
        chain = self.fw.filter['INPUT']
        chain.append(chain.pop(0))
        self.fw.changes.clear()
        self.watch(state)
        self.assertEqual(chain[-1], ['-j', 'UBIOS_INPUT_JUMP'])
        self.assertEqual([action for _, action, _ in self.fw.changes], ['-I', '-D', '-I', '-D'])
        self.assertTrue(lan.ipv6_label(self.fw.changes[0][2]).endswith('-hold'))
        self.assertFalse(any(lan.ipv6_label(rule).endswith('-hold') for rule in chain))

    def test_interrupted_guard_repair_keeps_both_servers_on_the_verified_path(self):
        self.fw.add_server()
        rows = lan.wg_inventory()
        state = self.start(rows)
        rule = lan.wg_rules(rows[0], PORT, ['127.0.0.1', PRIMARY])[0][0]
        chain = self.fw.filter['INPUT']
        chain.remove(list(rule[3:]))
        hold = list(lan.ipv6_spare(rule)[3:])
        chain.insert(0, hold)
        self.retire.reset_mock()
        self.ipt.reset_mock()
        state = lan.wg_watch(rows, state, True)
        self.assertIn(list(rule[3:]), chain)
        self.assertNotIn(hold, chain)
        self.assertEqual(state[2], {r['id'] for r in rows})
        self.assertEqual(len(self.fw.redirects), 4)
        self.retire.assert_not_called()
        self.assertEqual(sum(c.args == ('filter', '-S') for c in self.ipt.call_args_list), 2)

    def test_guard_repair_rechecks_a_policy_changed_during_the_write(self):
        state = self.start()
        self.fw.filter['INPUT'].pop(0)
        def reprovision(table, action, fields):
            if table == 'filter' and action == '-I':
                self.fw.filter[lan.WG_ZONE] = [['-j', 'DROP']]
            return False
        self.fw.failure = reprovision
        self.watch(state)
        self.assertFalse(self.fw.redirects)
        self.assertEqual(len(self.fw.guards), 8)
        self.assertEqual(self.fw.filter[lan.WG_ZONE], [['-j', 'DROP']])

    def test_rekey_with_same_subnet_does_not_inherit_grant_and_other_server_stays_up(self):
        self.fw.add_server()
        rows = lan.wg_inventory()
        state = self.start(rows)
        self.assertEqual(len(self.fw.redirects), 4)
        self.fw.keys['wgsrv1'] = public_key(4)
        state = lan.wg_watch(rows, state, True)
        self.assertEqual(state[2], {rows[1]['id']})
        self.assertEqual(len(self.fw.redirects), 2)
        self.assertTrue(all('wgsrv2' in r for r in self.fw.redirects))
        self.fw.keys['wgsrv1'] = public_key(1)
        lan.wg_watch(rows, state, True)
        self.assertEqual(len(self.fw.redirects), 4)

    def test_unavailable_primary_lan_detaches_even_if_the_socket_remains(self):
        state = self.start()
        primary = self.fw.links.pop(0)
        state = self.watch(state)
        self.assertFalse(self.fw.redirects)
        self.fw.links.insert(0, primary)
        self.watch(state)
        self.assertEqual(len(self.fw.redirects), 2)

    def test_primary_lan_loses_carrier_while_address_and_sockets_remain(self):
        state = self.watch(self.start())
        primary = self.fw.links[0]
        primary['flags'].append('NO-CARRIER')
        state = self.watch(state)
        self.assertFalse(self.fw.redirects)
        self.assertTrue(self.fw.guards)
        primary['flags'].remove('NO-CARRIER')
        primary['operstate'] = 'UNKNOWN'
        self.assertEqual(self.watch(state)[2], {self.row['id']})

    def test_inactive_link_with_address_releases_only_that_servers_flows(self):
        self.fw.add_server()
        rows = lan.wg_inventory()
        state = lan.wg_watch(rows, self.start(rows), True)
        server = self.fw.links[1]
        for changes in (dict(operstate='DOWN'), dict(operstate='LOWERLAYERDOWN'),
                        dict(carrier=0), dict(flags=[*server['flags'], 'NO-CARRIER'])):
            with self.subTest(changes=changes):
                self.retire.reset_mock()
                self.fw.links[1] = dict(server, **changes)
                state = lan.wg_watch(rows, state, True)
                self.assertEqual(state[2], {rows[1]['id']})
                self.assertEqual(len(self.fw.redirects), 2)
                self.assertTrue(all('wgsrv2' in r for r in self.fw.redirects))
                self.retire.assert_called_once_with(ipaddress.IPv4Network('10.97.1.0/24'), SERVER, PRIMARY, PORT)
                self.assertFalse(lan.wg_report()['servers'][0]['active'])
                self.fw.links[1] = dict(server, operstate='UNKNOWN')
                state = lan.wg_watch(rows, state, True)
                self.assertEqual(state[2], {r['id'] for r in rows})
                self.assertEqual(len(self.fw.redirects), 4)

    def test_warm_watcher_rechecks_saved_identity_even_with_identical_allowlist(self):
        self.fw.add_server()
        rows = lan.wg_inventory()
        state = lan.wg_watch(rows, self.start(rows), True)
        before = self.config.read_bytes()
        self.fw.keys['wgsrv1'] = public_key(3)
        self.apply(lan.wg_inventory())
        self.fw.keys['wgsrv1'] = public_key(1)
        self.assertEqual(self.config.read_bytes(), before)
        state = lan.wg_watch(rows, state, True)
        self.assertEqual(state[2], {rows[1]['id']})
        self.assertEqual(len(self.fw.redirects), 2)
        self.assertTrue(all('wgsrv2' in r for r in self.fw.redirects))
        # A previous watcher must not grant a replacement even if it is now live.
        self.fw.keys['wgsrv1'] = public_key(3)
        state = lan.wg_watch(rows, state, True)
        self.assertEqual(state[2], {rows[1]['id']})
        self.assertTrue(all('wgsrv2' in r for r in self.fw.redirects))
        self.fw.keys['wgsrv1'] = public_key(1)
        self.apply(rows)
        state = lan.wg_watch(rows, state, True)
        self.assertEqual(len(self.fw.redirects), 4)
        self.apply({'paused': rows})
        state = lan.wg_watch(rows, state, True)
        self.assertFalse(state[2] or self.fw.redirects)
        self.assertTrue(self.fw.guards)

    def test_repeated_stale_redirects_after_disconnect_are_always_detached(self):
        state = self.start()
        old = self.fw.redirects
        self.fw.links.pop()
        for _ in range(2):
            self.fw.nat['PREROUTING'] = [['-j', 'UBIOS_PREROUTING_JUMP'], *old]
            state = self.watch(state)
            self.assertFalse(self.fw.redirects)

    def test_duplicate_redirects_are_withdrawn_before_a_clean_retry(self):
        state = self.start()
        self.fw.nat['PREROUTING'].append(self.fw.redirects[0][:])
        state = self.watch(state)
        self.assertFalse(self.fw.redirects)
        self.assertTrue(self.fw.guards)
        self.watch(state)
        self.assertEqual(len(self.fw.redirects), 2)

    def test_tcp_only_repair_does_not_depend_on_udp_cleanup(self):
        state = self.watch(self.start())
        udp, tcp = self.fw.redirects
        self.fw.nat['PREROUTING'].remove(tcp)
        self.retire.reset_mock()
        self.retire.side_effect = ValueError('Busy')
        state = self.watch(state)
        self.assertEqual(state[2], {self.row['id']})
        self.assertEqual(self.fw.redirects, [udp, tcp])
        self.retire.assert_not_called()
        self.retire.side_effect = None
        self.fw.nat['PREROUTING'].remove(udp)
        self.watch(state)
        self.retire.assert_called_once_with(ipaddress.IPv4Network('10.97.1.0/24'), SERVER, SERVER, 53)

    def test_retry_udp_cleanup_even_after_nat_rules_are_gone(self):
        state = self.start()
        self.retire.reset_mock()
        self.retire.side_effect = [ValueError('Busy'), None]
        self.fw.links.pop()
        state = self.watch(state)
        self.assertFalse(self.fw.redirects)
        self.watch(state)
        self.assertEqual(self.retire.call_count, 2)
        self.retire.assert_called_with(ipaddress.IPv4Network('10.97.1.0/24'), SERVER, PRIMARY, PORT)

    def test_retry_only_the_disconnected_server_with_unfinished_cleanup(self):
        self.fw.add_server()
        rows = lan.wg_inventory()
        state = self.start(rows)
        del self.fw.links[1:]
        self.retire.reset_mock()
        self.retire.side_effect = [ValueError('Busy'), None, None, None]
        for _ in range(3):
            state = lan.wg_watch(rows, state, True)
            self.assertFalse(self.fw.redirects)
        self.assertEqual([c.args[1] for c in self.retire.call_args_list],
                         [SERVER, '10.97.2.1', SERVER])

    def test_repairing_a_connected_server_does_not_repeat_other_cleanup(self):
        self.fw.add_server()
        rows = lan.wg_inventory()
        state = self.start(rows)
        self.fw.links.pop(1)
        state = lan.wg_watch(rows, state, True)
        self.retire.reset_mock()
        for _ in range(2):
            self.fw.nat['PREROUTING'] = [['-j', 'UBIOS_PREROUTING_JUMP']]
            state = lan.wg_watch(rows, state, True)
            self.assertEqual(state[2], {rows[1]['id']})
            self.assertEqual(len(self.fw.redirects), 2)
        self.assertEqual([c.args[1:] for c in self.retire.call_args_list],
                         [('10.97.2.1', '10.97.2.1', 53)] * 2)

    def test_health_loss_preserves_lan_rules_and_retires_only_old_dns_flows(self):
        native = ['-i', 'br0', '-p', 'udp', '--dport', '53', '-j', 'UCGF_LAN_example']
        self.fw.nat['PREROUTING'].append(native)
        state = self.start()
        state = self.watch(state, healthy=False)
        self.assertFalse(self.fw.redirects)
        self.assertTrue(self.fw.guards)
        self.assertIn(native, self.fw.nat['PREROUTING'])
        self.watch(state)
        self.assertEqual(len(self.fw.redirects), 2)
        self.assertEqual([c.args[2:] for c in self.retire.call_args_list],
                         [(SERVER, 53), (PRIMARY, PORT), (SERVER, 53)])

    def test_partial_nat_write_is_rolled_back_before_retry(self):
        self.apply([self.row])
        self.cli('guard')
        self.fw.failure = lambda t, a, rule: t == 'nat' and a == '-A' and 'tcp' in rule
        state = self.watch(None)
        self.assertFalse(state[2] or self.fw.redirects)
        self.assertTrue(self.fw.guards)
        self.fw.failure = None
        self.watch(state)
        self.assertEqual(len(self.fw.redirects), 2)

    def test_successful_command_with_missing_rule_never_reports_active(self):
        self.apply([self.row])
        self.cli('guard')
        def ignored(table, action, *args, **kwargs):
            if table == 'nat' and action == '-A':
                return ''
            return self.fw.ipt(table, action, *args, **kwargs)
        self.ipt.side_effect = ignored
        self.assertFalse(self.watch(None)[2])
        self.assertFalse(self.fw.redirects)

    def test_failed_cleanup_keeps_guards_and_never_touches_unrelated_rules(self):
        self.start()
        other = ['-i', 'br7', '-j', 'ACCEPT']
        self.fw.filter['INPUT'].append(other)
        self.fw.failure = lambda t, a, rule: t == 'nat' and a == '-D' and 'udp' in rule
        with self.assertRaises(ValueError):
            self.cli('clear')
        self.assertTrue(self.fw.guards)
        self.assertEqual(len(self.fw.redirects), 1)
        self.fw.failure = None
        self.cli('clear')
        self.assertFalse(self.fw.guards or self.fw.redirects)
        self.assertIn(other, self.fw.filter['INPUT'])
        self.fw.changes.clear()
        self.cli('clear')
        self.assertFalse(self.fw.changes)


class Settings(WireGuardCase):
    def test_snapshot_identity_tracks_active_and_paused_receipts(self):
        (self.root / 'current').mkdir()
        (self.root / 'current/SHA256SUMS').write_text('0' * 64 + '  AdGuardHome\n')
        original = lan.config_binding()
        self.apply([self.row])
        active = lan.config_binding()
        self.apply({'paused': [self.row]})
        self.assertEqual(len({original, active, lan.config_binding()}), 3)
        self.apply([])
        self.assertEqual(lan.config_binding(), original)

    def test_check_does_not_write_and_recovery_files_are_private(self):
        plan = json.dumps([self.row])
        with patch.object(lan, 'write_private', side_effect=AssertionError('Unexpected write')):
            lan.wg_settings('check', plan)
            lan.wg_settings('recover')
            lan.wg_settings('rollback')
            self.assertEqual(self.cli('transition', 'pause'), '')
            self.assertEqual(self.cli('transition', 'resume'), '')
            self.cli('guard')
            self.cli('clear')
        self.ipt.assert_not_called()
        self.assertEqual(self.cli('settings', 'pending'), 'no')
        lan.wg_settings('stage', plan)
        self.assertEqual(self.cli('settings', 'pending'), 'yes')
        for path in (self.config, self.scope, self.journal):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        lan.wg_settings('verify')
        lan.wg_settings('commit')
        self.assertEqual(self.cli('settings', 'pending'), 'no')
        self.assertEqual(self.cli('transition', 'resume'), '')

    def test_pause_resume_and_remove_touch_only_the_selected_dns_sources(self):
        self.fw.add_server()
        rows = lan.wg_inventory()
        for newline in (b'\n', b'\r\n'):
            raw = PROFILE.replace(b'\n', newline)
            self.config.write_bytes(raw)
            self.apply(rows)
            expected = raw.replace(b'  disallowed_clients:',
                                   newline.join([b'    - 10.97.1.0/24', b'    - 10.97.2.0/24',
                                                 b'  disallowed_clients:']))
            self.assertEqual(self.config.read_bytes(), expected)
            self.apply(json.loads(self.cli('transition', 'pause')))
            self.assertEqual(lan.wg_saved(), [])
            self.assertEqual(lan.wg_saved(include_paused=True), rows)
            self.assertEqual(self.cli('transition', 'pause'), '')
            self.assertEqual(self.config.read_bytes(), raw)
            self.apply(json.loads(self.cli('transition', 'resume')))
            self.assertEqual(self.config.read_bytes(), expected)
            self.apply([])
            self.assertEqual(self.config.read_bytes(), raw)
            self.assertFalse(self.scope.exists())

    def test_ipv6_and_wireguard_scopes_can_change_independently(self):
        ipv6 = json.dumps([dict(dev='br0', address='fd42:86::1/64')])
        self.apply([self.row])
        lan.ipv6_settings('stage', ipv6)
        lan.ipv6_settings('commit')
        combined = self.config.read_bytes()
        self.assertIn(b'10.97.1.0/24', combined)
        self.assertIn(b'fd42:86::/64', combined)
        self.apply([])
        self.assertNotIn(b'10.97.1.0/24', self.config.read_bytes())
        self.assertIn(b'fd42:86::/64', self.config.read_bytes())
        self.apply([self.row])
        lan.ipv6_settings('stage', '[]')
        lan.ipv6_settings('commit')
        self.assertIn(b'10.97.1.0/24', self.config.read_bytes())
        self.assertNotIn(b'fd42:86::', self.config.read_bytes())
        self.apply([])
        self.assertEqual(self.config.read_bytes(), PROFILE)

    def test_single_lan_client_stays_restricted_and_json_profile_survives(self):
        clients = ['127.0.0.1/32', '10.86.0.9/32']
        lan.write_private(self.root / 'allowed-dns', b'10.86.0.9/32')
        profile = dict(schema_version=35, dns=dict(port=PORT, bind_hosts=['127.0.0.1', PRIMARY],
                                                  allowed_clients=clients), filters=[dict(enabled=True)])
        self.config.write_text(json.dumps(profile))
        self.apply([self.row])
        self.assertEqual(json.loads(self.config.read_bytes())['dns']['allowed_clients'],
                         clients + ['10.97.1.0/24'])
        self.apply([])
        self.assertEqual(json.loads(self.config.read_bytes()), profile)

    def test_reject_overlap_with_saved_primary_or_secondary_lans(self):
        lan.write_private(self.root / 'extra-lans', b'10.86.4.1/24')
        for addr in ('10.86.0.1/24', '10.86.4.129/25', '10.86.0.1/16'):
            with self.subTest(addr=addr), self.assertRaises(ValueError):
                lan.wg_sources(json.dumps([dict(self.row, addr=addr)]))

    def test_reject_custom_dns_policy_before_any_write(self):
        for raw in (PROFILE.replace(b'12553', b'12554'),
                    PROFILE.replace(b'10.86.0.0/24', b'10.86.0.6/32'),
                    PROFILE.replace(b'disallowed_clients: []', b'disallowed_clients: ["10.97.1.2"]'),
                    PROFILE.replace(b'plain_dns: true', b'plain_dns: false'),
                    PROFILE + b'tls:\n  enabled: true\n'):
            self.config.write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                lan.wg_settings('stage', json.dumps([self.row]))
            self.assertFalse(self.scope.exists() or self.journal.exists())
            self.assertEqual(self.config.read_bytes(), raw)

    def test_symlinks_to_config_scope_and_pending_record_are_never_followed(self):
        other = self.root / 'unrelated'
        lan.write_private(other, PROFILE)
        self.config.unlink()
        for path in (self.config, self.scope, self.journal):
            path.symlink_to(other)
            with self.subTest(file=path.name), self.assertRaises(ValueError):
                lan.wg_settings('stage', json.dumps([self.row]))
            self.assertTrue(path.is_symlink())
            path.unlink()
            if path == self.config:
                lan.write_private(self.config, PROFILE)
            self.assertEqual(other.read_bytes(), PROFILE)

    def test_transactions_exclude_other_changes_in_both_directions(self):
        plan = json.dumps([self.row])
        lan.ipv6_settings('stage', '[]')
        with self.assertRaises(ValueError):
            lan.wg_settings('stage', plan)
        lan.ipv6_settings('rollback')
        lan.wg_settings('stage', plan)
        with self.assertRaises(ValueError):
            lan.ipv6_settings('stage', '[]')
        with self.assertRaises(ValueError):
            lan.wg_settings('stage', '[]')
        lan.wg_settings('rollback')
        self.assertEqual(self.config.read_bytes(), PROFILE)

    def test_crash_between_config_and_selection_writes_restores_original_bytes(self):
        replace = lan._ag6_replace

        def interrupted(path, old, new):
            if path == self.scope:
                raise OSError('Interrupted between atomic writes')
            replace(path, old, new)

        with patch.object(lan, '_ag6_replace', side_effect=interrupted), self.assertRaises(ValueError):
            lan.wg_settings('stage', json.dumps([self.row]))
        self.assertIn(b'10.97.1.0/24', self.config.read_bytes())
        self.assertFalse(self.scope.exists())
        with self.assertRaises(ValueError):
            lan.wg_settings('commit')
        lan.wg_settings('recover')
        self.assertEqual(self.config.read_bytes(), PROFILE)
        self.assertFalse(self.scope.exists() or self.journal.exists())

    def test_rollback_after_bind_preserves_unrelated_changes_and_removes_guards(self):
        lan.wg_settings('stage', json.dumps([self.row]))
        self.cli('guard')
        self.assertTrue(self.fw.guards)
        self.config.write_bytes(self.config.read_bytes().replace(b'40599', b'40600'))
        lan.wg_settings('rollback')
        self.assertEqual(self.config.read_bytes(), PROFILE.replace(b'40599', b'40600'))
        self.assertFalse(self.scope.exists() or self.journal.exists() or self.fw.guards)

    def test_corrupted_journal_is_preserved_and_not_applied(self):
        lan.wg_settings('stage', json.dumps([self.row]))
        staged = self.config.read_bytes()
        self.journal.write_bytes(self.journal.read_bytes() + b'x')
        with self.assertRaises(ValueError):
            lan.wg_settings('recover')
        self.assertEqual(self.config.read_bytes(), staged)
        self.assertTrue(self.journal.exists())
        self.ipt.assert_not_called()
