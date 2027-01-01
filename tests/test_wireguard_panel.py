"""Private per-client WireGuard dashboard permissions. No live system calls."""
import unittest
from unittest.mock import patch

from compat import Facts, lan
from gateway import lan as network
import panel_access as panel

LAN = lan('10.73.0.1/24')
BASE = '10.73.0.2/32'
IP = '172.24.1.2/32'
PEER = 'wgsrv1 ' + IP + ' ' + 'c'*64
POLICY = BASE + ',wireguard@wgsrv1@' + 'c'*64 + '@' + IP
REPORT = """UCG_ARCH=arm64
UCG_OS=6.0.19
UCG_NETWORK=11.1.61
UCG_EXISTS=1
UCG_BUSY=53
UCG_APPS=adguard
UCG_LAN=br0 10.73.0.1/24
UCG_ZONE=br0 UBIOS_LAN_LOCAL_USER
UCG_PANEL_ACCESS=1
"""
SERVER = dict(dev='wgsrv1', addr='172.24.1.1/24', id='b'*64)
KEY = 'A'*43+'='
HOOK = ['-i','wgsrv+','-j','UBIOS_VPN_LOCAL_USER']


def inventory(peer=PEER):
    return REPORT + ('UCG_PANEL_WIREGUARD=' + peer if peer else '')


class WireGuardPanel(unittest.TestCase):
    def discover(self, routes=IP, hooks=(HOOK,), key=KEY, server=SERVER):
        with patch.object(network, 'wg_inventory', return_value=[server]), \
                patch.object(network, 'rules', return_value=hooks), \
                patch.object(network, 'command', return_value=key+'\t'+routes+'\n') as cmd:
            result = panel.detect_wireguard()
            if result:
                cmd.assert_called_once_with('wg','show','wgsrv1','allowed-ips')
            return result

    def test_exact_peer_and_key_binding(self):
        record, = self.discover()
        self.assertRegex(record, r'^wgsrv1 172\.24\.1\.2/32 [0-9a-f]{64}$')
        self.assertNotIn(KEY, record)
        self.assertEqual(self.discover(IP+', fd00::2/128'), [record])
        self.assertNotEqual(self.discover(key='B'*43+'='), [record])
        self.assertNotEqual(self.discover(server=dict(SERVER,id='a'*64)), [record])

    def test_never_offer_networks_or_ambiguous_routes(self):
        for route in ['0.0.0.0/0','(none)','172.24.1.0/24','172.24.1.1/32',
                      '172.24.1.255/32','172.24.1.0/32','172.24.2.2/32',IP+' 10.0.0.0/8']:
            with self.subTest(route=route):
                self.assertEqual(self.discover(route), [])
        self.assertEqual(self.discover(key='bad'), [])

    def test_require_unique_vpn_zone(self):
        for hooks in [[],[HOOK,HOOK],[['-i','wg+','-j',HOOK[-1]]],[HOOK[:-1]+['UBIOS_WAN_LOCAL_USER']]]:
            self.assertEqual(self.discover(hooks=hooks), [])
        self.assertTrue(self.discover(hooks=[['-i','br0','-j','OTHER'],['-i','wgsrv1','-j',HOOK[-1]]]))

    def test_keep_local_policy_and_bind_only_one_peer(self):
        facts = Facts.parse(inventory())
        self.assertEqual(panel.edit_policy(facts,LAN,BASE,IP),POLICY)
        self.assertEqual(panel.interfaces(LAN,POLICY,'br0'),{'br0':[BASE],'wgsrv1':[IP]})
        self.assertEqual(panel.edit_policy(facts,LAN,POLICY,BASE),BASE)
        self.assertNotIn('wireguard',panel.edit_policy(facts,LAN,POLICY,'local'))
        self.assertNotIn('c'*64,panel.describe(POLICY))
        self.assertEqual(panel.origins(POLICY),BASE+','+IP)
        for net in ['172.24.1.0/24','172.24.1.3', '172.24.1.1']:
            with self.assertRaises(ValueError):
                panel.edit_policy(facts,LAN,BASE,net)

    def test_skip_conflicting_or_untrusted_clients(self):
        for row in [PEER+'\nUCG_PANEL_WIREGUARD='+PEER,PEER.replace(IP,BASE),PEER[:-1],
                    PEER.replace('wgsrv1','wgclt1'),PEER.replace(IP,'172.24.1.0/24'),
                    PEER+'\nUCG_PANEL_TELEPORT=tlprt0 172.24.1.1/24']:
            with self.subTest(row=row):
                self.assertEqual(panel.tunnel_networks(Facts.parse(inventory(row))),[])

    def test_full_wireguard_list_does_not_remove_teleport(self):
        facts = Facts.parse(inventory())
        facts.teleport = ('tlprt0 10.77.0.4/32',)
        facts.panel_wireguard = tuple(PEER.replace(IP, f'172.24.1.{i}/32') for i in range(2,66))
        self.assertEqual(len(panel.tunnel_networks(facts)), 65)
        facts.panel_wireguard += (PEER,)
        self.assertEqual([dev for dev, _ in panel.tunnel_networks(facts)], ['tlprt0'])

    def test_invalid_saved_data_is_never_an_extra_listener(self):
        for policy in [POLICY.replace('wgsrv1','br0'),POLICY.replace('c'*64,'x'),
                       POLICY.replace(IP,'172.24.1.0/24'), POLICY+',teleport@tlprt0@'+IP+'@'+IP]:
            with self.assertRaises(ValueError):
                panel.interfaces(LAN,policy,'br0')

    def test_changed_peer_or_server_keeps_lan_only(self):
        for peer in ['',PEER.replace('c','d'),PEER.replace('wgsrv1','wgsrv2'),PEER.replace('.2/','.3/')]:
            with patch.object(panel.sp,'check_output',return_value=inventory(peer)):
                self.assertEqual(panel.live_access(LAN,POLICY,require_tunnel=False),('br0',BASE))
                with self.assertRaisesRegex(ValueError,'WireGuard'):
                    panel.validate_live(LAN,POLICY)

    def test_recheck_identity_even_with_bound_socket(self):
        local = 'LISTEN 0 128 10.73.0.1%br0:13443 0.0.0.0:*\n'
        active = local + local.replace('br0','wgsrv1')
        for listing, peer, expected in [(active,PEER,0),(active,'',1),(active,PEER[:-1]+'d',1),
                                        (local,PEER,1),(local,'',0),('',PEER,0)]:
            with patch.object(panel,'read_config',return_value=(LAN,POLICY,'hash')), \
                    patch.object(panel.sp,'check_output',side_effect=[listing,inventory(peer)]), \
                    patch.object(panel,'restart') as restart:
                panel.recover_tunnel(13443)
                self.assertEqual(restart.call_count,expected)
