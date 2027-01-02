"""WireGuard opt-in, DNS instructions and selection integrity without live VPN access."""
from contextlib import nullcontext, redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch, call

import router
import ucg
import wizard as w


TOKEN='ab'*32
INFO=[ucg.REMOTE,'wg-dns-info']


def server(i=1,**changes):
    defaults=dict(dev=f'wgsrv{i}',addr=f'10.97.{i}.1/24',id=f'{i:064x}',
                  selected=False,available=True,active=False,reason='')
    return dict(defaults,**changes)


def status(*rows,enabled=True,revision=TOKEN):
    return json.dumps(dict(revision=revision,servers=rows,enabled=enabled)).encode()


class WireGuardMenu(unittest.TestCase):
    def setUp(self):
        self.out=io.StringIO()
        self.start(redirect_stdout(self.out))
        self.start(w.navigation())
        # WireGuard fixtures do not supply responses for unrelated ipset reads.
        self.start(patch.object(w,'domain_routes',return_value=False))
        self.read=self.start(patch.object(w.sp,'check_output'))
        self.write=self.start(patch.object(ucg,'execute'))

    def start(self,context):
        item=context.__enter__()
        self.addCleanup(context.__exit__,None,None,None)
        return item

    def text(self):
        return ' '.join(self.out.getvalue().split())

    def test_only_adguard_and_compatible_installed_manager(self):
        base=('UCG_ARCH=arm64\nUCG_OS=6.0.19\nUCG_NETWORK=11.1.61\n'
              'UCG_EXISTS=1\nUCG_BUSY=53\nUCG_APPS=both\n')
        for flag,supported in (('',False),('0',False),('yes',False),('1\nUCG_WG_DNS=1',False),('1',True)):
            f=ucg.Facts.parse(base+'UCG_WG_DNS='+flag)
            self.assertEqual(f.wg_dns,supported)
            f.edit_dns=True
            actions=[x[1] for x in w.app_actions('adguard',f,True)]
            self.assertEqual('wg-dns' in actions,supported)
            if supported:self.assertEqual(actions[:2],['edit-dns','wg-dns'])
            for app in ('tailscale','netbird','movistar','stopliga'):
                self.assertNotIn('wg-dns',[x[1] for x in w.APP_ACTIONS[app](f,False)])
        for field in ('custom','legacy_filter','saved_only'):
            setattr(f,field,True)
            self.assertNotIn('wg-dns',[x[1] for x in w.app_actions('adguard',f,True)])
            setattr(f,field,False)
        self.read.assert_not_called()

    def test_skip_is_the_default_and_esc_keeps_the_credentials_page(self):
        self.read.return_value=status(server())
        with patch.object(w.selector,'keyboard',return_value=nullcontext(3)), \
                patch.object(w.selector,'read_command',side_effect=['','ESC','DOWN','RESIZE','']):
            for _ in range(3):w.wireguard_menu([],installing=True)
        self.assertIn('› Skip',self.text())
        self.assertIn('dashboard access stay unchanged',self.text())
        self.assertNotIn(TOKEN,self.text())
        self.assertFalse(w._position.get().immediate)
        self.write.assert_not_called()

    def test_no_extra_setup_question_for_empty_disabled_or_unavailable_server(self):
        self.read.side_effect=[status(),status(server(),enabled=False),status(server(available=False))]
        with patch.object(w,'actions') as buttons,patch.object(w,'choice') as choose:
            for _ in range(3):w.wireguard_menu([],installing=True)
        buttons.assert_not_called()
        choose.assert_not_called()
        self.write.assert_not_called()

    def test_multiple_servers_skip_by_default_and_offer_only_eligible_servers_in_setup(self):
        self.read.return_value=status(server(),server(2,available=False),server(3))
        with patch('builtins.input',return_value=''),patch.object(w,'actions') as buttons:
            w.wireguard_menu([],installing=True)
        self.assertIn('Optional',self.text())
        self.assertIn('wgsrv1',self.text())
        self.assertIn('wgsrv3',self.text())
        self.assertNotIn('wgsrv2',self.text())
        buttons.assert_not_called()
        self.write.assert_not_called()

    def test_pause_resume_warn_only_if_vpn_filtering_was_configured(self):
        f=ucg.Facts('arm64',{},set(),True,apps='adguard')
        with tempfile.TemporaryDirectory() as work,patch.object(router,'D',Path(work)), \
                patch.object(router,'initial_dns_scopes',return_value=['10.73.0.1/24=10.73.0.0/24']), \
                patch.object(w,'actions',return_value=False):
            for saved in (False,True):
                f.wg_dns_saved=saved
                w.local_dns_action('dns-off',None,f,None)
                router.reenable(f,None)
                self.assertEqual('WireGuard DNS will also pause' in self.text(),saved)
                self.assertEqual('Saved WireGuard servers will resume' in self.text(),saved)
        self.assertEqual([x.args[1] for x in self.write.call_args_list],['lan-preview']*2)
        self.read.assert_not_called()

    def test_settings_explain_empty_inventory_and_unavailable_servers(self):
        self.read.side_effect=[status(),status(server(),enabled=False),status(server(available=False,reason='No native DNS.'))]
        with patch.object(w,'maintenance_choice',return_value=('WireGuard DNS','wg-dns','')), \
                patch.object(w,'actions') as buttons:
            for _ in range(3):w.maintenance([],None,None,'')
        for message in ('No eligible WireGuard server','Enable DNS for configured networks','No native DNS.'):
            self.assertIn(message,self.text())
        buttons.assert_not_called()
        self.write.assert_not_called()

    def test_one_peer_network_at_a_time_with_another_server_unavailable(self):
        stale=server(2,selected=True,available=False)
        active=server(3,selected=True,active=True)
        enabled=server(selected=True,active=True)
        self.read.side_effect=[status(stale,server(),active),status(enabled,active,stale)]
        remote=['ssh','fixture']
        with patch('builtins.input',side_effect=['2','1']):
            w.wireguard_menu(remote)
        self.write.assert_called_once_with(remote,'wg-dns-set',(TOKEN,stale['id'],active['id'],enabled['id']))
        self.assertEqual(self.read.call_args_list,[call(ucg.transport(remote,INFO),stderr=sp.PIPE,timeout=30)]*2)
        self.assertIn('WireGuard DNS active.',self.text())
        self.assertIn('Client DNS · 10.97.1.1 ',self.text())
        self.assertIn('through the tunnel',self.text())
        self.assertNotIn(TOKEN,self.text())
        self.assertNotIn(active['id'],self.text())

    def test_remove_last_saved_server_even_if_paused_or_missing(self):
        missing=server(selected=True,available=False,reason='Server offline.')
        self.read.side_effect=[status(missing,enabled=False),status(enabled=False)]
        with patch('builtins.input',return_value='1'):w.wireguard_menu([])
        self.write.assert_called_once_with([],'wg-dns-set',(TOKEN,))
        self.assertIn('Server offline.',self.text())
        self.assertIn('removed',self.text())

    def test_plain_back_and_cancel_are_read_only(self):
        self.read.side_effect=[status(server(),server(2)),status(server())]
        with patch('builtins.input',side_effect=['3','']):
            for _ in range(2):w.wireguard_menu([])
        self.write.assert_not_called()
        self.assertTrue(w._position.get().immediate)

    def test_malformed_snapshot_fails_without_exposing_raw_data(self):
        for raw in [b'private',b'a'*32769,status(server(),revision='X'*64),status(server(),enabled=1),
                    status(server(),server()),status(server(id='bad')),status(server(dev='eth0')),
                    status(server(dev='wgclt1')),status(server(dev='wgsts1001')),status(server(dev='wg0')),
                    status(server(addr='not-an-ip')),status(server(addr='192.0.2.1/24')),status(server(addr='10.1.1.1/8')),
                    status(server(addr='10.4.0.0/16')),status(server(addr='10.4.0.255/24')),status(server(addr=None)),
                    status(*[server(i,selected=True) for i in range(1,10)]),
                    status(server(reason='private\x1b[2J')),status(server(active=True)),status(server(available=1)),
                    status(server(selected=True,active=True),enabled=False),status(*[server(i) for i in range(1,66)])]:
            with self.subTest(raw=raw[:90]),patch.object(w,'actions') as buttons:
                self.read.return_value=raw
                w.wireguard_menu([])
                buttons.assert_not_called()
        self.assertNotIn('private',self.text())
        self.assertNotIn(TOKEN,self.text())
        self.write.assert_not_called()

    def test_stale_write_timeout_and_concurrent_changes_never_claim_success(self):
        for after in [sp.TimeoutExpired(INFO,30),status(),status(server(selected=True,active=True),server(2,selected=True)),
                      status(server(selected=True,active=True,addr='10.98.1.1/24'))]:
            self.read.side_effect=[status(server()),after]
            with patch('builtins.input',return_value='1'):w.wireguard_menu([])
        self.write.side_effect=sp.CalledProcessError(1,'set',stderr=b'private')
        self.read.side_effect=[status(server())]
        with patch('builtins.input',return_value='1'):w.wireguard_menu([])
        self.assertNotIn('WireGuard DNS active.',self.text())
        self.assertNotIn('private',self.text())
        self.assertEqual(self.text().count('Could not verify WireGuard DNS'),5)
        self.assertEqual(self.write.call_count,5)

    def test_waiting_server_shows_reason_and_no_success(self):
        self.read.side_effect=[status(server()),status(server(selected=True,reason='Waiting for DNS.'))]
        with patch('builtins.input',return_value='1'):w.wireguard_menu([])
        self.assertIn('Waiting for DNS.',self.text())
        self.assertNotIn('WireGuard DNS active.',self.text())

    def test_disconnected_session_is_not_silently_accepted(self):
        self.read.side_effect=sp.CalledProcessError(255,INFO)
        with self.assertRaises(sp.CalledProcessError):w.wireguard_menu(['ssh','fixture'])
        self.write.assert_not_called()

    def test_busy_or_unreachable_manager_never_retries_a_write(self):
        self.read.side_effect=[sp.CalledProcessError(1,INFO,stderr=b'ERROR: Another operation is in progress'),
                               sp.TimeoutExpired(INFO,30)]
        for _ in range(2):w.wireguard_menu([])
        self.assertIn('store is busy',self.text())
        self.assertIn('Could not verify WireGuard DNS',self.text())
        self.write.assert_not_called()

    def test_install_failure_stays_visible_until_continue(self):
        for response in [sp.TimeoutExpired(INFO,30),b'invalid',status(server(dev='wgclt1'))]:
            self.read.side_effect=[response]
            with patch.object(w,'actions') as buttons:
                w.wireguard_menu([],installing=True)
                buttons.assert_called_once_with('Continue',None)
        self.write.assert_not_called()
        self.assertEqual(self.text().count('Could not verify WireGuard DNS'),3)

    def test_server_limit_still_allows_removing_an_offline_selection(self):
        chosen=[server(i,selected=True,available=False) for i in range(1,9)]
        extra=server(9)
        self.read.side_effect=[status(*chosen,extra),status(*chosen,extra),status(*chosen,extra),status(*chosen[1:],extra)]
        with patch.object(w,'actions') as buttons,patch.object(w,'choice',side_effect=[9,1]):
            w.wireguard_menu([],installing=True)
            w.wireguard_menu([])
            buttons.assert_not_called()
            self.write.assert_not_called()
            self.assertIn('eight',self.text())
            buttons.return_value=True
            w.wireguard_menu([])
        self.write.assert_called_once_with([],'wg-dns-set',(TOKEN,*(r['id'] for r in chosen[1:])))
        self.assertIn('DNS filtering removed',self.text())

    def test_small_terminal_defaults_to_cancel(self):
        self.read.return_value=status(server())
        with patch.object(w.selector,'terminal_size',return_value=os.terminal_size((30,10))), \
                patch.object(w.selector,'keyboard',return_value=nullcontext(3)), \
                patch.object(w.selector,'read_command',return_value=''):
            w.wireguard_menu([])
        self.assertIn('› Cancel',self.text())
        self.assertIn('10.97.1.0/24',self.text())
        self.assertLessEqual(len(self.out.getvalue().splitlines()),8)
        self.assertLessEqual(max(map(len,self.out.getvalue().splitlines())),28)
        self.write.assert_not_called()

    def test_minimum_terminal_keeps_the_dns_address_above_continue(self):
        self.read.side_effect=[status(server()),status(server(selected=True,active=True))]
        with patch.object(w.selector,'terminal_size',return_value=os.terminal_size((30,10))), \
                patch.object(w.selector,'keyboard',return_value=nullcontext(3)), \
                patch.object(w.selector,'read_command',side_effect=['TAB','','']):
            w.wireguard_menu([],installing=True)
        visible=' '.join(self.out.getvalue().splitlines()[-8:])
        self.assertIn('10.97.1.1',visible)
        self.assertIn('via WireGuard',visible)
        self.assertIn('Continue',visible)

    def test_new_install_and_add_offer_after_lan_verification_before_credentials(self):
        for adding in (False,True):
            with self.subTest(adding=adding),tempfile.TemporaryDirectory() as work:
                root=Path(work)/'fixture'
                if adding:root.mkdir()
                facts=ucg.Facts('arm64',{'10.73.0.1/24':['br0']},set(),adding,
                                apps='tailscale' if adding else 'adguard',peer='10.73.0.2',
                                zones={'br0':'UBIOS_LAN_LOCAL_USER'},can_add=True,
                                link=('yes','yes','unknown','unknown'))
                self.read.side_effect=[status(server()),status(server(selected=True,active=True))]
                self.write.reset_mock()
                self.write.return_value=facts
                def local(args,connection):
                    if args[4] in ('install','add'):
                        root.mkdir(exist_ok=True)
                        (root/'enabled').touch()
                        (root/'ports.conf').write_text('1053 13000 13443')
                    if args[4]=='doctor':
                        facts.wg_dns=any(c.args[1]=='lan-on' for c in self.write.call_args_list)
                    return facts
                with patch.object(router,'D',root),patch.object(ucg,'main',side_effect=local), \
                        patch.object(w,'wizard_status'),patch.object(w,'check_domain'),patch.object(router,'probe'), \
                        patch.object(w,'dhcp_records',return_value={'10.73.0.0/24':['LAN',['10.73.0.1']]}), \
                        patch.object(router,'panel_details',side_effect=lambda _:print('Dashboard ready')), \
                        patch('builtins.input',side_effect=['','1','1','']):
                    if adding:router.wizard(True,add='adguard')
                    else:router.wizard(new='adguard')
                self.assertEqual([c.args[1] for c in self.write.call_args_list],['doctor','lan-preview','lan-on','wg-dns-set'])
                self.assertEqual(self.write.call_args,call([],'wg-dns-set',(TOKEN,server()['id'])))
                self.assertLess(self.text().rindex('WireGuard DNS active.'),self.text().rindex('Dashboard ready'))


class WireGuardManagerOutput(unittest.TestCase):
    def test_manager_write_captures_errors_once_without_echoing_details(self):
        # Use the real process runner. A mocked execute() masks lost stderr.
        for reason,expected in (
                ('ERROR: Another operation is in progress','store is busy'),
                ('ERROR: Another WireGuard DNS change is in progress','store is busy'),
                ('DNS · WireGuard servers changed. Reopen WireGuard DNS.','servers changed'),
                ('ERROR: Interrupted DNS change. Run Repair first.','Run Repair'),
                ('private detail','Could not verify WireGuard DNS')):
            with self.subTest(reason=reason),w.navigation(),redirect_stdout(io.StringIO()) as out, \
                    patch.object(w,'wireguard_info',return_value=(TOKEN,[server()],True)) as read, \
                    patch.object(w,'actions',return_value=True), \
                    patch.object(ucg,'transport',return_value=[sys.executable,'-IBS','-c',
                        'import sys; sys.exit(sys.argv[1])',reason]) as command:
                w.wireguard_menu([])
                command.assert_called_once_with([],[ucg.REMOTE,'wg-dns-set',TOKEN,server()['id']])
                read.assert_called_once()
                self.assertIn(expected,out.getvalue())
                self.assertNotIn('private detail',out.getvalue())
                self.assertNotIn('WireGuard DNS active.',out.getvalue())
