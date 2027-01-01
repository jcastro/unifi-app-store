"""HTTPS access independent of DNS scope. Lab data."""
import contextlib
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch, Mock

from compat import Facts, lan
import wizard as w
import panel_access as panel
import ucg

REPORT = """UCG_ARCH=arm64
UCG_OS=6.0.19
UCG_NETWORK=11.1.61
UCG_EXISTS=1
UCG_APPS=adguard
UCG_BUSY=53
UCG_LAN=br0 10.73.0.1/24
UCG_LAN=br10 10.73.10.1/24
UCG_LAN=br20 10.73.20.1/24
UCG_ZONE=br0 UBIOS_LAN_LOCAL_USER
UCG_ZONE=br10 UBIOS_CUSTOM1_LOCAL_USER
UCG_ZONE=br20 UBIOS_GUEST_LOCAL_USER
UCG_PEER=10.73.0.2
UCG_PANEL_CLIENT=br0 10.73.0.2
UCG_PANEL_CLIENT=br10 10.73.10.7
UCG_PANEL_CLIENT=br20 10.73.20.7
UCG_PANEL_CLIENT=br10 172.30.0.1
UCG_PANEL_ACCESS=1
"""
A = lan("10.73.0.1/24")
B = lan("10.73.10.1/24")
OLD = "10.73.0.2/32"
NEW = "br0@10.73.0.1/24@10.73.0.0/24,br10@10.73.10.1/24@10.73.10.7/32"
RAW = f"{A} {OLD}\n".encode()


class Access(unittest.TestCase):
    def setUp(self):
        self.f = Facts.parse(REPORT)
        self.out = io.StringIO()
        redirect = contextlib.redirect_stdout(self.out)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None,None,None)

    def test_available(self):
        self.assertEqual(panel.available(self.f),[A,B])
        self.assertEqual(panel.encode(self.f,A,"10.73.0.2"),OLD)
        self.assertEqual(panel.encode(self.f,A,"10.73.0.0/24,10.73.10.7"),NEW)
        self.assertEqual(panel.describe(NEW),"10.73.0.0/24, 10.73.10.7")

    def test_teleport_is_only_an_explicit_dashboard_source(self):
        self.f.teleport = ('tlprt0 10.73.40.1/24',)
        default = panel.encode(self.f, A, 'local')
        self.assertNotIn('tlprt', default)
        self.assertEqual(w.eligible_lans(self.f), [A, B, lan('10.73.20.1/24')])
        for raw, net in [('10.73.40.3', '10.73.40.3/32'), ('10.73.40.0/24', '10.73.40.0/24'),
                         ('3', '10.73.40.0/24')]:
            with self.subTest(raw=raw), patch('builtins.input',return_value=raw):
                pick = w.panel_prompt(self.f,A,current=default)
                policy = panel.edit_policy(self.f,A,default,pick)
                self.assertEqual(policy, default+',teleport@tlprt0@10.73.40.1/24@'+net)
                self.assertEqual(panel.interfaces(A,policy,'br0')['tlprt0'],[net])
                self.assertEqual(panel.edit_policy(self.f,A,policy,'local'),default)
                self.assertIn('Teleport',panel.describe(policy))
        with self.assertRaises(ValueError):
            panel.encode(self.f,A,'10.73.40.3')

    def test_teleport_review_shows_the_effective_scope_before_apply(self):
        for tunnel,raw,picker,scope in (
                ('10.73.40.1/24','3','subnet','All IPs in 10.73.40.0/24'),
                ('10.73.40.1/24','10.73.40.64/26','subnet','All IPs in 10.73.40.64/26'),
                ('10.73.40.1/24','10.73.40.3','subnet','Only 10.73.40.3'),
                ('10.73.40.3/32','3','one IP','Only 10.73.40.3')):
            self.f.teleport=('tlprt0 '+tunnel,)
            messages=[]
            self.out.seek(0)
            self.out.truncate()
            with self.subTest(tunnel=tunnel,raw=raw),patch('builtins.input',side_effect=[raw]):
                w.panel_prompt(self.f,A,current=OLD,review=lambda text,tone:messages.append(text))
                menu=' '.join(self.out.getvalue().split())
                self.assertIn('Teleport · '+picker,menu)
                self.assertEqual('For one Teleport client, type its IP.' in menu,picker=='subnet')
                self.assertEqual(messages[0],'Teleport · '+scope)
                self.assertEqual(messages[1],'LAN access · 10.73.0.2')
                self.assertEqual('reassigned' in ' '.join(messages),scope.startswith('Only'))
                self.assertNotIn('future devices',' '.join(messages))

    def test_teleport_scope_stays_visible_on_each_dashboard_review_page(self):
        self.f.teleport=('tlprt0 10.73.40.1/24',)
        for size in ((54,12),(30,10)):
            views=[]
            def read(fd,cap):
                view=self.out.getvalue().split('\033[J')[-1]
                self.assertLessEqual(len(view.splitlines()),size[1]-2)
                views.append(' '.join(view.split()))
                page,total=map(int,re.search(r'(\d+)/(\d+)  n Next  p Previous',view).groups())
                self.assertEqual(page,len(views))
                return 'n' if page<total else ''
            with self.subTest(size=size),patch.object(w.selector,'reserved_rows',2), \
                 patch.object(w.selector,'read_command',side_effect=read), \
                 patch.object(w.selector,'terminal_size',return_value=os.terminal_size(size)), \
                 patch.object(w.selector,'keyboard',return_value=contextlib.nullcontext(3)), \
                 patch.object(w,'read_panel_file',return_value=RAW), \
                 patch('builtins.input',side_effect=['2,3']),patch.object(ucg,'execute') as apply:
                w.change_panel([],self.f)
                apply.assert_not_called()
                self.assertGreater(len(views),1)
                for page in views:
                    self.assertIn('Teleport · All IPs in 10.73.40.0/24',page)
                    self.assertIn('› Cancel',page)
                self.assertIn('10.73.10.0/24',' '.join(views))
                self.assertIn('future devices',' '.join(views))

    def test_teleport_never_uses_an_arbitrary_vpn_interface_or_zone(self):
        jump = '-A UBIOS_INPUT_USER_HOOK -i tlprt+ -m comment --comment "Teleport VPN" -j UBIOS_VPN_LOCAL_USER'
        self.assertTrue(panel.tunnel_zone('tlprt0',jump))
        for bad in (jump.replace('tlprt+','tlpr+'), jump.replace('VPN_LOCAL','WAN_LOCAL'),
                    jump.replace('VPN_LOCAL','GUEST_LOCAL'), jump.replace('tlprt+','tlprt10'),
                    jump.replace('-i','! -i'), jump+'\n'+jump, jump.replace('-j','-p tcp -j')):
            self.assertFalse(panel.tunnel_zone('tlprt0',bad))
        for dev in ('wgclt1', 'wg0', 'br0', 'wan', 'tlprt+', 'tlprt0.1', 'tlprtBAD'):
            self.f.teleport = (dev+' 10.73.40.1/24',)
            self.assertFalse(panel.tunnel_networks(self.f))

    def test_teleport_live_inventory_checks_wireguard_default_routes_and_addresses(self):
        meta = dict(ifname='tlprt1',addr_info=[dict(family='inet',local='10.73.40.1',prefixlen=24,scope='global')])
        rules = '-A UBIOS_INPUT_USER_HOOK -i tlprt+ -j UBIOS_LAN_LOCAL_USER'
        for route, rows, want in [('',[meta],['tlprt1 10.73.40.1/24']),
                                  ('default dev tlprt1 table 7',[meta],[]),
                                  ('default nexthop dev br0 nexthop dev tlprt1 weight 2',[meta],[]),
                                  ('',[dict(meta,addr_info=meta['addr_info']*2)],[]),
                                  ('',[dict(meta,ifname='wg0')],[])]:
            with patch.object(panel.sp,'check_output',side_effect=['tlprt1 wg0',rules,route,json.dumps(rows)]):
                self.assertEqual(panel.detect_teleport(),want)
        meta['addr_info'][0]['prefixlen']=32
        routes=[dict(dst='10.73.40.3'),dict(dst='10.73.40.0/24'),dict(dst='10.73.40.4',gateway='10.73.40.1')]
        with patch.object(panel.sp,'check_output',side_effect=['tlprt1',rules,'',json.dumps([meta]),json.dumps(routes)]):
            self.f.teleport=tuple(panel.detect_teleport())
        self.assertEqual(self.f.teleport,('tlprt1 10.73.40.3/32',))
        self.assertIn('tlprt1',panel.edit_policy(self.f,A,OLD,'10.73.40.3'))
        with self.assertRaises(ValueError):
            panel.edit_policy(self.f,A,OLD,'10.73.40.0/24')

    def test_overlapping_tunnels_are_never_available(self):
        for rows in [('tlprt0 10.73.40.1/24','tlprt1 10.73.40.3/32'),
                     ('tlprt0 10.73.20.1/24',),('tlprt0 10.73.0.2/32',),
                     ('tlprt0 10.73.0.1/15',),('tlprt1 203.0.113.1/24',)]:
            self.f.teleport=rows
            self.assertFalse(panel.tunnel_networks(self.f))

    def test_teleport_disappearance_keeps_local_panel_and_never_grants_new_device(self):
        tunnel = 'tlprt0 10.73.40.1/24'
        self.f.teleport=(tunnel,)
        policy=panel.edit_policy(self.f,A,OLD,'10.73.40.3')
        for entry in ['','tlprt2 10.73.40.1/24','tlprt0 10.73.45.1/24',tunnel]:
            report=REPORT+('UCG_PANEL_TELEPORT='+entry if entry else '')
            with patch.object(panel.sp,'check_output',return_value=report):
                self.assertEqual(panel.live_access(A,policy,require_tunnel=False),
                                 ('br0',policy if entry==tunnel else OLD))
                if entry!=tunnel:
                    with self.assertRaises(ValueError):
                        panel.validate_live(A,policy)
        for bad in ['10.73.40.1','10.73.40.255','10.73.40.3,10.73.40.4','10.73.40.0/23']:
            with self.assertRaises(ValueError):
                panel.edit_policy(self.f,A,OLD,bad)

    def test_offline_teleport_must_still_be_an_exact_valid_selection(self):
        private='10.73.40.1/24'
        cases=['br0@'+private+'@10.73.40.3/32', 'wg0@'+private+'@10.73.40.3/32',
               'tlprt0@'+private+'@10.73.41.3/32', 'tlprt0@'+private+'@10.73.40.3',
               'tlprt0@'+private+'@10.73.40.1/32', 'tlprt0@198.51.100.7/32@198.51.100.7/32',
               'tlprt0@10.73.40.7/32@10.73.40.8/32', 'tlprt0@10.73.40.7/31@10.73.40.6/31']
        with patch.object(panel.sp,'check_output',return_value=REPORT):
            for suffix in cases:
                with self.subTest(suffix=suffix),self.assertRaises(ValueError):
                    panel.live_access(A,OLD+panel.SUFFIX+suffix,require_tunnel=False)
            peer='tlprt0@10.73.40.7/32@10.73.40.7/32'
            self.assertEqual(panel.live_access(A,OLD+panel.SUFFIX+peer,require_tunnel=False),('br0',OLD))

    def test_live_teleport_validates_each_inventory_once_and_checks_the_exact_source(self):
        inventory = REPORT + 'UCG_PANEL_TELEPORT=tlprt0 10.73.40.1/24\n'
        prefix = NEW + panel.SUFFIX + 'tlprt0@10.73.40.1/24@'
        policy = prefix + '10.73.40.3/32'
        with patch.object(panel.sp, 'check_output', return_value=inventory), \
                patch.object(panel, 'available', wraps=panel.available) as local, \
                patch.object(panel, 'tunnel_networks', wraps=panel.tunnel_networks) as tunnels:
            self.assertEqual(panel.live_access(A, policy, require_tunnel=True), ('br0', policy))
            self.assertEqual((local.call_count, tunnels.call_count), (1, 1))
        with patch.object(panel.sp, 'check_output', return_value=inventory):
            for value in ('10.73.40.3', '10.73.40.1/32', '10.73.41.3/32', '10.73.40.0/23'):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    panel.live_access(A, prefix + value, require_tunnel=False)

    def test_disconnected_tunnel_still_counts_towards_the_interface_limit(self):
        report=REPORT+''.join(f'UCG_LAN=br{i} 10.77.{i}.1/24\nUCG_ZONE=br{i} UBIOS_LAN_LOCAL_USER\n'
                              for i in range(33,46))
        local=panel.encode(Facts.parse(report),A,'local')
        self.assertEqual(len(panel.interfaces(A,local,'br0')),16)
        with patch.object(panel.sp,'check_output',return_value=report),self.assertRaisesRegex(ValueError,'Too many'):
            panel.live_access(A,local+panel.SUFFIX+'tlprt0@10.73.40.7/32@10.73.40.7/32',require_tunnel=False)

    def test_teleport_rebind_only_after_the_same_peer_returns(self):
        tunnel='tlprt0 10.73.40.3/32'
        self.f.teleport=(tunnel,)
        with patch('builtins.input',return_value='3'):
            selected=w.panel_prompt(self.f,A,current=OLD)
        self.assertEqual(selected,'10.73.40.3/32')
        policy=panel.edit_policy(self.f,A,OLD,selected)
        local='LISTEN 0 128 10.73.0.1%br0:13443 0.0.0.0:*\n'
        up=local+local.replace('br0','tlprt0')
        stale=up.replace('tlprt0','if54')
        for listing,record,changed,want in [(up,tunnel,False,0),(stale,tunnel,False,1),
                                            (local,tunnel,False,1),('',tunnel,False,0),
                                            (local,tunnel,True,0),(local,'',False,0),
                                            (stale,'tlprt0 10.73.40.4/32',False,0)]:
            inventory=REPORT+('UCG_PANEL_TELEPORT='+record if record else '')
            with self.subTest(listing=listing,record=record), \
                 patch.object(panel,'read_config',side_effect=[(A,policy,'v1'),(A,policy,'v2' if changed else 'v1')]), \
                 patch.object(panel.socket,'if_nameindex',return_value=[(55,'tlprt0')]), \
                 patch.object(panel.sp,'check_output',side_effect=[listing,inventory]), \
                 patch.object(panel,'restart') as restart:
                panel.recover_tunnel(13443)
                self.assertEqual(restart.call_count,want)
        with patch.object(panel,'read_config',return_value=(A,policy,'v1')), \
             patch.object(panel.socket,'if_nameindex',return_value=[(1,'lo')]), \
             patch.object(panel.sp,'check_output') as absent:
            panel.recover_tunnel(13443)
            absent.assert_not_called()

    def test_nested_lans_and_untrusted_addresses_block_overlap(self):
        for entries in (['10.74.0.1/16','10.74.0.2/24','10.74.130.2/24'],
                        ['10.74.130.2/24','10.74.0.2/24','10.74.0.1/16'],
                        ['10.74.1.1/24','10.74.1.2/24']):
            facts = Facts.parse(REPORT)
            for i, addr in enumerate(entries):
                facts.addresses[addr] = [f'br{40+i}']
                facts.zones[f'br{40+i}'] = 'UBIOS_LAN_LOCAL_USER'
            self.assertEqual(w.eligible_lans(facts),panel.available(facts,include_guest=True))
            self.assertEqual(panel.available(facts),[A,B])
        self.f.addresses['10.73.10.1/26'] = ['wan0','wan1']
        self.assertEqual(panel.available(self.f),[A])

    def test_alias_across_zones_and_menu_order(self):
        self.f.addresses['10.73.1.1/24'] = ['br30']
        self.f.zones['br30'] = 'UBIOS_LAN_LOCAL_USER'
        self.f.addresses['10.73.2.1/24'] = ['wan0','br10']
        self.assertEqual(panel.available(self.f),[A,lan('10.73.1.1/24')])
        self.assertNotIn(B,w.eligible_lans(self.f))
        self.assertIn(lan('10.73.20.1/24'),w.eligible_lans(self.f))
        with self.assertRaises(ValueError):
            panel.encode(self.f,lan('10.73.20.1/24'),'local')

    def test_large_inventory_is_parsed_once(self):
        for i in range(100):
            self.f.addresses[f'10.74.{i}.1/24'] = [f'br{100+i}']
            self.f.zones[f'br{100+i}'] = 'UBIOS_LAN_LOCAL_USER'
        with patch.object(panel,'lan',wraps=lan) as parse:
            self.assertEqual(len(panel.available(self.f)),102)
            self.assertEqual(parse.call_count,len(self.f.addresses))

    def test_only_displayed_numbers_select_networks(self):
        for raw in ('01','+1','1_0','１','9'*5000,'0','3',''):
            with self.assertRaises(ValueError):
                panel.selection(raw,[A,B])
            with self.assertRaises(ValueError):
                w.selection(raw,[A,B])
        self.assertEqual(w.selection(' 2, 1 ',[A,B]),[A,B])
        self.assertEqual(panel.selection('2, 1',[A,B]),[B.network,A.network])

    def test_exclude_alias_or_overlap(self):
        for extra in ("UCG_LAN=br10 10.74.0.1/24","UCG_LAN=br70 10.73.10.129/25",
                      "UCG_ZONE=br10 UBIOS_CUSTOM2_LOCAL_USER"):
            self.assertEqual(panel.available(Facts.parse(REPORT+extra)),[A])

    def test_reject_foreign_malformed_and_repeated(self):
        for raw in ("", "0", "3", "1,", "1,1", "1,10.73.0.2", "10.73.0.1", "10.73.10.255",
                    "10.73.20.2", "10.73.10.0", "10.73.10.2/24", "192.168.10.1", "100.80.2.1",
                    "::1", "10.73.0.0/15","10.73.0.2;exit","0.0.0.0/0","10.73.0.2,"*64+"2"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                panel.selection(raw,[A,B])

    def test_all_local_excludes_unknown_and_checks_interfaces(self):
        self.f.addresses['10.99.0.1/24']=['wan0']
        policy=panel.encode(self.f,A,'local')
        self.assertEqual(panel.origins(policy),'10.73.0.0/24,10.73.10.0/24,10.73.20.0/24')
        with patch.object(panel.sp,'check_output',return_value=REPORT):
            self.assertEqual(panel.validate_live(A,policy),'br0')
            with self.assertRaises(ValueError):panel.validate_live(A,policy.replace('br20','wan0'))
        with patch('builtins.input',return_value='all'):
            self.assertEqual(w.panel_prompt(self.f,A,current=OLD),'local')

    def test_short_console_distinguishes_saved_access_from_new_vlan(self):
        extra='UCG_LAN=br5 10.73.5.1/24\nUCG_ZONE=br5 UBIOS_CUSTOM2_LOCAL_USER\n'
        extra+='UCG_PANEL_TELEPORT=tlprt0 10.73.40.1/24\n'
        added=Facts.parse(REPORT+extra)
        saved=panel.edit_policy(added,A,panel.encode(self.f,A,'local'),'10.73.40.3')
        with patch.object(w.selector,'terminal_size',return_value=os.terminal_size((54,16))), \
             patch('builtins.input',return_value=''):
            self.assertIsNone(w.panel_prompt(added,A,current=saved))
        # Two header rows and the input prompt leave thirteen lines visible.
        visible=' '.join(' '.join(self.out.getvalue().splitlines()[-13:]).split())
        self.assertIn('1 10.73.0.0/24',visible)
        self.assertIn('2 10.73.5.0/24',visible)
        self.assertIn('New VLANs are not added automatically.',visible)
        self.assertTrue(visible.endswith('Saved HTTPS access · '+panel.describe(saved)),visible)

    def test_replacing_teleport_with_local_access_warns_before_apply(self):
        self.f.teleport=('tlprt0 10.73.40.1/24',)
        saved=panel.edit_policy(self.f,A,OLD,'10.73.40.3')
        with patch.object(w,'read_panel_file',return_value=f'{A} {saved}\n'.encode()), \
             patch('builtins.input',return_value='all'),patch.object(w,'actions',return_value=False) as confirm, \
             patch.object(ucg,'execute') as apply:
            w.change_panel([],self.f)
            confirm.assert_called_once_with('Apply',safe_default=True)
            apply.assert_not_called()
        self.assertIn('This also removes Teleport dashboard access.',self.out.getvalue())

    def test_dashboard_pages_keep_network_and_teleport_numbers(self):
        extra=''.join(f'UCG_LAN=br{i} 10.73.{i}.1/24\nUCG_ZONE=br{i} UBIOS_LAN_LOCAL_USER\n'
                      for i in range(31,45))
        many=Facts.parse(REPORT+extra+'UCG_PANEL_TELEPORT=tlprt0 10.73.90.3/32\n')
        saved=panel.encode(self.f,A,'local')
        for height in (16,12):
            screens=[]
            def answer(prompt):
                view=self.out.getvalue().split('\033[J')[-1]
                self.assertLessEqual(len(view.splitlines()),height-3)
                page,total=map(int,re.search(r'(\d+)/(\d+)  n Next  p Previous',view).groups())
                if len(screens)<total:
                    self.assertEqual(page,len(screens)+1)
                    screens.append(view)
                    if page<total:return 'n'
                self.assertEqual(view,screens[page-1])
                return 'p' if page>1 else '1,16,17'
            with self.subTest(height=height),patch.object(w.selector,'reserved_rows',2), \
                    patch.object(w.selector,'terminal_size',return_value=os.terminal_size((54,height))), \
                    patch('builtins.input',side_effect=answer):
                self.assertEqual(w.panel_prompt(many,A,current=saved),
                                 '10.73.0.0/24,10.73.44.0/24,10.73.90.3/32')
                self.assertGreater(len(screens),1)
                self.assertIn('Saved HTTPS access',screens[0])
                self.assertIn('17  10.73.90.3 · tlprt0 · Teleport',screens[-1])
                numbers=re.findall(r'^ +(\d+) +10\.73\.', ''.join(screens),re.MULTILINE)
                self.assertEqual(list(map(int,numbers)),list(range(1,18)))

    def test_dashboard_picker_recalculates_pages_after_shrinking(self):
        self.f.teleport=('tlprt0 10.73.40.1/24',)
        sizes=[os.terminal_size((100,30)),os.terminal_size((54,12))]
        replies=iter(('n','p','3'))
        views=[]
        def answer(prompt):
            views.append(self.out.getvalue().split('\033[J')[-1])
            return next(replies)
        with patch.object(w.selector,'reserved_rows',2), \
             patch.object(w.selector,'terminal_size',side_effect=lambda:sizes[bool(views)]), \
             patch('builtins.input',side_effect=answer):
            self.assertEqual(w.panel_prompt(self.f,A,current=OLD),'10.73.40.0/24')
        self.assertNotIn('n Next',views[0])
        self.assertRegex(views[1],r'2/\d+  n Next')
        self.assertRegex(views[2],r'1/\d+  n Next')
        self.assertNotIn('Try again',' '.join(views))

    def test_short_dashboard_review_pages_restore_cancel(self):
        extra=''.join(f'UCG_LAN=br{i} 10.73.{i}.1/24\nUCG_ZONE=br{i} UBIOS_LAN_LOCAL_USER\n'
                      for i in range(31,44))
        many=Facts.parse(REPORT+extra+'UCG_PANEL_TELEPORT=tlprt0 10.73.90.3/32\n')
        saved=panel.edit_policy(many,A,OLD,'10.73.90.3')
        views=[]
        commands=iter(['DOWN','n','p',''])
        def command(fd,cap):
            views.append(self.out.getvalue().split('\033[J')[-1])
            return next(commands)
        with patch.object(w.selector,'reserved_rows',2),patch.object(w.selector,'read_command',side_effect=command), \
             patch.object(w.selector,'terminal_size',return_value=os.terminal_size((54,12))), \
             patch.object(w.selector,'keyboard',return_value=contextlib.nullcontext(3)), \
             patch.object(w,'read_panel_file',return_value=f'{A} {saved}\n'.encode()), \
             patch('builtins.input',return_value='all'),patch.object(ucg,'execute') as apply:
            w.change_panel([],many)
            apply.assert_not_called()
        self.assertIn('This also removes Teleport dashboard access.',views[0])
        self.assertIn('› Apply',views[1])
        self.assertIn('› Cancel',views[2])
        self.assertEqual(views[0],views[3])
        for a in panel.local_networks(many):
            self.assertIn(str(a.network),views[0]+views[2])

    def test_saved_local_access_does_not_follow_new_lans(self):
        policy=panel.encode(self.f,A,'local')
        groups=panel.interfaces(A,policy,'br0')
        extra='UCG_LAN=br5 10.73.5.1/24\nUCG_ZONE=br5 UBIOS_GUEST_LOCAL_USER\n'
        added=REPORT+extra
        self.assertIn('br5@',panel.encode(Facts.parse(added),A,'local'))
        large=added+''.join(f'UCG_LAN=br{i} 10.73.{i}.1/24\nUCG_ZONE=br{i} UBIOS_LAN_LOCAL_USER\n'
                            for i in range(30,45))
        with self.assertRaises(ValueError):panel.encode(Facts.parse(large),A,'local')
        for inventory in (added,large):
            with self.subTest(large=inventory==large),patch.object(panel.sp,'check_output',return_value=inventory):
                dev,current=panel.live_access(A,policy,require_tunnel=False)
                self.assertEqual((dev,current),('br0',policy))
                self.assertEqual(panel.interfaces(A,current,dev),groups)

    def test_unrelated_lan_does_not_hide_changed_or_ambiguous_pins(self):
        policy=panel.encode(self.f,A,'local')
        added=REPORT+'UCG_LAN=br5 10.73.5.1/24\nUCG_ZONE=br5 UBIOS_LAN_LOCAL_USER\n'
        for inventory in (added.replace('br10','br15'),added.replace('10.73.10.1/24','10.73.10.2/24'),
                          added.replace('UCG_LAN=br10 10.73.10.1/24\n',''),added+'UCG_ZONE=br10 UBIOS_LAN_LOCAL_USER\n',
                          added+'UCG_LAN=br10 10.99.0.1/24\n',added+'UCG_LAN=br8 10.73.10.65/26\n',
                          added+'UCG_LAN=br8 10.73.10.1/24\n',added.replace('UBIOS_LAN_LOCAL_USER','UBIOS_GUEST_LOCAL_USER')):
            with self.subTest(inventory=inventory),self.assertRaises(ValueError):
                panel.check_local(Facts.parse(inventory),A,policy)
        for malformed in (policy.replace('10.73.10.0/24','10.73.10.7/32'),policy+','+policy.split(',')[-1],
                          policy.replace('br0@10.73.0.1/24@10.73.0.0/24,','')):
            with self.assertRaises(ValueError):panel.check_local(Facts.parse(added),A,malformed)

    def test_saved_local_access_preserves_only_the_selected_teleport_client(self):
        self.f.teleport=('tlprt0 10.73.40.1/24',)
        local=panel.encode(self.f,A,'local')
        policy=panel.edit_policy(self.f,A,local,'10.73.40.3')
        added=REPORT+'UCG_LAN=br5 10.73.5.1/24\nUCG_ZONE=br5 UBIOS_LAN_LOCAL_USER\n'
        for tunnel in ('tlprt0','tlprt1',''):
            inventory=added+(f'UCG_PANEL_TELEPORT={tunnel} 10.73.40.1/24\n' if tunnel else '')
            with self.subTest(tunnel=tunnel),patch.object(panel.sp,'check_output',return_value=inventory):
                self.assertEqual(panel.live_access(A,policy,require_tunnel=False),
                                 ('br0',policy if tunnel=='tlprt0' else local))
                if tunnel!='tlprt0':
                    with self.assertRaises(ValueError):panel.validate_live(A,policy)

    def test_each_detected_device_is_reachable_by_its_original_code(self):
        self.f.neighbours=tuple(f'br0 10.73.0.{i}' for i in range(241,1,-1))+(
            'br0 10.73.0.2','br10 10.73.0.3','br20 10.73.20.4','tlprt0 10.73.90.4')
        for size in ((80,24),(54,16),(30,10)):
            devices=[]
            views=[]
            def answer(prompt):
                view=self.out.getvalue().split('\033[J')[-1]
                if not views:
                    views.append(view)
                    return '?'
                self.assertLessEqual(len(view.splitlines()),size[1]-3)
                self.assertIn('? Networks',view)
                page,total=map(int,re.search(r'(\d+)/(\d+)  n Next',view).groups())
                if len(views)<=total:
                    self.assertEqual(len(views),page)
                    views.append(view)
                    devices.extend(re.findall(r'^ +(E\d+) +([0-9.]+)',view,re.M))
                    return 'n'
                if len(views)==total+1:
                    self.assertEqual(view,views[1])
                    views.append(view)
                    return 'p'
                self.assertEqual(view,views[total])
                return 'e1,E240'
            with self.subTest(size=size),patch.object(w.selector,'reserved_rows',2), \
                 patch.object(w.selector,'terminal_size',return_value=os.terminal_size(size)), \
                 patch('builtins.input',side_effect=answer):
                self.assertEqual(w.panel_prompt(self.f,A,current=OLD),'10.73.0.2/32,10.73.0.241/32')
                self.assertEqual(devices,[(f'E{i}',f'10.73.0.{i+1}') for i in range(1,241)])

    def test_device_paging_after_resize_follows_the_adjacent_code(self):
        self.f.neighbours=tuple(f'br0 10.73.0.{i}' for i in range(2,242))
        replies=iter(('?','p','p','n','E225'))
        views=[]
        def answer(prompt):
            views.append(self.out.getvalue().split('\033[J')[-1])
            return next(replies)
        with patch.object(w.selector,'reserved_rows',2), \
             patch.object(w.selector,'terminal_size',side_effect=lambda:os.terminal_size(
                 (30,10) if len(views)==3 else (80,22))), \
             patch('builtins.input',side_effect=answer):
            self.assertEqual(w.panel_prompt(self.f,A,current=OLD),'10.73.0.226/32')
        self.assertIn('E225',views[2])
        self.assertIn('E224',views[3])
        self.assertIn('E225',views[4])

    def test_exit_device_list_returns_to_same_network_page(self):
        replies=iter(('n','?','?','keep'))
        views=[]
        def answer(prompt):
            views.append(self.out.getvalue().split('\033[J')[-1])
            return next(replies)
        with patch.object(w.selector,'reserved_rows',2), \
             patch.object(w.selector,'terminal_size',return_value=os.terminal_size((30,10))), \
             patch('builtins.input',side_effect=answer):
            self.assertIsNone(w.panel_prompt(self.f,A,current=OLD))
        self.assertIn('? Networks',views[2])
        self.assertIn('E1',views[2])
        self.assertIn('2/',views[1])
        self.assertEqual(views[1],views[3])
        for view in views[:2]:
            self.assertLessEqual(len(view.splitlines()),6)  # Two header rows and a wrapped IP entry.

    def test_detected_devices(self):
        with patch("builtins.input",side_effect=["?", "E3", "1, E2"]):
            result=w.panel_prompt(self.f,A,current=OLD)
        self.assertEqual(result,"10.73.0.0/24,10.73.10.7/32")
        self.assertNotIn("10.73.20.7",self.out.getvalue())
        self.assertNotIn("172.30.0.1",self.out.getvalue())

    def test_dns_independent(self):
        with patch("builtins.input",side_effect=["1","2","1,2"]):
            args,scope=w.adguard_settings(self.f,str(A.ip))
        self.assertIn("10.73.0.0/24,10.73.10.0/24",args)
        self.assertEqual(scope,[str(A)+"="+OLD])
        self.assertIn("Include your device",self.out.getvalue())

    def test_local_dns_with_two_clients(self):
        with patch("builtins.input",side_effect=["4","10.73.0.2,10.73.0.3"]):
            args,scope=w.adguard_settings(self.f,str(A.ip))
        self.assertIn("--local-dns",args)
        self.assertIn("10.73.0.2/32,10.73.0.3/32",args)
        self.assertFalse(scope)

    def test_cli_mixed_plan(self):
        self.f.existing=False
        with patch.object(ucg,"execute",return_value=self.f), patch.object(ucg,"upload") as send:
            ucg.main(["--host",str(A.ip),"plan","--lan","auto","--panel-from","10.73.0.2,10.73.10.0/24"])
            for bad in ["10.73.20.2","10.2.1.15","10.73.0.2,10.73.0.0/24"]:
                with self.assertRaises(ValueError):
                    ucg.main(["--host",str(A.ip),"plan","--lan","auto","--panel-from",bad])
            send.assert_not_called()

    def test_menu(self):
        ssh=["ssh","test"]
        def pick(question,labels,**kw):
            self.assertEqual(question,"AdGuard Home")
            return labels.index("Change dashboard access")+1
        for offline in (False,True):
            with patch.object(w,"choice",side_effect=pick), patch.object(w.sp,"check_output",return_value=RAW), \
                  patch("builtins.input",side_effect=["1","1,E2","1"]),patch.object(ucg,"execute") as execute:
                w.maintenance(ssh,Mock(),self.f,str(A.ip),offline)
                execute.assert_called_once_with(ssh,"panel-set",(hashlib.sha256(RAW).hexdigest(),NEW))

    def test_pending_dashboard_is_readable_and_repair_stays_available(self):
        manager=(ucg.GATEWAY/'manage').read_text()
        script=manager[manager.index('doctor() {'):manager.index('panel_networks() {')]+r"""
D=$1 C=$1/current APPS=both ARCH=arm64 MODEL_ID=UCGFIBER UOS=6.0.19 NETWORK=11.1.61
marked(){ :; }
load_apps(){ :; }
preflight(){ :; }
menu_features(){ echo 'manager unified remove app'; }
app_modes(){ :; }
connectivity(){ :; }
log(){ :; }
busy(){ :; }
panel_networks(){ :; }
has_ag(){ :; }
ip(){ :; }
doctor
"""
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/'current/ui').mkdir(parents=True)
            for name in ('enabled','current/ui/panel_access.py','current/ui/install.sh','current/updates.py'):
                (root/name).touch()
            (root/'panel.conf').write_bytes(RAW)
            for state in ('clear','pending','broken-link'):
                if state=='pending':(root/'pending').mkdir()
                if state=='broken-link':
                    (root/'pending').rmdir()
                    (root/'pending').symlink_to('missing')
                f=Facts.parse(sp.check_output(['bash','-ec',script,'test',td],text=True,env={'PATH':'/usr/bin:/bin'}))
                items=[code for _,code,_ in w.app_actions('adguard',f,False)]
                self.assertIn('dashboard',items)
                self.assertEqual('panel-access' in items,state=='clear')
                for offline in (False,True):
                    tools=w.store_actions(f,offline)
                    self.assertIn('repair',[item[1] for item in tools[':maintenance'][1]])

    def test_dashboard_write_failure_returns_without_retry_or_false_success(self):
        for error in (sp.CalledProcessError(1,['private-fixture']),sp.TimeoutExpired(['private-fixture'],3),
                      OSError('private-fixture'),sp.CalledProcessError(255,['ssh']),EOFError(),KeyboardInterrupt()):
            with self.subTest(error=type(error)),contextlib.redirect_stdout(io.StringIO()) as out, \
                    patch.object(w,'read_panel_file',return_value=RAW),patch('builtins.input',return_value='1'), \
                    patch.object(w,'actions',return_value=True),patch.object(ucg,'execute',side_effect=error) as send:
                if isinstance(error,(KeyboardInterrupt,EOFError)) or getattr(error,'returncode',0)==255:
                    with self.assertRaises(type(error)):w.change_panel(['ssh'],self.f)
                else:
                    w.change_panel(['ssh'],self.f)
                    self.assertIn('Dashboard change not confirmed.',out.getvalue())
                    self.assertIn('Maintenance → Repair.',out.getvalue())
                send.assert_called_once()
                self.assertNotIn('private-fixture',out.getvalue())
                self.assertNotIn('Dashboard access updated.',out.getvalue())

    def test_no_panel_action_for_tailscale_or_previous_version(self):
        for f in (Facts.parse(REPORT.replace("PANEL_ACCESS=1","PANEL_ACCESS=0")),
                  Facts.parse(REPORT.replace("APPS=adguard","APPS=tailscale"))):
            with patch.object(w.selector,"catalog",return_value=f.apps),patch.object(w,"choice",return_value=1) as choose:
                w.maintenance_choice(f,False,False)
                self.assertNotIn("Change dashboard access",choose.call_args.args[1])

    def test_cancel_or_keep(self):
        for answers in ([""],["10.73.0.2"],["1","no"]):
            with patch.object(w.sp,"check_output",return_value=RAW),patch("builtins.input",side_effect=answers), \
                 patch.object(ucg,"execute") as execute:
                w.change_panel([],self.f)
                execute.assert_not_called()

    def test_keep_goes_directly_back_to_adguard(self):
        for reply in ("","keep","\x1b"):
            with self.subTest(reply=reply),w.navigation(),patch.object(w.sp,"check_output",return_value=RAW), \
                 patch("builtins.input",return_value=reply),patch.object(ucg,"execute") as execute, \
                 patch.object(w,"continue_menu") as extra_prompt:
                w.change_panel([],self.f)
                self.assertTrue(w.return_to_catalog("again"))
                extra_prompt.assert_not_called()
                execute.assert_not_called()
                self.assertIn("Press Enter to keep current access and go back.",self.out.getvalue())

    def test_revalidate_live(self):
        with patch.object(panel.sp,"check_output",return_value=REPORT):
            self.assertEqual(panel.validate_live(A,NEW),"br0")
        for changed in [REPORT.replace("br10","br99"),REPORT.replace("CUSTOM1","GUEST")]:
            with patch.object(panel.sp,"check_output",return_value=changed), self.assertRaises(ValueError):
                panel.validate_live(A,NEW)

    def test_keep_only_verified_lan_dashboard_during_upgrade(self):
        with tempfile.TemporaryDirectory() as td, patch.object(panel,'D',Path(td)), \
                patch.object(panel,'PROC',Path(td)/'proc'), patch.object(panel.time,'monotonic',return_value=10):
            root = Path(td)
            proc = panel.PROC/'55'
            proc.mkdir(parents=True)
            (root/'current').mkdir()
            (root/'tls').mkdir()
            panel.save(A, panel.encode(self.f,A,'local'))
            for path in ('ports.conf', 'tls/key.pem', 'tls/cert.pem', 'current/ucg-helper'):
                (root/path).touch()
            (proc/'exe').symlink_to(root/'current/ucg-helper')
            (proc/'environ').write_bytes(b'UCG_WEB_PORT=13000\0LISTEN_FDS=3\0')
            groups = '10.73.0.0/24;10.73.20.0/24;10.73.10.0/24'
            args = [str(root/'current/ucg-helper'),'panel',f'{A.ip}:13443',groups,
                    str(root/'tls/cert.pem'),str(root/'tls/key.pem'),'']
            (proc/'cmdline').write_bytes('\0'.join(args).encode())
            status = 'MainPID=55\nExecMainStartTimestampMonotonic=5000000\n'
            sockets = ''.join(f'LISTEN 0 128 {A.ip}%{dev}:13443 0.0.0.0:* users:(("ucg-helper",pid=55,fd={fd}))\n'
                              for fd,dev in enumerate(('br10','br0','br20'),3))
            def keep(rows=sockets, cmd=status, elapsed=20, upstream=13000, inventory=REPORT):
                with patch.object(panel.sp,'check_output',side_effect=[inventory,cmd,rows]), \
                        patch.object(panel.time,'time',return_value=(root/'panel.conf').stat().st_ctime+elapsed):
                    return panel.same_lan_worker(13443,upstream)
            self.assertTrue(keep())
            added=REPORT+'UCG_LAN=br5 10.73.5.1/24\nUCG_ZONE=br5 UBIOS_LAN_LOCAL_USER\n'
            self.assertTrue(keep(inventory=added))
            self.assertFalse(keep(inventory=added,rows=sockets.replace('%br10','%br5')))
            self.assertFalse(keep(cmd='MainPID=0'))
            self.assertFalse(keep(elapsed=1))
            self.assertFalse(keep(upstream=13001))
            for changed in ('',sockets.replace('br20','wan0'),sockets.replace('%br0',''),
                            sockets.replace('pid=55','pid=555'),sockets+sockets,sockets.replace('13443','1443')):
                self.assertFalse(keep(changed))
            (proc/'cmdline').write_bytes('\0'.join(args).replace('10.73.20.0/24','10.73.20.0/23').encode())
            self.assertFalse(keep())

    def test_never_reuse_teleport_or_unverified_access(self):
        with patch.object(panel,'read_config',return_value=(A,OLD+',teleport@tlprt0@a@b','digest')), \
                patch.object(panel.sp,'check_output') as command:
            self.assertFalse(panel.same_lan_worker(13443,13000))
            command.assert_not_called()
        with patch.object(panel,'read_config',return_value=(A,NEW,'digest')), \
                patch.object(panel.sp,'check_output',return_value=REPORT.replace('br10','br99')):
            with self.assertRaises(ValueError):
                panel.same_lan_worker(13443,13000)

    def test_atomic_save_and_revert(self):
        with tempfile.TemporaryDirectory() as td, patch.object(panel,"D",Path(td)), \
                patch.object(panel,"validate_live"), patch.object(panel,"restart") as restart:
            panel.save(A,OLD)
            path=Path(td)/"panel.conf"
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
            digest=panel.read_config()[2]
            panel.change(digest,OLD)
            with self.assertRaises(ValueError):panel.change("0"*64,NEW)
            restart.assert_not_called()
            restart.side_effect=[ValueError("test"),None,None]
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(ValueError):
                panel.change(digest,NEW)
            self.assertEqual(path.read_bytes(),RAW)
            panel.change(digest,NEW)
            self.assertEqual(panel.read_config()[:2],(A,NEW))
            self.assertEqual(restart.call_count,3)
            self.assertEqual(list(Path(td).iterdir()),[path])

    def test_failed_or_disappearing_launcher_is_not_ready(self):
        for pids,checks in [(['0'],[]),(['42','0'],[True,FileNotFoundError()]),
                            (['42','0'],[False])]:
            with patch.object(panel.sp,'check_output',side_effect=pids), \
                 patch.object(Path,'samefile',side_effect=checks), patch.object(panel.time,'sleep'), \
                 self.assertRaisesRegex(ValueError,'failed to start'):
                panel.wait_ready()
        with patch.object(panel.sp,'check_output',return_value='42'), \
             patch.object(Path,'samefile',side_effect=[True,True]) as check, patch.object(panel.time,'sleep'):
            panel.wait_ready()
            self.assertEqual(check.call_count,2)

    def test_prestart_releases_every_listener_on_permission_failure(self):
        first,second=Mock(),Mock()
        second.setsockopt.side_effect=PermissionError()
        groups=panel.interfaces(A,panel.encode(self.f,A,'local'),'br0')
        with patch.object(panel.socket,'SO_BINDTODEVICE',25,create=True), \
             patch.object(panel.socket,'socket',side_effect=[first,second]),self.assertRaises(PermissionError):
            panel.additional_listeners(groups,(str(A.ip),13443))
        first.close.assert_called_once()
        second.close.assert_called_once()

    def test_disconnect_during_tunnel_bind_keeps_only_the_approved_lan_sockets(self):
        inventory = REPORT + 'UCG_PANEL_TELEPORT=teleport0 10.73.40.3/32\n'
        for base in (OLD, NEW):
            policy = base + panel.SUFFIX + 'teleport0@10.73.40.3/32@10.73.40.3/32'
            local, tunnel = Mock(), Mock()
            local.fileno.return_value = 17
            tunnel.setsockopt.side_effect = OSError(errno.ENODEV, 'Device removed')
            with self.subTest(base=base), patch.object(panel, 'read_config', return_value=(A, policy, 'v1')), \
                    patch.object(panel.sp, 'check_output', return_value=inventory), \
                    patch.dict(panel.os.environ, {'NOTIFY_SOCKET': '@supervisor'}), \
                    patch.object(panel.socket, 'SO_BINDTODEVICE', 25, create=True), \
                    patch.object(panel.socket, 'socket') as create:
                notify = create.return_value.__enter__.return_value
                create.side_effect = ([local] if base == NEW else []) + [tunnel, create.return_value]
                panel.prepare('br0', 13443)
                tunnel.bind.assert_not_called()
                tunnel.close.assert_called_once()
                if base == NEW:
                    local.close.assert_called_once()
                    self.assertEqual(list(notify.sendmsg.call_args_list[0].args[1][0][2]), [17])
                else:
                    notify.sendmsg.assert_not_called()

    def test_missing_lan_and_denied_tunnel_are_still_startup_errors(self):
        policy = NEW + panel.SUFFIX + 'tlprt0@10.73.40.3/32@10.73.40.3/32'
        for index, code in ((0, errno.ENODEV), (1, errno.EPERM)):
            sockets = [Mock(), Mock()]
            sockets[index].setsockopt.side_effect = OSError(code, 'Bind failed')
            with self.subTest(index=index), patch.object(panel, 'read_config', return_value=(A, policy, 'v1')), \
                    patch.object(panel, 'live_access', return_value=('br0', policy)), \
                    patch.object(panel.socket, 'SO_BINDTODEVICE', 25, create=True), \
                    patch.object(panel.socket, 'socket', side_effect=sockets), self.assertRaises(OSError) as exc:
                panel.prepare('br0', 13443)
            self.assertEqual(exc.exception.errno, code)
            for sock in sockets[:index + 1]:
                sock.close.assert_called_once()

    def test_explicit_teleport_change_rolls_back_if_only_lan_started(self):
        policy = OLD + panel.SUFFIX + 'tlprt0@10.73.40.3/32@10.73.40.3/32'
        args = b'ucg-helper\0panel\0host:13443\0' + OLD.encode() + b'\0'
        with patch.object(panel, 'read_config', return_value=(A, OLD, 'v1')), \
                patch.object(panel, 'validate_live', return_value='br0'), \
                patch.object(panel, 'save') as save, patch.object(panel, 'restart') as restart, \
                patch.object(panel.sp, 'check_output', return_value='42'), \
                patch.object(Path, 'read_bytes', return_value=args), contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaisesRegex(ValueError, 'Teleport listener did not start'):
            panel.change('v1', policy)
        self.assertEqual([c.args for c in save.call_args_list], [(A, policy), (A, OLD)])
        self.assertEqual(restart.call_count, 2)

    def test_prestart_handoff_and_missing_supervisor(self):
        policy=panel.encode(self.f,A,'local')
        with patch.object(panel,'read_config',return_value=(A,policy,'digest')), \
             patch.object(panel,'validate_live',return_value='br0'), \
             patch.object(panel,'additional_listeners') as acquire, \
             patch.dict(panel.os.environ,{'NOTIFY_SOCKET':''}):
            listener=Mock()
            listener.fileno.return_value=17
            acquire.return_value=[listener]
            with self.assertRaisesRegex(ValueError,'notification'):
                panel.prepare('br0',13443)
            listener.close.assert_called_once()
            panel.os.environ['NOTIFY_SOCKET']='@supervisor'
            with patch.object(panel.socket,'socket') as client:
                panel.prepare('br0',13443)
                notify=client.return_value.__enter__.return_value
                notify.connect.assert_called_once_with('\0supervisor')
                self.assertEqual([x.args[0] for x in notify.sendmsg.call_args_list],
                                 [[b'FDSTORE=1'],[b'BARRIER=1']])
            self.assertEqual(listener.close.call_count,2)
            with self.assertRaises(ValueError):panel.prepare('wan0',13443)
            with self.assertRaises(ValueError):panel.prepare('br0',53)
            self.assertEqual(acquire.call_count,2)

    def test_bindings_follow_interfaces_and_never_accept_a_wildcard(self):
        addr=(str(A.ip),13443)
        policy=panel.encode(self.f,A,'local')
        def received(dev,address=addr):
            sock=Mock()
            sock.getsockname.return_value=address
            sock.getsockopt.side_effect=[dev.encode(),1]
            return sock
        with patch.object(panel.socket,'SO_BINDTODEVICE',25,create=True), \
             patch.dict(panel.os.environ,{'LISTEN_FDS':'3'}),patch.object(panel.socket,'socket') as get:
            saved = policy + panel.SUFFIX + 'tlprt0@10.73.40.3/32@10.73.40.3/32'
            for expected in (policy, saved):
                get.side_effect=[received(dev) for dev in ['br0','br20','br10']]
                sockets,access=panel.listeners(A,expected,'br0',addr)
                self.assertEqual(access,'10.73.0.0/24;10.73.20.0/24;10.73.10.0/24')
                self.assertEqual(len(sockets),3)
            get.side_effect=[received(dev) for dev in ['br0','br20','tlprt0']]
            with self.assertRaises(ValueError):panel.listeners(A,saved,'br0',addr)
            for bad in [received('wan0'),received('br0'),received('br10',('0.0.0.0',13443))]:
                get.side_effect=[received('br0'),bad]
                with self.assertRaises(ValueError):panel.listeners(A,policy,'br0',addr)
            panel.os.environ['LISTEN_FDS']='1'
            with self.assertRaisesRegex(ValueError,'listeners'):panel.listeners(A,policy,'br0',addr)
