"""IPv6 policy, fallback and restart tests. No host networking or firewall access."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import shlex
import subprocess as sp
import tempfile
import unittest
from unittest.mock import call,patch

from gateway import lan


LAN='UBIOS_LAN_LOCAL_USER'
GUEST='UBIOS_GUEST_LOCAL_USER'
HOOK=lan.HOOK
ADDRESS='fd42:16::1'
GLOBAL='2a02:111:222::1'
PORT=1053


def address(host=ADDRESS,**extra):
    return dict(dict(family='inet6',local=host,prefixlen=64,scope='global',
                     valid_life_time=4294967295,preferred_life_time='forever'),**extra)


def bridge(*addrs,dev='br0'):
    return dict(ifname=dev,flags=['UP','LOWER_UP'],addr_info=list(addrs))


def record(host=ADDRESS,dev='br0'):
    return dict(dev=dev,address=host+'/64')


class Firewall:
    """Only implement exact command forms expected from this module."""
    def __init__(self):
        self.version='ip6tables v1.8.9 (legacy)'
        self.links=[bridge(address())]
        self.routes=[dict(dst='default',dev='eth3')]
        self.sockets=[]
        self.listen(ADDRESS,53)
        self.rules={
            'nat':{'PREROUTING':[['-j','UBIOS_PREROUTING_JUMP']]},
            'filter':{'INPUT':[['-j',HOOK]],
                      HOOK:[['-i','br0','-j',LAN]],
                      LAN:[['-m','set','--match-set','UBIOS_blocked_clients_v6','src','-j','DROP'],
                           ['-m','comment','--comment','test fixture','-j','ACCEPT']]}}
        self.commands=[]
        self.set_types={}
        self.changes=[]
        self.flows=[]
        self.fail=None

    def listen(self,host,port=PORT):
        for proto in lan.PROTOS:
            self.sockets.append(f'{proto} LISTEN 0 128 [{host}]:{port} [::]:*')

    def flow(self,args,**kwargs):
        self.flows.append(args)
        assert args[0]=='conntrack' and args[1] in ('-L','-D')
        assert kwargs['timeout']<=5 and kwargs['env']['LC_ALL']=='C'
        return sp.CompletedProcess(args,0,stdout='',stderr='')

    def command(self,*args,absent=False,data=None):
        self.commands.append(args)
        if args==('ip','-j','-6','-batch','-'):
            assert data=='addr show\nroute show table all\n'
            return json.dumps(self.links)+'\n'+json.dumps(self.routes)+'\n'
        if args==('ip','-j','-6','addr','show'):return json.dumps(self.links)
        if args==('ip','-j','-6','route','show','table','all'):return json.dumps(self.routes)
        if args==('ss','-H','-6','-lntu'):return '\n'.join(self.sockets)
        if args==('ip6tables','--version'):return self.version
        if len(args)==4 and args[:2]==('ipset','list') and args[3]=='-terse':
            if args[2] not in self.set_types:
                raise RuntimeError('No such set')
            return f'Name: {args[2]}\nType: {self.set_types[args[2]]}\n'
        assert args[:4]==('ip6tables','-w','3','-t'),args
        table,action,*tail=args[4:]
        listing=self.rules[table]
        if action=='-S':
            assert not tail
            return '\n'.join(shlex.join(['-A',chain,*fields])
                             for chain,rows in listing.items() for fields in rows)
        chain,*rule=tail
        if action=='-C':
            assert absent
            return '' if rule in listing[chain] else None
        assert (table,chain) in (('nat','PREROUTING'),('filter','INPUT'))
        if self.fail and self.fail(table,action,chain,rule):
            raise RuntimeError('Synthetic command failure')
        self.changes.append((table,action,chain,rule))
        if action=='-I':
            listing[chain].insert(0,rule)
        elif action=='-A':
            listing[chain].append(rule)
        elif action=='-D':
            listing[chain].remove(rule)
        else:
            raise AssertionError(args)
        return ''

    @property
    def guards(self):
        return [r for r in self.rules['filter']['INPUT'] if 'DROP' in r]

    @property
    def targets(self):
        return [r for r in self.rules['nat']['PREROUTING'] if 'DNAT' in r]


class IPv6Policy(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.saved=self.root/'lan6.json'
        self.ipv4=self.root/'lan.json'
        self.ports=self.root/'ports.conf'
        self.ports.write_text('1053 13443\n')
        self.rows=[dict(dev='br0',addr='10.22.0.1/24',src='10.22.0.0/24',zone=LAN)]
        self.ipv4.write_text(json.dumps(self.rows))
        self.fw=Firewall()
        self.mock(lan,'D',self.root)
        self.mock(lan,'FILE',self.ipv4)
        self.mock(lan,'command',side_effect=self.fw.command)
        self.live=self.mock(lan,'available',return_value=[['br0','10.22.0.1/24']])
        self.flow=self.mock(lan.sp,'run',side_effect=self.fw.flow)
        self.probe=self.mock(lan,'probe')
        self.mock(lan.socket,'socket',side_effect=AssertionError('No real sockets'))

    def mock(self,*args,**kwargs):
        hook=patch.object(*args,**kwargs)
        self.addCleanup(hook.stop)
        return hook.start()

    def cli(self,action,*args):
        buf=io.StringIO()
        with redirect_stdout(buf):
            lan.main('ipv6-'+action,*args)
        if buf.getvalue():return json.loads(buf.getvalue())

    def start(self):
        self.saved.write_text(json.dumps([record()]))
        self.cli('guard')
        self.fw.listen('::1')
        self.fw.listen(ADDRESS)

    def test_batch_reads_addresses_and_all_default_route_hops_together(self):
        self.fw.routes=[dict(dst='default',table=42,nexthops=[dict(dev='br5'),dict(dev='br0')]),
                        dict(dst='::/0',table=91,dev='br8')]
        self.assertEqual(lan.ipv6_links(),(self.fw.links,{'br0','br5','br8'}))
        self.assertEqual(self.fw.commands,[('ip','-j','-6','-batch','-')])
        self.assertEqual(self.cli('auto'),[])

    def test_batch_fallback_restarts_both_reads_and_rejects_bad_data(self):
        batch=call('ip','-j','-6','-batch','-',data='addr show\nroute show table all\n')
        expected=[batch,call('ip','-j','-6','addr','show'),call('ip','-j','-6','route','show','table','all')]
        for failure in (RuntimeError('unsupported'), '[]', '[]\n[]\n[]', '\n[]', '[]\n\n',
                        'warning\n[]', '[]\nwarning', '[][]\n[]', '[]\n[{', '{}\n[]', '[]\nnull'):
            with self.subTest(failure=failure),patch.object(lan,'command',side_effect=[
                    failure,json.dumps(self.fw.links),json.dumps([{'dst':'default','dev':'br0'}])]) as cmd:
                self.assertEqual(lan.ipv6_links(),(self.fw.links,{'br0'}))
                self.assertEqual(cmd.call_args_list,expected)
        for failure in ('[{}]\n[]', '[]\n[{"dst":"default","nexthops":[]}]',sp.TimeoutExpired('ip',8)):
            with self.subTest(failure=failure),patch.object(lan,'command',side_effect=[failure]) as cmd:
                with self.assertRaises((ValueError,sp.TimeoutExpired)):lan.ipv6_links()
                self.assertEqual(cmd.call_args_list,[batch])
        for pair in [('bad','[]'),('[]','bad'),('{}','[]'),('[]','null'),('[]',RuntimeError())]:
            with self.subTest(pair=pair),patch.object(lan,'command',side_effect=['[]\n[',*pair]) as cmd:
                with self.assertRaises((ValueError,RuntimeError)):lan.ipv6_links()
                self.assertEqual(cmd.call_args_list,expected)

    def test_each_pass_rechecks_other_interface_prefixes_on_every_lan(self):
        self.start_multiple()
        lan.watch_ipv6(self.rows,PORT)
        previous=lan.watch_ipv6(self.rows,PORT)
        extra=address('2a02:111:222::4')
        self.fw.links.append(bridge(extra,dev='br8'))
        for target,local in [('br5','2a02:111:222::4'),('br0','fd42:16::4')]:
            extra['local']=local
            with self.assertRaisesRegex(lan.IPv6Partial,target):
                lan.watch_ipv6(self.rows,PORT,previous)
            self.assertEqual(len(self.fw.targets),2)
            self.assertTrue(all(target not in rule for rule in self.fw.targets))
        extra['local']='fd42:99::4'
        lan.watch_ipv6(self.rows,PORT)
        self.assertEqual(len(self.fw.targets),4)
        self.cli('verify')

    def test_preview_plan_auto_and_info_are_read_only(self):
        self.assertEqual(self.cli('info'),dict(networks=[dict(dev='br0',network='10.22.0.0/24',
                         address=ADDRESS+'/64',reason='ready',enabled=False)],orphaned=False))
        self.assertEqual(self.cli('auto'),[record()])
        self.assertEqual(self.cli('plan','br0='+ADDRESS+'/64'),[record()])
        self.assertFalse(self.saved.exists())
        self.ipv4.unlink()
        self.ports.unlink()
        self.assertEqual(self.cli('info'),dict(networks=[],orphaned=False))
        self.assertEqual(self.cli('auto'),[])
        with patch.object(lan,'zone',return_value=LAN):
            projected=self.cli('info','br0=10.22.0.1/24')
            self.assertEqual(projected['networks'][0]['reason'],'ready')
        self.assertEqual(list(self.root.iterdir()),[])
        self.assertEqual(self.fw.changes,[])
        self.assertTrue(all(c[1]=='-L' for c in self.fw.flows))

    def test_stale_saved_selection_remains_visible_and_explicit_reapply_rechecks(self):
        self.saved.write_text(json.dumps([record()]))
        self.fw.links=[bridge(address(GLOBAL,dynamic=True,valid_life_time=3600,preferred_life_time=1800))]
        self.fw.listen(GLOBAL,53)
        info=self.cli('info')
        self.assertTrue(info['orphaned'])
        entry=info['networks'][0]
        self.assertEqual((entry['address'],entry['enabled'],entry['reason']),(ADDRESS+'/64',True,'stale'))
        self.assertEqual(self.cli('auto'),[record(GLOBAL)])
        self.assertEqual(self.cli('plan','br0='+GLOBAL+'/64'),[record(GLOBAL)])
        with self.assertRaises(ValueError):self.cli('plan','br0='+ADDRESS+'/64')
        self.assertEqual(json.loads(self.saved.read_text()),[record()])
        self.ipv4.unlink()
        info=self.cli('info')
        self.assertEqual(info['networks'][0]['address'],ADDRESS+'/64')
        self.assertTrue(info['orphaned'])

    def test_reject_untrusted_args_and_ambiguous_mappings(self):
        choice='br0='+ADDRESS+'/64'
        for args in ((),(choice,choice),('br0='+GLOBAL+'/64',),('br0='+ADDRESS,),('br0=::/0',),
                     ('-I',),('br0='+ADDRESS+'%br0/64',),('br0=FD42:16::1/64',),('br0='+ADDRESS+'/64\n',)):
            with self.subTest(args=args),self.assertRaises(ValueError):self.cli('plan',*args)
        for live in ([],[['br0','10.22.0.1/24'],['br0','10.33.0.1/24']],
                     [['br0','10.22.0.1/24'],['br3','10.22.0.1/24']]):
            self.live.return_value=live
            self.assertEqual(self.cli('auto'),[])
        self.assertFalse(self.fw.changes)

    def test_saved_records_are_strict_unique_and_canonical(self):
        for addr in ('::','::1','fe80::a','ff02::1','::ffff:10.22.0.1','2001:db8::1',
                     '2002::1','3fff::1','fc00::1','fd42:16::','fd42:16::1%br0','FD42:16::1'):
            with self.subTest(addr=addr),self.assertRaises(ValueError):lan.ipv6_validate([record(addr)])
        for records in ({},[],[record()]*2,[record(),record('fd42:16::2','br2')],
                        [record(),record(GLOBAL)],[dict(record(),extra='x')],
                        [dict(record(),address=ADDRESS+'/128')],[dict(record(),address=5)],
                        [record(dev='br4095')],[record(dev='br01')],[record(dev='eth0')],
                        [record(dev='br0;reboot')],[record(dev='br0\n')],[record(dev='-j')]):
            with self.subTest(records=records),self.assertRaises(ValueError):lan.ipv6_validate(records)
        self.saved.symlink_to(self.ipv4)
        with self.assertRaises(ValueError):self.cli('guard')
        self.assertFalse(self.fw.commands)

    def test_ula_preference_and_short_lived_or_temporary_addresses(self):
        self.fw.links=[bridge(address(GLOBAL),address(),address('fe80::1',scope='link'))]
        self.assertEqual(self.cli('auto'),[record()])
        for attrs in [dict(flags=['tentative']),dict(dynamic=True),dict(temporary=True),
                      dict(deprecated=True),dict(dadfailed=True),dict(optimistic=True),
                      dict(preferred_life_time=20),dict(valid_life_time=0),dict(prefixlen=56),
                      dict(scope='host'),dict(flags=['secondary'])]:
            self.fw.links=[bridge(address(**attrs))]
            with self.subTest(attrs=attrs):self.assertEqual(self.cli('auto'),[])
        self.fw.listen(GLOBAL,53)
        self.fw.links=[bridge(address(GLOBAL,flags=['dynamic'],valid_life_time=3600))]
        self.assertEqual(self.cli('auto'),[record(GLOBAL)])
        self.fw.links=[bridge(address(GLOBAL,temporary=True))]
        self.assertEqual(self.cli('auto'),[])

    def test_rejects_wan_aliases_and_overlaps_before_installing_guards(self):
        self.saved.write_text(json.dumps([record()]))
        for links,routes in (
                ([bridge(address())],[dict(dst='default',dev='br0')]),
                ([bridge(address())],[dict(dst='::/0',nexthops=[dict(dev='eth1'),dict(dev='br0')])]),
                ([bridge(address())],[dict(dst='default',nhid=19)]),
                ([bridge(address(),address('fd42:16::2'))],[]),
                ([bridge(address()),bridge(address('fd42:16::5',prefixlen=56),dev='eth0')],[]),
                ([dict(bridge(address()),flags=[])],[]),([],[])):
            self.fw.links,self.fw.routes=links,routes
            self.assertEqual(self.cli('auto'),[])
            with self.assertRaises(ValueError):self.cli('guard')
        self.assertFalse(self.fw.changes)

    def test_partial_guest_nft_and_missing_native_never_enable(self):
        self.ipv4.write_text(json.dumps([dict(self.rows[0],src='10.22.0.14/32')]))
        self.assertEqual(self.cli('info')['networks'][0]['reason'],'partial')
        self.ipv4.write_text(json.dumps([dict(self.rows[0],zone=GUEST)]))
        self.assertEqual(self.cli('info')['networks'][0]['reason'],'policy')
        self.ipv4.write_text(json.dumps(self.rows))
        self.fw.version='ip6tables v1.8.9 (nf_tables)'
        self.assertEqual(self.cli('auto'),[])
        self.fw.version='ip6tables v1.8.9 (legacy)'
        self.fw.sockets.pop()
        self.assertEqual(self.cli('info')['networks'][0]['reason'],'dns')
        self.fw.listen('::',53)
        self.assertEqual(self.cli('auto'),[record()])
        self.fw.listen('::')
        self.assertEqual(self.cli('info')['networks'][0]['reason'],'conflict')
        self.assertFalse(self.fw.changes)

    def test_existing_loopback_port_does_not_get_claimed(self):
        self.fw.listen('::1')
        self.assertEqual(self.cli('info')['networks'][0]['reason'],'conflict')
        self.assertEqual(self.cli('auto'),[])
        self.assertFalse(self.fw.changes)

    def test_malformed_receipt_and_symlink_are_never_followed_or_applied(self):
        for data in ('not json','[{"dev":"br2","dev":"br0","address":"fd42:16::1/64"}]',
                     '['*5000, json.dumps([record('2001:db8::1')])):
            self.saved.write_text(data)
            self.assertTrue(self.cli('info')['orphaned'])
            with self.assertRaises(ValueError):self.cli('guard')
            with self.assertRaises(ValueError):self.cli('clear')
        self.saved.unlink()
        self.saved.symlink_to(self.ipv4)
        self.assertTrue(self.cli('info')['orphaned'])
        self.assertFalse(self.fw.changes or self.fw.flows)

    def test_no_prefix_avoids_firewall_sockets_and_manager(self):
        self.fw.links=[bridge(address('fe80::a',scope='link'))]
        self.assertEqual(self.cli('auto'),[])
        self.live.assert_not_called()
        self.assertFalse(self.fw.flows)
        self.assertTrue(all(cmd[0]=='ip' for cmd in self.fw.commands))

    def start_multiple(self):
        second=dict(dev='br5',addr='10.24.0.1/24',src='10.24.0.0/24',zone='UBIOS_CUSTOM1_LOCAL_USER')
        self.rows.append(second)
        self.ipv4.write_text(json.dumps(self.rows))
        self.live.return_value.append([second['dev'],second['addr']])
        self.fw.links.append(bridge(address(GLOBAL),dev='br5'))
        self.fw.rules['filter'][HOOK].append(['-i','br5','-j',second['zone']])
        self.fw.rules['filter'][second['zone']]=[['-j','ACCEPT']]
        self.fw.listen(GLOBAL,53)
        records=self.cli('auto')
        self.assertEqual(records,[record(),record(GLOBAL,'br5')])
        self.saved.write_text(json.dumps(records))
        self.cli('guard')
        for addr in ('::1',ADDRESS,GLOBAL):self.fw.listen(addr)
        return second

    def test_dns_devices_keep_ipv6_exceptions_on_one_lan_only(self):
        self.rows[0]['native_macs']='02:11:22:33:44:55,0A:11:22:33:44:56'
        self.start_multiple()
        lan.watch_ipv6(self.rows,PORT)
        self.cli('verify')
        self.assertEqual(len(self.fw.targets),4)
        for r in self.fw.targets:
            self.assertEqual(r.count('--mac-source'),2 if 'br0' in r else 0)
        self.assertTrue(all('--mac-source' not in r for r in self.fw.guards))
        self.cli('clear')
        self.assertFalse(self.fw.targets or self.fw.guards)

    def test_multiple_custom_lans_get_separate_scopes_and_full_cleanup(self):
        self.start_multiple()
        lan.watch_ipv6(self.rows,PORT)
        self.cli('verify')
        self.assertEqual(len(self.fw.targets),4)
        self.assertEqual(len(self.fw.guards),16)
        for rule in self.fw.targets:
            host=ADDRESS if rule[rule.index('-i')+1]=='br0' else GLOBAL
            self.assertEqual(rule[rule.index('-d')+1],host+'/128')
        self.cli('clear')
        self.assertFalse(self.fw.targets or self.fw.guards)

    def test_local_delivery_loss_and_address_moves_do_not_pass_warm_checks(self):
        self.start_multiple()
        def local(dst,dev):
            return dict(type='local',dst=dst,dev=dev,table='local',protocol='kernel')
        routes=self.fw.routes+[local(ADDRESS,'br0')]
        self.fw.routes=routes+[local(GLOBAL+'/128','br5')]
        for devices in ([],['br8'],['br5','br8']):
            with self.subTest(devices=devices):
                lan.watch_ipv6(self.rows,PORT)
                previous=lan.watch_ipv6(self.rows,PORT)
                self.fw.routes=routes+[local(GLOBAL,dev) for dev in devices]
                self.assertEqual(self.cli('auto'),[record()])
                row=self.cli('info')['networks'][1]
                self.assertEqual((row['reason'],row['waiting']),('ambiguous' if devices else 'missing',True))
                with self.assertRaisesRegex(ValueError,'address changed'):self.cli('verify')
                with self.assertRaisesRegex(lan.IPv6Partial,'br5'):lan.watch_ipv6(self.rows,PORT,previous)
                self.assertEqual(len(self.fw.targets),2)
                self.assertTrue(all('br0' in r for r in self.fw.targets))
                self.assertEqual(len(self.fw.guards),16)
                self.fw.routes=routes+[local(GLOBAL,'br5')]
                lan.watch_ipv6(self.rows,PORT)
                self.cli('verify')
                self.assertEqual(len(self.fw.targets),4)

    def test_local_route_check_preserves_explicit_and_legacy_reporting(self):
        self.fw.routes=[dict(type='local',dst='::/0',dev='lo',table=42,protocol='static')]
        self.assertEqual(self.cli('auto'),[record()])
        loopback=dict(type='local',dst='::1',dev='lo',protocol='kernel')
        for route in [dict(type='local',dst=ADDRESS,dev='lo',protocol=2),
                      dict(type='local',dst=ADDRESS,dev='br0',table='local',protocol='static'),
                      dict(type='local',dst=ADDRESS+'/128',dev='lo',table=255,protocol='static')]:
            self.fw.routes=[loopback,route]
            self.assertEqual(self.cli('auto'),[record()])

    def test_missing_return_route_only_warns_in_diagnostics(self):
        self.start_multiple()
        self.fw.routes.extend([dict(type='local',dst=addr,dev=dev,protocol='kernel')
                              for addr,dev in [(ADDRESS,'br0'),(GLOBAL,'br5')]])
        self.fw.routes.append(dict(dst='fd42:16::/64',dev='br0'))
        previous=lan.watch_ipv6(self.rows,PORT)
        self.fw.changes.clear()
        report=self.cli('info')['networks']
        self.assertNotIn('check_route',report[0])
        self.assertTrue(report[1]['check_route'])
        self.assertEqual(report[1]['reason'],'ready')
        self.assertEqual(self.cli('auto'),[record(),record(GLOBAL,'br5')])
        self.cli('verify')
        with redirect_stdout(io.StringIO()) as buff:lan.main('ipv6-verify','report')
        self.assertEqual(buff.getvalue(),'check-route\n')
        lan.watch_ipv6(self.rows,PORT,previous)
        self.assertFalse(self.fw.changes)
        self.assertEqual(len(self.fw.targets),4)
        for route in [dict(dst='2a02:111:222::/48',dev='br5'),
                      dict(dst='2a02:111:222::4',table=411,dev='br5'),
                      dict(dst='2a02:111:222::/64',nhid=11),
                      dict(dst='2a02:111:222::/64',nexthops=[dict(dev='br5')])]:
            self.fw.routes.append(route)
            self.assertNotIn('check_route',self.cli('info')['networks'][1])
            self.cli('verify','report')
            self.fw.routes.pop()

    def test_loss_of_carrier_with_address_retained_only_pauses_affected_lan(self):
        self.start_multiple()
        link=self.fw.links[-1]
        for attrs in (dict(flags=['UP','NO-CARRIER']),dict(operstate='DOWN'),
                      dict(operstate='LOWERLAYERDOWN'),dict(carrier=0),dict(operstate='DORMANT')):
            with self.subTest(attrs=attrs):
                lan.watch_ipv6(self.rows,PORT)
                previous=lan.watch_ipv6(self.rows,PORT)
                self.fw.links[-1]=dict(link,**attrs)
                self.assertEqual(self.cli('auto'),[record()])
                self.assertEqual(self.cli('info')['networks'][1]['reason'],'missing')
                with self.assertRaisesRegex(ValueError,'address changed'):self.cli('verify')
                with self.assertRaisesRegex(lan.IPv6Partial,'br5'):lan.watch_ipv6(self.rows,PORT,previous)
                self.assertEqual(len(self.fw.targets),2)
                self.assertTrue(all('br0' in r for r in self.fw.targets))
                self.assertEqual(len(self.fw.guards),16)
                self.fw.links[-1]=dict(link,flags=['UP'],operstate='UNKNOWN')
                lan.watch_ipv6(self.rows,PORT)
                self.cli('verify')
                self.assertEqual(len(self.fw.targets),4)

    def test_renumbering_keeps_the_cause_until_a_replacement_is_ready(self):
        self.start()
        lan.watch_ipv6(self.rows,PORT)
        saved=self.saved.read_bytes()
        self.fw.links=[bridge(address(GLOBAL,dynamic=True))]
        self.fw.changes.clear()
        for reason in ('dns','stale'):
            row=self.cli('info')['networks'][0]
            self.assertEqual(row['reason'],reason)
            self.assertEqual(row.get('waiting',False),reason=='dns')
            self.assertTrue(row['enabled'])
            if reason=='dns':
                with self.assertRaises(ValueError):self.cli('auto','apply')
                self.fw.listen(GLOBAL,53)
        self.assertEqual(self.cli('auto','apply'),[record(GLOBAL)])
        self.assertEqual(self.saved.read_bytes(),saved)
        self.assertFalse(self.fw.changes)

    def test_native_dns_subchain_on_one_lan_remains_untouched_and_recovers(self):
        self.start_multiple()
        lan.watch_ipv6(self.rows,PORT)
        previous=lan.watch_ipv6(self.rows,PORT)
        native={
            'UBIOS_PREROUTING_JUMP':[['-i','br5','-j','UBIOS_DNS_RULES']],
            'UBIOS_DNS_RULES':[['-p','udp','-m','comment','--comment','Private policy','-g','LOCAL_DNS']],
            'LOCAL_DNS':[['-m','multiport','--dports','22,50:54','-j','REDIRECT','--to-ports','54']]}
        before=json.dumps(native)
        self.fw.rules['nat'].update(native)
        self.fw.changes.clear()
        self.fw.flows.clear()
        self.assertEqual(self.cli('auto'),[record()])
        report=self.cli('info')
        self.assertEqual([x['reason'] for x in report['networks']],['ready','conflict'])
        self.assertTrue(report['orphaned'])
        with self.assertRaisesRegex(ValueError,'UniFi already handles IPv6 DNS'):self.cli('verify')
        self.assertFalse(self.fw.changes)
        with self.assertRaisesRegex(lan.IPv6Partial,'br5.*UniFi already handles'):
            lan.watch_ipv6(self.rows,PORT,previous)
        self.assertEqual(len(self.fw.targets),2)
        self.assertTrue(all('br0' in r for r in self.fw.targets))
        self.assertEqual(len(self.fw.guards),16)
        self.assertEqual(json.dumps({key:self.fw.rules['nat'][key] for key in native}),before)
        retired=[flow for flow in self.fw.flows if flow[1]=='-D']
        self.assertEqual(len(retired),1)
        self.assertIn(GLOBAL,retired[0])
        self.fw.rules['nat']['LOCAL_DNS']=[]
        lan.watch_ipv6(self.rows,PORT)
        self.cli('verify')
        self.assertEqual(len(self.fw.targets),4)
        self.assertTrue(all(t=='nat' and c=='PREROUTING' and 'br5' in r for t,_,c,r in self.fw.changes))

    def uplink_rules(self):
        nat=self.fw.rules['nat']
        nat['UBIOS_PREROUTING_JUMP']=[['-j','UBIOS_WF_PRE_JUMP']]
        rules=nat['UBIOS_WF_PRE_JUMP']=[]
        for mark,port in (('0x21940000/0x3ffe0000','20201'),('0x21960000/0x3ffe0000','20202')):
            for proto in ('udp','tcp'):
                rules.append(['-p',proto,'-m',proto,'--dport','53','-m','addrtype','--dst-type','LOCAL',
                              '-m','mark','--mark',mark,'-j','REDIRECT','--to-ports',port])
        return rules

    def test_marked_uplink_redirects_keep_priority_on_both_protocols(self):
        rules=self.uplink_rules()
        rules[0][6:14]=rules[0][10:14]+rules[0][6:10]
        rules[1][13]='0x200'
        rules[1][2:2]=['-m','comment','--comment','UniFi --mark extra']
        before=json.dumps(rules)
        self.assertEqual(self.cli('auto'),[record()])
        row=self.cli('info')['networks'][0]
        self.assertEqual(row['reason'],'ready')
        self.assertTrue(row['marked_dns'])
        self.assertFalse(self.fw.changes)
        self.start()
        lan.watch_ipv6(self.rows,PORT)
        self.cli('verify')
        self.assertEqual(self.fw.rules['nat']['PREROUTING'][0],['-j','UBIOS_PREROUTING_JUMP'])
        self.assertEqual(len(self.fw.targets),2)
        self.cli('clear')
        self.assertEqual(json.dumps(rules),before)
        self.assertFalse(self.fw.targets)
        self.assertFalse(any(c[-1] in ('20201','20202') for c in self.fw.flows))

    def test_uncertain_uplink_redirects_still_conflict_and_report_chain(self):
        for proto in ('udp','tcp'):
            for mark in ('0x0','0x0/0x10','0x1/0x0','0x2/0x1','0x100000000','0x1/0x1f00000000',
                         '0x3/0x1','0x1/', '0xa/unknown', 'bad'):
                with self.subTest(proto=proto,mark=mark):
                    rules=self.uplink_rules()
                    rules[2+int(proto=='tcp')][13]=mark
                    row=self.cli('info')['networks'][0]
                    self.assertEqual(row['reason'],'conflict')
                    self.assertEqual(row['nat_chain'],'UBIOS_WF_PRE_JUMP')
                    self.assertNotIn('busy_port',row)
                    self.assertFalse(self.cli('auto'))
        rule=self.uplink_rules()[0]
        for unknown in [rule[:12]+['!']+rule[12:],rule[:6]+rule[10:],rule[:10]+rule[14:],
                        rule[:6]+['-m','set','--match-set','opaque','src']+rule[6:],
                        rule[:14]+['-j','DNAT','--to-destination','[fd42:16::8]:53'],
                        rule[:-1]+['1053'],rule[:-1]+['20201-20203'],rule[:-1]+['65536'],rule[:-2],
                        rule[:-2]+['--to-ports','20201','--random'],rule[:10]+rule[6:]]:
            with self.subTest(unknown=unknown):
                self.uplink_rules().append(unknown)
                self.assertFalse(self.cli('auto'))
        nat=self.fw.rules['nat']
        nat['UBIOS_PREROUTING_JUMP']=[['-j','OTHER']]
        nat['OTHER']=[rule]
        self.assertFalse(self.cli('auto'))
        self.assertFalse(self.fw.changes)

    def test_uplink_policy_changes_are_not_cached_as_safe(self):
        rules=self.uplink_rules()
        self.start()
        lan.watch_ipv6(self.rows,PORT)
        previous=lan.watch_ipv6(self.rows,PORT)
        rules.append(['-p','tcp','--dport','53','-j','REDIRECT','--to-ports','20202'])
        with self.assertRaisesRegex(ValueError,'UBIOS_WF_PRE_JUMP'):
            lan.watch_ipv6(self.rows,PORT,previous)
        self.assertFalse(self.fw.targets)
        rules.pop()
        lan.watch_ipv6(self.rows,PORT)
        self.cli('verify')
        self.assertEqual(len(self.fw.targets),2)

    def test_busy_port_report_is_distinct_from_native_dns_redirect(self):
        self.uplink_rules()
        self.fw.listen('::1')
        row=self.cli('info')['networks'][0]
        self.assertEqual(row['reason'],'conflict')
        self.assertEqual(row['busy_port'],PORT)
        self.assertNotIn('nat_chain',row)
        self.assertFalse(self.cli('auto'))
        self.assertFalse(self.fw.changes)

    def test_native_dns_match_respects_interface_protocol_address_port_and_negation(self):
        jump='UBIOS_PREROUTING_JUMP'
        table=self.fw.rules['nat']
        table[jump]=[['-j','UBIOS_IN']]
        for fields,conflict in (
                (['-i','br0','-p','tcp','--dport','53'],True),
                (['-i','br+','-p','17','--dport','52:53'],True),
                (['!','-i','br1','-p','6','--dport','53:'],True),
                (['-s','fd42:16::8/128','-d',ADDRESS+'/128'],True),
                (['!','-s','fd42:16::8/128','-p','tcp','!','--dport','80'],True),
                (['-m','set','--match-set','some_clients','src','-p','udp','--dport','53'],True),
                (['-p','future-protocol'],True),(['-p','udp','--dport','100:1'],True),
                (['-i'],True),(['--dport','70000'],True),(['--dports','80,,443'],True),
                (['-i','br10'],False),(['!','-i','br+'],False),
                (['-i','eth4','-p','udp','--dport','53'],False),
                (['-p','ipv6-icmp'],False),(['-p','tcp','--dport','853'],False),
                (['-p','udp','-m','multiport','--dports','1:52,54:1023'],False),
                (['-p','udp','!','--dport','53'],False),
                (['-s','fd42:17::/64'],False),(['!','-s','fd42:16::/64'],False),
                (['-d','fd42:16::8'],False),(['!','-d',ADDRESS],False)):
            with self.subTest(fields=fields):
                table['UBIOS_IN']=[fields+['-j','DNAT','--to-destination','[fd42:16::2]:53']]
                expected='conflict' if conflict else 'ready'
                self.assertEqual(self.cli('info')['networks'][0]['reason'],expected)
                self.assertEqual(self.cli('auto'),[] if conflict else [record()])
        self.assertFalse(self.fw.changes)

    def test_unrelated_native_nat_and_an_unchanged_ruleset_need_no_extra_lookups(self):
        self.fw.rules['nat'].update({
            'UBIOS_PREROUTING_JUMP':[['-i','eth1','-j','PORT_FORWARD'],
                ['-p','tcp','-j','UDP_ONLY'],['-m','comment','--comment','-j','-j','LOG'],
                ['-i','br0','-j','RETURN'],['-p','udp','--dport','53','-j','DNAT']],
            'PORT_FORWARD':[['-p','udp','--dport','53','-j','DNAT']],
            'UDP_ONLY':[['-p','udp','--dport','53','-j','REDIRECT']],
            'UNRELATED':[['-j','DNAT']]})
        self.assertEqual(self.cli('auto'),[record()])
        self.start()
        lan.watch_ipv6(self.rows,PORT)
        previous=lan.watch_ipv6(self.rows,PORT)
        self.fw.commands.clear()
        with patch.object(lan,'ipv6_nat_paths',side_effect=AssertionError('NAT cache miss')):
            self.assertIs(lan.watch_ipv6(self.rows,PORT,previous),previous)
        self.assertEqual(len(self.fw.commands),4)
        self.assertIn(('ip','-j','-6','-batch','-'),self.fw.commands)

    def test_multiple_lans_prefix_change_preserves_healthy_lan_and_flows(self):
        self.start_multiple()
        lan.watch_ipv6(self.rows,PORT)
        previous=lan.watch_ipv6(self.rows,PORT)
        expected=[rule for rule in self.fw.targets if 'br0' in rule]
        self.fw.flows.clear()
        self.fw.changes.clear()
        old=self.fw.links.pop()
        self.fw.links.append(bridge(address('2a02:111:333::1'),dev='br5'))
        with self.assertRaisesRegex(lan.IPv6Partial,'1/2 LANs.*br5.*address changed'):
            lan.watch_ipv6(self.rows,PORT,previous)
        self.assertEqual(self.fw.targets,expected)
        self.assertEqual(len(self.fw.guards),16)
        self.assertEqual([x[-1] for x in self.fw.flows],['1053'])
        self.assertEqual(len(self.fw.changes),2)
        with self.assertRaises(lan.IPv6Partial):lan.watch_ipv6(self.rows,PORT)
        with self.assertRaisesRegex(ValueError,'address changed'):self.cli('verify')
        self.assertEqual(len(self.fw.changes),2)
        self.fw.links[-1]=old
        lan.watch_ipv6(self.rows,PORT)
        self.cli('verify')
        self.assertEqual(len(self.fw.targets),4)
        self.assertTrue(all('br5' in entry[-1] for entry in self.fw.changes))
        self.assertTrue(all(GLOBAL in flow for flow in self.fw.flows))
        self.assertEqual(self.fw.flows[-1][-1],'53')

    def test_multiple_lans_local_denial_or_socket_loss_does_not_disable_other_lans(self):
        second=self.start_multiple()
        policy=self.fw.rules['filter'][second['zone']]
        sockets=self.fw.sockets[:]
        for cause in ('policy','native','private','alias'):
            lan.watch_ipv6(self.rows,PORT)
            previous=lan.watch_ipv6(self.rows,PORT)
            self.fw.changes.clear()
            if cause=='policy':policy.insert(0,['-j','DROP'])
            if cause in ('native','private'):
                port=53 if cause=='native' else PORT
                self.fw.sockets=[s for s in sockets if not (s.startswith('tcp') and f'[{GLOBAL}]:{port} ' in s)]
            if cause=='alias':self.live.return_value.append(['br5','10.25.0.1/24'])
            with self.subTest(cause=cause),self.assertRaises(ValueError) as verify:self.cli('verify')
            self.assertNotIsInstance(verify.exception,lan.IPv6Partial)
            self.assertFalse(self.fw.changes)
            with self.assertRaisesRegex(lan.IPv6Partial,'br5'):lan.watch_ipv6(self.rows,PORT,previous)
            self.assertEqual(len(self.fw.targets),2)
            self.assertEqual(len(self.fw.guards),16)
            self.assertTrue(all('br0' in rule for rule in self.fw.targets))
            if cause=='policy':policy.pop(0)
            if cause=='alias':self.live.return_value.pop()
            self.fw.sockets=sockets
            lan.watch_ipv6(self.rows,PORT)
            self.cli('verify')
            self.assertEqual(len(self.fw.targets),4)

    def test_tcp_only_repair_preserves_udp_filtering_during_conntrack_timeout(self):
        self.start_multiple()
        lan.watch_ipv6(self.rows,PORT)
        previous=lan.watch_ipv6(self.rows,PORT)
        tcp=next(r for r in self.fw.targets if 'br5' in r and 'tcp' in r)
        self.fw.rules['nat']['PREROUTING'].remove(tcp)
        self.flow.reset_mock()
        self.flow.side_effect=sp.TimeoutExpired('conntrack',4)
        lan.watch_ipv6(self.rows,PORT,previous)
        self.assertEqual(len(self.fw.targets),4)
        self.flow.assert_not_called()
        # A cold watcher must still release native flows for both networks.
        self.flow.side_effect=self.fw.flow
        self.fw.flows.clear()
        lan.watch_ipv6(self.rows,PORT,cold=True)
        self.assertEqual([f[-1] for f in self.fw.flows],['53','53'])

    def test_multiple_lans_partial_repair_and_global_firewall_errors(self):
        self.start_multiple()
        self.fw.links.pop()
        with self.assertRaises(lan.IPv6Partial):lan.watch_ipv6(self.rows,PORT,cold=True)
        self.assertEqual(len(self.fw.targets),2)
        rules=self.fw.rules['nat']['PREROUTING']
        rules.pop()
        with self.assertRaises(lan.IPv6Partial):lan.watch_ipv6(self.rows,PORT)
        self.assertEqual(len(self.fw.targets),2)
        rules.pop()
        self.fw.fail=lambda t,a,c,r:t=='nat' and a=='-A'
        with self.assertRaises(RuntimeError):lan.watch_ipv6(self.rows,PORT)
        self.assertFalse(self.fw.targets)
        self.assertEqual(len(self.fw.guards),16)
        self.fw.fail=None
        with self.assertRaises(lan.IPv6Partial):lan.watch_ipv6(self.rows,PORT)
        foreign=['-i','eth4','-j','OTHER']
        rules.append(foreign)
        with self.assertRaisesRegex(ValueError,'Unexpected IPv6 NAT rule'):lan.watch_ipv6(self.rows,PORT)
        self.assertFalse(self.fw.targets)
        self.assertIn(foreign,rules)

    def test_multiple_lans_shared_faults_release_all_redirects_and_keep_guards(self):
        self.start_multiple()
        for cause in ('all','filter','wildcard'):
            lan.watch_ipv6(self.rows,PORT)
            links=self.fw.links
            if cause=='all':self.fw.links=[]
            if cause=='filter':self.probe.side_effect=ValueError('bad AAAA block')
            if cause=='wildcard':self.fw.sockets.append('udp LISTEN 0 128 [::]:1053 [::]:*')
            with self.subTest(cause=cause),self.assertRaises(ValueError) as error:lan.watch_ipv6(self.rows,PORT)
            self.assertNotIsInstance(error.exception,lan.IPv6Partial)
            self.assertFalse(self.fw.targets)
            self.assertEqual(len(self.fw.guards),16)
            self.fw.links=links
            self.probe.side_effect=None
            if cause=='wildcard':self.fw.sockets.pop()

    def test_partial_conntrack_timeout_preserves_other_lans_and_retries_only_pending_flows(self):
        self.start_multiple()
        lan.watch_ipv6(self.rows,PORT)
        self.fw.links.pop()
        self.fw.flows.clear()
        expected=[rule for rule in self.fw.targets if 'br0' in rule]
        errors=[sp.TimeoutExpired('conntrack',4),PermissionError('busy')]
        def run(args,**kw):
            result=self.fw.flow(args,**kw)
            if args[1]=='-D' and GLOBAL in args and errors:raise errors.pop()
            return result
        self.flow.side_effect=run
        retired=set()
        for attempt in range(4):
            with self.assertRaisesRegex(lan.IPv6Partial,'1/2 LANs.*br5') as failure:
                lan.watch_ipv6(self.rows,PORT,retired=retired)
            self.assertEqual('retry' in str(failure.exception),attempt<2)
            self.assertEqual(self.fw.targets,expected)
            self.assertEqual(len(self.fw.guards),16)
            self.assertEqual(len(self.fw.flows),min(3,attempt+1))
            self.assertTrue(all(GLOBAL in flow for flow in self.fw.flows))

    def test_partial_watcher_rechecks_deletion_after_reload_and_recovery(self):
        self.start_multiple()
        lan.watch_ipv6(self.rows,PORT)
        addresses=self.fw.links.pop()
        lost=[entry for entry in self.fw.targets if 'br5' in entry]
        self.mock(lan,'healthy')
        self.mock(lan,'check_policy')
        self.fw.flows.clear()
        counters=[]
        def tick(seconds):
            failures=[f for f in self.fw.flows if GLOBAL in f and f[1]=='-D' and f[-1]==str(PORT)]
            counters.append((len(self.fw.targets),len(failures)))
            if len(counters)==2:self.fw.rules['nat']['PREROUTING'].extend(lost)
            if len(counters)==4:self.fw.links.append(addresses)
            if len(counters)==5:self.fw.links.pop()
            if len(counters)==7:self.ipv4.unlink()
        self.mock(lan.time,'sleep',side_effect=tick)
        with redirect_stdout(io.StringIO()):lan.main('watch')
        self.assertEqual(counters,[(2,1),(2,1),(2,2),(2,2),(4,2),(2,3),(2,3)])

    def test_partial_readmission_and_cold_start_udp_failures_leave_verified_lan_active(self):
        self.start_multiple()
        for op,old_port,cold in (('-L',PORT,False),('-D',53,False),('-D',53,True)):
            with self.subTest(op=op,port=old_port,cold=cold):
                retired=set()
                lan.watch_ipv6(self.rows,PORT)
                expected=[rule for rule in self.fw.targets if 'br0' in rule]
                if not cold:
                    saved=self.fw.links.pop()
                    with self.assertRaises(lan.IPv6Partial):
                        lan.watch_ipv6(self.rows,PORT,retired=retired)
                    self.fw.links.append(saved)
                self.fw.changes.clear()
                def run(args,**kw):
                    if args[1]==op and GLOBAL in args and args[-1]==str(old_port):
                        raise sp.TimeoutExpired('conntrack',4)
                    return self.fw.flow(args,**kw)
                self.flow.side_effect=run
                with self.assertRaisesRegex(lan.IPv6Partial,'1/2 LANs.*br5.*UDP'):
                    lan.watch_ipv6(self.rows,PORT,retired=retired,cold=cold)
                self.assertEqual(self.fw.targets,expected)
                self.assertEqual(len(self.fw.guards),16)
                self.assertTrue(all('br5' in entry[-1] for entry in self.fw.changes))
                self.flow.side_effect=self.fw.flow
                lan.watch_ipv6(self.rows,PORT,retired=retired)
                self.assertFalse(retired)
                self.assertEqual(len(self.fw.targets),4)
                self.cli('verify')

    def test_partial_watch_rechecks_firewall_changes_and_keeps_original_guard_deadline(self):
        self.start_multiple()
        lan.watch_ipv6(self.rows,PORT)
        self.fw.links.pop()
        self.mock(lan,'healthy')
        self.mock(lan,'check_policy')
        self.fw.commands.clear()
        counts=[]
        clock=self.mock(lan.time,'monotonic',return_value=100)
        self.probe.reset_mock()
        def tick(seconds):
            self.assertEqual(len(self.fw.guards),16)
            self.assertEqual(self.probe.call_count,2)
            self.probe.reset_mock()
            checks=[args for args in self.fw.commands if '-C' in args]
            counts.append(sum('filter' in args for args in checks))
            # The live redirects must be verified even on a guard cache hit.
            self.assertGreaterEqual(sum('nat' in args for args in checks),2)
            self.fw.commands.clear()
            if len(counts)==1:clock.return_value+=lan.FULL_CHECK_SECONDS-1
            if len(counts)==2:clock.return_value+=1
            if len(counts)==3:self.fw.rules['filter']['INPUT'].pop(0)
            if len(counts)==5:clock.return_value-=1000
            if len(counts)==6:self.ipv4.unlink()
        self.mock(lan.time,'sleep',side_effect=tick)
        with redirect_stdout(io.StringIO()):lan.main('watch')
        self.assertEqual(counts[:3],[16,0,16])
        self.assertGreaterEqual(counts[3],16)
        self.assertEqual(counts[4:],[16,16])

    def test_partial_watch_isolates_both_udp_transition_phases_in_one_pass(self):
        self.start_multiple()
        host='fd42:66::1'
        row=dict(dev='br6',addr='10.66.0.1/24',src='10.66.0.0/24',zone='UBIOS_CUSTOM2_LOCAL_USER')
        self.rows.append(row)
        self.live.return_value.append([row['dev'],row['addr']])
        self.fw.links.append(bridge(address(host),dev='br6'))
        self.fw.rules['filter'][HOOK].append(['-i','br6','-j',row['zone']])
        self.fw.rules['filter'][row['zone']]=[['-j','ACCEPT']]
        self.saved.write_text(json.dumps([record(),record(GLOBAL,'br5'),record(host,'br6')]))
        self.ipv4.write_text(json.dumps(self.rows))
        self.cli('guard')
        self.fw.listen(host,53)
        self.fw.listen(host)
        self.mock(lan.time,'monotonic',return_value=100)
        retired=set()
        lan.watch_ipv6(self.rows,PORT)
        stable=[rule for rule in self.fw.targets if 'br0' in rule]
        links=self.fw.links
        self.fw.links=links[:1]
        with self.assertRaises(lan.IPv6Partial) as first:
            lan.watch_ipv6(self.rows,PORT,retired=retired)
        self.assertEqual(retired,{'br5','br6'})
        self.fw.links=links
        self.fw.commands.clear()
        self.fw.changes.clear()
        self.fw.flows.clear()
        def failures(args,**kw):
            result=self.fw.flow(args,**kw)
            if (args[1]=='-L' and GLOBAL in args) or (args[1]=='-D' and host in args and args[-1]=='53'):
                raise sp.TimeoutExpired('conntrack',4)
            return result
        self.flow.side_effect=failures
        with self.assertRaisesRegex(lan.IPv6Partial,'1/3 LANs.*br5.*UDP.*br6.*UDP') as second:
            lan.watch_ipv6(self.rows,PORT,first.exception.guards,retired=retired)
        self.assertEqual(self.fw.targets,stable)
        self.assertEqual(len(self.fw.guards),24)
        self.assertFalse(any('filter' in cmd and '-C' in cmd for cmd in self.fw.commands))
        self.assertFalse(any('br0' in change[-1] for change in self.fw.changes))
        self.assertTrue(any('br6' in change[-1] and change[1]=='-D' for change in self.fw.changes))
        self.assertFalse(any('br5' in change[-1] and change[1]=='-A' for change in self.fw.changes))
        self.flow.side_effect=self.fw.flow
        lan.watch_ipv6(self.rows,PORT,second.exception.guards,retired=retired)
        self.assertFalse(retired)
        self.assertEqual(len(self.fw.targets),6)
        self.cli('verify')

    def test_partial_rule_delete_failure_still_requests_safe_fallback(self):
        self.start_multiple()
        lan.watch_ipv6(self.rows,PORT)
        self.fw.links.pop()
        self.fw.fail=lambda t,a,c,r:t=='nat' and a=='-D' and 'br5' in r
        with self.assertRaisesRegex(ValueError,'Could not retire all') as error:
            lan.watch_ipv6(self.rows,PORT)
        self.assertNotIsInstance(error.exception,lan.IPv6Partial)
        self.assertFalse(any('br0' in entry for entry in self.fw.targets))
        self.assertEqual(len(self.fw.guards),16)

    def test_multiple_lans_watcher_reports_partial_once_and_restores_without_restart(self):
        self.start_multiple()
        self.mock(lan,'healthy')
        self.mock(lan,'check_policy')
        clean=self.mock(lan,'clean')
        recovery=self.mock(lan,'ipv6_guard_recovery')
        saved=self.fw.links.pop()
        passes=[]
        def tick(seconds):
            passes.append(len(self.fw.targets))
            if len(passes)==2:self.fw.links.append(saved)
            if len(passes)==3:self.ipv4.unlink()
        self.mock(lan.time,'sleep',side_effect=tick)
        out=io.StringIO()
        with redirect_stdout(out):lan.main('watch')
        self.assertEqual(passes,[2,2,4])
        self.assertEqual(out.getvalue().count('1/2 LANs'),1)
        self.assertEqual(out.getvalue().count('IPv6 DNS restored'),1)
        self.assertNotIn('Native IPv6 DNS requested',out.getvalue())
        recovery.assert_not_called()
        clean.assert_not_called()

    def test_ipv6_client_guard_stays_ahead_of_dns(self):
        rules=self.fw.rules['filter'][LAN]
        guard='-m set --match-set UBIOS_guard src -m conntrack --ctstate NEW'
        rules.insert(0,(guard+' -j DROP').split())
        self.assertEqual(self.cli('auto'),[record()])
        for condition in ('-p udp --dport 53','-p tcp --dport 1053','-m set --match-set UBIOS_other dst'):
            rules[0]=(guard+' '+condition+' -j DROP').split()
            with self.subTest(condition=condition):self.assertEqual(self.cli('auto'),[])
        self.assertFalse(self.fw.changes)

    def test_inverted_ipv6_destination_only_qualifies_with_an_unchanged_source_block(self):
        rules=self.fw.rules['filter'][LAN]
        guard='! -d ff00::/8 -m set --match-set UBIOS_guard src'
        rules.insert(0,(guard+' -j DROP').split())
        self.assertEqual(self.cli('auto'),[record()])
        for invalid in (guard.replace('ff00::/8','224.0.0.0/4'),guard.replace(' src',' dst'),
                        guard+' -p udp --dport 53',guard+' -p tcp --dport 1053'):
            rules[0]=(invalid+' -j DROP').split()
            with self.subTest(rule=invalid):self.assertEqual(self.cli('auto'),[])
        self.assertFalse(self.fw.changes)

    def test_typed_ipv6_quarantine_always_requires_verified_metadata(self):
        guard='-m set --match-set managed_clients src -m conntrack --ctstate NEW -j DROP'
        self.fw.rules['filter'][LAN].insert(0,guard.split())
        self.assertEqual(self.cli('auto'),[])
        self.fw.set_types['managed_clients']='hash:ip'
        self.assertEqual(self.cli('auto'),[record()])
        self.fw.set_types['managed_clients']='bitmap:port'
        self.assertEqual(self.cli('auto'),[])
        self.assertFalse(self.fw.changes)

    def test_scoped_ipv6_blocks_never_override_a_dns_deny(self):
        rules=self.fw.rules['filter'][LAN]
        rules[0:0]=[r.split() for r in (
            '-s fd00:98::/64 -j DROP',
            '-p tcp -m tcp --dport 443 -j REJECT --reject-with tcp-reset',
            '-m set --match-set UBIOS_quarantined src -j DROP')]
        self.assertEqual(self.cli('auto'),[record()])
        for r in ('-p udp --dport 53 -j DROP','-p tcp --dport 1053 -j REJECT',
                  '-s '+ADDRESS+'/128 -j DROP','-m set --match-set UBIOS_q dst -j DROP'):
            rules.insert(0,r.split())
            with self.subTest(rule=r):self.assertEqual(self.cli('auto'),[])
            rules.pop(0)
        self.assertFalse(self.fw.changes)

    def test_unknown_zone_grants_and_mixed_deny_policies_fail_closed(self):
        for rule in (['-j','DROP'],['-p','udp','--dport','53','-j','REJECT'],
                     ['-j','CUSTOM'],['-m','set','--match-set','other','src','-j','DROP'],
                     ['-p','tcp','-m','tcp','--dport','53','-j','ACCEPT']):
            self.fw.rules['filter'][LAN]=[rule,['-j','ACCEPT']]
            with self.subTest(rule=rule):self.assertEqual(self.cli('auto'),[])
        self.fw.rules['filter'][LAN]=[]
        self.assertEqual(self.cli('auto'),[])
        self.fw.rules['filter'][HOOK]=[['-i','br0','-j','UBIOS_WAN_LOCAL_USER']]
        self.assertEqual(self.cli('auto'),[])
        self.assertFalse(self.fw.changes)

    def test_only_disjoint_wildcards_can_precede_the_selected_bridge(self):
        hooks=self.fw.rules['filter'][HOOK]
        for pattern,expected in [('tlprt+',[record()]),('br10+',[record()]),('br+',[]),('+',[])]:
            hooks.insert(0,['-i',pattern,'-j','UBIOS_WAN_LOCAL_USER'])
            with self.subTest(pattern=pattern):self.assertEqual(self.cli('auto'),expected)
            hooks.pop(0)
        self.assertFalse(self.fw.changes)

    def mdns_policy(self):
        self.fw.rules['filter'][LAN]=[
            ('-p udp -m set --match-set UBIOS_mdns_ports_name src '
             '-m set --match-set UBIOS_mdns_addresses_name dst '
             '-m set --match-set UBIOS_mdns_ports_name dst -j ACCEPT').split(),
            ['-m','state','--state','NEW','-j','NFLOG','--nflog-group','1'],['-j','ACCEPT']]

    def test_mdns_never_grants_dns_or_hides_a_later_deny(self):
        self.mdns_policy()
        policy=self.fw.rules['filter'][LAN]
        for last in ([],[['-j','DROP'],['-j','ACCEPT']],[['-j','UNKNOWN'],['-j','ACCEPT']]):
            policy[2:]=last
            self.assertEqual(lan.ipv6_inventory(self.rows,[],PORT)['networks'][0]['reason'],'policy')
        self.assertFalse(self.fw.changes)

    def tor_tailscale(self):
        self.uplink_rules()
        self.mdns_policy()
        f=self.fw.rules['filter']
        f['INPUT']=[['-j','ALIEN'],['-j','TOR'],['-j','ts-input'],
                    ['-i','lo','-j','LO_IPS'],['-j','UBIOS_INPUT_JUMP']]
        f['UBIOS_INPUT_JUMP']=[['-j','UBIOS_DNS_PBR_JUMP'],['-j',HOOK]]
        f[HOOK].insert(0,['-i','eth1','-j','UBIOS_WAN_LOCAL_USER'])
        f['TOR']=[['-m','set','--match-set','TOR6','src','-j','TORLOGNDROP']]
        f['TORLOGNDROP']=[
            ['-m','set','--match-set','TOR6_WHITELIST_SRC','src','-j','RETURN'],
            ['-m','set','--match-set','TOR6_WHITELIST_DST','dst','-j','RETURN'],
            ['-m','limit','--limit','1/min','-j','NFLOG','--nflog-prefix','log only',
             '--nflog-group','3','--nflog-threshold','16'],['-j','DROP']]
        f['ts-input']=[['-s','fd42:abcd::2/128','-i','lo','-j','ACCEPT'],
                       ['-i','tailscale0','-j','ACCEPT'],
                       ['-p','udp','-m','udp','--dport','41641','-j','ACCEPT']]
        for name in ('TOR6','TOR6_WHITELIST_SRC','TOR6_WHITELIST_DST'):
            self.fw.set_types[name]='hash:ip'
        return f

    def test_tor_tailscale_before_unifi_rechecked_with_unmodified_input_jumps(self):
        f=self.tor_tailscale()
        records=[record()]
        self.assertEqual(lan.ipv6_inventory(self.rows,[],PORT)['networks'][0]['reason'],'ready')
        self.assertFalse(self.fw.changes)
        self.mock(lan,'ipv6_saved',return_value=records)
        lan.ipv6_start(records,PORT)
        self.fw.listen('::1')
        self.fw.listen(ADDRESS)
        lan.watch_ipv6(self.rows,PORT)
        previous=lan.watch_ipv6(self.rows,PORT)
        self.assertIsNotNone(previous)
        lan.ipv6_check(self.rows,records,PORT,apply=False)
        self.assertEqual(len(self.fw.targets),2)
        f['TORLOGNDROP'].insert(0,['-p','udp','--dport','1053','-j','RETURN'])
        with self.assertRaisesRegex(ValueError,'Unsupported IPv6 input policy'):
            lan.watch_ipv6(self.rows,PORT,previous)
        self.assertFalse(self.fw.targets)
        self.assertEqual(len(self.fw.guards),8)
        f['TORLOGNDROP'].pop(0)
        lan.watch_ipv6(self.rows,PORT)
        previous=lan.watch_ipv6(self.rows,PORT)
        self.assertEqual(len(self.fw.targets),2)
        f['ts-input'].append(['-j','ACCEPT'])
        with self.assertRaisesRegex(ValueError,'Unsupported IPv6 input policy'):
            lan.watch_ipv6(self.rows,PORT,previous)
        self.assertFalse(self.fw.targets)

    def test_tor_tailscale_never_infer_safety_from_chain_names(self):
        f=self.tor_tailscale()
        def rejected(port=PORT):
            self.assertEqual(lan.ipv6_inventory(self.rows,[],port)['networks'][0]['reason'],'policy')
        for name in self.fw.set_types:
            with patch.dict(self.fw.set_types,{name:'bitmap:port'}):rejected()
        for name in ('TOR','TORLOGNDROP','ts-input'):
            with patch.dict(f,{name:[]}):rejected()
        for name,index,invalid in [
                ('TOR',0,['-j','TORLOGNDROP']),('TORLOGNDROP',1,['-j','RETURN']),
                ('TORLOGNDROP',2,['-j','ACCEPT']),('TORLOGNDROP',3,['-j','RETURN']),
                ('ts-input',1,['-i','br0','-j','ACCEPT']),
                ('ts-input',2,['-p','udp','-m','udp','--dport','53','-j','ACCEPT']),
                ('ts-input',2,['-p','udp','-m','udp','--dport','1053','-j','ACCEPT'])]:
            with self.subTest(chain=name,rule=invalid):
                copy=f[name].copy()
                copy[index]=invalid
                with patch.dict(f,{name:copy}):rejected()
        rejected(41641)
        self.assertFalse(self.fw.changes)

    def test_device_scoped_native_sockets_and_unifi_hooks(self):
        filters=self.fw.rules['filter']
        filters['INPUT']=[['-j','ALIEN'],['-i','lo','-j','LO_IPS'],['-j','UBIOS_INPUT_JUMP']]
        filters['UBIOS_INPUT_JUMP']=[['-j','UBIOS_DNS_PBR_JUMP'],['-j',HOOK]]
        filters[HOOK]=[['-i','br0','-m','comment','--comment','0123456789','-j',LAN]]
        filters[LAN].insert(0,['-m','set','--match-set','UBIOS_blocked_clients_v6','src','-j','NFLOG'])
        self.fw.sockets=[f'{p} LISTEN 0 128 [::]%br1:53 [::]:*' for p in lan.PROTOS]
        self.assertEqual(self.cli('auto'),[])
        self.fw.sockets.extend(f'{p} LISTEN 0 128 [::]%br0:53 [::]:*' for p in lan.PROTOS)
        self.assertEqual(self.cli('auto'),[record()])
        filters['INPUT'].insert(0,['-p','udp','--dport','53','-j','DROP'])
        self.assertEqual(self.cli('auto'),[])
        filters['INPUT'].pop(0)
        filters['UBIOS_INPUT_JUMP'].insert(0,['-j','FOREIGN'])
        self.assertEqual(self.cli('auto'),[])
        filters['UBIOS_INPUT_JUMP']=[]
        self.assertEqual(self.cli('auto'),[])

    def test_cold_start_protects_only_private_port_without_dns_or_policy(self):
        self.saved.write_text(json.dumps([record()]))
        self.fw.sockets.clear()
        self.fw.rules['filter'].pop(HOOK)
        self.ipv4.unlink()
        self.cli('guard')
        self.assertEqual(len(self.fw.guards),8)
        self.assertFalse(self.fw.targets)
        self.assertFalse(self.fw.flows)
        self.assertEqual(self.fw.rules['filter']['INPUT'][:8],self.fw.guards)
        for rule in self.fw.guards:
            self.assertEqual(rule[-2:],['-j','DROP'])
            self.assertEqual(rule[rule.index('-d')+1],ADDRESS+'/128')
            self.assertEqual(rule[rule.index('--dport')+1],str(PORT))
            self.assertIn('!',rule)
            self.assertTrue(lan.ipv6_label(rule).startswith('ucgf6-'))
        self.cli('guard')
        self.assertEqual(len(self.fw.changes),8)

    def test_activate_verify_restart_and_retire_only_exact_rules_and_flows(self):
        self.start()
        self.assertIsNone(lan.watch_ipv6(self.rows,PORT))
        self.assertEqual(len(self.fw.targets),2)
        self.assertEqual(self.probe.call_args_list,[call('::1',PORT,False),call('::1',PORT,True)])
        for rule in self.fw.targets:
            self.assertEqual(rule[rule.index('-s')+1],'fd42:16::/64')
            self.assertEqual(rule[rule.index('-i')+1],'br0')
            self.assertEqual(rule[rule.index('-d')+1],ADDRESS+'/128')
            self.assertEqual(rule[rule.index('--dport')+1],'53')
            self.assertEqual(rule[-4:],['-j','DNAT','--to-destination',f'[{ADDRESS}]:1053'])
        self.assertEqual(self.fw.rules['nat']['PREROUTING'][0],['-j','UBIOS_PREROUTING_JUMP'])
        self.cli('verify')
        self.cli('guard')
        previous=lan.watch_ipv6(self.rows,PORT)
        self.assertIsNotNone(previous)
        self.assertEqual(lan.watch_ipv6(self.rows,PORT,previous),previous)
        self.assertEqual(len(self.fw.changes),10)
        self.assertTrue(all('ACCEPT' not in entry[-1] for entry in self.fw.changes))
        self.fw.links=[]
        self.ipv4.unlink()
        self.cli('clear')
        self.assertFalse(self.fw.guards or self.fw.targets)
        self.assertEqual(self.fw.rules['filter']['INPUT'],[['-j',HOOK]])
        deleted=[row for row in self.fw.flows if row[1]=='-D']
        self.assertEqual([row[-1] for row in deleted],['53','1053'])
        for row in deleted:
            self.assertEqual(row[:-1],['conntrack','-D','-f','ipv6','-p','udp',
                    '--orig-src','fd42:16::/64','--orig-dst',ADDRESS,'--orig-port-dst','53',
                    '--reply-src',ADDRESS,'--reply-port-src'])

    def test_disconnected_lan_and_bad_sockets_never_hide_behind_cache(self):
        self.start()
        lan.watch_ipv6(self.rows,PORT)
        previous=lan.watch_ipv6(self.rows,PORT)
        self.fw.sockets.pop()
        with self.assertRaises(ValueError):lan.watch_ipv6(self.rows,PORT,previous)
        self.assertFalse(self.fw.targets)
        self.assertEqual(len(self.fw.guards),8)
        self.fw.listen(ADDRESS)
        lan.watch_ipv6(self.rows,PORT)
        self.fw.sockets.append('udp LISTEN 0 128 [::]%br0:1053 [::]:*')
        with self.assertRaises(ValueError):lan.watch_ipv6(self.rows,PORT)
        self.fw.sockets.pop()
        self.fw.links=[]
        with self.assertRaises(ValueError):lan.watch_ipv6(self.rows,PORT)
        self.assertFalse(self.fw.targets)
        self.assertEqual(len(self.fw.guards),8)

    def test_policy_drift_filter_failure_and_recovery(self):
        self.start()
        lan.watch_ipv6(self.rows,PORT)
        previous=lan.watch_ipv6(self.rows,PORT)
        self.fw.rules['filter'][LAN].insert(0,['-j','DROP'])
        with self.assertRaises(ValueError):lan.watch_ipv6(self.rows,PORT,previous)
        self.assertFalse(self.fw.targets)
        self.assertEqual(len(self.fw.guards),8)
        self.fw.rules['filter'][LAN].pop(0)
        lan.watch_ipv6(self.rows,PORT)
        self.probe.side_effect=[None,ValueError('bad AAAA block')]
        with self.assertRaises(ValueError):lan.watch_ipv6(self.rows,PORT)
        self.assertFalse(self.fw.targets)
        self.assertEqual(len(self.fw.guards),8)
        self.probe.side_effect=None
        lan.watch_ipv6(self.rows,PORT)
        self.assertEqual(len(self.fw.targets),2)

    def test_partial_nat_write_is_rolled_back_and_no_unrelated_entry_is_removed(self):
        self.start()
        self.fw.fail=lambda t,a,c,r:t=='nat' and a=='-A' and 'tcp' in r
        with self.assertRaises(RuntimeError):lan.watch_ipv6(self.rows,PORT)
        self.assertFalse(self.fw.targets)
        self.assertEqual(len(self.fw.guards),8)
        self.fw.fail=None
        lan.watch_ipv6(self.rows,PORT)
        foreign=self.fw.targets[0][:]
        foreign[foreign.index('-i')+1]='eth1'
        self.fw.rules['nat']['PREROUTING'].append(foreign)
        with self.assertRaises(ValueError):lan.watch_ipv6(self.rows,PORT)
        self.assertEqual(self.fw.targets,[foreign])
        self.cli('clear')
        self.assertEqual(self.fw.targets,[foreign])

    def test_displaced_protections_and_interrupted_repair_restore_priority(self):
        self.start()
        lan.watch_ipv6(self.rows,PORT)
        previous=lan.watch_ipv6(self.rows,PORT)
        rules=self.fw.rules['filter']['INPUT']
        rules.insert(0,['-j','ALIEN'])
        self.assertIsNone(lan.watch_ipv6(self.rows,PORT,previous))
        self.assertEqual(rules[:8],self.fw.guards)
        self.assertEqual(rules[8:], [['-j','ALIEN'],['-j',HOOK]])
        drops,_=lan.ipv6_rules([record()],PORT)
        spare=list(lan.ipv6_spare(drops[0])[3:])
        rules.insert(0,spare)
        with self.assertRaises(ValueError):self.cli('verify')
        lan.watch_ipv6(self.rows,PORT)
        self.assertNotIn(spare,rules)
        rules.insert(0,spare)
        self.cli('clear')
        self.assertEqual(rules,[['-j','ALIEN'],['-j',HOOK]])

    def test_guard_repair_precedes_fallback_even_if_native_dns_disappears(self):
        self.start()
        lan.watch_ipv6(self.rows,PORT)
        self.fw.sockets.clear()
        self.fw.rules['filter']['INPUT']=[['-j',HOOK]]
        with self.assertRaisesRegex(ValueError,'Native IPv6 DNS'):lan.watch_ipv6(self.rows,PORT)
        self.assertEqual(len(self.fw.guards),8)
        self.assertFalse(self.fw.targets)

    def test_guard_failure_rolls_back_before_bind_without_touching_unowned_rules(self):
        self.saved.write_text(json.dumps([record()]))
        initial=self.fw.rules['filter']['INPUT'][:]
        self.fw.fail=lambda t,a,c,r:t=='filter' and a=='-I' and len(self.fw.changes)==3
        with self.assertRaises(RuntimeError):self.cli('guard')
        self.assertEqual(self.fw.rules['filter']['INPUT'],initial)
        self.assertFalse(self.fw.flows or self.fw.targets)

    def test_host_only_ipv4_alias_keeps_dual_stack_but_moving_it_fails_closed(self):
        host=['br0','10.22.0.250/32']
        self.live.return_value.insert(0,host)
        self.assertEqual(self.cli('auto'),[record()])
        self.start()
        lan.watch_ipv6(self.rows,PORT)
        previous=lan.watch_ipv6(self.rows,PORT)
        self.assertEqual(len(self.fw.targets),2)
        self.live.return_value.remove(host)
        previous=lan.watch_ipv6(self.rows,PORT,previous)
        self.assertEqual(len(self.fw.targets),2)
        self.live.return_value.append(['br8',host[1]])
        with self.assertRaises(ValueError):lan.watch_ipv6(self.rows,PORT,previous)
        self.assertFalse(self.fw.targets)
        self.assertEqual(len(self.fw.guards),8)
        self.live.return_value[-1]=host
        lan.watch_ipv6(self.rows,PORT)
        self.cli('verify')
        self.assertEqual(len(self.fw.targets),2)

    def test_vlan_drift_ipv4_alias_and_changed_receipt_clear_old_mapping(self):
        self.start()
        lan.watch_ipv6(self.rows,PORT)
        previous=lan.watch_ipv6(self.rows,PORT)
        self.live.return_value.append(['br0','10.88.0.1/24'])
        with self.assertRaises(ValueError):lan.watch_ipv6(self.rows,PORT,previous)
        self.assertFalse(self.fw.targets)
        self.live.return_value.pop()
        lan.watch_ipv6(self.rows,PORT)
        self.saved.write_text(json.dumps([record(GLOBAL)]))
        with self.assertRaises(ValueError):lan.watch_ipv6(self.rows,PORT,selected=[record()])
        self.assertFalse(self.fw.targets)

    def test_recent_read_only_pass_reuses_rule_checks_but_retests_filtering(self):
        self.start()
        lan.watch_ipv6(self.rows,PORT)
        # At this uptime, adding and then subtracting the interval produces
        # 119.99999999999997. Compare with the deadline, not the difference.
        with patch.object(lan.time,'monotonic',return_value=145.001):
            previous=lan.watch_ipv6(self.rows,PORT)
        self.fw.commands.clear()
        self.probe.reset_mock()
        with patch.object(lan.time,'monotonic',return_value=145.002):
            self.assertIs(lan.watch_ipv6(self.rows,PORT,previous),previous)
        self.assertFalse(any('-C' in cmd for cmd in self.fw.commands))
        self.assertEqual(len(self.fw.commands),4)
        self.assertIn(('ip','-j','-6','-batch','-'),self.fw.commands)
        self.assertEqual(self.probe.call_count,2)
        with patch.object(lan.time,'monotonic',return_value=previous[1]+lan.FULL_CHECK_SECONDS):
            lan.watch_ipv6(self.rows,PORT,previous)
        self.assertTrue(any('-C' in cmd for cmd in self.fw.commands))

    def test_native_socket_loss_prefix_change_and_repeated_udp_transitions(self):
        self.start()
        lan.watch_ipv6(self.rows,PORT)
        sockets=self.fw.sockets[:]
        for kind in ('native','prefix','ipv4-only-any','link-down'):
            if kind=='native':
                self.fw.sockets=[s for s in sockets if ']:'+str(PORT) in s]
            elif kind=='prefix':
                self.fw.links=[bridge(address(GLOBAL))]
            elif kind=='ipv4-only-any':
                self.fw.sockets=[s.replace('['+ADDRESS+']:53','0.0.0.0:53') for s in sockets]
            else:
                self.fw.links=[]
            with self.subTest(kind=kind),self.assertRaises(ValueError):lan.watch_ipv6(self.rows,PORT)
            self.assertFalse(self.fw.targets)
            self.assertEqual(len(self.fw.guards),8)
            self.assertEqual(self.fw.flows[-1][-1],'1053')
            self.fw.sockets=sockets
            self.fw.links=[bridge(address())]
            lan.watch_ipv6(self.rows,PORT)
            self.assertEqual(self.fw.flows[-1][-1],'53')
            self.assertEqual(len(self.fw.targets),2)
        self.fw.flows.clear()
        lan.watch_ipv6(self.rows,PORT,cold=True)
        self.assertEqual([row[-1] for row in self.fw.flows],['53'])

    def test_wildcard_requires_ipv6_inventory_and_both_protocols_for_this_bridge(self):
        for addr,eligible in (('*',True),('[::]',True),('0.0.0.0',False),('[::]%lo',False),
                              ('[::]%br0',True),('[::]%br01',False),('[::]%br10',False)):
            self.fw.sockets=[f'{p} LISTEN 0 128 {addr}:53 [::]:*' for p in lan.PROTOS]
            with self.subTest(addr=addr):self.assertEqual(bool(self.cli('auto')),eligible)
            self.fw.sockets.pop()
            self.assertEqual(self.cli('auto'),[])

    def test_conntrack_no_match_is_expected_other_errors_are_not(self):
        self.flow.side_effect=None
        self.flow.return_value=sp.CompletedProcess([],1,stderr='conntrack: 0 flow entries have been deleted.\n')
        lan.ipv6_retire(record(),PORT)
        self.flow.return_value=sp.CompletedProcess([],1,stderr='permission denied')
        with self.assertRaises(ValueError):lan.ipv6_retire(record(),PORT)
        self.assertEqual(self.cli('auto'),[])
        self.assertFalse(self.fw.changes)

    def test_no_ipv6_work_on_ipv4_only_watch(self):
        self.mock(lan,'healthy')
        self.mock(lan,'check_policy')
        ticks=[]
        def wait(n):
            ticks.append(n)
            if len(ticks)==3:self.ipv4.unlink()
        self.mock(lan.time,'sleep',side_effect=wait)
        lan.main('watch')
        self.assertFalse(self.fw.commands)
        self.assertEqual(ticks,[15,15,15])
        self.assertEqual(self.fw.flows,[
            ['conntrack','-D','-f','ipv4','-p','udp','--orig-src','10.22.0.0/24',
             '--orig-dst','10.22.0.1','--orig-port-dst','53','--reply-src','10.22.0.1',
             '--reply-port-src','53']])

    def test_watcher_does_not_clean_healthy_ipv4_on_ipv6_failure_or_repeat_messages(self):
        self.start()
        self.mock(lan,'healthy')
        clean=self.mock(lan,'clean')
        apply=self.mock(lan,'check_policy')
        self.probe.side_effect=ValueError('bad AAAA block')
        def sleep(seconds):
            self.assertEqual(seconds,3 if apply.call_count<=2 else 15)
            if apply.call_count==4:self.probe.side_effect=None
            if apply.call_count==5:self.ipv4.unlink()
        self.mock(lan.time,'sleep',side_effect=sleep)
        out=io.StringIO()
        with redirect_stdout(out):lan.main('watch')
        self.assertEqual(apply.call_count,5)
        self.assertEqual(out.getvalue().count('bad AAAA block'),1)
        self.assertEqual(out.getvalue().count('IPv6 DNS restored'),1)
        self.assertEqual(len(self.fw.targets),2)
        clean.assert_not_called()

    def test_standard_clear_retires_redirects_but_retains_guards_until_listener_stops(self):
        self.start()
        lan.watch_ipv6(self.rows,PORT)
        clean=self.mock(lan,'clean',side_effect=RuntimeError('IPv4 issue'))
        with self.assertRaises(RuntimeError):lan.main('clear')
        clean.assert_called_once()
        self.assertFalse(self.fw.targets)
        self.assertEqual(len(self.fw.guards),8)
        self.cli('clear')
        self.assertFalse(self.fw.guards)


class IPv6DNSProbe(unittest.TestCase):
    reply=(b'ID\x81\x80\0\1\0\1\0\0\0\0\x0fdns-healthcheck\x04test\0\0\x1c\0\1'
           b'\xc0\x0c\0\x1c\0\1\0\0\0\1\0\x10'+bytes(16))

    def probe(self,answer,tcp):
        with patch.object(lan.os,'urandom',return_value=b'ID'),patch.object(lan.socket,'socket') as factory:
            sock=factory.return_value.__enter__.return_value
            sock.recv.side_effect=([b'\0',bytes([len(answer)]),answer[:30],answer[30:]] if tcp else [answer])
            lan.probe('::1',PORT,tcp)
            factory.assert_called_once_with(lan.socket.AF_INET6,
                    lan.socket.SOCK_STREAM if tcp else lan.socket.SOCK_DGRAM)
            sock.connect.assert_called_once_with(('::1',PORT))
            self.assertTrue(sock.sendall.call_args[0][0].endswith(b'\x00\x1c\x00\x01'))

    def test_owner_can_be_literal_but_must_match(self):
        literal=self.reply[:38]+self.reply[12:34]+self.reply[40:]
        for tcp in (True,False):
            self.probe(literal,tcp)
            for packet in (literal[:39]+b'X'+literal[40:], self.reply[:2]+b'\x89'+self.reply[3:]):
                with self.assertRaises(ValueError):self.probe(packet,tcp)

    def test_tcp_fragmentation_udp_and_blocked_aaaa(self):
        for tcp in (True,False):self.probe(self.reply,tcp)

    def test_rejects_mismatched_truncated_or_unfiltered_reply(self):
        for answer in (b'XX'+self.reply[2:],self.reply[:-1],self.reply[:-1]+b'1',
                       self.reply[:2]+b'\x83'+self.reply[3:],self.reply.replace(b'\x1c',b'\x01')):
            for tcp in (True,False):
                with self.subTest(answer=answer,tcp=tcp),self.assertRaises(ValueError):
                    self.probe(answer,tcp)
