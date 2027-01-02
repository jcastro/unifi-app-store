"""Test Tailscale and the shared listener without using an account."""
import contextlib
import io
import ipaddress as ip
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock,call,patch
import wizard as w
import ucg
from gateway import lan,ts_options as ts

HOST='10.24.0.1'
def facts():
    return ucg.Facts.parse("""UCG_ARCH=arm64
UCG_OS=6.0.19
UCG_NETWORK=11.1.61
UCG_EXISTS=1
UCG_BUSY=53
UCG_APPS=both
UCG_TS_OPTIONS=1
UCG_LAN=br0 10.24.0.1/23
UCG_LAN=br4 172.30.0.17/28
UCG_ZONE=br0 UBIOS_LAN_LOCAL_USER
UCG_ZONE=br4 UBIOS_GUEST_LOCAL_USER
UCG_LINK=yes yes route dns
UCG_PEER=10.24.0.2
""")

def current(**kwargs):
    before=dict(state='Running',hostname='gateway',incoming=False,subnets=[],exit_node=False,protected=True)
    return dict(before,**kwargs)

def prefs(**kwargs):
    safe=dict(Hostname='gateway',ShieldsUp=True,CorpDNS=False,RouteAll=False,RunSSH=False,NetfilterMode=0,
              AdvertiseRoutes=None,Persist={'unrelated':'EXCLUDED'})
    return dict(safe,**kwargs)

def isolate_routes(case):
    tmp=TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    marker=patch.object(ts,'ROUTED',Path(tmp.name)/'routed.json')
    marker.start()
    case.addCleanup(marker.stop)

class Settings(unittest.TestCase):
    def setUp(self):
        isolate_routes(self)
        c=contextlib.redirect_stdout(io.StringIO())
        c.__enter__()
        self.addCleanup(c.__exit__,None,None,None)
    def test_only_safe_fields(self):
        data=ts.public('Running',prefs())
        self.assertEqual(data,current())
        self.assertNotIn('EXCLUDED',json.dumps(data))
        self.assertEqual(ts.public('Running',prefs(CorpDNS=True)),data)
        for k in ('RouteAll','RunSSH','NetfilterMode','ExitNodeID','ExitNodeIP'):
            self.assertFalse(ts.public('Running',prefs(**{k:True}))['protected'])
    def test_exit_and_subnets(self):
        data=ts.public('Running',prefs(ShieldsUp=False,AdvertiseRoutes=['::/0','0.0.0.0/0','10.25.0.0/24']))
        self.assertEqual(data,current(exit_node=True,subnets=['10.25.0.0/24'],incoming=True))
        for items in [['::/0'],['0.0.0.0/0'],['::/0','0.0.0.0/0','::/0'],
                      ['10.2.0.0/15'],['1.1.1.1/32'],['10.2.0.0/16','10.2.0.0/17']]:
            with self.assertRaises(ValueError):ts.public('Running',prefs(AdvertiseRoutes=items))
    def test_subnet_order_never_triggers_a_write_or_rollback(self):
        routes=['10.22.0.0/24','10.23.0.0/24']
        old=current(incoming=True,subnets=routes)
        other=dict(old,subnets=routes[::-1])
        with patch.object(ts,'connected') as connected,patch.object(ts,'ts') as command:
            with patch.object(ts,'info',return_value=old):
                ts.change('ts-options',','.join(other['subnets']),'false','true','gateway')
                connected.assert_called_once()
                command.assert_not_called()
            command.side_effect=ValueError('not sent')
            with patch.object(ts,'info',side_effect=[old,other]),self.assertRaisesRegex(ValueError,'verified'):
                ts.change('ts-options',','.join(routes),'true','true','gateway')
            command.assert_called_once()
        self.assertFalse(ts.matches(dict(old,subnets=routes[:1]*2),old))
    def test_malformed_primary_routes_never_confirm_approval(self):
        for routes in ('10.22.0.0/24',{},False,[{}]):
            status={'BackendState':'Running','Self':{'Online':True,'PrimaryRoutes':routes}}
            for operation in (ts.report,ts.check):
                with patch.object(ts,'local_status',return_value=status),patch.object(
                        ts,'ts',return_value=json.dumps(prefs(AdvertiseRoutes=['10.22.0.0/24']))), \
                        self.assertRaisesRegex(ValueError,'primary route'):
                    operation()
    def test_malformed_prefs(self):
        for val in [prefs(ShieldsUp=1),prefs(Hostname='bad\nvalue'),prefs(AdvertiseRoutes='all'),
                    prefs(AdvertiseRoutes={}),{},None]:
            with self.assertRaises(ValueError):ts.public('Running',val)
        for val in ('null','[]','{"Self":"bad"}'):
            with patch.object(ts,'ts',return_value=val),self.assertRaises(ValueError):
                ts.info()
    def test_static_protections(self):
        for exit_node in (True,False):
            for routes in ([],['10.25.0.0/24']):
                items=ts.args_for('new',routes,exit_node,True)
                for flag in ts.PROTECTED:self.assertIn(flag,items)
                self.assertIn('--shields-up=false',items)
                self.assertIn('--advertise-exit-node='+str(exit_node).lower(),items)
                if exit_node or routes:
                    with self.assertRaises(ValueError):ts.args_for('new',routes,exit_node,False)
    def test_connected_only(self):
        nets=ts.checked_networks(['10.24.0.0/23'])
        record='br0 10.24.0.1/23\n'
        rule='-A UBIOS_INPUT_USER_HOOK -i br0 -m comment --comment remark -j UBIOS_LAN_LOCAL_USER\n'
        with patch.object(ts,'run',side_effect=[record,rule]):ts.connected(nets)
        for inventory,policy in [(record,rule*2),(record*2,rule),(record+'br0 10.3.0.1/24\n',rule),
                                 (record,rule.replace('_LAN','_WAN')),('',rule)]:
            with patch.object(ts,'run',side_effect=[inventory,policy]),self.assertRaises(ValueError):
                ts.connected(nets)
    def test_subnet_sharing_requires_a_concrete_zone(self):
        nets=ts.checked_networks(['10.24.0.0/23'])
        record='br0 10.24.0.1/23\n'
        template='-A UBIOS_INPUT_USER_HOOK -i {} -j UBIOS_LAN_LOCAL_USER\n'
        patterns=''.join(template.format(dev) for dev in ('tlprt+','br+','+'))
        with patch.object(ts,'run',side_effect=[record,patterns]),self.assertRaises(ValueError):
            ts.connected(nets)
        with patch.object(ts,'run',side_effect=[record,patterns+template.format('br0')]):
            self.assertEqual(ts.read_lans()[1],{'br0':'UBIOS_LAN_LOCAL_USER'})

    def test_no_route_on_simple_choice(self):
        run=Mock()
        with patch('builtins.input',side_effect=['2','edge']):
            w.tailscale(run,facts(),HOST)
        run.assert_called_once_with('login','--hostname','edge')
    def test_multi_selection(self):
        run=Mock()
        with patch('builtins.input',side_effect=['3','edge','2','2','2,1','2','1']):
            w.tailscale(run,facts(),HOST)
        self.assertEqual(run.call_args_list,[call('login','--hostname','edge'),
            call('ts-options','--hostname','edge','--allow-incoming','--exit-node','--subnet','172.30.0.16/28','--subnet','10.24.0.0/23')])
    def test_exit_only_and_no_route(self):
        for flag,confirm,extra in [('1','1',[]),('2','1',['--exit-node'])]:
            run=Mock()
            with patch('builtins.input',side_effect=['3','edge','2','1',flag,confirm]):
                w.tailscale(run,facts(),HOST)
            run.assert_called_with('ts-options','--hostname','edge','--allow-incoming',*extra)
    def test_proposed_node_is_not_shown_as_connected(self):
        run=Mock()
        output=io.StringIO()
        with contextlib.redirect_stdout(output), patch('builtins.input',side_effect=['3','edge','2','2','1','2','NO']):
            w.tailscale(run,facts(),HOST)
        text=output.getvalue()
        self.assertIn('settings unconfirmed · edge',text)
        self.assertIn('approve the Tailscale link',text)
        self.assertNotIn('Tailscale · connected',text)
        run.assert_not_called()

    def test_existing_state_is_distinct_from_edited_options(self):
        run=Mock(return_value=current())
        output=io.StringIO()
        with contextlib.redirect_stdout(output), patch('builtins.input',side_effect=['2','new','1','NO']):
            w.tailscale(run,facts(),HOST,True)
        text=output.getvalue()
        self.assertIn('Tailscale · connected · gateway',text)
        self.assertIn('settings unconfirmed · new',text)
        self.assertNotIn('connected · new',text)
        self.assertNotIn('approve the Tailscale link',text)
        run.assert_called_once_with('ts-info')

    def test_cancel_before_login(self):
        run=Mock()
        with patch('builtins.input',side_effect=['3','edge','2','2','1','2','NO']):
            w.tailscale(run,facts(),HOST)
        run.assert_not_called()
    def test_confirm_new_name_only(self):
        run=Mock(return_value=current())
        with patch('builtins.input',side_effect=['2','edge','1','1']):
            w.tailscale(run,facts(),HOST,True)
        self.assertEqual(run.call_args_list,[call('ts-info'),call('ts-options','--hostname','edge')])
    def test_old_routes_need_confirmation(self):
        run=Mock(return_value=current(incoming=True,subnets=['10.24.0.0/23']))
        with patch('builtins.input',side_effect=['2','','1','']):
            w.tailscale(run,facts(),HOST,True)
        run.assert_called_once_with('ts-info')
    def test_select_different_lan(self):
        nets=w.networks(facts(),HOST)
        self.assertEqual(w.share_selection('2',nets),['172.30.0.16/28'])
        for text in ['-1','1,1','1,0','1;2','3','1,']:
            with self.assertRaises(ValueError):w.share_selection(text,nets)
    def test_cmd_explicit(self):
        with patch.object(ucg,'execute') as go:
            ucg.main(['ts-options','--hostname','main','--allow-incoming'])
            self.assertEqual(go.call_args.args[2],['','false','true','main'])
            go.reset_mock()
            for flags in [['--exit-node'],['--subnet','10.24.0.0/23'],['--hostname','bad;name']]:
                with self.assertRaises(ValueError):ucg.main(['ts-options',*flags])
            go.assert_not_called()
    def test_pause_resume(self):
        with patch.object(ts,'info',return_value=current()) as info,patch.object(ts,'wait') as wait,patch.object(ts,'ts') as go:
            ts.change('ts-pause')
            go.assert_called_once_with('down')
            wait.assert_called_once_with({'state':'Stopped'})
            info.return_value=current(state='Stopped')
            ts.change('ts-resume')
            up_call=go.call_args_list[-2].args
            self.assertEqual(up_call,('up',))
            go.assert_called_with('set','--auto-update=false')
            wait.assert_called_with(current())
    def test_failed_resume_undoes_partial_connection(self):
        with patch.object(ts,'info',return_value=current(state='Stopped')),patch.object(ts,'wait') as wait,\
                patch.object(ts,'ts',side_effect=['',ValueError('set'), '']) as go:
            with self.assertRaisesRegex(ValueError,'remains paused'):ts.change('ts-resume')
            go.assert_called_with('down')
            wait.assert_called_once_with({'state':'Stopped'})
    def test_no_relogin_on_change(self):
        with patch.object(ts,'info',return_value=current()),patch.object(ts,'wait') as wait,patch.object(ts,'ts') as go:
            ts.change('ts-options','','false','true','')
            self.assertEqual(go.call_args.args[0],'set')
            wait.assert_called_once_with(current(incoming=True))
    def test_timed_out_change_restores_previous_preferences(self):
        timeout=ts.sp.TimeoutExpired('set',12)
        with patch.object(ts,'info',side_effect=[current(),current(incoming=True)]), \
                patch.object(ts,'wait') as wait,patch.object(ts,'ts',side_effect=[timeout,'']) as go:
            with self.assertRaisesRegex(ValueError,'restored'):
                ts.change('ts-options','','false','true','')
            self.assertEqual(go.call_count,2)
            self.assertIn('--shields-up=true',go.call_args.args)
            wait.assert_called_once_with(current())
    def test_rejected_change_does_not_pause_an_unchanged_node(self):
        with patch.object(ts,'info',return_value=current()),patch.object(ts,'ts',side_effect=ValueError) as go:
            with self.assertRaisesRegex(ValueError,'Previous settings verified'):
                ts.change('ts-options','','false','true','')
            self.assertEqual(go.call_count,1)
    def test_recover_if_not_confirmed(self):
        with patch.object(ts,'info',return_value=current()),patch.object(ts,'wait',side_effect=[ValueError(),None]),patch.object(ts,'ts') as go:
            with self.assertRaisesRegex(ValueError,'restored'):ts.change('ts-options','','false','true','')
            self.assertEqual(go.call_count,2)
            self.assertIn('--shields-up=true',go.call_args.args)
    def test_pause_when_restore_fails(self):
        with patch.object(ts,'info',return_value=current()),patch.object(ts,'wait',side_effect=[ValueError(),ValueError(),None]) as wait,patch.object(ts,'ts') as go:
            with self.assertRaisesRegex(ValueError,'paused'):ts.change('ts-options','','false','true','')
            go.assert_called_with('down')
            wait.assert_called_with({'state':'Stopped'})
    def test_no_pause_claim_if_tailscale_did_not_confirm(self):
        with patch.object(ts,'info',return_value=current()),patch.object(ts,'wait',side_effect=ValueError()),patch.object(ts,'ts') as go:
            with self.assertRaisesRegex(ValueError,'Check the node manually'):
                ts.change('ts-options','','false','true','edge')
            go.assert_called_with('down')
    def test_never_set_if_disconnected(self):
        for old in [current(protected=False),current(state='NeedsLogin'),current(state='Stopped')]:
            with patch.object(ts,'info',return_value=old),patch.object(ts,'ts') as go:
                with self.assertRaises(ValueError):ts.change('ts-options','','true','true','edge')
                go.assert_not_called()
    def test_login_sanitized(self):
        unknown=dict(current(),extra='unexpected')
        with patch.object(ucg.sp,'check_output',return_value=json.dumps(unknown)):
            with self.assertRaises(ValueError):ucg.execute(['ssh'],'ts-info')
    def test_skip_archived_adoption(self):
        before=facts()
        before.ts_options=False
        run=Mock()
        w.tailscale(run,before,HOST,True)
        run.assert_not_called()

class DNSRateReport(unittest.TestCase):
    pair=[dict(dev='br0',address='fd44:1234:77::1/64'),dict(dev='br41',address='fd44:1234:77:41::1/64')]

    def test_selected_ipv6_prefix_reports_configuration_without_guessing(self):
        prefix='dns:\n  ratelimit: 50\n  ratelimit_subnet_len_ipv4: 32\n'
        self.assertNotIn('IPv6',lan.rate_summary(prefix,selected=self.pair))
        for bits in (56,64,128):
            text=prefix+f'  ratelimit_subnet_len_ipv6: {bits}\n'
            self.assertNotIn('IPv6',lan.rate_summary(text))
            summary=lan.rate_summary(text,selected=self.pair)
            self.assertIn('per IPv4',summary)
            self.assertIn('IPv6',summary)
            self.assertNotIn('Warning',summary)
            self.assertNotIn('fd44',summary)
            self.assertEqual('share this limit' in summary,bits==56)
            if bits==128:self.assertIn('IPv6 address',summary)
            else:self.assertIn('/'+str(bits),summary)
            self.assertNotIn('share this limit',lan.rate_summary(text,selected=self.pair[:1]))
            separate=[self.pair[0],dict(dev='br1',address='fd44:1234:77:100::1/64')]
            self.assertNotIn('share this limit',lan.rate_summary(text,selected=separate))

    def test_existing_shared_and_disabled_limits_are_read_only(self):
        with TemporaryDirectory() as tmp,patch.object(lan,'D',Path(tmp)):
            path=lan.D/'agh'/'AdGuardHome.yaml'
            path.parent.mkdir()
            scope=lan.D/'lan6.json'
            for selection in (self.pair,[],self.pair*2):
                scope.write_text(json.dumps(selection))
                for rate in (0,25):
                    raw=json.dumps(dict(users=['private-fixture'],dns=dict(ratelimit=rate,
                        ratelimit_subnet_len_ipv4=24,ratelimit_subnet_len_ipv6=56)))
                    path.write_text(raw)
                    with contextlib.redirect_stdout(io.StringIO()) as output:lan.show_rate()
                    result=output.getvalue()
                    self.assertIn('disabled' if not rate else 'shares 25',result)
                    self.assertEqual('IPv6' in result,selection==self.pair and rate>0)
                    self.assertNotIn('private-fixture',result)
                    self.assertEqual(path.read_text(),raw)
                    self.assertEqual(scope.read_text(),json.dumps(selection))

    def test_invalid_or_duplicate_prefix_cannot_produce_a_quota_claim(self):
        for value in ('true','null','"128"','-1','129','56,"ratelimit_subnet_len_ipv6":128'):
            data='{"dns":{"ratelimit":50,"ratelimit_subnet_len_ipv4":32,"ratelimit_subnet_len_ipv6":'+value+'}}'
            self.assertNotIn('IPv6',lan.rate_summary(data,selected=self.pair))

    def test_reject_duplicate_after_large_unrelated_section(self):
        dns='dns:\n  ratelimit: 50\n  ratelimit_subnet_len_ipv4: 32\n'
        rules='user_rules:\n'+'  - ||something.test^\n'*10000
        self.assertIn('per IPv4 address',lan.rate_summary(dns+rules))
        for other in (dns,'dns: {}\n','dns: &other\n'):
            self.assertEqual(lan.rate_summary(dns+rules+other),'')

    def test_shared_rate_safe_output(self):
        y = 'users:\n  - password: do-not-show\ndns:\n  port: 11053\n  ratelimit: 50\n  ratelimit_subnet_len_ipv4: 24\n'
        r = lan.rate_summary(y)
        self.assertIn('shares 50',r)
        self.assertIn('/24',r)
        self.assertNotIn('do-not-show',r)

    def test_pretty_and_json(self):
        obj = {"dns":{"ratelimit":50,"ratelimit_subnet_len_ipv4":32}}
        r = lan.rate_summary(json.dumps(obj))
        self.assertIn('per IPv4 address',r)
        self.assertEqual(r,lan.rate_summary("dns:\n    ratelimit_subnet_len_ipv4: 32\n    ratelimit: 50\n"))
        obj['dns']['ratelimit']=0
        self.assertIn('disabled',lan.rate_summary(json.dumps(obj)))

    def test_refuse_unclear_or_invalid_layout(self):
        for y in ('dns:\n  ratelimit: 2\n','{}','{not json',
                  'dns:\n  ratelimit: 4\n  ratelimit_subnet_len_ipv4: 48',
                  'dns:\n  ratelimit: 4\n  ratelimit_subnet_len_ipv4: 24\n  ratelimit: 5',
                  'dns:\n  p:\n    ratelimit: 4\n    ratelimit_subnet_len_ipv4: 24',
                  '{"dns":{"ratelimit":true,"ratelimit_subnet_len_ipv4":24}}'):
            self.assertEqual(lan.rate_summary(y),'')

    def test_ignore_unrelated_symlink(self):
        with TemporaryDirectory() as tmp,patch.object(lan,"D",Path(tmp)),patch('builtins.print') as output:
            other = Path(tmp)/"other"
            other.write_text('dns:\n  ratelimit: 2\n  ratelimit_subnet_len_ipv4: 32\n')
            (Path(tmp)/"agh").mkdir()
            (Path(tmp)/"agh/AdGuardHome.yaml").symlink_to(other)
            lan.show_rate()
            output.assert_not_called()


class DNSChains(unittest.TestCase):
    """Run the actual ownership logic against an isolated in-memory rule table."""
    def setUp(self):
        self.row = dict(dev="br22", addr="172.21.9.33/27", src="172.21.9.32/27",
                        zone="UBIOS_GUEST_LOCAL_USER", target="10.24.0.1")
        self.rule = lan.actions(self.row,"udp",1053)[1]
        self.name = lan.chain_id(self.rule)
        self.rules = {"PREROUTING":[["-j","UBIOS_PREROUTING_JUMP"]],
                      self.row["zone"]:[["-p","udp","-m","udp","--dport","53","-j","ACCEPT"],["-j","DROP"]]}
        patcher = patch.object(lan,"ipt",side_effect=self.iptables)
        self.ipt = patcher.start()
        self.addCleanup(patcher.stop)

    def iptables(self,table,op,chain=None,*fields,absent=False):
        self.assertIn(table,("nat","filter"))
        self.assertNotIn(op,("-F","-Z","-R","-P"))
        if op=="-S":
            if chain is not None and chain not in self.rules:
                if absent:return None
                raise RuntimeError("no chain")
            names=list(self.rules) if chain is None else [chain]
            return "\n".join(["-N "+name for name in names]+[
                " ".join(["-A",name,*r]) for name in names for r in self.rules[name]])
        if op=="-N":
            self.assertNotIn(chain,self.rules)
            self.rules[chain]=[]
            return ""
        if op=="-C":
            if list(fields) not in self.rules.get(chain,[]):
                if absent:return None
                raise RuntimeError("missing rule")
            return ""
        if op=="-D":
            self.rules[chain].remove(list(fields))
        elif op=="-X":
            self.assertFalse(self.rules[chain])
            self.assertFalse(any(chain in r for rows in self.rules.values() for r in rows))
            del self.rules[chain]
        elif op=="-A":
            self.rules[chain].append(list(fields))
        elif op=="-I":
            self.rules[chain].insert(int(fields[0])-1,list(fields[1:]))
        else:
            self.fail(op)
        return ""

    def scoped_networks(self):
        zone='UBIOS_LAN_LOCAL_USER'
        row=dict(dev='br0',addr='10.24.0.1/24',src='10.24.0.0/24',zone=zone)
        self.rules[lan.HOOK]=[['-i','br0','-j',zone]]
        groups={}
        policy=[]
        for i,action,net in [(1,'ACCEPT',20),(2,'DROP',20),(3,'DROP',30),(4,'DROP',30)]:
            name=f'UBIOS_policy_src_net_{i}'
            child=f'UBIOS4policy_src_net_{i}'
            groups[name]=('list:set',[child,f'UBIOS6policy_src_net_{i}'])
            groups[child]=('hash:net',[f'10.24.{net}.0/24'])
            rule=f'-m set --match-set {name} src'
            if i in (1,4):rule+=f' -m set --match-set UBIOS_fw_group_{i} dst'
            rule+=' -m set --match-set UBIOS_fw_group_5 dst'
            policy.extend([rule.split()+['-j','NFLOG'],rule.split()+['-j',action]])
        self.rules[zone]=policy+[['-j','ACCEPT']]
        def metadata(cmd,op,name,*opts):
            if op=='save':
                self.assertEqual(name,'UBIOS_fw_group_5')
                return f'create {name} list:set size 8\nadd {name} gw4\nadd {name} gw6\n'
            self.assertEqual((cmd,op),('ipset','list'))
            if name in ('gw4','gw6'):return f'Name: {name}\nType: hash:net\n'
            if name=='UBIOS_fw_group_5':return f'Name: {name}\nType: list:set\nNumber of entries: 2\n'
            if name.startswith('UBIOS_fw_group_'):return f'Name: {name}\nType: bitmap:port\nHeader: range 0-65535\n'
            kind,members=groups[name]
            head=f'Name: {name}\nType: {kind}\nNumber of entries: {len(members)}\n'
            return head if opts==('-terse',) else head+'Members:\n'+'\n'.join(members)+'\n'
        p=patch.object(lan,'command',side_effect=metadata)
        p.start()
        self.addCleanup(p.stop)
        return row,groups,dict(live=[(row['dev'],row['addr'])])

    def test_dns_devices_preserve_scoped_rules_and_exact_cleanup(self):
        row,groups,kw=self.scoped_networks()
        row['native_macs']='02:11:22:33:44:55,0A:11:22:33:44:56'
        before=self.iptables('nat','-S')
        lan.check_policy([row],1053,apply=True,**kw)
        lan.check_policy([row],1053,verify=True,**kw)
        for hook in self.rules['PREROUTING'][1:]:
            for r in (hook,self.rules[hook[-1]][0]):
                self.assertEqual(r.count('--match-set'),2)
                self.assertEqual(r.count('--mac-source'),2)
                for mac in row['native_macs'].split(','):
                    self.assertIn('-m mac ! --mac-source '+mac,' '.join(r))
        lan.clean([row],1053)
        self.assertEqual(self.iptables('nat','-S'),before)

    def test_dns_devices_validate_before_writes(self):
        row,groups,kw=self.scoped_networks()
        mac='02:11:22:33:44:55'
        for value in ('','00:00:00:00:00:00','01:11:22:33:44:55','FF:FF:FF:FF:FF:FF',
                      mac+' -j ACCEPT',mac+','+mac,None,mac+',',
                      ','.join('02:11:22:33:44:%02X'%i for i in range(17))):
            with self.subTest(value=value),self.assertRaises(ValueError):
                lan.validate([dict(row,native_macs=value)])
        for fields in (dict(src='10.24.0.2/32'),dict(dev='wgsrv1'),dict(zone='UBIOS_GUEST_LOCAL_USER')):
            with self.assertRaises(ValueError):lan.validate([dict(row,native_macs=mac,**fields)])
        self.assertFalse(self.ipt.called)

    def test_dns_devices_preserved_on_resume_and_reverted_after_interruption(self):
        row,groups,kw=self.scoped_networks()
        with TemporaryDirectory() as work,patch.object(lan,'D',Path(work)),patch.object(lan,'FILE',Path(work)/'lan.json'),patch.object(lan,'available',return_value=kw['live']):
            saved=dict(row,native_macs='02:11:22:33:44:55')
            paused=Path(work)/'lan-paused.json'
            paused.write_text(json.dumps([saved]))
            retained=dict(row)
            lan.preserve_devices([retained])
            self.assertEqual(retained,saved)
            with self.assertRaises(ValueError):lan.preserve_devices([dict(row,dev='br5')])
            paused.rename(lan.FILE)
            lan.dns_journal('begin')
            updated=lan.plan(['--native-device=br0='])
            self.assertEqual(updated,[row])
            lan.FILE.write_text(json.dumps(updated))
            lan.dns_journal('restore')
            self.assertEqual(json.loads(lan.FILE.read_text()),[saved])
            with self.assertRaises(ValueError):lan.plan(['--native-device=br1='])

    def test_disjoint_network_policies_stay_native_on_both_dns_hooks(self):
        row,groups,kw=self.scoped_networks()
        before=self.iptables('filter','-S')
        lan.check_policy([row],1053,**kw)
        self.assertEqual(before,self.iptables('filter','-S'))
        lan.check_policy([row],1053,apply=True,**kw)
        lan.check_policy([row],1053,verify=True,**kw)
        hooks=self.rules['PREROUTING'][1:]
        self.assertEqual(len(hooks),2)
        for hook in hooks:
            for rule in (hook,self.rules[hook[-1]][0]):
                self.assertEqual(rule.count('--match-set'),2)
                for i in (1,4):
                    self.assertIn(f'-m set ! --match-set UBIOS_policy_src_net_{i} src',' '.join(rule))
        self.assertFalse(any(name.startswith('UCGF_ACL_') for name in self.rules))
        cached=lan.check_policy([row],1053,apply=True,**kw)
        groups['UBIOS4policy_src_net_4'][1].append('10.24.0.64/26')
        with self.assertRaisesRegex(ValueError,'rule 8'):
            lan.check_policy([row],1053,apply=True,previous=cached,**kw)
        # A partial removal and a lost controller policy must not strand a child.
        self.rules['PREROUTING'].remove(hooks[0])
        self.rules[row['zone']]=[['-j','ACCEPT']]
        groups.clear()
        lan.clean([row],1053)
        self.assertFalse(any(name.startswith('UCGF_') for name in self.rules))
        self.assertEqual(self.rules['PREROUTING'],[['-j','UBIOS_PREROUTING_JUMP']])

    def test_network_policy_requires_complete_unambiguous_metadata(self):
        row,groups,kw=self.scoped_networks()
        before=self.iptables('filter','-S')
        for key,kind,members in [
                ('UBIOS_policy_src_net_4','list:set',['unexpected']),
                ('UBIOS4policy_src_net_4','bitmap:port',['53']),
                ('UBIOS4policy_src_net_4','hash:net',[]),
                ('UBIOS4policy_src_net_4','hash:net',['10.24.0.0/23']),
                ('UBIOS4policy_src_net_4','hash:net',['10.24.0.0/24 nomatch']),
                ('UBIOS4policy_src_net_4','hash:net',['::/0']),
                ('UBIOS4policy_src_net_4','hash:net',['not-an-address'])]:
            with self.subTest(key=key,members=members),patch.dict(groups,{key:(kind,members)}):
                with self.assertRaisesRegex(ValueError,'rule 8'):
                    lan.check_policy([row],1053,apply=True,**kw)
                self.assertEqual(before,self.iptables('filter','-S'))
        # A real, unrelated deny cannot be skipped by recognizing the sets.
        self.rules[row['zone']].insert(-1,['-p','tcp','--dport','53','-j','DROP'])
        with self.assertRaisesRegex(ValueError,'TCP DNS deny'):
            lan.check_policy([row],1053,apply=True,**kw)
        self.assertEqual(len(self.rules['PREROUTING']),1)

    def test_orphaned_guarded_chains_release_source_sets_before_repair(self):
        row,groups,kw=self.scoped_networks()
        lan.check_policy([row],1053,apply=True,**kw)
        # Reprovision removed the policy and both hooks, but left their children.
        del self.rules['PREROUTING'][1:]
        self.rules[row['zone']]=[['-j','ACCEPT']]
        with self.assertRaisesRegex(ValueError,'exclusions require cleanup'):
            lan.check_policy([row],1053,apply=True,**kw)
        lan.clean([row],1053)
        self.assertFalse(any(name.startswith('UCGF_') for name in self.rules))
        lan.check_policy([row],1053,apply=True,**kw)
        lan.check_policy([row],1053,verify=True,**kw)
        self.assertNotIn('--match-set',self.iptables('nat','-S'))

    def test_large_source_groups_never_request_the_member_dump(self):
        row,groups,kw=self.scoped_networks()
        child='UBIOS4policy_src_net_4'
        groups[child]=('hash:net',[f'10.24.30.{i}/32' for i in range(65)])
        with self.assertRaisesRegex(ValueError,'rule 8'):
            lan.check_policy([row],1053,apply=True,**kw)
        self.assertFalse(any(c.args==('ipset','list',child) for c in lan.command.call_args_list))
        self.assertEqual(len(self.rules['PREROUTING']),1)

    def test_scoped_hook_no_foreign_comments(self):
        for proto in ("udp","tcp"):
            for rule in lan.actions(self.row,proto,1053):
                child=lan.chain_id(rule)
                self.assertRegex(child,r"^UCGF_(LAN|ACL)_[0-9a-f]{16}$")
                self.assertLessEqual(len(child),28)
                hook=lan.link(rule)
                self.assertEqual(hook[2][:-2],rule[2][:rule[2].index("-j")])
                self.assertEqual(hook[2][-2:],["-j",child])
                for spec in (rule,hook):
                    self.assertNotIn("--comment",spec[2])
                    self.assertIn(self.row["dev"],spec[2])
                    self.assertIn(self.row["src"],spec[2])
                self.assertIn("--ctorigdstport" if rule[0]=="filter" else "53",hook[2])

    def test_labels_include_destination_network_and_port(self):
        names={lan.chain_id(rule)
               for item in (self.row,dict(self.row,src="172.21.9.41/32"),dict(self.row,target="10.24.0.2"))
               for proto in ("udp","tcp") for port in (1053,9053) for rule in lan.actions(item,proto,port)}
        self.assertEqual(len(names),24)

    def test_repeated_application_and_cleanup(self):
        for proto in ("udp","tcp"):
            for rule in lan.actions(self.row,proto,1053):
                lan.reserve(rule,lan.inventory(rule[0]))
                for _ in range(2):
                    lan.ensure(rule,2 if rule[0]=="filter" else None)
                    self.assertTrue(lan.exists(rule))
                self.assertEqual(self.rules[rule[1]][1],lan.link(rule)[2])
                self.assertEqual(self.rules[lan.chain_id(rule)],[rule[2]])
                lan.remove(rule)
                lan.remove(rule)
                self.assertFalse(lan.exists(rule))
        self.assertEqual(self.rules['PREROUTING'],[['-j','UBIOS_PREROUTING_JUMP']])
        self.assertEqual(self.rules[self.row["zone"]][-1],["-j","DROP"])

    def test_many_networks_drop_all_redirects_first(self):
        src=[dict(self.row,addr=f'172.22.{n}.1/24',src=f'172.22.{n}.0/24',dev='br'+str(n))
             for n in range(16)]
        for row in src:
            for proto in lan.PROTOS:
                for rule in lan.actions(row,proto,1053):
                    lan.ensure(rule,2 if rule[0]=='filter' else None)
        self.ipt.reset_mock()
        lan.clean(src,1053)
        calls=[c.args for c in self.ipt.call_args_list]
        deletes=[(c[0],c[2]) for c in calls if c[1]=='-D']
        self.assertEqual(deletes[:32],[('nat','PREROUTING')]*32)
        self.assertEqual(deletes[32:64],[('filter',self.row['zone'])]*32)
        self.assertEqual(sum(c[1]=='-S' for c in calls),4)
        self.assertFalse(any(k.startswith('UCGF_') for k in self.rules))
        self.ipt.reset_mock()
        lan.clean(src,1053)
        self.assertEqual(self.ipt.call_args_list,[call('nat','-S'),call('filter','-S')])
        self.assertEqual(self.rules['PREROUTING'],[['-j','UBIOS_PREROUTING_JUMP']])

    def test_outage_rereads_both_tables_and_retires_restored_chain_only(self):
        foreign='UCGF_TS_0000000000000001'
        self.rules[foreign]=[['-j','RETURN']]
        lan.clean([self.row],1053)
        self.assertEqual(self.ipt.call_args_list,[call('nat','-S'),call('filter','-S')])
        lan.ensure(self.rule)
        self.ipt.reset_mock()
        lan.clean([self.row],1053)
        self.assertEqual([x.args[0] for x in self.ipt.call_args_list if x.args[1]=='-S'],
                         ['nat','filter','nat'])
        self.assertNotIn(self.name,self.rules)
        self.assertEqual(self.rules[foreign],[['-j','RETURN']])

    def test_failed_inventory_still_detaches_and_rechecks_after_uncertainty(self):
        lan.ensure(self.rule)
        failed=[]
        def sometimes(table,*args,**kwargs):
            if not failed and (table,*args)==('nat','-S'):
                failed.append(True)
                raise RuntimeError('transient inventory error')
            return self.iptables(table,*args,**kwargs)
        with patch.object(lan,'ipt',side_effect=sometimes) as ipt:
            with self.assertRaisesRegex(ValueError,'remove all'):
                lan.clean([self.row],1053)
            self.assertEqual(ipt.call_args_list.count(call('nat','-S')),2)
        self.assertNotIn(self.name,self.rules)
        self.assertEqual(self.rules['PREROUTING'],[['-j','UBIOS_PREROUTING_JUMP']])

    def test_filter_must_follow_grant_for_its_protocol(self):
        zone=self.row['zone']
        rule=lan.actions(self.row,'udp',1053)[0]
        self.rules[zone].insert(0,lan.link(rule)[2])
        with self.assertRaisesRegex(ValueError,'precede'):lan.privilege(zone,'udp')
        self.rules[zone].pop(0)
        self.rules[zone].insert(1,lan.link(rule)[2])
        self.assertEqual(lan.privilege(zone,'udp'),2)

    def test_terminal_nat_rule_cannot_hide_a_redirect_or_a_missing_rule(self):
        row={k:v for k,v in self.row.items() if k!='target'}
        live=[(row['dev'],row['addr'])]
        chain=self.rules['PREROUTING']
        self.rules[lan.HOOK]=[['-i',row['dev'],'-j',row['zone']]]
        self.rules[row['zone']]=[['-j','ACCEPT']]
        # A scoped exception and a comment mentioning a verdict cannot end
        # every request. An unconditional end after both hooks is fine.
        chain.append(['-i','wan0','-j','RETURN'])
        chain.append(['-m','comment','--comment','"fake -j ACCEPT"','-j','LOG'])
        for verdict in ('RETURN','ACCEPT'):
            end=['-m','comment','--comment','"end of native table"','-j',verdict]
            chain.append(end)
            for kwargs in ({},{'apply':True}):
                with self.assertRaisesRegex(ValueError,'unreachable'):
                    lan.check_policy([row],1053,live=live,**kwargs)
                self.assertFalse(any(k.startswith('UCGF_') for k in self.rules))
            chain.pop()
            lan.check_policy([row],1053,apply=True,live=live)
            chain.append(end)
            lan.check_policy([row],1053,verify=True,live=live)
            chain.insert(-1,chain.pop())
            with self.assertRaisesRegex(ValueError,'unreachable'):
                lan.check_policy([row],1053,verify=True,live=live)
            lan.clean([row],1053)
            self.assertEqual(chain.pop(),end)

    def test_empty_listing_does_not_count_as_a_confirmed_removal(self):
        lan.ensure(self.rule)
        seen=[]
        def partial(table,*args,**kwargs):
            if not seen and (table,*args)==('nat','-S'):
                seen.append(True)
                return '  \n'
            return self.iptables(table,*args,**kwargs)
        with patch.object(lan,'ipt',side_effect=partial),self.assertRaisesRegex(ValueError,'remove all'):
            lan.clean([self.row],1053)
        self.assertNotIn(self.name,self.rules)
        self.assertNotIn(lan.link(self.rule)[2],self.rules['PREROUTING'])

    def test_commented_native_rule_and_unrelated_lookalikes(self):
        row={k:v for k,v in self.row.items() if k!='target'}
        self.rules['PREROUTING']=[['-m','comment','--comment','"native"','-j','UBIOS_PREROUTING_JUMP']]
        zone=row['zone']
        self.rules[zone].insert(1,['-p','tcp','-m','tcp','--dport','53','-j','ACCEPT'])
        self.rules[lan.HOOK]=[['-i',row['dev'],'-j',zone]]
        with patch.object(lan,"available",return_value=[(row['dev'],row['addr'])]):
            lan.check_policy([row],1053)
            lan.check_policy([row],1053,apply=True)
            lan.check_policy([row],1053,verify=True)
            self.rules['PREROUTING'].append(['-j','UCGF_LAN_0000000000000000'])
            with self.assertRaises(ValueError):lan.check_policy([row],1053,verify=True)
            lan.clean([row],1053)
            self.assertEqual(self.rules['PREROUTING'][-1],['-j','UCGF_LAN_0000000000000000'])
            for unknown in ([['-j','UBIOS_PREROUTING_JUMP_other']],
                            [['-m','comment','--comment','"-j UBIOS_PREROUTING_JUMP"','-j','RETURN']],
                            [['-i','wan0','-j','UBIOS_PREROUTING_JUMP']]):
                self.rules['PREROUTING']=unknown
                with self.assertRaises(ValueError):lan.check_policy([row],1053,apply=True)

    def test_existing_chain_blocks_preparation(self):
        self.rules[self.name]=[]
        with self.assertRaises(ValueError):
            lan.reserve(self.rule,lan.inventory("nat"))
        self.assertEqual(self.rules[self.name],[])

    def test_conflicting_direct_rule_untouched(self):
        self.rules["PREROUTING"].append(self.rule[2])
        with self.assertRaises(ValueError):
            lan.reserve(self.rule,lan.inventory("nat"))
        lan.remove(self.rule)
        self.assertIn(self.rule[2],self.rules["PREROUTING"])

    def test_repair_interrupted_setup_at_each_boundary(self):
        for body,attached in ((False,False),(True,False),(False,True)):
            self.rules[self.name]=[self.rule[2]] if body else []
            if attached:self.rules["PREROUTING"].append(lan.link(self.rule)[2])
            self.assertFalse(lan.exists(self.rule))
            lan.ensure(self.rule)
            self.assertTrue(lan.exists(self.rule))
            lan.remove(self.rule)

    def test_detach_own_hook_on_foreign_rule(self):
        lan.ensure(self.rule)
        self.rules[self.name].append(["-j","RETURN"])
        with self.assertRaises(ValueError):lan.ensure(self.rule)
        with self.assertRaises(ValueError):lan.remove(self.rule)
        self.assertEqual(self.rules["PREROUTING"],[["-j","UBIOS_PREROUTING_JUMP"]])
        self.assertIn(["-j","RETURN"],self.rules[self.name])

    def test_external_reference_does_not_get_removed(self):
        for flag in ("-j","-g"):
            lan.ensure(self.rule)
            self.rules["OTHER"]=[[flag,self.name]]
            with self.assertRaises(ValueError):lan.exists(self.rule)
            with self.assertRaises(ValueError):lan.remove(self.rule)
            self.assertEqual(self.rules["OTHER"],[[flag,self.name]])
            self.assertIn(self.name,self.rules)
            del self.rules["OTHER"]
            lan.remove(self.rule)

    def test_duplicate_links_fail_verification(self):
        lan.ensure(self.rule)
        self.rules["PREROUTING"].append(lan.link(self.rule)[2])
        with self.assertRaises(ValueError):lan.exists(self.rule)
        lan.remove(self.rule)
        self.assertNotIn(self.name,self.rules)

    def test_legacy_or_native_rule_order_mismatch_aborts(self):
        for rules in ([["-m","comment","--comment",lan.OLD_TAG],["-j","UBIOS_PREROUTING_JUMP"]],
                      [["-j",self.name],["-j","UBIOS_PREROUTING_JUMP"]],[]):
            self.rules["PREROUTING"]=rules
            with patch.object(lan,"available",return_value=[]),self.assertRaises(ValueError):
                lan.check_policy([{k:v for k,v in self.row.items() if k!="target"}],1053,apply=True)
            self.assertFalse(any(x.args[1] in ("-I","-D","-A","-N","-X") for x in self.ipt.call_args_list))

    def test_rule_tokens_preserve_quotes_escapes_and_comments(self):
        import shlex
        for line in ('-A ZONE -i br1 -j ACCEPT', '-A ZONE -m comment --comment "a -j DROP" -j ACCEPT',
                     "-A ZONE --comment 'quoted name' -j DROP", r'-A ZONE --comment a\ b -j ACCEPT',
                     '-A ZONE --comment café -j ACCEPT', '-A ZONE -m comment --comment "" -j DROP'):
            self.assertEqual(lan.tokens(line),shlex.split(line))
        with self.assertRaises(ValueError):lan.tokens('-A ZONE --comment "unterminated')

    def test_ipv4_flow_retirement_matches_the_selected_client_and_both_dns_endpoints(self):
        chosen=dict(self.row,src="172.21.9.41/32")
        no_match=lan.sp.CompletedProcess([],1,stderr='conntrack: 0 flow entries have been deleted.\n')
        with patch.object(lan.sp,'run',return_value=no_match) as run,patch('builtins.print') as log:
            lan.ipv4_retire([chosen],11053)
            lan.ipv4_retire([chosen],53)
            log.assert_not_called()
        common=['conntrack','-D','-f','ipv4','-p','udp','--orig-src',chosen['src'],
                '--orig-dst','172.21.9.33','--orig-port-dst','53','--reply-src']
        self.assertEqual([x.args[0] for x in run.call_args_list],
                         [common+[host,'--reply-port-src',port] for host,port in
                          [('10.24.0.1','11053'),('172.21.9.33','53')]])

    def test_ipv4_missing_flow_tool_does_not_prevent_native_fallback(self):
        for error in (FileNotFoundError(),lan.sp.TimeoutExpired('conntrack',4),ValueError('unsupported')):
            with self.subTest(error=error),patch.object(lan.sp,'run',side_effect=error) as run, \
                    patch('builtins.print') as log:
                lan.ipv4_retire([self.row]*16,1053)
                self.assertEqual(run.call_count,1)
                log.assert_called_once()
                self.assertIn('UDP',log.call_args.args[0])

    def test_clear_retries_a_transient_timeout_within_one_shared_budget(self):
        rows=[dict(dev=f'br{i}',addr=f'172.22.{i}.1/24',src=f'172.22.{i}.0/24',zone=self.row['zone'])
              for i in range(2)]
        ok=lan.sp.CompletedProcess([],0,stderr='')
        with TemporaryDirectory() as tmp,patch.object(lan,'D',Path(tmp)), \
                patch.object(lan,'FILE',Path(tmp)/'lan.json'),patch('builtins.print') as log, \
                patch.object(lan.time,'monotonic',side_effect=[0,.1,2.1,2.2]), \
                patch.object(lan.sp,'run',side_effect=[lan.sp.TimeoutExpired('conntrack',2),ok,ok]) as run:
            (lan.D/'ports.conf').write_text('1053 13000 13443\n')
            lan.FILE.write_text(json.dumps(rows))
            lan.main('clear')
            self.assertEqual([x.args[0][7] for x in run.call_args_list],[rows[i]['src'] for i in (0,1,0)])
            for entry,limit in zip(run.call_args_list,(1.9,1.9,1.8)):
                self.assertAlmostEqual(entry.kwargs['timeout'],limit)
            log.assert_not_called()

    def test_detached_hook_with_foreign_child_preserves_error_and_releases_flows(self):
        lan.ensure(self.rule)
        foreign=['-p','udp','--dport','32001','-j','RETURN']
        self.rules[self.name].append(foreign)
        with patch.object(lan,'ipv4_retire') as retire,self.assertRaisesRegex(ValueError,'remove all'):
            lan.detach_ipv4([self.row],1053)
        self.assertIn(foreign,self.rules[self.name])
        self.assertNotIn(lan.link(self.rule)[2],self.rules['PREROUTING'])
        retire.assert_called_once_with([self.row],1053,finish=True)

    def test_restart_retries_only_pending_clients_and_drops_obsolete_retries(self):
        zone=self.row['zone']
        rows=[dict(dev=f'br{i}',addr=f'172.22.{i}.1/24',src=f'172.22.{i}.0/24',zone=zone) for i in range(2)]
        self.rules[lan.HOOK]=[['-i',r['dev'],'-j',zone] for r in rows]
        self.rules[zone]=[['-j','ACCEPT']]
        live=[(r['dev'],r['addr']) for r in rows]
        lan.check_policy(rows,1053,True,live=live)
        calls=[]
        steps=[]
        def transition(source,gw,target,port,**kwargs):
            event=(len(steps),str(source),port)
            calls.append(event)
            if event in ((0,rows[1]['src'],53),(2,rows[0]['src'],1053)):
                raise lan.sp.TimeoutExpired('conntrack',4)
        def tick(delay):
            steps.append(delay)
            if len(steps)==5:lan.FILE.unlink()
            self.assertLessEqual(len(steps),5)
        with TemporaryDirectory() as tmp,patch.object(lan,'D',Path(tmp)), \
                patch.object(lan,'FILE',Path(tmp)/'lan.json'),patch.object(lan,'retire_udp',side_effect=transition), \
                patch.object(lan,'healthy',side_effect=[None,None,ValueError('offline'),None,None]), \
                patch.object(lan,'available',return_value=live),patch.object(lan.time,'sleep',side_effect=tick), \
                contextlib.redirect_stdout(io.StringIO()):
            (lan.D/'ports.conf').write_text('1053 13000 13443\n')
            lan.FILE.write_text(json.dumps(rows))
            lan.main('watch')
        self.assertEqual(steps,[3,15,3,15,15])
        self.assertEqual(calls,[(step,rows[i]['src'],p) for step,i,p in
                                ((0,0,53),(0,1,53),(1,1,53),(2,0,1053),(3,0,53),(3,1,53))])

    def test_same_udp_client_only_switches_on_a_redirect_transition(self):
        zone=self.row['zone']
        rows=[dict(dev=f'br{i}',addr=f'172.22.{i}.1/24',src=f'172.22.{i}.0/24',zone=zone) for i in range(2)]
        self.rules[lan.HOOK]=[['-i',r['dev'],'-j',zone] for r in rows]
        self.rules[zone]=[['-j','ACCEPT']]
        changes=[]
        steps=[]
        def transition(batch,port,**kwargs):
            # Before touching a flow the new or fallback path must already be active.
            for row in batch:
                linked=lan.link(lan.actions(row,'udp',1053)[1])[2] in self.rules['PREROUTING']
                self.assertEqual(linked,port==53)
            changes.append(([r['dev'] for r in batch],port))
            return []
        def tick(delay):
            steps.append(delay)
            if len(steps) in (2,3):
                proto='tcp' if len(steps)==2 else 'udp'
                self.rules['PREROUTING'].remove(lan.link(lan.actions(rows[1],proto,1053)[1])[2])
            if len(steps)==8:lan.FILE.unlink()
            self.assertLessEqual(len(steps),8)
        with TemporaryDirectory() as tmp,patch.object(lan,'D',Path(tmp)), \
                patch.object(lan,'FILE',Path(tmp)/'lan.json'),patch.object(lan,'ipv4_retire',side_effect=transition), \
                patch.object(lan,'healthy',side_effect=[None]*4+[ValueError('offline')]*2+[None]*2), \
                patch.object(lan,'available',return_value=[(r['dev'],r['addr']) for r in rows]), \
                patch.object(lan.time,'sleep',side_effect=tick),contextlib.redirect_stdout(io.StringIO()):
            (lan.D/'ports.conf').write_text('1053 13000 13443\n')
            lan.FILE.write_text(json.dumps(rows))
            lan.main('watch')
        self.assertEqual(steps,[15,15,15,15,3,3,15,15])
        self.assertEqual(changes,[(['br0','br1'],53),(['br1'],53),(['br0','br1'],1053),(['br0','br1'],53)])

    def test_watch_rechecks_group_types_even_with_identical_iptables(self):
        zone=self.row['zone']
        row=dict(dev='br4',addr='172.22.4.1/24',src='172.22.4.0/24',zone=zone)
        self.rules[lan.HOOK]=[['-i','br4','-j',zone]]
        self.rules[zone]=['-m set --match-set UBIOS_clients src -m set --match-set gateways dst -j DROP'.split(),
                          ['-j','ACCEPT']]
        kind='hash:net'
        def query(tool,operation,name,*args):
            self.assertEqual(tool,'ipset')
            if operation=='save':return 'create gateways list:set size 8\nadd gateways child\n'
            if name=='gateways':return 'Name: gateways\nType: list:set\nNumber of entries: 1\n'
            return f'Name: child\nType: {kind}\n'
        with patch.object(lan,'available',return_value=[('br4',row['addr'])]), \
                patch.object(lan,'command',side_effect=query):
            previous=lan.check_policy([row],1053,apply=True)
            previous=lan.check_policy([row],1053,apply=True,previous=previous)
            kind='bitmap:port'
            with self.assertRaisesRegex(ValueError,'DNS deny'):
                lan.check_policy([row],1053,apply=True,previous=previous)
            kind='hash:net'
            lan.check_policy([row],1053,apply=True,previous=previous)

    def test_watch_rechecks_after_expiry_or_any_inventory_change(self):
        zone=self.row['zone']
        row=dict(dev='br4',addr='172.22.4.1/24',src='172.22.4.0/24',zone=zone)
        self.rules[lan.HOOK]=[['-i','br4','-j',zone]]
        self.rules[zone]=[['-p',p,'-m',p,'--dport','53','-j','ACCEPT'] for p in lan.PROTOS]+[['-j','DROP']]
        def watch(previous=None):
            self.ipt.reset_mock()
            return lan.check_policy([row],1053,apply=True,previous=previous)
        with patch.object(lan,'available',return_value=[('br4',row['addr'])]) as live, \
             patch.object(lan.time,'monotonic',return_value=0) as now:
            self.assertIsNone(watch())  # A write never seeds a trusted snapshot.
            previous=watch()
            self.assertIsNotNone(previous)
            now.return_value=119
            with patch.object(lan,'inventory',side_effect=AssertionError('unchanged table re-parsed')):
                self.assertIs(watch(previous),previous)
            self.assertEqual(self.ipt.call_args_list,[call('nat','-S'),call('filter','-S')])
            # Even an unrelated rule change invalidates both snapshots.
            self.rules['OTHER']=[['-j','RETURN']]
            with patch.object(lan,'inventory',wraps=lan.inventory) as parse:
                updated=watch(previous)
                self.assertEqual(parse.call_count,2)
                self.assertEqual([x.args[0] for x in self.ipt.call_args_list if x.args[1]=='-S'],['nat','filter'])
                self.assertNotEqual(updated[0],previous[0])
            del self.rules['OTHER']
            now.return_value=120
            previous=watch(previous)
            self.assertIn('-C',[c.args[1] for c in self.ipt.call_args_list])
            live.return_value=[('br5',row['addr'])]
            with self.assertRaisesRegex(ValueError,'overlaps another interface.*br4'):watch(previous)
            live.return_value=[('br4',row['addr'])]
            redirect=lan.actions(row,'udp',1053)[1]
            chain=lan.chain_id(redirect)
            expected=self.rules[chain][0][-1]
            self.rules[chain][0][-1]='172.22.4.1:9999'
            with self.assertRaises(ValueError):watch(previous)
            self.rules[chain][0][-1]=expected
            self.rules['PREROUTING'].remove(lan.link(redirect)[2])
            self.assertIsNone(watch(previous))
            self.assertIn(lan.link(redirect)[2],self.rules['PREROUTING'])
            self.rules[zone].insert(0,['-j','DROP'])
            with self.assertRaisesRegex(ValueError,'deny policy'):watch(previous)

    def test_two_lans_reuse_one_snapshot_per_table_until_the_next_pass(self):
        zone=self.row["zone"]
        rows=[dict(dev=f"br{i}",addr=f"172.22.{i}.1/24",src=f"172.22.{i}.0/24",zone=zone) for i in range(2)]
        self.rules[lan.HOOK]=[["-i",r["dev"],"-j",zone] for r in rows]
        self.rules[zone]=[["-p",p,"-m",p,"--dport","53","-j","ACCEPT"] for p in lan.PROTOS]+[["-j","DROP"]]
        with patch.object(lan,"available",return_value=[(r["dev"],r["addr"]) for r in rows]):
            lan.check_policy(rows,1053,apply=True)
            lan.check_policy(rows,1053,verify=True)
            self.ipt.reset_mock()
            lan.check_policy(rows,1053,apply=True)
            ops=[c.args[1] for c in self.ipt.call_args_list]
            self.assertCountEqual(ops,["-S"]*2+["-C"]*16)
            self.rules[zone].insert(0,["-j","DROP"])
            with self.assertRaisesRegex(ValueError,"deny policy"):
                lan.check_policy(rows,1053,apply=True)

    def test_guest_dns_link_after_terminal_rule_is_not_a_healthy_redirect(self):
        zone=self.row['zone']
        rows=[dict(dev=f'br{i}',addr=f'172.22.{i}.1/24',src=f'172.22.{i}.0/24',zone=zone) for i in range(2)]
        live=[(r['dev'],r['addr']) for r in rows]
        self.rules[lan.HOOK]=[['-i',dev,'-j',zone] for dev,_ in live]
        grants=[['-p',p,'-m',p,'--dport','53','-j','ACCEPT'] for p in lan.PROTOS]
        for stop in (['-j','DROP'],['-j','REJECT','--reject-with','icmp-port-unreachable'],['-j','RETURN']):
            for proto in lan.PROTOS:
                with self.subTest(stop=stop,proto=proto):
                    chain=self.rules[zone]=[*grants,stop]
                    lan.check_policy(rows,1053,apply=True,live=live)
                    # Preserve both native allowances and every exact managed rule.
                    # A refreshed guest policy can still leave one jump unreachable.
                    hook=lan.link(lan.actions(rows[-1],proto,1053)[0])[2]
                    chain.insert(chain.index(hook),['-p','tcp','--dport','443','-j','DROP'])
                    previous=lan.check_policy(rows,1053,apply=True,live=live)
                    self.assertIsNotNone(previous)
                    lan.check_policy(rows,1053,verify=True,live=live)
                    chain.remove(hook)
                    chain.append(hook)
                    self.ipt.reset_mock()
                    for mode in (dict(verify=True),dict(apply=True,previous=previous)):
                        with self.assertRaisesRegex(ValueError,proto.upper()+'.*br1'):
                            lan.check_policy(rows,1053,live=live,**mode)
                    self.assertTrue(all(c.args[1] in ('-C','-S') for c in self.ipt.call_args_list))
                    # The normal fallback and retry must restore the exact selection.
                    lan.clean(rows,1053)
                    native=chain[:]
                    lan.check_policy(rows,1053,apply=True,live=live)
                    lan.check_policy(rows,1053,verify=True,live=live)
                    self.assertLess(chain.index(hook),chain.index(stop))
                    lan.clean(rows,1053)
                    self.assertEqual(chain,native)

class SharedDNS(unittest.TestCase):
    def test_service_alias_and_teleport_during_both_inventory_paths(self):
        # The LAN inventory excludes tunnels. Kernel ownership proof sees
        # all links and must still notice conflicts on the selected LAN.
        def link(name,kind,address,prefix,**extra):
            info=dict(family='inet',local=address,prefixlen=prefix,scope='global')
            return dict(ifname=name,linkinfo={'info_kind':kind},addr_info=[info],**extra)
        owner=link('br0','bridge',HOST,23)
        aux=link('svc1','macvlan','10.24.0.17',32,link='br0',flags=['UP'])
        listing='br0 10.24.0.1/23\nsvc1 10.24.0.17/32\n'
        row=self.rows[:1]
        for fallback in (False,True):
            for tunnel,overlap in (('172.21.7.1',False),('10.24.1.1',True)):
                data=[owner,aux,link('tlprt0','wireguard',tunnel,24)]
                output=([RuntimeError('unsupported')] if fallback else [])+[listing,json.dumps(data)]
                with self.subTest(fallback=fallback,tunnel=tunnel),patch.object(
                        lan,'command',side_effect=output):
                    live=lan.available()
                    self.assertNotIn('tlprt0',dict(live))
                    if overlap:
                        with self.assertRaisesRegex(ValueError,'overlaps'):
                            lan.validate_locations(row,lan.validate(row),live)
                    else:
                        lan.validate_locations(row,lan.validate(row),live)
                        self.assertEqual(live[-1],['br0','10.24.0.17/32'])

    def test_inventory_fallback_never_uses_partial_results(self):
        manager=str(lan.D/'current/manage')
        with patch.object(lan,'command',side_effect=[RuntimeError('unsupported'),'br0 10.77.0.1/24\n']) as run:
            self.assertEqual(lan.available(),[['br0','10.77.0.1/24']])
            self.assertEqual(run.call_args_list,[call(manager,'lan-records','--batch'),call(manager,'lan-records')])
        with patch.object(lan,'command',side_effect=RuntimeError('failed')),self.assertRaises(RuntimeError):
            lan.available()
        with patch.object(lan,'command',side_effect=lan.sp.TimeoutExpired('ip',8)) as run, \
                self.assertRaises(lan.sp.TimeoutExpired):
            lan.available()
        self.assertEqual(run.call_count,1)

    rows=[dict(dev='br0',addr='10.24.0.1/23',src='10.24.0.0/23',zone='UBIOS_LAN_LOCAL_USER',target=HOST),
          dict(dev='br4',addr='172.30.0.17/28',src='172.30.0.16/28',zone='UBIOS_GUEST_LOCAL_USER',target=HOST)]
    def test_original_dns_only(self):
        lan.validate(self.rows)
        for proto in ('tcp','udp'):
            allow,redirect=lan.actions(self.rows[1],proto,1053)
            self.assertIn('10.24.0.1/32',allow[2])
            self.assertIn('172.30.0.17',allow[2])
            self.assertIn('172.30.0.17/32',redirect[2])
            self.assertEqual(redirect[2][-1],'10.24.0.1:1053')
            self.assertIn('--ctorigdstport',allow[2])
    def test_local_only(self):
        for dest in ['8.8.8.8','10.24.0.2','127.0.0.1','172.30.0.17',None]:
            with self.assertRaises(ValueError):lan.validate([self.rows[0],dict(self.rows[1],target=dest)])
    def test_shared_plan(self):
        hooks=[['-i',r['dev'],'-j',r['zone']] for r in self.rows]
        with TemporaryDirectory() as tmp,patch.object(lan,'D',Path(tmp)),patch.object(lan,'rules',return_value=hooks) as read, \
             patch.object(lan,'available',return_value=[(r['dev'],r['addr']) for r in self.rows]):
            (Path(tmp)/'address').write_text(self.rows[0]['addr'])
            (Path(tmp)/'extra-lans').write_text(self.rows[1]['addr'])
            got=lan.plan(['--shared-listener']+[r['addr']+'='+r['src'] for r in self.rows])
            self.assertEqual(got,self.rows)
            read.assert_called_once_with('filter',lan.HOOK)
    def test_menu_confirmation_binds_interfaces_and_zones_to_selected_gateways(self):
        import router
        data=facts()
        scopes=['--shared-listener']+[r['addr']+'='+r['src'] for r in self.rows]
        hooks=[['-i',r['dev'],'-j',r['zone']] for r in self.rows]
        live=[(r['dev'],r['addr']) for r in self.rows]
        with TemporaryDirectory() as tmp,patch.object(lan,'D',Path(tmp)),patch.object(router,'D',Path(tmp)), \
                patch.object(lan,'rules',return_value=hooks),patch.object(lan,'available',return_value=live):
            root=Path(tmp)
            (root/'address').write_text(self.rows[0]['addr'])
            (root/'extra-lans').write_text(self.rows[1]['addr'])
            (root/'current').mkdir()
            policy=root/'current/lan.py'
            policy.write_text('# old manager')
            self.assertEqual(router.confirmed_dns_scopes(data,scopes),scopes)
            policy.write_bytes(Path(lan.__file__).read_bytes())
            bound=router.confirmed_dns_scopes(data,scopes)
            self.assertEqual(lan.plan(bound),self.rows)
            hooks[1][-1]=self.rows[0]['zone']
            with self.assertRaisesRegex(ValueError,'changed interface or zone'):lan.plan(bound)
            hooks[1][-1]=self.rows[1]['zone']
            live[1]=('br7',live[1][1])
            hooks[1][1]='br7'
            with self.assertRaisesRegex(ValueError,'changed interface or zone'):lan.plan(bound)
            data.addresses.pop(self.rows[1]['addr'])
            with self.assertRaisesRegex(ValueError,'interfaces and zones'):
                router.confirmed_dns_scopes(data,scopes)

    def test_shared_probe_checks_existing_socket(self):
        lines='\n'.join(f'{p} x x x {HOST}:1053' for p in lan.PROTOS)
        with patch.object(lan,'command',return_value=lines),patch.object(lan,'probe'):
            lan.healthy(self.rows,1053)
            with self.assertRaises(ValueError):lan.healthy(self.rows,1054)

    def test_listener_filter_and_old_ss_still_require_both_protocols(self):
        lines='\n'.join(f'{p} x x x {HOST}:1053' for p in lan.PROTOS)
        filtered=call('ss','-H','-lntu','sport','=',':1053')
        for fallback in (False,True):
            replies=['',RuntimeError('unsupported'),lines] if fallback else ['',lines]
            with patch.object(lan,'command',side_effect=replies) as run,patch.object(lan,'probe') as probe:
                lan.healthy(self.rows,1053)
                self.assertEqual(run.call_args_list[1:],[filtered]+([call('ss','-H','-lntu')] if fallback else []))
                self.assertEqual(probe.call_args_list,[call('127.0.0.1',1053,False),call('127.0.0.1',1053,True)])
        with patch.object(lan,'command',side_effect=['',lines.splitlines()[0]]), \
                patch.object(lan,'probe') as probe,self.assertRaisesRegex(ValueError,'not listening'):
            lan.healthy(self.rows,1053)
        probe.assert_not_called()



class GuidedTailscale(unittest.TestCase):
    def setUp(self):
        isolate_routes(self)

    def options(self,*keys):
        with patch.object(w.selector,'reserved_rows',4),patch.object(w.selector,'keyboard',return_value=contextlib.nullcontext(1)), \
             patch.object(w.selector,'read_command',side_effect=keys),contextlib.redirect_stdout(io.StringIO()) as out:
            result=w.sharing_options(facts(),w.initial_node(),installing=True)
        return result,out.getvalue()

    def test_defaults_unlinked_and_cancel(self):
        default,text=self.options('TAB','')
        self.assertEqual(default,w.initial_node())
        self.assertIn('Continue',text)
        self.assertEqual(self.options('','TAB','')[0],{})
        self.assertIn('Share 10.24.0.0/23',text)
        self.assertIn('Share 172.30.0.16/28',text)
        self.assertEqual(self.options('SPACE','TAB','')[0],{})
        self.assertIsNone(self.options('q')[0])
        self.assertIsNone(self.options('DOWN','SPACE','ESC')[0])

    def test_lan_and_exit_require_incoming(self):
        picked,text=self.options('DOWN','SPACE','DOWN','DOWN','SPACE','DOWN','SPACE','TAB','')
        self.assertEqual(picked['subnets'],['10.24.0.0/23'])
        self.assertTrue(picked['exit_node'] and picked['incoming'])
        self.assertIn('Turn off LAN sharing',text)
        self.assertIn('internet through this router',text)

    def test_pending_link_never_applies_routes(self):
        run=Mock(side_effect=[None,current(state='NeedsMachineAuth')])
        with patch.object(w.selector,'reserved_rows',4),patch('builtins.input',side_effect=['1','2']),contextlib.redirect_stdout(io.StringIO()):
            w.apply_ts_proposal(run,facts(),current(incoming=True,exit_node=True),True)
        self.assertEqual(run.call_args_list,[call('login','--hostname','gateway'),call('ts-info')])

    def test_approval_then_recheck(self):
        desired=current(incoming=True,exit_node=True,subnets=['10.24.0.0/23'])
        pending=dict(online=True,settings=desired,primary=[],exit_ready=False)
        ready=dict(pending,primary=desired['subnets'],exit_ready=True)
        run=Mock(side_effect=[None,current(),None,pending,ready])
        with patch.object(w.selector,'reserved_rows',4),patch('builtins.input',side_effect=['1','1']),contextlib.redirect_stdout(io.StringIO()) as out:
            w.apply_ts_proposal(run,facts(),desired,True)
        self.assertEqual([c.args[0] for c in run.call_args_list],['login','ts-info','ts-options','ts-check','ts-check'])
        for value in ('Edit route settings','Use as exit node','active · primary','available'):
            self.assertIn(value,out.getvalue())

    def test_no_false_success_offline(self):
        desired=current(exit_node=True,incoming=True)
        run=Mock(return_value=dict(online=False,settings=desired,primary=[],exit_ready=True))
        with patch('builtins.input',return_value='q'),contextlib.redirect_stdout(io.StringIO()) as out:
            w.approval_check(run,desired)
        self.assertNotIn('available',out.getvalue())
        self.assertIn('connection unconfirmed',out.getvalue())

    def test_minimal_snapshot(self):
        info={'BackendState':'Running','Self':{'Online':True,'PrimaryRoutes':['10.24.0.0/23','172.30.0.16/28']},'Peer':{'hidden':1}}
        with patch.object(ts,'ts',side_effect=[json.dumps(info),json.dumps(prefs(AdvertiseRoutes=['10.24.0.0/23']))]):
            state=ts.check()
        self.assertEqual(state['primary'],['10.24.0.0/23'])
        self.assertNotIn('hidden',json.dumps(state))
        self.assertNotIn('EXCLUDED',json.dumps(state))
        with patch.object(ucg.sp,'check_output',return_value=json.dumps(state)):
            self.assertEqual(ucg.execute([],'ts-check'),state)
        state['online']='yes'
        with patch.object(ucg.sp,'check_output',return_value=json.dumps(state)),self.assertRaises(ValueError):
            ucg.execute([],'ts-check')

if __name__=='__main__':unittest.main()
