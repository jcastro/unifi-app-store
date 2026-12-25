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

class Settings(unittest.TestCase):
    def setUp(self):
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
        lan.clean(src,1053)
        self.assertEqual(self.rules['PREROUTING'],[['-j','UBIOS_PREROUTING_JUMP']])

    def test_filter_must_follow_grant_for_its_protocol(self):
        zone=self.row['zone']
        rule=lan.actions(self.row,'udp',1053)[0]
        self.rules[zone].insert(0,lan.link(rule)[2])
        with self.assertRaisesRegex(ValueError,'precede'):lan.privilege(zone,'udp')
        self.rules[zone].pop(0)
        self.rules[zone].insert(1,lan.link(rule)[2])
        self.assertEqual(lan.privilege(zone,'udp'),2)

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
            with self.assertRaisesRegex(ValueError,'LAN or its zone'):watch(previous)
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

class SharedDNS(unittest.TestCase):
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
        with TemporaryDirectory() as tmp,patch.object(lan,'D',Path(tmp)),patch.object(lan,'zone',side_effect=[r['zone'] for r in self.rows]), \
             patch.object(lan,'available',return_value=[(r['dev'],r['addr']) for r in self.rows]):
            (Path(tmp)/'address').write_text(self.rows[0]['addr'])
            (Path(tmp)/'extra-lans').write_text(self.rows[1]['addr'])
            got=lan.plan(['--shared-listener']+[r['addr']+'='+r['src'] for r in self.rows])
            self.assertEqual(got,self.rows)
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
