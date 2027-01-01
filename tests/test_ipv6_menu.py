"""IPv6 menu tests use synthetic inventory and never run a gateway command."""
from contextlib import nullcontext, redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess as sp
import tempfile
import unittest
from unittest.mock import call, patch

import router
import ucg
import wizard as w


TOKEN = "ab" * 32
PLAIN_ACTIONS = w.actions
INFO = [ucg.REMOTE, "ipv6-info"]
TEST = [ucg.REMOTE, "ipv6-test"]
FACTS = """UCG_ARCH=arm64
UCG_OS=6.0.19
UCG_NETWORK=11.1.61
UCG_EXISTS=1
UCG_APPS=adguard
UCG_BUSY=53
"""


def network(index=0, reason="ready", enabled=False):
    return dict(dev=f"br{index}", network=f"10.73.{index}.0/24", reason=reason, enabled=enabled,
                address=f"fd42:abcd:{index+1:x}::1/64" if enabled or reason=="ready" else "")


def report(*rows, state="off", orphaned=False):
    body = json.dumps(dict(networks=rows, orphaned=orphaned))
    return f"{TOKEN}\n{state}\n{body}".encode("ascii")


class IPv6Menu(unittest.TestCase):
    def setUp(self):
        self.out = io.StringIO()
        self.start(redirect_stdout(self.out))
        self.start(w.navigation())
        self.start(patch.object(w.selector, "viewport", return_value=(100, 40)))
        self.command = self.start(patch.object(w.sp, "check_output"))
        self.execute = self.start(patch.object(ucg, "execute"))
        self.buttons = self.start(patch.object(w, "actions", return_value=False))

    def start(self, context):
        obj = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        return obj

    def text(self):
        return " ".join(self.out.getvalue().split())

    def test_feature_flag_is_explicit_and_scoped_to_adguard(self):
        for flag, expected in (("",False), ("0",False), ("1",True), ("yes",False), ("1\nUCG_IPV6_DNS=1",False)):
            facts = ucg.Facts.parse(FACTS+"UCG_IPV6_DNS="+flag)
            facts.edit_dns = True
            self.assertEqual(facts.ipv6_dns, expected)
            actions = w.adguard_actions(facts, True)
            self.assertEqual(("IPv6 DNS","ipv6","") in actions, expected)
            if expected:
                self.assertEqual([a[1] for a in actions], ["edit-dns","ipv6","dns-off"])
                for key in ("tailscale", "stopliga", "movistar"):
                    self.assertNotIn("ipv6", [a[1] for a in w.APP_ACTIONS[key](facts, False)])
                for restriction in ("legacy_filter", "custom"):
                    setattr(facts, restriction, True)
                    self.assertNotIn("ipv6", [a[1] for a in w.adguard_actions(facts, True)])
                    setattr(facts, restriction, False)

    def test_no_eligible_network_explains_why_and_back_never_runs_test(self):
        self.command.return_value = report(*(network(i, reason) for i,reason in enumerate(w.IPV6_REASONS)))
        with patch.object(w,"maintenance_choice",return_value=("IPv6 DNS","ipv6","")):
            w.maintenance([],None,None,"")
        self.assertIn("IPv4 only",self.text())
        self.assertIn("No eligible IPv6 network.",self.text())
        for explanation in w.IPV6_REASONS.values():
            self.assertIn(explanation,self.text())
        self.buttons.assert_called_once_with("Test locally","Back",safe_default=True)
        self.command.assert_called_once_with(INFO,stderr=sp.PIPE,timeout=45)
        self.execute.assert_not_called()
        with patch.object(w,"continue_menu") as extra:
            self.assertTrue(w.return_to_catalog("again"))
            extra.assert_not_called()

    def test_explicit_diagnostic_only_runs_the_private_test(self):
        self.command.side_effect = [report(network(enabled=True),state="yes"), b"ignored test output"]
        self.buttons.return_value = True
        w.ipv6_menu([])
        self.buttons.assert_called_once_with("Test locally","Back",safe_default=True)
        self.assertEqual(self.command.call_args_list, [call(INFO,stderr=sp.PIPE,timeout=45),
                                                      call(TEST,stderr=sp.PIPE,timeout=60)])
        self.execute.assert_not_called()
        self.assertIn("Active · fd42:abcd:1::1",self.text())
        self.assertIn("Private test passed",self.text())
        self.assertIn("Test port 53 from a client",self.text())
        self.assertNotIn("ignored test output",self.text())
        self.assertNotIn(TOKEN,self.text())

    def test_test_failure_does_not_report_success_or_expose_process_output(self):
        for error in (sp.CalledProcessError(1,TEST,stderr=b"private message"),sp.TimeoutExpired(TEST,60)):
            self.command.side_effect = [report(network(reason="missing")),error]
            self.buttons.return_value = True
            w.ipv6_menu([])
            self.assertIn("Could not verify IPv6",self.text())
            self.assertNotIn("Private test passed",self.text())
            self.assertNotIn("private message",self.text())
            self.execute.assert_not_called()

    def test_disconnected_session_is_not_reported_as_a_test_result(self):
        self.command.side_effect = sp.CalledProcessError(255,INFO)
        with self.assertRaises(sp.CalledProcessError):
            w.ipv6_menu(["ssh","example"])
        self.assertNotIn("passed",self.text())
        self.buttons.assert_not_called()
        self.execute.assert_not_called()

    def test_available_and_stale_networks_default_to_back(self):
        stale = dict(network(reason="stale",enabled=True),network="")
        for raw in (report(network()),report(stale,state="no",orphaned=True),
                    report(network(enabled=True),state="no")):
            with self.subTest(raw=raw):
                self.command.reset_mock()
                self.buttons.reset_mock()
                self.command.return_value = raw
                w.ipv6_menu([])
                self.buttons.assert_called_once_with("Apply","Back",safe_default=True)
                self.command.assert_called_once_with(INFO,stderr=sp.PIPE,timeout=45)
                self.execute.assert_not_called()
        self.assertIn("Network changed",self.text())
        self.assertIn("Refresh IPv6 rules.",self.text())
        self.assertIn("Check required",self.text())

    def test_apply_uses_the_snapshot_and_rechecks_instead_of_assuming_success(self):
        self.command.side_effect = [report(network()),report(network(enabled=True),state="yes")]
        self.buttons.return_value = True
        w.ipv6_menu([])
        self.execute.assert_called_once_with([],"ipv6-apply",(TOKEN,))
        self.assertEqual([c.args[0] for c in self.command.call_args_list],[INFO,INFO])
        self.assertIn("Active on 1 of 1",self.text())
        self.assertNotIn(TOKEN,self.text())

    def test_waiting_on_any_lan_never_offers_apply_or_prints_its_old_address(self):
        examples=(dict(network(reason='missing'),waiting=True),
                  dict(network(reason='policy',enabled=True),waiting=True),
                  dict(network(reason='stale',enabled=True),waiting=True,address='',network=''),
                  dict(network(enabled=True),waiting=True))
        for paused in examples:
            with self.subTest(paused=paused):
                self.out.seek(0)
                self.out.truncate()
                self.command.reset_mock()
                self.buttons.reset_mock()
                self.command.return_value=report(network(1),paused,state='no')
                w.ipv6_menu([])
                self.assertIn('Waiting for IPv6',self.text())
                self.assertIn('selected networks are saved',self.text())
                self.assertIn('automatically',self.text())
                self.assertNotIn('Apply',self.text())
                self.assertNotIn('fd42:abcd:1::1',self.text())
                self.assertNotIn('Refresh IPv6 rules',self.text())
                self.buttons.assert_called_once_with('Test locally','Back',safe_default=True)
                self.command.assert_called_once_with(INFO,stderr=sp.PIPE,timeout=45)
                self.execute.assert_not_called()

    def test_waiting_local_test_is_isolated_and_resize_keeps_back_selected(self):
        raw=report(dict(network(reason='dns',enabled=True),waiting=True),state='no')
        self.command.return_value=raw
        with patch.object(w.selector,'viewport',side_effect=[(100,30),(100,30),(30,8)]), \
             patch.object(w.selector,'keyboard',return_value=nullcontext(3)), \
             patch.object(w.selector,'read_command',side_effect=['DOWN','RESIZE','']):
            w.ipv6_menu([])
        self.assertIn('› Test locally',self.text())
        self.assertIn('Test locally › Back',self.text().split('› Test locally')[-1])
        self.command.assert_called_once()
        self.command.reset_mock()
        self.command.side_effect=[raw,b'']
        self.buttons.return_value=True
        w.ipv6_menu([])
        self.assertEqual(self.command.call_args_list,[call(INFO,stderr=sp.PIPE,timeout=45),
                                                     call(TEST,stderr=sp.PIPE,timeout=60)])
        self.assertIn('Private test passed',self.text())
        self.execute.assert_not_called()

    def test_waiting_at_end_of_list_blocks_apply_on_every_minimum_screen(self):
        rows=[network(i) for i in range(4)]+[dict(network(4,'missing'),waiting=True)]
        self.command.return_value=report(*rows)
        frames=[]
        def capture(fd,size):
            frames.append(self.out.getvalue())
            self.out.seek(0)
            self.out.truncate()
            self.assertLessEqual(len(frames),len(rows))
            return ''
        with patch.object(w.selector,'viewport',return_value=(30,8)), \
             patch.object(w.selector,'terminal_size',return_value=os.terminal_size((30,10))), \
             patch.object(w.selector,'keyboard',return_value=nullcontext(3)), \
             patch.object(w.selector,'read_command',side_effect=capture):
            w.ipv6_menu([])
        self.assertGreater(len(frames),1)
        for frame in frames:
            self.assertLessEqual(len(frame.splitlines()),8)
            self.assertLessEqual(max(map(len,frame.splitlines())),28)
            self.assertIn('Networks saved.',frame)
            self.assertIn('Rechecked automatically.',frame)
            self.assertNotIn('Apply',frame)
        self.assertIn('Waiting',' '.join(frames[-1].split()))
        self.assertIn('Test locally › Back',' '.join(frames[-1].split()))
        self.command.assert_called_once()
        self.execute.assert_not_called()

    def test_waiting_summary_never_counts_a_saved_selection_as_active(self):
        self.command.return_value=report(dict(network(enabled=True),waiting=True),
                                        dict(network(1,'missing'),waiting=True),state='yes')
        w.ipv6_summary([])
        self.assertIn('2 networks waiting',self.text())
        self.assertIn('Selection saved.',self.text())
        self.assertIn('automatically',self.text())
        self.assertNotIn('Active',self.text())
        self.assertNotIn('fd42:',self.text())
        self.buttons.assert_not_called()
        self.execute.assert_not_called()

    def test_missing_native_listener_is_visible_while_waiting_on_a_small_screen(self):
        row=dict(network(reason='dns',enabled=True),waiting=True)
        self.command.return_value=report(row,state='no',orphaned=True)
        with patch.object(w.selector,'viewport',return_value=(30,8)):
            w.ipv6_menu([])
        self.assertIn('br0 · No UniFi IPv6 DNS',self.text())
        self.assertNotIn('Apply',self.text())
        self.assertNotIn('fd42:',self.text())
        w.ipv6_summary([])
        self.assertIn('Check UniFi IPv6 DNS.',self.text())
        self.execute.assert_not_called()

    def test_route_warning_does_not_offer_to_reapply_a_working_profile(self):
        self.command.return_value=report(dict(network(enabled=True),check_route=True),state='yes')
        w.ipv6_menu([])
        self.assertIn('Check IPv6 routes',self.text())
        self.assertNotIn('Active on router',self.text())
        self.buttons.assert_called_once_with('Test locally','Back',safe_default=True)
        w.ipv6_summary([])
        self.assertIn('Check the route back to LAN clients.',self.text())
        self.execute.assert_not_called()

    def test_route_hint_cannot_hide_a_failed_filter_check(self):
        self.command.return_value=report(dict(network(enabled=True),check_route=True),
                                         network(1,"stale",True),state='no',orphaned=True)
        w.ipv6_menu([])
        self.assertIn('IPv6 unconfirmed',self.text())
        self.assertIn('Check IPv6 routes',self.text())
        self.assertIn('Network changed. Review the selection',self.text())
        w.ipv6_summary([])
        self.assertIn('IPv6 filtering unconfirmed',self.text())
        self.execute.assert_not_called()

    def test_status_checks_only_saved_ipv6_and_never_treats_a_failure_as_success(self):
        source=(ucg.GATEWAY/'manage').read_text()
        functions,unused=source.split('\ncase "${1:-}" in\n    trial|exercise|',1)
        script=functions+r"""
D=$1 C=$1 REC_STATUS=$1/recovery APPS=adguard mode=$2
marked(){ :; }
ports(){ :; }
selected_units(){ ACTIVE=("$AG"); }
systemctl(){
    case "$1" in
        is-active) echo active ;;
        is-enabled) echo enabled ;;
        is-failed) return 1 ;;
        *) exit 71 ;;
    esac
}
check(){
    log 'AdGuard Home · DNS blocking verified over UDP and TCP · private dashboard HTTP 401'
    log 'DNS rules verified on all selected networks'
}
multi_dns(){
    echo "$*" >>"$D/commands"
    echo 'private output' >&2
    if [[ $mode == routes ]];then echo check-route;else [[ $mode == healthy ]];fi
}
updates_needed(){ return 1; }
connectivity(){ :; }
show
"""
        for mode,expected in [('off',('Filtering DNS','green')),('healthy',('Filtering DNS · IPv4 + IPv6','green')),
                              ('routes',('IPv4 active · Check IPv6 routes','gold')),
                              ('deferred',('IPv4 active · Check IPv6 DNS','gold')),
                              ('failed',('IPv4 active · Check IPv6 DNS','gold'))]:
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as work:
                root=Path(work)
                for name in ('versions','lan.json','commands'):(root/name).touch()
                if mode!='off':
                    (root/('ipv6-deferred' if mode=='deferred' else 'lan6.json')).write_text('saved')
                p=sp.run(['bash','-s','--',work,mode],input=script,capture_output=True,text=True,timeout=5)
                self.assertEqual(p.returncode,0,p.stderr)
                self.assertNotIn('private output',p.stdout+p.stderr)
                self.assertIn(('AdGuard',*expected),w.status_summary(p.stdout))
                self.assertEqual((root/'commands').read_text(),'ipv6-verify report\n' if mode in ('healthy','routes','failed') else '')

    def test_waiting_plain_terminal_keeps_the_number_and_back_on_one_line(self):
        # Exercise the actual numbered prompt on consoles without arrow keys.
        self.command.return_value=report(dict(network(12,'missing'),waiting=True))
        with patch.object(w.selector,'viewport',return_value=(30,8)), \
             patch.object(w.selector,'terminal_size',return_value=os.terminal_size((30,10))), \
             patch.object(w.selector,'keyboard',return_value=nullcontext(None)), \
             patch('builtins.input',side_effect=lambda text:print(text) or '2'):
            self.buttons.side_effect=PLAIN_ACTIONS
            w.ipv6_menu([])
        self.assertIn('2  Back',self.out.getvalue())
        self.assertLessEqual(len(self.out.getvalue().splitlines()),8)
        self.command.assert_called_once()
        self.execute.assert_not_called()

    def test_explicit_false_waiting_still_allows_valid_address_change(self):
        self.command.return_value=report(dict(network(reason='stale',enabled=True),waiting=False),
                                         state='no',orphaned=True)
        w.ipv6_menu([])
        self.buttons.assert_called_once_with('Apply','Back',safe_default=True)
        self.assertNotIn('Waiting for IPv6',self.text())
        self.execute.assert_not_called()

    def test_bad_inventory_never_displays_untrusted_text_or_offers_an_action(self):
        row = network()
        malformed = [b"",b"\xff",b"{",b"bad\noff\n{}",report(row,state="unknown"),
                     report(row,orphaned=1),report({}),report(None),report(dict(row,enabled=1)),
                     report(dict(row,dev="bad\x1b[2Jprivate")),report(dict(row,reason="private")),
                     report(dict(row,network="10.73.0.1/24")),report(dict(row,address="")),
                     report(dict(row,address="fd42::1%br0/64")),report(dict(row,address="fd42::1/32")),
                     report(dict(row,address="FD42:0:0::1/64")),report(dict(row,address="10.73.0.1/24")),
                     report(dict(network(reason="missing"),enabled=True)),
                     *(report(dict(row,waiting=v)) for v in (None,0,1,'true',[],{})),
                     report(*[network(i) for i in range(33)]),report(row).ljust(32769)]
        for raw in malformed:
            with self.subTest(length=len(raw)):
                self.out.seek(0)
                self.out.truncate()
                self.command.return_value = raw
                w.ipv6_menu([])
                self.assertIn("Could not verify IPv6",self.text())
                self.assertNotIn("private",self.text())
                self.assertNotIn(TOKEN,self.text())
                self.buttons.assert_not_called()
                self.execute.assert_not_called()

    def test_inventory_accepts_boundary_size_and_full_list(self):
        current = [network(i) for i in range(16)]
        retired = [dict(network(i,"stale",True),network="") for i in range(16,32)]
        self.command.return_value = report(*current,*retired,state="no",orphaned=True).ljust(32768)
        self.assertEqual(w.ipv6_info([]),(TOKEN,"no",current+retired))

    def test_pagination_back_stops_before_an_action(self):
        self.command.return_value = report(*(network(i) for i in range(16)))
        with patch.object(w.selector,"viewport",return_value=(60,12)):
            w.ipv6_menu([])
        self.assertIn("10.73.0.0/24",self.text())
        self.assertNotIn("10.73.15.0/24",self.text())
        self.buttons.assert_called_once_with("Continue","Back")
        self.command.assert_called_once()
        self.execute.assert_not_called()

    def test_ipv6_diagnostics_for_marked_traffic_and_conflicts(self):
        eligible=dict(network(),marked_dns=True)
        conflict=network(1,'conflict')
        rows=[eligible,dict(conflict,nat_chain='UBIOS_WF_PRE_JUMP'),dict(conflict,busy_port=1053)]
        self.command.return_value=report(*rows)
        self.assertEqual(w.ipv6_info([])[2],rows)
        normal=[line for line,_ in w.ipv6_lines(rows,'off')]
        compact=[line for line,_ in w.ipv6_lines(rows,'off',compact=26)]
        self.assertIn('UniFi keeps marked DNS',normal[0])
        self.assertIn('UBIOS_WF_PRE_JUMP',normal[1])
        self.assertIn('Port 1053 in use',normal[2])
        self.assertIn('Marked DNS',compact[0])
        self.assertIn('WF_PRE_JUMP',compact[1])
        self.assertIn('1053',compact[2])
        self.assertTrue(all(len(line)<=26 for line in compact))
        self.command.return_value=report(dict(eligible,enabled=True),state='yes')
        w.ipv6_summary([])
        self.assertIn('Test filtering from a client on each uplink',self.text())

    def test_ipv6_diagnostics_never_display_arbitrary_gateway_strings(self):
        for detail in (dict(nat_chain='UBIOS_X\n'),dict(nat_chain='UBIOS_X; echo hi'),
                       dict(busy_port=True),dict(busy_port='1053'),dict(busy_port=65536),dict(marked_dns=1)):
            self.command.return_value=report(dict(network(),**detail))
            with self.subTest(detail=detail),self.assertRaises(ValueError):
                w.ipv6_info([])

    def test_minimum_terminal_shows_distinct_causes_and_focused_back(self):
        for reason,label in (("missing","No IPv6 address"),("dns","No UniFi IPv6 DNS"),
                             ("stale","LAN changed"),("unavailable","Check unavailable")):
            with self.subTest(reason=reason),patch.object(w.selector,"viewport",return_value=(30,8)), \
                 patch.object(w.selector,"terminal_size",return_value=os.terminal_size((30,10))), \
                 patch.object(w.selector,"keyboard",return_value=nullcontext(3)), \
                 patch.object(w.selector,"read_command",return_value=""):
                self.out.seek(0)
                self.out.truncate()
                self.command.reset_mock()
                self.command.return_value=report(network(13,reason))
                w.ipv6_menu([])
                self.assertIn(label,self.text())
                self.assertIn("IPv4 only",self.text())
                self.assertIn("Test locally › Back",self.text())
                lines=self.out.getvalue().splitlines()
                self.assertLessEqual(len(lines),8)
                self.assertLessEqual(max(map(len,lines)),28)
                self.command.assert_called_once()
                self.execute.assert_not_called()

    def test_resize_refits_same_snapshot_and_resets_apply_focus(self):
        self.command.return_value=report(network())
        with patch.object(w.selector,"viewport",side_effect=[(100,30),(100,30),(30,8)]), \
             patch.object(w.selector,"keyboard",return_value=nullcontext(3)), \
             patch.object(w.selector,"read_command",side_effect=["DOWN","RESIZE",""]):
            w.ipv6_menu([])
        self.assertIn("› Apply",self.text())
        self.assertIn("Apply › Back",self.text().split("› Apply")[-1])
        self.command.assert_called_once()
        self.execute.assert_not_called()

    def test_paginated_report_shows_each_network_once_before_the_last_prompt(self):
        rows = [network(i) for i in range(16)]
        self.command.return_value = report(*rows)
        self.buttons.side_effect = lambda name,*args,**kw: name=="Continue"
        with patch.object(w.selector,"viewport",return_value=(60,16)):
            w.ipv6_menu([])
        for row in rows:
            self.assertEqual(self.text().count(row["network"]),1)
        self.assertGreater(self.buttons.call_count,1)
        self.assertEqual(self.buttons.call_args,call("Apply","Back",safe_default=True))
        self.command.assert_called_once()
        self.execute.assert_not_called()

    def test_summary_is_short_and_does_not_prompt(self):
        for raw, expected in ((report(network(reason="partial")),"IPv4 only"),
                              (report(network()),"IPv6 filtering unconfirmed"),
                              (report(network(enabled=True),state="no"),"IPv6 filtering unconfirmed"),
                              (report(*(network(i,enabled=True) for i in range(16)),state="yes"),"Active on 16 of 16"),
                              (b"bad","IPv6 status unavailable")):
            self.out.seek(0)
            self.out.truncate()
            self.command.return_value = raw
            w.ipv6_summary([])
            self.assertIn(expected,self.text())
            self.assertNotIn("fd42:",self.text())
            self.assertNotIn(TOKEN,self.text())
            self.buttons.assert_not_called()
            self.execute.assert_not_called()

    def test_gateway_install_and_add_explain_only_verified_dns(self):
        examples = (("missing",report(network(reason="missing")),"No eligible IPv6 network."),
                    ("partial",report(network(reason="partial")),"Single devices and partial LANs"),
                    ("dual",report(network(enabled=True),state="yes"),"10.73.0.0/24 · fd42:abcd:1::1"))
        for adding in (False,True):
            for mode,raw,expected in examples:
                with self.subTest(adding=adding,mode=mode),tempfile.TemporaryDirectory() as work:
                    self.out.seek(0)
                    self.out.truncate()
                    self.command.reset_mock()
                    self.command.return_value=raw
                    self.buttons.reset_mock()
                    self.buttons.return_value=True
                    root=Path(work)/'fixture'
                    if adding:root.mkdir()
                    facts=ucg.Facts('arm64',{'10.73.0.1/24':['br0']},set(),adding,
                                    apps='tailscale' if adding else 'adguard',peer='10.73.0.2',
                                    zones={'br0':'UBIOS_LAN_LOCAL_USER'},can_add=True,
                                    link=('yes','yes','unknown','unknown'))
                    self.execute.reset_mock()
                    self.execute.return_value=facts
                    commands=[]
                    def local(args,connection):
                        commands.append(args[4])
                        if args[4] in ('install','add'):
                            root.mkdir(exist_ok=True)
                            (root/'enabled').touch()
                            (root/'ports.conf').write_text('1053 13000 13443')
                        if args[4]=='doctor':
                            facts.ipv6_dns=any(c.args[1]=='lan-on' for c in self.execute.call_args_list)
                        return facts
                    answers=['a','1',''] if mode=='partial' else ['']
                    with patch.object(router,'D',root),patch.object(ucg,'main',side_effect=local), \
                         patch.object(w,'wizard_status'),patch.object(w,'check_domain'),patch.object(router,'probe'), \
                         patch.object(w,'dhcp_records',return_value={'10.73.0.0/24':['LAN',['10.73.0.1']]}), \
                         patch.object(router,'panel_details',side_effect=lambda _:print('Dashboard ready')), \
                         patch('builtins.input',side_effect=answers),patch.object(w.sp,'run') as download:
                        if adding:router.wizard(True,add='adguard')
                        else:router.wizard(new='adguard')
                    download.assert_not_called()
                    self.assertEqual(commands,['plan','trial','add' if adding else 'install','doctor','doctor'])
                    self.assertEqual([c.args[1] for c in self.execute.call_args_list],['doctor','lan-preview','lan-on'])
                    self.command.assert_called_once_with(INFO,stderr=sp.PIPE,timeout=45)
                    self.buttons.assert_called_once_with('Install')
                    before,after=self.text().split('AdGuard Home INSTALLED')
                    self.assertIn(expected,after)
                    self.assertIn('Dashboard ready',after)
                    self.assertEqual('include IPv6 automatically' in before,mode!='partial')
                    self.assertEqual('Clients using another IPv6 DNS server bypass AdGuard' in after,mode=='dual')
                    self.assertEqual('IPv4 only' in after,mode!='dual')
                    self.assertNotIn(TOKEN,self.text())

    def test_mixed_network_summary_does_not_suggest_unverified_addresses(self):
        self.command.return_value=report(network(enabled=True),network(1),network(2,'partial'),state="yes")
        w.ipv6_summary([])
        self.assertIn('Active on 1 of 3 networks on this router.',self.text())
        self.assertIn('10.73.0.0/24 · fd42:abcd:1::1',self.text())
        self.assertNotIn('fd42:abcd:2::1',self.text())
        self.assertNotIn('fd42:abcd:3::1',self.text())
        self.buttons.assert_not_called()
        self.execute.assert_not_called()

    def test_network_editor_checks_ipv6_only_with_a_capable_manager(self):
        row=dict(dev='br0',addr='10.73.0.1/24',src='10.73.0.0/24',zone='UBIOS_LAN_LOCAL_USER')
        self.buttons.return_value=True
        for supported in (True,False):
            with self.subTest(supported=supported),tempfile.TemporaryDirectory() as work, \
                    patch.object(router,'D',Path(work)),patch.object(w,'show_dhcp'), \
                    patch.object(w,'ipv6_summary') as summary, \
                    patch.object(w.selector,'network_picker',return_value=[1]), \
                    patch.object(w,'maintenance_choice',return_value=('Change DNS networks','edit-dns','')):
                root=Path(work)
                (root/'current').mkdir()
                (root/'current/manage').write_text('    edit-dns) lock;')
                (root/'enabled').touch()
                (root/'lan.json').write_text(json.dumps([row]))
                (root/'address').write_text(row['addr'])
                (root/'extra-lans').write_text('10.73.1.1/24')
                facts=ucg.Facts.parse(FACTS+('UCG_IPV6_DNS=1' if supported else ''))
                self.execute.reset_mock()
                router.maintenance(None,facts,'10.73.0.1',False)
                self.assertEqual(self.execute.call_args.args[1],'edit-dns')
                if supported:summary.assert_called_once_with([])
                else:summary.assert_not_called()

    def test_resume_uses_post_activation_capability_instead_of_paused_state(self):
        row=dict(dev='br0',addr='10.73.0.1/24',src='10.73.0.0/24',zone='UBIOS_LAN_LOCAL_USER')
        self.buttons.return_value=True
        before=ucg.Facts.parse(FACTS)
        before.addresses={row['addr']:[row['dev']]}
        before.zones={row['dev']:row['zone']}
        for supported in (True,False):
            after=ucg.Facts.parse(FACTS+('UCG_IPV6_DNS=1' if supported else ''))
            with self.subTest(supported=supported),tempfile.TemporaryDirectory() as work, \
                    patch.object(router,'D',Path(work)),patch.object(w,'show_dhcp'), \
                    patch.object(router,'apply_dns',return_value=after) as apply, \
                    patch.object(w,'ipv6_summary') as summary:
                (Path(work)/'address').write_text(row['addr'])
                (Path(work)/'lan-paused.json').write_text(json.dumps([row]))
                router.reenable(before,None)
                apply.assert_called_once()
                if supported:summary.assert_called_once_with([])
                else:summary.assert_not_called()
