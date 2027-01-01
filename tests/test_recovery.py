"""Exercise version selection in temporary directories without a gateway."""
from itertools import product
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

import ucg


class DNSRecoveryTests(unittest.TestCase):
    def test_failed_attempt_cannot_replace_the_last_working_selection(self):
        import hashlib
        prefix=(ucg.GATEWAY/'manage').read_text().split('\ncase "${1:-}" in\n    trial|exercise|',1)[0]
        script=prefix+r"""
D=$1
mode=$2
if [[ $(uname) == Darwin ]]; then sha256sum(){ shasum -a 256 "$@"; }; fi
owned(){ return 0; }
need(){ :; }
check_local_dns(){ :; }
systemctl(){
    [[ ${!#} == "$LAN" ]] || exit 81
    [[ $2 != enable || $mode != start-failed ]]
}
multi_dns(){
    [[ $1 == prepare && $2 == next && ! -e $D/lan.json ]] || exit 82
    printf pending >"$D/lan.json"
}
clear_rules(){ [[ -s $D/lan.json ]] || exit 83; echo cleared >>"$D/events"; }
wait_rules(){ [[ $mode != wait-failed ]]; }
ipv6_sync(){ trap - EXIT INT TERM HUP; }
ipv6_manage(){ [[ $1 == disable ]] || exit 84; echo ipv6 >>"$D/events"; }
if [[ $mode == before ]]; then echo changed >"$D/lan-paused.json"; fi
lan_on --resume-from="$3" next
if [[ $mode == after ]]; then echo changed >"$D/lan.json"; fi
if [[ $mode == other-saved ]]; then echo changed >"$D/lan-paused.json"; fi
if [[ $mode == concurrent-pause ]]; then dns_off; fi
if [[ $mode == success ]]; then finish_dns_resume keep "$3" "$4"
else finish_dns_resume cancel "$3" "$4"; fi
"""
        digest=lambda data:hashlib.sha256(data).hexdigest()
        for mode,active,saved,events in [
                ('start-failed',None,b'old',['cleared']),
                ('wait-failed',None,b'old',['cleared']),
                ('cancel',None,b'old',['ipv6','cleared']),
                ('success',b'pending',None,[]),
                ('before',None,b'changed\n',[]),
                ('after',b'changed\n',b'old',[]),
                ('concurrent-pause',None,b'pending',['cleared']),
                ('first-success',b'pending',None,[]),
                ('first-cancel',None,b'pending',['ipv6','cleared']),
                ('first-before',None,b'changed\n',[]),
                ('first-after',b'changed\n',None,[]),
                ('first-other-saved',b'pending',b'changed\n',[]),
                ('first-concurrent-pause',None,b'pending',['cleared']),
                ('first-wait-failed',None,b'pending',['cleared'])]:
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as d:
                root=Path(d)
                for name in ('enabled','events','lan6.json'):(root/name).touch()
                first=mode.startswith('first-')
                mode=mode.removeprefix('first-')
                if not first:(root/'lan-paused.json').write_bytes(b'old')
                p=sp.run(['bash','-s','--',d,mode,'none' if first else digest(b'old'),digest(b'pending')],input=script,
                         capture_output=True,text=True,timeout=10)
                self.assertEqual(p.returncode==0,mode in ('success','cancel'),p.stderr)
                self.assertEqual('UCG_DNS_REVISION='+digest(b'pending') in p.stdout,
                                 first and mode not in ('before','wait-failed'))
                for name,data in [('lan.json',active),('lan-paused.json',saved)]:
                    self.assertEqual((root/name).read_bytes() if (root/name).exists() else None,data)
                self.assertEqual((root/'events').read_text().splitlines(),events)

    def test_ipv6_can_retry_one_missing_address_but_never_loops(self):
        import hashlib
        source=(ucg.GATEWAY/'manage').read_text().split('\ncase "${1:-}" in\n    trial|exercise|',1)[0]
        source=source.replace('/run/ucgf-ipv6-tried','"$D/attempt"').replace('/run/ucgf-ipv6.lock','"$D/lock"')
        source=source.replace('/proc/uptime','"$D/clock"')
        script=source+r"""
D=$1 outcome=$2 proposed=$3 checked=no
if [[ $OSTYPE == darwin* ]];then sha256sum(){ shasum -a 256 "$@"; };fi
check_addresses(){ :; }
sleep(){ :; }
flock(){ :; }
dns_incomplete(){ return 1; }
wait_rules(){ :; }
systemctl(){
    if [[ $1 == stop ]];then
        echo "$outcome" >>"$D/events"
        exit 91
    fi
}
multi_dns(){
    case "$1 ${2:-}" in
        'ipv6-resume plan')
            if [[ $outcome == down || $outcome == changed && $checked == yes ]];then return 0;fi
            echo "$proposed" ;;
        'ipv6-resume missing') if [[ $outcome == missing ]];then echo yes;fi ;;
        'ipv6-settings check') checked=yes ;;
        'ipv6-resume cleanup'|'verify ') : ;;
        *) exit 92 ;;
    esac
}
if [[ $outcome == finish ]];then ipv6_finish;else ipv6_resume;fi
"""
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for name in ('lan.json','ipv6-deferred'):(root/name).write_text('saved')
            marker=root/'attempt'
            digest=lambda name:hashlib.sha256(name.encode()).hexdigest()
            def run(outcome,plan,attempt,seconds=100):
                (root/'clock').write_text(f'{seconds}.25 0.00\n')
                result=sp.run(['bash','-s','--',d,outcome,plan],input=script,
                              capture_output=True,text=True,timeout=5)
                self.assertEqual(result.returncode,1 if attempt else 0,(outcome,plan,result.stderr))
            # Legacy single-entry records, alternating prefixes and a cancelled final check.
            marker.write_text(digest('prior')+'\n')
            run('policy','prior',False)
            marker.unlink()
            for row in [('missing','a',True),('down','a',False),('missing','b',True),
                        ('changed','a',False),('missing','a',True),('missing','b',True),
                        ('missing','a',False),('missing','b',False),
                        ('policy','c',True),('policy','c',False),('missing','d',True)]:
                run(*row)
            self.assertEqual((root/'events').read_text().splitlines(),['missing']*4+['policy','missing'])
            before=marker.read_bytes()
            run('missing','d',False,1899)
            run('policy','e',False,1899)
            self.assertEqual(marker.read_bytes(),before)
            run('policy','a',False,1900)
            run('policy','e',True,1900)
            self.assertEqual(marker.read_text().splitlines(),[
                digest('e'),'retry '+digest('d'),digest('c'),digest('b'),'uptime 1900'])
            run('missing','d',False,1901)
            run('missing','d',True,3700)
            run('missing','d',False,5500)
            run('finish','d',False)
            self.assertFalse(marker.exists())

    def test_dns_off_keeps_only_the_last_active_selection(self):
        source=(ucg.GATEWAY/'manage').read_text()
        source=source.replace('/run/ucgf-ipv6-tried','"$D/attempt"')
        script=source.split('\ncase "${1:-}" in\n    trial|exercise|',1)[0]+r"""
D=$1
owned(){ return 0; }
systemctl(){ [[ ${!#} == "$LAN" ]] || exit 81; }
tsdns_off(){ exit 82; }
clear_rules(){ [[ -s $D/lan.json ]]; }
need(){ :; }
check(){ [[ $APPS == adguard ]] || exit 83; }
multi_dns(){
 case $1 in
    prepare) cp "$D/lan-paused.json" "$D/lan.json" ;;
    ipv6-auto) echo '[]' ;;
    *) exit 84 ;;
 esac
}
wait_rules(){ return 0; }
dns_off
dns_off
[[ ! -e $D/lan.json && $(cat "$D/lan-paused.json") == selection ]]
lan_on
[[ $APPS == both ]]
[[ ! -e $D/lan-paused.json && $(cat "$D/lan.json") == selection ]]
dns_off
addition_paths adguard
[[ " ${NEW_FILES[*]} " == *' lan-paused.json '* ]]
"""
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'lan.json').write_text('selection')
            (Path(d)/'lan-paused.json').write_text('obsolete')
            remote=Path(d)/'tsdns.json'
            remote.write_text('remote configuration')
            result=sp.run(['bash','-s','--',d],input=script,capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual((Path(d)/'lan-paused.json').read_text(),'selection')
            self.assertEqual(remote.read_text(),'remote configuration')

    def test_edit_preserves_old_state_on_failure(self):
        import hashlib
        source=(ucg.GATEWAY/'manage').read_text()
        source=source.replace('/run/ucgf-ipv6-tried','"$D/attempt"')
        script=source.split('\ncase "${1:-}" in\n    trial|exercise|',1)[0]
        self.assertNotIn('    edit-dns) lock;',script)
        script+=r"""
D=$1
if [[ $(uname) == Darwin ]]; then sha256sum(){ shasum -a 256 "$@"; }; fi
MODE=$2
platform(){ :; }
check_units(){ :; }
verify_release(){ :; }
verify_files(){ [[ $1 == lan.py ]]; }
multi_dns(){
 if [[ $1 == verify && $MODE == denied && $2 == test ]]; then return 36; fi
 if [[ $1 == ipv6-edit-check && $MODE == unavailable ]]; then return 34; fi
 if [[ $1 == ipv6-auto ]]; then
    [[ $MODE != fail-race ]] || return 35
    echo '[]'
 fi
 if [[ $1 == dns-journal ]]; then
    case "$2" in
      begin) cp "$D/lan.json" "$D/dns-previous" ;;
      restore) mv "$D/dns-previous" "$D/lan.json" ;;
      finish) rm -f "$D/dns-previous" ;;
      *) exit 84 ;;
    esac
 fi
 if [[ $1 == replace ]]; then
    [[ $MODE != fail-before ]] || return 33
    printf new > "$D/lan.json"
 fi
}
systemctl(){ [[ ${!#} == "$LAN" ]] || exit 81; echo "$*" >>"$D/log"; }
tsdns_off(){ exit 82; }
ts_dns(){ exit 83; }
# Use the real clear_rules. In a Linux EXIT trap, implicit return could
# propagate the original error after the cleanup itself succeeded.
wait_rules(){
 [[ $MODE != fail-after || $(cat "$D/lan.json") == old ]] || return 1
 echo 'DNS rules verified on all selected networks'
}
edit_dns "$3" test
"""
        for mode,remote in product(('stale','ok','denied','unavailable','fail-before','fail-after','fail-race'),(True,False)):
            with self.subTest(mode=mode,remote=remote),tempfile.TemporaryDirectory() as d:
                base=Path(d)
                if remote:(base/'tsdns.json').write_text('remote configuration')
                f=base/'lan.json'
                (base/'attempt').write_text('old attempt')
                f.write_text('old')
                if mode in ('unavailable','fail-race'):(base/'lan6.json').write_text('saved')
                (base/'enabled').touch()
                (base/'owner').write_text('# ucg-fiber-tools v1\n')
                digest=hashlib.sha256(f.read_bytes()).hexdigest() if mode!='stale' else 'mismatch'
                result=sp.run(['bash','-s','--',d,mode,digest],input=script,
                              capture_output=True,text=True,timeout=10)
                self.assertEqual(result.returncode==0,mode=='ok',result.stderr)
                self.assertEqual(f.read_text(),'new' if mode=='ok' else 'old')
                self.assertEqual((base/'attempt').exists(),mode!='ok')
                if remote:self.assertEqual((base/'tsdns.json').read_text(),'remote configuration')
                else:self.assertFalse((base/'tsdns.json').exists())
                if mode.startswith('fail'):
                    self.assertIn('Previous DNS networks restored',result.stdout,result.stderr)
                    self.assertIn('start ucgf-dns.service',(base/'log').read_text())
                self.assertFalse((base/'dns-previous').exists())
                if mode in ('stale','unavailable','denied'):self.assertFalse((base/'log').exists())
                if mode!='ok':self.assertNotIn('DNS rules verified on all selected networks',result.stdout)


class PanelStartupTests(unittest.TestCase):
    def render(self, panel, legacy=False):
        script = (ucg.GATEWAY / 'manage').read_text()
        start = script.index('render_adguard() {')
        body = script[start:script.index('\n}', start) + 2]
        unit = (ucg.GATEWAY / 'adguard.service').read_text()
        if legacy:
            unit = unit.replace('# @PANEL_WANTS@\n', '')
        with tempfile.TemporaryDirectory() as root:
            data = Path(root)
            (data / 'adguard.service').write_text(unit)
            if panel:
                (data / 'panel.conf').write_text('192.168.9.1/24 192.168.9.2/32\n')
            settings = 'set -eu\nC=$1 D=$1 WEB=ucgf-panel HTTP_PORT=13009\n'
            result = sp.check_output(
                ['bash', '-c', settings + body + '\nrender_adguard', 'test', root],
                cwd=root, env={'PATH': '/usr/bin:/bin'}, text=True)
        self.assertNotIn('@PANEL_WANTS@', result)
        self.assertIn('--web-addr 127.0.0.1:13009 ', result)
        return result

    def test_start_web_when_restoring_an_install_with_panel(self):
        unit = self.render(panel=True)
        self.assertIn('Wants=ucgf-panel.socket', unit.split('[Service]', 1)[0].splitlines())

    def test_local_install_does_not_request_web_socket(self):
        self.assertNotIn('ucgf-panel', self.render(panel=False))

    def test_rollback_restores_the_original_unit(self):
        old = (ucg.GATEWAY / 'adguard.service').read_text().replace('# @PANEL_WANTS@\n', '')
        self.assertEqual(self.render(panel=True, legacy=True),
                         old.replace('127.0.0.1:13000', '127.0.0.1:13009'))


class LiveUpdateTests(unittest.TestCase):
    """Exercise the manager transaction with temporary files and recorded service calls."""

    profile_fixture=r'''
cat > AdGuardHome <<'CHECK'
#!/bin/bash
[[ $1 == --check-config && $2 == -c && -s $3 && $(cat "$3") != invalid ]]
CHECK
chmod +x AdGuardHome
cp -p AdGuardHome "$C/AdGuardHome"
'''
    dual_fixture=profile_fixture+r'''
echo '    ipv6-info|ipv6-apply)' >> "$C/manage"
echo '[{"dev":"br0","address":"fd08:42::1/64"}]' > "$D/lan6.json"
echo active > "$D/lan.json"
sleep(){ :; }
multi_dns(){
    if [[ $1 == ipv6-verify ]]; then
        local side=new
        if [[ $(readlink "$C") == rel.old ]]; then side=old; fi
        echo "probe $side" >>events
        [[ $side != "$BROKEN" ]]
    else
        echo "$*" >>events
    fi
}
BROKEN=''
'''

    def run_manager(self,body,expect_ok=True,*,real_check=False):
        source=ucg.manager_source().decode().split('\ncase "${1:-}" in\n    trial|exercise|',1)[0]
        source=source.replace('/run/ucgf-wg-dns.lock','"$D/wg.lock"')
        # Load the same complete helper set used by the installed manager.
        source+='\nsource "$BOOT"\n'
        setup=r'''
if [[ $BASH_VERSINFO -lt 4 ]]; then set +u; fi
D=$PWD/data
C=$D/current
REC_STATUS=$D/state
UNITS=$PWD/units
ARCH=arm64
mkdir -p "$D/rel.old" "$D/agh" "$D/ts" "$D/apps" "$UNITS" ui local
ln -s rel.old "$C"
echo "$SIG" > "$D/owner"
echo "$SIG" > manage
touch "$D/enabled" "$D/lan.json" "$D/panel.conf" "$D/apps/stopliga.json"
echo original > "$D/agh/AdGuardHome.yaml"
echo arm64 > architecture
echo adguard+stopliga+tailscale > components
touch on-boot versions updates.py updates.service open abrir local/stopliga.{service,py}
touch ucg-helper AdGuardHome adguard.service dns.service panel.service panel.socket lan.py
touch tailscale tailscaled tailscale.service ts_options.py
echo new > SHA256SUMS
cp -R components manage ui versions updates.py ucg-helper AdGuardHome tailscale tailscaled lan.py local "$C/"
echo previous > "$C/SHA256SUMS"
load_apps "$C"
preflight(){ :; }
check_local(){ :; }
check_addresses(){ :; }
check_legacy_filter(){ :; }
install_menu_link(){ :; }
state(){ echo NeedsLogin; }
connectivity(){ echo 'UCG_LINK=yes yes routes dns'; }
systemctl(){ echo "$*" >>events; }
restore_units(){ echo "start $APPS" >>events; }
multi_dns(){ echo "$*" >>events; }
verify_release(){
    if [[ $1 == "$D"/rel.???????? ]]; then
        echo verified >>events
        [[ ${FAIL_STAGE:-no} != yes ]] || die 'invalid stage'
    fi
}
python3(){
    if [[ ${3:-} == restart-scope ]]; then echo "$PLAN"; fi
}
fixture_check(){
    # Only an early preflight may check a subset. Post-switch checks stay global.
    if [[ $(readlink "$C") == rel.old && ! -e $D/pending && ! -e $D/previous ]]; then
        case "${PLAN:-}:$APPS" in
            stopliga:both|adguard:stopliga+tailscale|tailscale:adguard+stopliga) return 0 ;;
        esac
    fi
    [[ $APPS == adguard+stopliga+tailscale ]] || die 'Incomplete health check'
    if [[ ${FAIL_SWITCH:-no} == yes && $(readlink "$C") != rel.old ]]; then
        echo rejected >>events
        die 'Invalid candidate'
    fi
    echo checked >>events
}
if [[ $OSTYPE == darwin* ]]; then
    sha256sum(){ shasum -a 256 "$@"; }
    mv(){
        if [[ $1 == -T || $1 == -Tf ]]; then
            "$PY" -IBc 'import sys,os;os.replace(*sys.argv[1:])' "$2" "$3"
        else command mv "$@"; fi
    }
    ln(){
        if [[ $1 == -sT ]]; then command ln -s "$2" "$3"; else command ln "$@"; fi
    }
fi
'''
        if not real_check:
            setup+='\ncheck(){ fixture_check "$@"; }\n'
        with tempfile.TemporaryDirectory() as tmp:
            # A combined manager and recovery scenario can exceed the Linux per-argument limit.
            r=sp.run(['bash','-s','--'],input=source+setup+body,cwd=tmp,text=True,capture_output=True,
                     env={'PY':sys.executable,'PATH':'/usr/bin:/bin','BOOT':str(ucg.GATEWAY/'on-boot')},timeout=15)
            self.assertEqual(r.returncode==0,expect_ok,r.stdout+r.stderr)
            return (Path(tmp)/'events').read_text().splitlines()

    def test_lan_worker_continuity_requires_verified_policy_in_both_directions(self):
        events=self.run_manager(r'''
mkdir -p "$D/rel.next/ui" "$D/tls"
ln "$C/ucg-helper" "$D/rel.next/ucg-helper"
echo policy > "$D/panel.conf"
echo stable > "$C/ui/panel_access.py"
echo next > "$D/rel.next/ui/panel_access.py"
touch "$D/tls/panel.service" "$D/tls/panel.socket" "$UNITS/$WEB.service" "$UNITS/$WEB.socket"
verify_files(){ [[ $pins == pass ]] || die 'Mismatch'; }
python3(){
    echo "$3" >> events
    case "$3" in
        validate) [[ $validate == pass ]] ;;
        keep-lan) [[ $keep == pass ]] ;;
        *) return 1 ;;
    esac
}
pins=pass validate=pass keep=pass
refresh_panel @none rel.next update
refresh_panel @none rel.next rollback
refresh_panel @none rel.next recovery
pins=fail
refresh_panel @none rel.next rollback
pins=pass validate=fail
refresh_panel @none rel.next rollback
keep=fail
refresh_panel @none rel.next update
keep=pass
echo changed > "$UNITS/$WEB.socket"
refresh_panel @none rel.next update
''')
        self.assertEqual(events, ['keep-lan','validate','keep-lan'] +
                         ['restart ucgf-panel.service'] * 2 +
                         ['validate','restart ucgf-panel.service','keep-lan'] +
                         ['restart ucgf-panel.service'] * 2)

    def test_stopliga_rollback_validates_management_mode_before_stopping_services(self):
        body=r'''
if [[ $legacy == no ]]; then
    echo 'CONTROLLER_MODE=external' >> "$C/manage"
    echo '# --identity' >> "$C/local/stopliga.py"
fi
PLAN=stopliga
deploy update
: >events
python3() {
    case "${3:-}" in
        --check) echo legacy >>events ;;
        --identity)
            echo "check $4" >>events
            [[ $4 == "$CONTROLLER_MODE" && $5 == "$D/apps/stopliga.json" && $valid == yes ]] ;;
    esac
}
restore_previous
[[ $(readlink "$C") == rel.old ]]
'''
        for mode,legacy,valid,ok in (('local','yes','yes',True),('external','yes','yes',False),
                                     ('local','no','yes',True),('external','no','yes',True),
                                     ('local','no','no',False),('external','no','no',False)):
            with self.subTest(mode=mode,legacy=legacy,valid=valid):
                settings=f"CONTROLLER_MODE={mode} legacy={legacy} valid={valid}\n"
                events=self.run_manager(settings+body,ok)
                expected=['legacy'] if legacy=='yes' else ['check '+mode]
                if legacy=='yes' and mode=='external':expected=[]
                if ok:expected+=['stop ucgf-app-stopliga.service','start stopliga','checked']
                self.assertEqual(events,expected)

    def test_scoped_update_and_rollback_preserve_the_live_panel_and_configuration(self):
        for plan in ('@none','stopliga','tailscale'):
            with self.subTest(plan=plan):
                events=self.run_manager('PLAN='+plan+'\n'+r'''
if [[ $PLAN == tailscale ]]; then echo changed > tailscale; echo changed > tailscaled; fi
deploy update
[[ "$C/ucg-helper" -ef "$D/rel.old/ucg-helper" ]]
[[ "$C/AdGuardHome" -ef "$D/rel.old/AdGuardHome" ]]
[[ ! "$C/versions" -ef "$D/rel.old/versions" ]]
for name in tailscale tailscaled; do
    if [[ $PLAN == tailscale ]]; then
        [[ ! "$C/$name" -ef "$D/rel.old/$name" ]]
    else
        [[ "$C/$name" -ef "$D/rel.old/$name" ]]
    fi
done
echo edited > "$D/agh/AdGuardHome.yaml"
restore_previous
[[ $(readlink "$C") == rel.old && ! -e $D/previous-restarts ]]
[[ $(cat "$D/agh/AdGuardHome.yaml") == edited ]]
''')
                changed={'stopliga':'ucgf-app-stopliga.service','tailscale':'ucgf-tailscale.service'}
                stops=[e for e in events if e.startswith('stop ')]
                self.assertEqual(stops,[] if plan=='@none' else ['stop '+changed[plan]]*2)
                self.assertFalse(any('clear' in event for event in events))
                self.assertGreaterEqual(events.count('checked'),2)
                if stops:self.assertLess(events.index('verified'),events.index(stops[0]))

    def test_watcher_update_and_rollback_preserve_the_resolver_and_panel(self):
        for plan in ('@none','stopliga'):
            with self.subTest(plan=plan):
                events=self.run_manager('PLAN='+plan+'\n'+r'''
echo revised > lan.py
deploy update
[[ "$C/AdGuardHome" -ef "$D/rel.old/AdGuardHome" && "$C/ucg-helper" -ef "$D/rel.old/ucg-helper" ]]
echo edited > "$D/agh/AdGuardHome.yaml"
restore_previous
[[ $(cat "$D/agh/AdGuardHome.yaml") == edited ]]
''')
                self.assertEqual(events.count('restart ucgf-dns.service'),2)
                self.assertFalse(any('ucgf-adguard' in e or 'ucgf-panel' in e for e in events))

    def test_dual_stack_checked_across_both_switches_if_dns_changes(self):
        for plan in ('@none','adguard','stopliga'):
            with self.subTest(plan=plan):
                events=self.run_manager(self.dual_fixture+'PLAN='+plan+'\n'+r'''
if [[ $PLAN != adguard ]]; then echo revised >lan.py; fi
deploy update
restore_previous
''')
                self.assertEqual([e for e in events if e.startswith('probe ')],
                                 ['probe old','probe new','probe new','probe old'])
                if plan!='adguard':
                    self.assertFalse(any('ucgf-adguard' in e or 'ucgf-panel' in e for e in events))

    def test_failed_ipv6_check_reverts_candidate_without_stopping_other_apps(self):
        events=self.run_manager(self.dual_fixture+r'''
PLAN=@none
echo revised >lan.py
BROKEN=new
deploy update
''',False)
        self.assertEqual(events.count('probe old'),1)
        self.assertGreater(events.count('probe new'),1)
        self.assertEqual(events.count('restart ucgf-dns.service'),2)
        self.assertEqual(events[-1],'checked')
        self.assertFalse(any(e.startswith('stop ') or e=='save-config' for e in events))

    def test_manual_rollback_checks_dns_before_discarding_recovery_files(self):
        events=self.run_manager(self.dual_fixture+r'''
PLAN=@none
echo revised >lan.py
deploy update
BROKEN=old
trap 'if [[ -s $D/previous && -s $D/before.yaml ]]; then echo kept >>events; fi' EXIT
restore_previous
''',False)
        self.assertGreater(events.count('probe old'),2)
        self.assertEqual(events[-1],'kept')

    def test_unavailable_ipv6_or_unrelated_changes_do_not_block_updates(self):
        events=self.run_manager(self.dual_fixture+r'''
PLAN=@none
echo revised >lan.py
BROKEN=old
deploy update
''')
        self.assertEqual([e for e in events if e.startswith('probe ')],['probe old'])
        for plan in ('@none','tailscale','stopliga'):
            with self.subTest(plan=plan):
                events=self.run_manager(self.dual_fixture+'PLAN='+plan+'\n'+r'''
deploy update
rm "$D/before.yaml"
restore_previous
''')
                self.assertFalse(any(e.startswith('probe ') or 'ucgf-adguard' in e for e in events))

    def test_rollback_refuses_unsupported_dns_selections_before_changes(self):
        for name in ('lan6.json','ipv6-deferred','wg-dns.json'):
            with self.subTest(name=name):
                events=self.run_manager('PLAN=@none\n'+r'''
deploy update
touch "$D/manager-auto" "$D/autoupdate"
: >events
echo active >"$D/'''+name+r'''"
trap 'if [[ -e $D/manager-auto && -e $D/autoupdate && $(readlink "$C") != rel.old ]]; then echo preserved >>events; fi' EXIT
restore_previous
''',False)
                self.assertEqual(events,['preserved'])

    def test_invalid_backup_is_refused_before_any_service_stops(self):
        for damage in (': >"$D/before.yaml"','echo invalid >"$D/before.yaml"',
                       'rm "$D/before.yaml"; ln -s "$D/agh/AdGuardHome.yaml" "$D/before.yaml"'):
            with self.subTest(damage=damage):
                events=self.run_manager(self.profile_fixture+r'''
PLAN=adguard
deploy update
: >events
echo edited >"$D/agh/AdGuardHome.yaml"
touch "$D/manager-auto"
'''+damage+'\n'+r'''
trap 'if [[ -f $D/manager-auto && $(readlink "$C") != rel.old ]]; then cat "$D/agh/AdGuardHome.yaml" >>events; fi' EXIT
restore_previous
''',False)
                self.assertEqual(events,['edited'])

    def test_atomic_profile_restore_and_later_address_changes(self):
        for changed in ('yes','no'):
            with self.subTest(changed=changed):
                self.run_manager(self.profile_fixture+'CHANGED='+changed+'\n'+r'''
PLAN=adguard
deploy update
echo edited >"$D/agh/AdGuardHome.yaml"
ln "$D/agh/AdGuardHome.yaml" monitored
if [[ $CHANGED == yes ]]; then
    touch "$D/ipv6-changed"
    rm "$D/before.yaml"
fi
restore_previous
[[ $(cat monitored) == edited ]]
if [[ $CHANGED == yes ]]; then
    [[ $(cat "$D/agh/AdGuardHome.yaml") == edited ]]
else
    [[ $(cat "$D/agh/AdGuardHome.yaml") == original && ! monitored -ef "$D/agh/AdGuardHome.yaml" ]]
fi
''')

    def test_rollback_cannot_restore_wireguard_clients_after_removal_or_startup_pause(self):
        for action in ('remove','pause'):
            with self.subTest(action=action):
                events=self.run_manager(self.profile_fixture+'ACTION='+action+'\n'+r'''
PLAN=adguard
echo '    wg-dns-info|wg-dns-set)' >> "$C/manage"
echo selected >"$D/wg-dns.json"
echo vpn-allowed >"$D/agh/AdGuardHome.yaml"
deploy update
[[ $(cat "$D/before.yaml") == vpn-allowed ]]
boot_base(){ :; }
verify_files(){ :; }
check_units(){ :; }
check_local_dns(){ :; }
flock(){ :; }
multi_dns(){
    case "$1 ${2:-}" in
        'wg-dns-plan revision') echo '[]' ;;
        'wg-dns-added []'|'wg-dns-clear '|'save-config '|'clear ') : ;;
        'wg-dns-guard ') return 1 ;;
        'wg-dns-transition pause') echo paused ;;
        'wg-dns-settings check'|'wg-dns-settings commit') : ;;
        'wg-dns-settings stage')
            echo lan-only >"$D/agh/AdGuardHome.yaml"
            if [[ $3 == paused ]]; then echo paused >"$D/wg-dns.json"
            else rm "$D/wg-dns.json"; fi ;;
        *) echo "Unexpected command: $*" >&2; exit 92 ;;
    esac
}
if [[ $ACTION == remove ]]; then wg_dns_manage wg-dns-set revision
else wg_dns_startup; fi
[[ $(cat "$D/agh/AdGuardHome.yaml") == lan-only ]]
restore_previous
[[ $(readlink "$C") == rel.old ]]
cat "$D/agh/AdGuardHome.yaml" >>events
''')
                self.assertEqual(events[-1],'lan-only')

    def test_paused_lan_filter_stays_paused_during_a_watcher_update(self):
        events=self.run_manager(r'''
PLAN=@none
mv "$D/lan.json" "$D/lan-paused.json"
echo revised > lan.py
deploy update
restore_previous
[[ ! -e $D/lan.json && -f $D/lan-paused.json ]]
''')
        self.assertFalse(any('ucgf-dns' in e for e in events))

    def test_script_change_reuses_identical_binary_even_if_daemon_restarts(self):
        self.run_manager(r'''
PLAN=tailscale
echo changed > tailscale
deploy update
[[ "$C/tailscaled" -ef "$D/rel.old/tailscaled" ]]
[[ ! "$C/tailscale" -ef "$D/rel.old/tailscale" ]]
[[ $(cat "$C/tailscale") == changed && ! -s "$D/rel.old/tailscale" ]]
''')

    def test_binary_copy_fallback_does_not_replace_a_staged_file(self):
        self.run_manager(r'''
echo checked > events
mkdir stage
ln(){ return 1; }
echo candidate > tailscale
stage_binary tailscale yes stage
[[ $(cat stage/tailscale) == candidate && ! stage/tailscale -ef "$C/tailscale" ]]
echo different > tailscale
if (stage_binary tailscale yes stage); then exit 1; fi
[[ $(cat stage/tailscale) == candidate ]]
''')

    health_fixture=r'''
sleep(){ :; }
curl(){ echo 401; }
dns_check(){ [[ ! -f $D/missing-probe ]]; }
state(){ [[ ! -f $D/offline ]] || return 1; echo NeedsLogin; }
panel_ready(){ :; }
wait_rules(){ :; }
systemctl(){
    case "$*" in
        'show -p InvocationID'*) echo "${INVOCATION-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}" ;;
        'show -p Result'*) echo success ;;
        'show -p LoadState'*) echo loaded ;;
        'show -p ActiveState --value ucgf-tailscale.service') echo "${ACTIVITY-active}" ;;
        'is-active --quiet ucgf-tailscale.service') [[ ! -f $D/offline ]] ;;
        'is-active --quiet ucgf-app-stopliga.service') [[ ! -f $D/stopped ]] ;;
        'is-active --quiet '*) return 0 ;;
        *) echo "$*" >>events ;;
    esac
}
'''

    def test_partial_update_checks_unaffected_apps_before_staging(self):
        for fault in ('missing-probe','offline'):
            with self.subTest(fault=fault):
                events=self.run_manager(self.health_fixture+'touch "$D/'+fault+'"\n'+r'''
PLAN=stopliga
trap 'if [[ ! -e $D/pending && ! -e $D/previous && $(readlink "$C") == rel.old ]]; then echo unchanged >>events; fi' EXIT
deploy update
''',False,real_check=True)
                self.assertEqual(events,['unchanged'])

    def test_partial_update_can_recover_only_a_verified_panel_failure(self):
        for fault in ('verified','unknown','missing-probe'):
            with self.subTest(fault=fault):
                events=self.run_manager(self.health_fixture+'fault='+fault+'\n'+r'''
PLAN=tailscale
if [[ $fault == missing-probe ]];then touch "$D/missing-probe"; fi
panel_zone_retry(){ [[ $fault != unknown ]]; }
panel_ready(){ [[ $(readlink "$C") != rel.old ]]; }
trap 'if [[ ! -e $D/pending && ! -e $D/previous && $(readlink "$C") == rel.old ]]; then echo unchanged >>events; fi' EXIT
deploy update
echo updated >>events
''',fault=='verified',real_check=True)
                if fault=='verified':
                    self.assertIn('start ucgf-panel.service',events)
                    self.assertEqual(events[-1],'updated')
                else:self.assertEqual(events,['unchanged'])

    def test_partial_update_keeps_dashboard_only_for_matching_plan(self):
        events=self.run_manager(r'''
mkdir -p "$D/rel.next/ui" "$D/pending"
echo policy > "$D/panel.conf"
echo new > "$D/rel.next/ui/panel_access.py"
echo old > "$C/ui/panel_access.py"
APPS=tailscale
keep_lan_panel(){ echo kept >>events; }
echo 'rel.next rel.old tailscale' > "$D/pending/restarts"
refresh_panel tailscale rel.next update
refresh_panel tailscale rel.next recovery
refresh_panel tailscale rel.next rollback
refresh_panel stopliga rel.next update
echo 'rel.next rel.old stopliga' > "$D/pending/restarts"
refresh_panel tailscale rel.next update
refresh_panel adguard rel.next update
''')
        self.assertEqual(events,['kept']+['restart ucgf-panel.service']*4)

    def test_panel_recovery_uses_the_restored_validator_and_the_exact_reverse_plan(self):
        events=self.run_manager(r'''
mkdir -p "$D/rel.next/ui" "$D/pending" "$D/tls"
ln "$C/ucg-helper" "$D/rel.next/ucg-helper"
echo policy > "$D/panel.conf"
echo restored > "$C/ui/panel_access.py"
echo failed > "$D/rel.next/ui/panel_access.py"
touch "$D/tls/panel.service" "$D/tls/panel.socket" "$UNITS/$WEB.service" "$UNITS/$WEB.socket"
verify_files(){ [[ $pins == pass ]] || die 'Mismatch'; }
python3(){
    [[ $2 == "$C/ui/panel_access.py" && $3 == keep-lan ]] || exit 91
    echo verified >>events
    [[ $access == pass ]]
}
pins=pass access=pass APPS=both
echo rel.old > "$D/pending/previous"
for scope in @none tailscale; do
    echo "rel.old rel.next $scope" > "$D/pending/restarts"
    refresh_panel "$scope" rel.next recovery
done
refresh_panel @none rel.next recovery
pins=fail refresh_panel tailscale rel.next recovery
access=fail refresh_panel tailscale rel.next recovery
echo changed > "$UNITS/$WEB.socket"
refresh_panel tailscale rel.next recovery
''')
        self.assertEqual(events, ['verified']*2 + ['restart ucgf-panel.service']*2 +
                         ['verified'] + ['restart ucgf-panel.service']*2)

    def test_partial_update_can_repair_the_service_it_restarts(self):
        events=self.run_manager(self.health_fixture+r'''
PLAN=stopliga
touch "$D/stopped"
restore_units(){ echo "start $APPS" >>events; rm "$D/stopped"; }
deploy update
[[ ! -e $D/pending && $(readlink "$C") != rel.old ]]
''',real_check=True)
        self.assertIn('start stopliga',events)

    def test_unrelated_failure_after_switch_keeps_recovery_until_healthy(self):
        events=self.run_manager(self.health_fixture+r'''
PLAN=stopliga
restore_units(){
    echo "start $APPS" >>events
    if [[ $(readlink "$C") != rel.old ]]; then touch "$D/offline"; fi
}
# Preserve errexit inside the transaction, including its rollback trap.
set +e
( set -e; deploy update )
rc=$?
set -e
[[ $rc != 0 && $(readlink "$C") == rel.old && -s $D/pending/previous ]]
rm "$D/offline"
load_apps "$C"
restore_previous "$D/pending"
[[ $(readlink "$C") == rel.old && ! -e $D/pending ]]
echo recovered >>events
''',real_check=True)
        self.assertEqual(events[-1],'recovered')

    def dashboard_fixture(self, plan='tailscale', *, teleport=False, previous='1.8.14'):
        suffix=',teleport@tlprt0@10.22.40.1/24@10.22.40.7/32' if teleport else ''
        return (self.health_fixture+self.profile_fixture+
                '\nSUFFIX='+suffix+'\nPLAN='+plan+'\nPREVIOUS='+previous+'\n'+r"""
check_units(){ :; }
stat(){ echo 0:600:1; }
timeout(){ shift; "$@"; }
connectivity(){ printf 'UCG_LINK=unknown unknown %064d %064d\n' "${ROUTES:-0}" 0; }
mkdir "$D/tls"
echo "1054 13102 13443" >"$D/ports.conf"
touch "$D/tls/"{cert.pem,key.pem,panel.service,panel.socket} "$UNITS/$WEB.service" "$UNITS/$WEB.socket"
echo "10.22.0.1/24 local,br0@10.22.0.1/24@10.22.0.0/24$SUFFIX" > "$D/panel.conf"
echo "UniFi Gateway $PREVIOUS · arm64" > "$C/versions"
echo previous > "$C/ui/panel_access.py"
echo current > ui/panel_access.py
python3(){
    case "${3:-}" in
        restart-scope) echo "$PLAN" ;;
        pending-scope) echo "${RECHECK:-$PLAN}" ;;
        validate)
            if [[ $(cat "$2") == previous ]]; then
                if [[ $PLAN == @none ]]; then
                    echo 'HTTPS dashboard · Choose advanced access for a large or ambiguous network.'
                else
                    echo 'HTTPS dashboard · Networks have changed. Review dashboard access in the menu.'
                fi
                return 1
            fi
            if [[ ${INVALID:-no} == yes ]]; then
                echo 'HTTPS dashboard · Networks have changed. Review dashboard access in the menu.' >&2
                return 1
            fi ;;
    esac
}
""")

    def interrupted_dashboard(self, plan='tailscale', *, teleport=False, previous='1.8.14', setup=''):
        return self.dashboard_fixture(plan,teleport=teleport,previous=previous)+setup+r"""
# Interrupt without running the live error handler, after selecting the new release.
set +e
( set -e; refresh_dns_watcher(){ trap - EXIT; exit 97; }; deploy update )
rc=$?
set -e
[[ $rc == 97 && $(readlink "$C") != rel.old && -s $C/.panel-update ]] || exit 1
: >events
load_apps "$C"
"""

    def test_dashboard_exception_is_limited_to_managers_with_the_known_handoff(self):
        self.run_manager(self.dashboard_fixture()+r"""
: >events
previous_panel_rejected "$C" || exit 1
panel_handoff_supported "$C" @none || exit 1
for v in 1.8.11 1.8.15 1.8.120 1.8.14-beta.1; do
    echo "UniFi Gateway $v · arm64" > "$C/versions"
    if panel_handoff_supported "$C" @none; then exit 1; fi
done
""",real_check=True)

    def test_incompatible_dashboard_rollback_stops_before_touching_services(self):
        for plan,previous in (('adguard','1.8.11'),('@all','1.8.12'),('adguard','1.8.14')):
            with self.subTest(plan=plan,previous=previous):
                self.run_manager(self.dashboard_fixture(plan,previous=previous)+r"""
: >events
policy=$(<"$D/panel.conf")
set +e
( set -e; deploy update ) >message 2>&1
rc=$?
set -e
[[ $rc != 0 && ! -e $D/pending && ! -e $D/previous && $(readlink "$C") == rel.old ]] || exit 1
[[ $(<"$D/panel.conf") == "$policy" && -e $D/enabled ]] || exit 1
grep -q 'Change dashboard access' message || { cat message >&2; exit 1; }
if grep -E '^(start|stop|restart|disable|enable) ' events; then exit 1; fi
""",real_check=True)

    def test_interrupted_dashboard_rechecks_and_finishes_the_exact_update(self):
        for plan,previous in product(('@none','tailscale'),('1.8.12','1.8.13','1.8.14')):
            with self.subTest(plan=plan,previous=previous):
                self.run_manager(self.interrupted_dashboard(plan,previous=previous)+r"""
echo rewritten > "$D/agh/AdGuardHome.yaml"
recover
[[ $(cat "$D/agh/AdGuardHome.yaml") == rewritten ]] || exit 1
[[ $(readlink "$C") != rel.old && ! -e $D/pending && ! -e $C/.panel-update ]] || exit 1
[[ $(cat "$D/previous-restarts") == "rel.old $(readlink "$C") $PLAN" ]] || exit 1
""",real_check=True)

    def test_dashboard_handoff_rechecks_transient_tailscale_state_before_switching(self):
        for unstable in ('Starting','NoState',''):
            with self.subTest(unstable=unstable):
                setup='FIRST='+unstable+'\n'+r"""
state(){
    if [[ ! -e $D/queried ]]; then
        touch "$D/queried"
        echo "$FIRST"
    else
        echo Running
    fi
}
wait_connected(){ echo connected >>events; }
"""
                self.run_manager(self.interrupted_dashboard(setup=setup)+r"""
recover
[[ ! -e $D/pending && ! -e $C/.panel-update ]] || exit 1
grep -qx connected events || exit 1
""",real_check=True)

    def test_dashboard_handoff_keeps_the_old_release_if_tailscale_stays_ambiguous(self):
        for unstable in ('Starting','NoState',''):
            with self.subTest(unstable=unstable):
                self.run_manager(self.dashboard_fixture()+'FIRST='+unstable+'\n'+r"""
: >events
state(){ if [[ $(readlink "$C") == rel.old ]]; then echo "$FIRST"; else echo Running; fi; }
set +e
( set -e; deploy update ) >message 2>&1
rc=$?
set -e
[[ $rc != 0 && ! -e $D/pending && ! -e $D/previous && $(readlink "$C") == rel.old ]] || exit 1
grep -q 'Tailscale status' message || { cat message >&2; exit 1; }
if grep -E '^(start|stop|restart|disable|enable) ' events; then exit 1; fi
""",real_check=True)

    def test_menu_only_update_retains_the_running_check_across_an_interruption(self):
        setup=r"""
state(){
    if [[ ! -e $D/first ]]; then
        touch "$D/first"; echo Running
    elif [[ $(readlink "$C") == rel.old ]]; then
        touch "$D/redundant"; return 1
    else
        echo NeedsLogin
    fi
}
"""
        self.run_manager(self.interrupted_dashboard('@none',setup=setup)+r"""
set +e
( set -e; recover ) >message 2>&1
rc=$?
set -e
[[ $rc != 0 && ! -e $D/redundant && -s $D/pending/restarts && -s $C/.panel-update ]] || exit 1
grep -q 'Tailscale did not reconnect' message || { cat message >&2; exit 1; }
state(){ echo Running; }
recover
[[ ! -e $D/pending && ! -e $C/.panel-update ]] || exit 1
""",real_check=True)

    def test_dashboard_handoff_can_restore_an_inactive_tailscale_service(self):
        for activity in ('inactive','failed'):
            with self.subTest(activity=activity):
                setup='ACTIVITY='+activity+'\n'+r"""
state(){ [[ $(readlink "$C") != rel.old ]] || return 1; echo Running; }
"""
                self.run_manager(self.interrupted_dashboard(setup=setup)+r"""
recover
[[ ! -e $D/pending && ! -e $C/.panel-update ]] || exit 1
""",real_check=True)

    def test_dashboard_handoff_without_tailscale_never_queries_it(self):
        setup=r"""
echo adguard >components
echo adguard >"$C/components"
load_apps "$C"
state(){ touch "$D/unexpected"; return 1; }
"""
        self.run_manager(self.interrupted_dashboard('@none',setup=setup)+r"""
recover
[[ ! -e $D/unexpected && ! -e $D/pending && ! -e $C/.panel-update ]] || exit 1
""",real_check=True)

    def test_repair_rechecks_the_exact_saved_teleport_selection(self):
        for plan in ('@none','tailscale'):
            with self.subTest(plan=plan):
                self.run_manager(self.interrupted_dashboard(plan,teleport=True)+r"""
policy=$(<"$D/panel.conf")
[[ $policy == *"$SUFFIX" && -n $SUFFIX ]] || exit 1
restore_previous "$D/pending" repair
[[ $(<"$D/panel.conf") == "$policy" && ! -e $D/pending ]] || exit 1
[[ $(readlink "$C") != rel.old && ! -e $C/.panel-update ]] || exit 1
""",real_check=True)

    def test_repair_does_not_offer_a_locked_dashboard_edit(self):
        self.run_manager(self.interrupted_dashboard(teleport=True)+r"""
policy=$(<"$D/panel.conf")
INVALID=yes
set +e
( set -e; restore_previous "$D/pending" repair ) >message 2>&1
rc=$?
set -e
[[ $rc != 0 && -s $D/pending/restarts && $(<"$D/panel.conf") == "$policy" ]] || exit 1
grep -Fq 'Check the approved LANs in UniFi, then run Repair.' message || exit 1
if grep -Eq 'Review dashboard access in the menu|Installation verified' message; then exit 1; fi
""",real_check=True)

    def test_interrupted_dashboard_never_commits_on_incomplete_evidence(self):
        for damage in ('rm "$C/.panel-update"', 'echo edit >>"$D/panel.conf"',
                       'RECHECK=adguard', 'INVALID=yes', 'ROUTES=1', 'touch "$D/stopped"',
                       'echo invalid > "$D/agh/AdGuardHome.yaml"'):
            with self.subTest(damage=damage):
                self.run_manager(self.interrupted_dashboard()+damage+'\n'+r"""
set +e
( set -e; recover )
rc=$?
set -e
[[ $rc != 0 && $(readlink "$C") != rel.old && -s $D/pending/restarts && ! -e $D/previous ]] || exit 1
""",real_check=True)

    def interrupted_partial(self,plan='stopliga',setup=''):
        # Bash 3.2 can continue after a failed [[ ... ]] under set -e.
        # Fail these assertions explicitly on every supported test host.
        return (self.health_fixture+self.profile_fixture
                +'\nPLAN='+plan+'\n'+setup+'\n'+r'''
check_units(){ :; }
if [[ ${LEGACY:-no} != yes ]]; then echo 'rollback_checkpoint() (' >> "$C/manage"; fi
fault=offline
if [[ $PLAN == tailscale ]]; then
    fault=missing-probe
    echo prior > "$D/ts/tailscaled.state"
fi
restore_units(){
    echo "enable $APPS" >>events
    if [[ $(readlink "$C") != rel.old ]]; then
        touch "$D/$fault" "$D/stopped"
    else
        rm -f "$D/stopped"
    fi
}
set +e
( set -e; deploy update )
rc=$?
set -e
[[ $rc != 0 && $(readlink "$C") == rel.old && -s $D/pending/previous && ! -e $D/stopped ]] || exit 1
: > events
load_apps "$C"
''')

    def test_timer_does_not_repeat_a_completed_partial_restore(self):
        for plan in ('stopliga','adguard','tailscale'):
            with self.subTest(plan=plan):
                events=self.run_manager(self.interrupted_partial(plan)+r'''
echo edited > "$D/agh/AdGuardHome.yaml"
echo edited > "$D/ts/tailscaled.state"
for attempt in 1 2; do
    set +e
    ( set -e; recover )
    rc=$?
    set -e
    [[ $rc != 0 && $(readlink "$C") == rel.old && -s $D/pending/previous ]] || exit 1
done
rm "$D/$fault"
recover
[[ ! -e $D/pending && ! -e $REC_STATUS.partial ]] || exit 1
[[ $(cat "$D/agh/AdGuardHome.yaml") == edited && $(cat "$D/ts/tailscaled.state") == edited ]] || exit 1
echo recovered >>events
''',real_check=True)
                self.assertEqual(events[-1],'recovered')
                self.assertFalse(any(e.startswith(('stop ','clear')) for e in events))

    def test_partial_retry_checks_the_live_service_before_skipping_restart(self):
        events=self.run_manager(self.interrupted_partial('adguard')+r'''
rm "$D/offline"
touch "$D/missing-probe"
dns_check(){
    if [[ -f $D/missing-probe ]]; then echo degraded >>events; return 1; fi
}
restore_units(){ rm "$D/missing-probe"; }
recover
[[ ! -e $D/pending ]] || exit 1
''',real_check=True)
        self.assertEqual(events.count('degraded'),1)
        self.assertEqual(events.count('stop ucgf-adguard.service'),1)

    def test_partial_retry_replays_uncertain_or_unhealthy_restores(self):
        for change in (
                'rm "$REC_STATUS.partial"',
                'echo stale > "$REC_STATUS.partial"',
                'echo changed > "$D/pending/before.yaml"',
                'echo "rel.old rel.other stopliga" > "$D/pending/restarts"',
                'INVOCATION=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                'INVOCATION=',
                'touch "$D/stopped"',
                'ACTION=repair'):
            with self.subTest(change=change):
                events=self.run_manager(self.interrupted_partial()+r'''
[[ -s $REC_STATUS.partial ]] || exit 1
rm "$D/offline"
'''+change+r'''
if [[ ${ACTION:-} == repair ]]; then restore_previous "$D/pending"; else recover; fi
[[ $(readlink "$C") == rel.old && ! -e $D/pending && ! -e $REC_STATUS.partial ]] || exit 1
''',real_check=True)
                self.assertEqual(events.count('stop ucgf-app-stopliga.service'),1)

    def test_legacy_manager_never_needs_to_clean_a_new_checkpoint(self):
        events=self.run_manager(self.interrupted_partial(setup='LEGACY=yes')+r'''
[[ ! -e $REC_STATUS.partial ]] || exit 1
rm "$D/offline"
recover
[[ ! -e $D/pending && ! -e $REC_STATUS.partial ]] || exit 1
''',real_check=True)
        self.assertEqual(events.count('stop ucgf-app-stopliga.service'),1)

    def test_missing_restart_record_falls_back_to_full_recovery(self):
        events=self.run_manager(self.interrupted_partial()+r'''
[[ -s $REC_STATUS.partial ]] || exit 1
rm "$D/offline" "$D/pending/restarts"
recover
[[ ! -e $D/pending && ! -e $REC_STATUS.partial ]] || exit 1
''',real_check=True)
        for unit in ('ucgf-app-stopliga','ucgf-adguard','ucgf-tailscale'):
            self.assertEqual(events.count('stop '+unit+'.service'),1)

    def test_partial_retry_rechecks_evidence_before_committing(self):
        for change in (
                'echo updated > "$D/pending/before.yaml"',
                'echo invalid > "$D/pending/restarts"',
                'rm "$REC_STATUS.partial"',
                'INVOCATION=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'):
            with self.subTest(change=change):
                events=self.run_manager(self.interrupted_partial()+r'''
rm "$D/offline"
restore_units(){
    echo entered >>events
    '''+change+r'''
}
set +e
( set -e; recover )
rc=$?
set -e
[[ $rc != 0 && $(readlink "$C") == rel.old && -s $D/pending/previous ]] || exit 1
echo pending >>events
''',real_check=True)
                self.assertEqual(events[-2:],['entered','pending'])

    def test_timer_replays_if_interrupted_after_switching_back(self):
        # The link and the process are back, but a helper failed to refresh.
        setup='refresh_panel(){ [[ $(readlink "$C") != rel.old ]]; }'
        events=self.run_manager(self.interrupted_partial(setup=setup)+r'''
[[ ! -e $REC_STATUS.partial ]] || exit 1
refresh_panel(){ :; }
rm "$D/offline"
recover
[[ ! -e $D/pending ]] || exit 1
''',real_check=True)
        self.assertEqual(events.count('stop ucgf-app-stopliga.service'),1)

    def test_staging_failure_leaves_every_unit_running(self):
        events=self.run_manager('PLAN=stopliga\nFAIL_STAGE=yes\ndeploy update\n',False)
        self.assertEqual(events,['verified'])

    def test_failed_live_switch_recovers_only_the_affected_service(self):
        events=self.run_manager('PLAN=stopliga\nFAIL_SWITCH=yes\ndeploy update\n',False)
        self.assertIn('rejected',events)
        self.assertEqual(events[-1],'checked')
        self.assertEqual([e for e in events if e.startswith('stop ')],
                         ['stop ucgf-app-stopliga.service']*2)
        self.assertEqual([e for e in events if e.startswith('start ')],['start stopliga']*2)
        self.assertFalse(any('clear' in event for event in events))

    def test_restart_records_are_bound_to_this_rollout(self):
        self.run_manager(r'''
echo checked > events
echo "rel.old rel.stale stopliga" > "$D/previous-restarts"
[[ $(rollback_restarts "$D" rel.old rel.current) == @all ]]
mkdir "$D/pending"
echo 'rel.old rel.candidate stopliga' > "$D/pending/restarts"
for active in rel.old rel.candidate; do
    [[ $(rollback_restarts "$D/pending" rel.old "$active") == stopliga ]]
done
if (rollback_restarts "$D/pending" rel.old rel.other); then exit 31; fi
if (select_restarts movistar); then exit 32; fi
''')


class SwitchTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.old='rel.Old12345'
        self.new='rel.New12345'
        self.current=self.root/'current'
        self.slot=self.root/'.next'
        self.current.symlink_to(self.old)
        for rel in (self.old,self.new):
            folder=self.root/rel
            folder.mkdir()
            (folder/'manage').write_text('#!/bin/bash\n# ucg-fiber-tools v1\n')
            (folder/'SHA256SUMS').write_text('test\n')
        program=(ucg.GATEWAY/'manage').read_text()
        functions=program[program.index('check_switch_slot() {'):program.index('verify_release() {')]
        helpers='\n'.join(line for line in program.splitlines() if line.startswith(('die() {','owned() {','SIG=')))
        self.code='set -eu\nD=$1\nC=$D/current\n'+helpers+'\n'+functions

    def switch(self,rel,*,fail=False,wrong_move=False):
        # Linux uses real coreutils. BSD lacks -T. Both cases run the same
        # manager functions and test final paths on an actual filesystem.
        code=self.code
        if sys.platform=='darwin':
            code+="""
ln() { [[ $1 == -sT && ! -e $3 && ! -L $3 ]] || exit 12; command ln -s "$2" "$3"; }
mv() { [[ $1 == -Tf ]] || exit 13; "$PY" -IBc 'import sys,os;os.replace(*sys.argv[1:])' "$2" "$3"; }
"""
        if wrong_move:
            code+='\nmv() { :; }\n'
        r=sp.run(['bash','-c',code+'\nlink_release "$2"\n','test',str(self.root),rel],
                 env={'PATH':'/usr/bin:/bin','PY':sys.executable},cwd=self.root,capture_output=True,text=True)
        self.assertEqual(r.returncode!=0,fail,r.stderr)
        return r

    def test_move(self):
        self.switch(self.new)
        self.assertEqual(os.readlink(self.current),self.new)
        self.assertFalse(self.slot.is_symlink())

    def test_staged_candidate_never_selected_by_repair(self):
        self.slot.symlink_to(self.new)
        self.switch(self.old)
        self.assertEqual(os.readlink(self.current),self.old)
        self.assertEqual(sorted(x.name for x in (self.root/self.new).iterdir()),['SHA256SUMS','manage'])
        self.assertFalse(self.slot.is_symlink())

    def test_another_interruption_during_restore(self):
        self.switch(self.new)
        self.slot.symlink_to(self.old)
        self.switch(self.old)
        self.assertEqual(os.readlink(self.current),self.old)
        self.assertFalse((self.root/self.old/self.old).is_symlink())

    def test_refuse_non_link(self):
        self.slot.write_text('private')
        self.switch(self.new,fail=True)
        self.assertEqual(os.readlink(self.current),self.old)
        self.assertEqual(self.slot.read_text(),'private')

    def test_refuse_unrelated_link(self):
        for target in ('rel.Missing','../rel.Out','current','/','rel.Foreign'):
            with self.subTest(target=target):
                if target=='rel.Foreign':
                    p=self.root/target
                    p.mkdir()
                    (p/'manage').write_text('not ours')
                    (p/'SHA256SUMS').touch()
                self.slot.symlink_to(target)
                self.switch(self.new,fail=True)
                self.assertEqual(os.readlink(self.slot),target)
                self.assertEqual(os.readlink(self.current),self.old)
                self.slot.unlink()

    def test_refuse_link_to_directory_in_place_of_release(self):
        (self.root/'rel.Copy').symlink_to(self.new)
        self.switch('rel.Copy',fail=True)
        self.assertEqual(os.readlink(self.current),self.old)

    def test_incomplete_move_is_detected(self):
        self.assertIn('Active release',self.switch(self.new,fail=True,wrong_move=True).stderr)
        self.assertEqual(os.readlink(self.current),self.old)
        self.switch(self.old)
        self.assertFalse(self.slot.is_symlink())

    def test_bundled_repair_does_not_call_previous_manager(self):
        for ssh in ([],['ssh','local-tester']):
            with self.subTest(local=not ssh),patch.object(ucg.sp,'run') as command:
                ucg.execute(ssh,'repair')
                argv=command.call_args.args[0]
                self.assertIn('bash -s -- repair',' '.join(argv))
                original=(ucg.GATEWAY/'manage').read_bytes()
                allowlist=b'LOCAL_KEYS=(' + ' '.join(ucg.REGISTRY.local).encode('ascii') + b')'
                self.assertEqual(command.call_args.kwargs['input'],original.replace(b'LOCAL_KEYS=()',allowlist))
                self.assertTrue(command.call_args.kwargs['check'])
