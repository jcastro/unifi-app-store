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
    def test_dns_off_keeps_only_the_last_active_selection(self):
        source=(ucg.GATEWAY/'manage').read_text()
        script=source.split('\ncase "${1:-}" in\n    trial|exercise|',1)[0]+r"""
D=$1
owned(){ return 0; }
systemctl(){ [[ ${!#} == "$LAN" ]] || exit 81; }
tsdns_off(){ exit 82; }
clear_rules(){ [[ -s $D/lan.json ]]; }
need(){ :; }
check(){ [[ $APPS == adguard ]] || exit 83; }
multi_dns(){ [[ $1 == prepare ]]; cp "$D/lan-paused.json" "$D/lan.json"; }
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
            result=sp.run(['bash','-c',script,'local',d],capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual((Path(d)/'lan-paused.json').read_text(),'selection')
            self.assertEqual(remote.read_text(),'remote configuration')

    def test_edit_preserves_old_state_on_failure(self):
        import hashlib
        source=(ucg.GATEWAY/'manage').read_text()
        script=source.split('\ncase "${1:-}" in\n    trial|exercise|',1)[0]
        self.assertNotIn('    edit-dns) lock;',script)
        script+=r"""
D=$1
if [[ $(uname) == Darwin ]]; then sha256sum(){ shasum -a 256 "$@"; }; fi
MODE=$2
platform(){ :; }
check_units(){ :; }
verify_release(){ :; }
multi_dns(){
 if [[ $1 == replace ]]; then
    [[ $MODE != fail-before ]] || return 33
    printf new > "$D/lan.json"
 fi
}
systemctl(){ [[ ${!#} == "$LAN" ]] || exit 81; echo "$*" >>"$D/log"; }
tsdns_off(){ exit 82; }
ts_dns(){ exit 83; }
clear_rules(){ :; }
wait_rules(){ [[ $MODE != fail-after || $(cat "$D/lan.json") == old ]]; }
edit_dns "$3" test
"""
        for mode,remote in product(('stale','ok','fail-before','fail-after'),(True,False)):
            with self.subTest(mode=mode,remote=remote),tempfile.TemporaryDirectory() as d:
                base=Path(d)
                if remote:(base/'tsdns.json').write_text('remote configuration')
                f=base/'lan.json'
                f.write_text('old')
                (base/'enabled').touch()
                (base/'owner').write_text('# ucg-fiber-tools v1\n')
                digest=hashlib.sha256(f.read_bytes()).hexdigest() if mode!='stale' else 'mismatch'
                result=sp.run(['bash','-c',script,'local',d,mode,digest],
                              capture_output=True,text=True,timeout=10)
                self.assertEqual(result.returncode==0,mode=='ok',result.stderr)
                self.assertEqual(f.read_text(),'new' if mode=='ok' else 'old')
                if remote:self.assertEqual((base/'tsdns.json').read_text(),'remote configuration')
                else:self.assertFalse((base/'tsdns.json').exists())
                if mode.startswith('fail'):
                    self.assertIn('Previous DNS networks restored',result.stdout,result.stderr)
                if mode=='stale':self.assertFalse((base/'log').exists())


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

    def run_manager(self,body,expect_ok=True):
        source=ucg.manager_source().decode().split('\ncase "${1:-}" in\n    trial|exercise|',1)[0]
        setup=r'''
if [[ $BASH_VERSINFO -lt 4 ]]; then set +u; fi
D=$PWD/data
C=$D/current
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
check(){
    [[ $APPS == adguard+stopliga+tailscale ]] || die 'Incomplete health check'
    if [[ ${FAIL_SWITCH:-no} == yes && $(readlink "$C") != rel.old ]]; then
        echo rejected >>events
        die 'Invalid candidate'
    fi
    echo checked >>events
}
if [[ $OSTYPE == darwin* ]]; then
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
        with tempfile.TemporaryDirectory() as tmp:
            r=sp.run(['bash','-c',source+setup+body],cwd=tmp,text=True,capture_output=True,
                     env={'PY':sys.executable,'PATH':'/usr/bin:/bin'},timeout=15)
            self.assertEqual(r.returncode==0,expect_ok,r.stdout+r.stderr)
            return (Path(tmp)/'events').read_text().splitlines()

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
