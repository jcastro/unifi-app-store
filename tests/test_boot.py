"""Offline recovery, damaged settings and independent application lifecycles."""
import os
from pathlib import Path
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch

from gateway import lan
import ucg


class Snapshot(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d=self.root=Path(tmp.name)
        (d/'current').mkdir()
        (d/'agh').mkdir()
        (d/'current/SHA256SUMS').write_text('a'*64+'  AdGuardHome\n')
        self.path=d/'agh/AdGuardHome.yaml'
        self.backup=d/'validated-adguard.json'
        self.good=b'http: {}\nusers:\n  - name: user\nauth_attempts: 5\nother: "text"\n'
        self.path.write_bytes(self.good)
        for key,value in [('D',d),('config_valid',lambda p:p.read_bytes() in (self.good,b'good'))]:
            ctx=patch.object(lan,key,value)
            ctx.start()
            self.addCleanup(ctx.stop)
        lan.config_snapshot(True)

    def test_only_restore_an_invalid_prefix_with_intact_users(self):
        self.assertEqual(self.backup.stat().st_mode&0o777,0o600)
        self.path.write_bytes(self.good[:-3])
        lan.config_snapshot(False)
        self.assertEqual(self.path.read_bytes(),self.good)
        self.assertEqual((self.root/'agh/AdGuardHome.incomplete').read_bytes(),self.good[:-3])

    def test_keep_a_changed_valid_configuration_and_avoid_extra_writes(self):
        with patch.object(lan,'write_private',side_effect=AssertionError):
            lan.config_snapshot(True)
            self.path.write_bytes(b'good')
            lan.config_snapshot(False)
        self.assertEqual(self.path.read_bytes(),b'good')

    def test_reject_ambiguous_corruption(self):
        for raw in (b'',self.good[:18],b'??',self.good.replace(b'user\n',b'new\n')[:-3]):
            self.path.write_bytes(raw)
            with self.assertRaises(ValueError):lan.config_snapshot(False)
            self.assertEqual(self.path.read_bytes(),raw)

    def test_valid_config_does_not_load_yaml_or_backup_into_memory(self):
        with patch.object(lan,'config_valid',return_value=True), \
                patch.object(Path,'read_bytes',side_effect=AssertionError('unexpected full copy')):
            lan.config_snapshot(False)

    def test_recovery_refuses_concurrent_edits_during_validation(self):
        self.path.write_bytes(self.good[:-3])
        def validate(file):
            if file==self.path:return False
            self.path.write_bytes(b'changed by operator')
            return True
        with patch.object(lan,'config_valid',side_effect=validate),self.assertRaises(ValueError):
            lan.config_snapshot(False)
        self.assertEqual(self.path.read_bytes(),b'changed by operator')
        self.assertFalse((self.root/'agh/AdGuardHome.incomplete').exists())

    def test_recovery_does_not_replace_a_new_file_of_the_same_size(self):
        prefix=self.good[:-3]
        self.path.write_bytes(b'?'*len(prefix))
        def validate(file):
            replacement=self.root/'replacement'
            replacement.write_bytes(prefix)
            os.replace(replacement,self.path)
            return file!=self.path
        with patch.object(lan,'config_valid',side_effect=validate),self.assertRaises(ValueError):
            lan.config_snapshot(False)
        self.assertEqual(self.path.read_bytes(),prefix)

    def test_changed_bindings_and_binary_require_manual_review(self):
        self.path.write_bytes(self.good[:-2])
        for file in ('address','ports.conf','allowed-dns','extra-lans','panel.conf'):
            (self.root/file).write_bytes(b'changed')
            with self.assertRaises(ValueError):lan.config_snapshot(False)
            (self.root/file).unlink()
        (self.root/'current/SHA256SUMS').write_text('b'*64+'  AdGuardHome\n')
        with self.assertRaises(ValueError):lan.config_snapshot(False)
        self.assertEqual(self.path.read_bytes(),self.good[:-2])

    def test_damaged_backup_and_symbolic_links(self):
        self.path.write_bytes(self.good[:-2])
        self.backup.write_bytes(self.backup.read_bytes().replace(b'text',b'data'))
        with self.assertRaises(ValueError):lan.config_snapshot(False)
        self.backup.unlink()
        self.backup.symlink_to(self.path)
        with self.assertRaises(ValueError):lan.config_snapshot(True)
        self.assertEqual(self.path.read_bytes(),self.good[:-2])


    def test_backup_utf8_newlines_and_chunk_boundaries_match_original_format(self):
        import hashlib
        import json
        self.good=(b"z"*65535+"á🌲".encode()+b"\r\n\\\"\t\n"+b"1"*120000)
        self.path.write_bytes(self.good)
        lan.config_snapshot(True)
        expected=json.dumps(dict(config=self.good.decode(),binding=lan.config_binding(),
                                 digest=hashlib.sha256(self.good).hexdigest()),ensure_ascii=False).encode()
        self.assertEqual(self.backup.read_bytes(),expected)
        with patch.object(lan,"config_valid",side_effect=AssertionError), \
                patch.object(lan,"write_private",side_effect=AssertionError):
            lan.config_snapshot(True)
        self.backup.write_bytes(expected+b"x")
        lan.config_snapshot(True)
        self.assertEqual(self.backup.read_bytes(),expected)

    def test_edited_during_validation_keeps_the_last_known_backup(self):
        previous=self.backup.read_bytes()
        self.path.write_bytes(self.good+b"# pending")
        def concurrent_edit(path):
            path.write_bytes(self.good+b"# changed")
            return True
        with patch.object(lan,"config_valid",side_effect=concurrent_edit):
            with self.assertRaises(ValueError):lan.config_snapshot(True)
        self.assertEqual(self.backup.read_bytes(),previous)
        self.assertFalse(list(self.root.glob(".save-*")))


class Recovery(unittest.TestCase):
    def test_multipath_wan_and_ip_failures_never_qualify_as_lans(self):
        source=(ucg.GATEWAY/'manage').read_text()
        fake_ip=r'''
ip() {
    if [[ $1 == -4 ]]; then
        if [[ " $* " == *' -o '* ]]; then
            echo 'default proto static\ nexthop via 10.1.0.1 dev eth0 weight 1\ nexthop via 10.2.0.1 dev eth1 weight 2'
        else
            printf '%s\n' 'default proto static' '    nexthop via 10.1.0.1 dev eth0 weight 1' '    nexthop via 10.2.0.1 dev eth1 weight 2'
        fi
        [[ $FAIL != routes ]]
    else
        printf '%s\n' '1: eth0 inet 10.1.0.2/24' '2: eth1 inet 10.2.0.2/24' '3: br0 inet 10.3.0.1/24'
        [[ $FAIL != addresses ]]
    fi
}
'''
        script=source.replace('D=/data/ucg-fiber\n','D=$2\nFAIL=$3\n'+fake_ip)
        with tempfile.TemporaryDirectory() as tmp:
            def invoke(mode):
                return sp.run(['bash','-s','--','lan-records',tmp,mode],input=script,
                              text=True,capture_output=True,timeout=10)
            result=invoke('ok')
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout,'br0 10.3.0.1/24\n')
            for mode in ('routes','addresses'):
                self.assertNotEqual(invoke(mode).returncode,0)

    def test_fast_lan_inventory_preserves_selection_and_wan_exclusions(self):
        source=(ucg.GATEWAY/'manage').read_text()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            current=root/'current'
            current.mkdir()
            (root/'owner').write_text('# ucg-fiber-tools v1\n')
            (current/'components').write_text('adguard+stopliga+tailscale\n')
            fake_ip=r'''
ip() {
    if [[ $1 == -4 ]]; then
        printf '%s\n' 'default via 10.1.0.1 dev eth0 table 23' 'default dev br2'
    else
        printf '%s\n' '1: eth0 inet 10.1.0.2/24' '2: br0 inet 10.2.0.1/24' \
            '3: br2 inet 10.3.0.1/24' '4: wg0 inet 192.168.9.1/24' '5: br3@eth0 inet 172.16.0.1/24'
    fi
}
'''
            script=source.replace('D=/data/ucg-fiber\n','D=$2\n'+fake_ip)
            def invoke():
                return sp.run(['bash','-s','--','lan-records',tmp],input=script,
                              text=True,capture_output=True,timeout=10)
            result=invoke()
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout,'br0 10.2.0.1/24\nbr3 172.16.0.1/24\n')
            (root/'ports.conf').write_text('bad ports\n')
            self.assertNotEqual(invoke().returncode,0)
            (root/'ports.conf').unlink()
            (current/'components').write_text('invalid+invalid\n')
            self.assertNotEqual(invoke().returncode,0)

    def test_watcher_dispatches_only_due_jobs_and_supports_rollback(self):
        source=(ucg.GATEWAY/'manage').read_text()
        fakes=r'''
PLAN=$3
sleep(){ if [[ $1 != 90 ]]; then echo "wait $1"; exit 0; fi; }
python3(){
    case "$3" in
        schedule) [[ $PLAN != legacy ]] || return 1; echo "$PLAN" ;;
        delay) echo 70 ;;
        *) exit 92 ;;
    esac
}
'''
        script=source.replace('D=/data/ucg-fiber\n','D=$2\n'+fakes)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for name in ('enabled','autoupdate','manager-auto'):
                (root/name).touch()
            stub=root/'current/manage'
            stub.parent.mkdir()
            stub.write_text('#!/bin/bash\necho "$1"\n')
            stub.chmod(0o700)
            def invoke(plan):
                result=sp.run(['bash','-s','--','updates-watch',tmp,plan],input=script,
                              text=True,capture_output=True,timeout=10)
                self.assertEqual(result.returncode,0,result.stderr)
                return result.stdout.splitlines()
            self.assertEqual(invoke('900'),['wait 900'])
            self.assertEqual(invoke('apps'),['updates-daily','wait 70'])
            self.assertEqual(invoke('manager'),['manager-daily','wait 70'])
            for plan in ('both','legacy'):
                self.assertEqual(invoke(plan),['updates-daily','manager-daily','wait 70'])
            (root/'manager-auto').unlink()
            self.assertEqual(invoke('both'),['updates-daily','wait 70'])
            (root/'pending').mkdir()
            for name in ('addition','removal'):
                marker=root/'pending'/name
                marker.touch()
                result=sp.run(['bash','-s','--','updates-watch',tmp,'apps'],input=script,
                              text=True,capture_output=True,timeout=10)
                self.assertNotEqual(result.returncode,0)
                self.assertIn('App change interrupted',result.stderr)
                self.assertEqual(result.stdout,'')
                marker.unlink()

    def check_script(self,action,success=True):
        source=(ucg.GATEWAY/'manage').read_text()
        script,separator,_=source.partition('\ncase "${1:-}" in\n    trial|exercise|')
        self.assertTrue(separator)
        script+=r'''
D=$1
C=$D/current
UNITS=$D/units
REC_STATUS=$D/state
source "$2"
if [[ $BASH_VERSINFO -lt 4 ]]; then set +u; fi
if [[ $(uname) == Darwin ]]; then mv(){ command mv "$2" "$3"; }; fi
systemctl(){ echo "Unexpected systemctl $*" >&2; exit 92; }
connectivity(){ echo offline; }
recover_timer(){ echo timer; }
recover_updates(){ echo updates; }
recover_local(){ echo local; }
'''
        with tempfile.TemporaryDirectory() as tmp:
            p=sp.run(['bash','-s','--',tmp,str(ucg.GATEWAY/'on-boot')],input=script+'\n'+action,
                     capture_output=True,text=True,timeout=10,env={'PATH':os.environ['PATH']})
        self.assertEqual(p.returncode==0,success,p.stdout+p.stderr)
        self.assertNotIn('Unexpected systemctl',p.stderr)
        return p.stdout+p.stderr

    def test_only_skip_idle_repair_when_there_is_no_journal(self):
        result=self.check_script(r"""
python3(){ printf '%s\n' "$3"; }
multi_dns cache-repair
mkdir "$D/filter-recovery"
touch "$D/filter-recovery/pending"
multi_dns cache-repair
multi_dns cache-review
""")
        self.assertEqual(result.splitlines(),['cache-repair','cache-review'])

    def test_new_install_enables_one_watcher_for_both_schedules(self):
        # Exercise the actual install and unit selection without touching systemd.
        script=r'''
cd "$D"
mkdir units ui
ARCH=arm64
echo arm64 > architecture
touch on-boot versions manage SHA256SUMS updates.py updates.service open abrir
touch tailscale tailscaled tailscale.service ts_options.py
touch adguard.service dns.service panel.service panel.socket lan.py ucg-helper
printf '#!/bin/sh\nexit 0\n' > AdGuardHome
chmod +x AdGuardHome
preflight(){ :; }
check_local(){ :; }
check_addresses(){ :; }
check_ports(){ :; }
initialize_adguard(){ :; }
install_recovery(){ :; }
enable_recovery(){ :; }
install_menu_link(){ :; }
verify_release(){ :; }
link_release(){ ln -s "$1" "$C"; }
render_adguard(){ :; }
panel_status(){ :; }
place(){ cp "$1" "$2"; }
check(){ :; }
multi_dns(){ :; }
uninstall(){ echo rollback; }
systemctl(){
    echo "$*" >>events
    if [[ $1 == is-active && $3 == "$UPD" && $FAIL == yes ]]; then return 1; fi
}
D=$PWD/data
C=$D/current
if has_ag; then echo init >init.yaml; echo '1053 13000 13443' >ports.conf; fi
echo "$APPS" >components
deploy install
if [[ $TEST = 1 ]]; then
    [[ ! -e $D/autoupdate && ! -e $D/manager-auto && ! -e $UNITS/$UPD ]]
else
    [[ -f $D/autoupdate && -f $D/manager-auto && -f $UNITS/$UPD ]]
    [[ $(grep -Fxc -- "--quiet enable --now $UPD" events) == 1 ]]
    rm "$D/manager-auto"
    restore_units
    [[ -f $D/autoupdate && ! -e $D/manager-auto ]]
    rm "$D/autoupdate"
    restore_units
    [[ ! -e $D/autoupdate && ! -e $D/manager-auto ]]
fi
'''
        for app in ('adguard','tailscale','both'):
            with self.subTest(app=app):
                self.check_script('APPS='+app+'; FAIL=no\n'+script)
        self.check_script('APPS=both; TEST=1; FAIL=no\n'+script)
        failure=self.check_script('APPS=tailscale; FAIL=yes\n'+script,False)
        self.assertIn('automatic update service did not start',failure)
        self.assertIn('rollback',failure)

    def test_update_watcher_follows_the_installation_during_single_app_changes(self):
        self.check_script(r'''
mkdir "$C"
touch "$D/autoupdate"
APPS=tailscale
echo movistar > "$C/components"
if updates_needed; then exit 91; fi
APPS=movistar
echo movistar+tailscale > "$C/components"
updates_needed
[[ $APPS == movistar ]]
rm "$D/autoupdate"
touch "$D/manager-auto"
if updates_needed; then exit 91; fi
echo tailscale > "$C/components"
updates_needed
''')

    def test_watch_configuration_checks_use_shell_builtins(self):
        self.check_script(r'''
mkdir "$C"
printf '%s\n' "$SIG" > "$D/owner"
printf 'both\n' > "$C/components"
printf '1053 13000 13443\n' > "$D/ports.conf"
cat(){ exit 78; }
awk(){ exit 79; }
marked
load_apps "$C"
read_ports "$D/ports.conf"
[[ $APPS == both && $DNS_PORT == 1053 && $HTTP_PORT == 13000 && $PANEL_PORT == 13443 ]]
''')

    def test_ports_must_be_one_complete_line(self):
        for line in ('', '1053 13000 13443', '1053 13000 13443\n\n',
                     '1053 13000 13443\nextra', '1053 13000 13443\n  \n',
                     '1053 13000 13443 extra\n', '1053 13000 13000\n',
                     '53 13000 13443\n', '1053 13000 65536\n'):
            with self.subTest(line=line):
                self.check_script("printf '%s' '"+line+"' > \"$D/ports.conf\"\nread_ports \"$D/ports.conf\"",False)

    def test_missing_lan_keeps_other_apps_and_independent_updates(self):
        out=self.check_script('''
APPS=both
touch "$D/autoupdate"
echo 10.77.0.1/24 > "$D/address"
lan_records(){ echo "br5 10.78.0.1/24"; }
recover_adguard(){ check_addresses "$D"; echo unsafe; }
recover_tailscale(){ echo vpn; }
recover_filter(){ return 1; }
EXTRAS=(summary)
recover
''',False)
        for line in ('Check recovery · AdGuard DNS','vpn','local','updates','offline'):
            self.assertIn(line,out)
        self.assertNotIn('unsafe',out)

    def test_paused_dns_skips_start_and_absent_apps(self):
        out=self.check_script('''
APPS=adguard
touch "$D/lan-paused.json"
recover_adguard(){ echo healthy; }
read_ports(){ :; }
verify_files(){ :; }
ensure_definition(){ echo definition; }
recover
''')
        self.assertIn('healthy',out)
        self.assertIn('definition',out)
        self.assertNotIn('updates',out)
        self.assertNotIn('Tailscale',out)

    def test_interrupted_operation_finishes_before_reconciliation(self):
        for op,marker in (('previous','rollback'),('addition','undo'),('removal','finish')):
            out=self.check_script('''
APPS=tailscale
mkdir "$D/pending"
echo rel.old > "$D/pending/previous"
echo rel.test > "$D/pending/'''+op+'''"
check_units(){ :; }
verify_release(){ :; }
restore_previous(){ echo rollback; }
undo_addition(){ echo undo; }
finish_removal(){ echo finish; }
recover
''')
            self.assertIn(marker,out)
            self.assertNotIn('timer',out)

    def test_unknown_files_and_masks_are_never_replaced(self):
        for setup in ('echo custom > "$UNITS/app"','ln -s /dev/null "$UNITS/app"'):
            out=self.check_script('mkdir "$UNITS"\n'+setup+'\nensure_definition "$D/src" app',False)
            self.assertIn('Unmanaged file',out)

    def test_missing_identity_is_not_recreated_by_recovery(self):
        out=self.check_script('''
APPS=tailscale
verify_files(){ :; }
check_ts_conflict(){ :; }
recover
''',False)
        self.assertIn('Missing Tailscale state',out)
        self.assertNotIn('AdGuard',out)

    def test_address_inventory_is_per_check_and_rejects_ambiguous_or_missing_lans(self):
        setup=r'''
need(){ :; }
printf '%s\n' 172.24.0.1/24 >"$D/address"
printf '%s\n' 172.24.1.1/24 >"$D/extra-lans"
printf '%s\n' "172.24.0.1/24 172.24.0.0/24" >"$D/panel.conf"
printf '%s\n' "br0 172.24.0.1/24" "br1 172.24.1.1/24" >"$D/list"
lan_records(){ echo inventory; cat "$D/list"; echo read >>"$D/count"; }
check_addresses "$D"
[[ $(wc -l < "$D/count") -eq 1 ]]
'''
        self.check_script(setup)
        for change in ('echo "br2 172.24.0.1/24" >>"$D/list"',
                       'echo "br0 172.24.0.1/24" >"$D/list"',
                       'lan_records(){ return 1; }'):
            with self.subTest(change=change):
                self.check_script(setup+change+'\ncheck_addresses "$D"',False)

    def test_grouped_integrity_checks_strict_and_independent(self):
        setup=r'''
mkdir -p "$C/ui"
cd "$C"
printf alpha >unit
printf beta >ui/app.py
printf gamma >other
if [[ $(uname) == Darwin ]]; then sha256sum(){ shasum -a 256 "$@"; }; fi
sha256sum unit ui/app.py other >SHA256SUMS
printf changed >other
verify_files unit ui/app.py
'''
        self.check_script(setup)
        for change in ('echo changed >ui/app.py','rm unit','rm unit; ln -s other unit',
                       'head -1 SHA256SUMS >bad; mv bad SHA256SUMS',
                       'head -1 SHA256SUMS >>SHA256SUMS',
                       'echo "broken  unit" >>SHA256SUMS',
                       'mv SHA256SUMS pins; ln -s pins SHA256SUMS'):
            with self.subTest(change=change):
                self.check_script(setup+change+'\nverify_files unit ui/app.py',False)
