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

    def test_healthy_pass_saves_before_review_and_skips_on_bad_config(self):
        def review():
            self.assertEqual(self.backup.stat().st_mode&0o777,0o600)
            self.assertIn(b'good',self.backup.read_bytes())
        with patch.object(lan.os,'umask'),patch.object(lan,'review_cache',side_effect=review) as check:
            self.path.write_bytes(b'good')
            lan.main('save-and-review')
            self.path.write_bytes(b'invalid')
            with self.assertRaisesRegex(ValueError,'Settings changed'):
                lan.main('save-and-review')
            check.assert_called_once_with()

    def test_healthy_pass_preserves_hard_and_soft_filter_errors(self):
        with patch.object(lan.os,'umask'),patch.object(lan,'review_cache',side_effect=OSError), \
                patch('builtins.print') as report:
            lan.main('save-and-review')
            report.assert_called_once()
            self.assertIn('deferred',report.call_args.args[0])
            (self.root/'filter-recovery').mkdir()
            (self.root/'filter-recovery/pending').touch()
            with self.assertRaisesRegex(RuntimeError,'Filter recovery incomplete'):
                lan.main('save-and-review')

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
    def test_subnet_inventory_validates_the_bundled_parser_without_reading_adguard_settings(self):
        import hashlib
        hook=r'''D=$3
if [[ $OSTYPE == darwin* ]]; then sha256sum(){ shasum -a 256 "$@"; }; fi
ip(){
    case "$*" in
        '-4 -o route show table all') echo 'default dev eth0' ;;
        '-o -4 addr show scope global')
            echo '3: br0 inet 10.77.0.1/24'
            if [[ $HOSTS == yes ]]; then echo '4: service0 inet 10.77.0.4/32'; fi ;;
        *) return 1 ;;
    esac
}
HOSTS=$4
'''
        script=(ucg.GATEWAY/'manage').read_text().replace('D=/data/ucg-fiber\n',hook)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/'owner').write_text('# ucg-fiber-tools v1\n')
            (root/'ports.conf').write_text('invalid\n')
            current=root/'current'
            (current/'ui/gateway').mkdir(parents=True)
            (current/'components').write_text('both\n')
            paths=('ui/gateway/__init__.py','ui/gateway/lan.py')
            for name in paths:(current/name).write_text(name)
            checks=''.join(hashlib.sha256(n.encode()).hexdigest()+'  '+n+'\n' for n in paths)
            (current/'SHA256SUMS').write_text(checks)
            def inventory(hosts='yes'):
                return sp.run(['bash','-s','--','lan-records','--sharing',tmp,hosts],
                              text=True,capture_output=True,input=script)
            ok=inventory()
            self.assertEqual(ok.returncode,0,ok.stderr)
            self.assertEqual(ok.stdout,'br0 10.77.0.1/24\nservice0 10.77.0.4/32\n')
            for file in paths:
                (current/file).write_text('changed')
                self.assertNotEqual(inventory().returncode,0)
                self.assertEqual(inventory('no').stdout,'br0 10.77.0.1/24\n')
                (current/file).write_text(file)

    def test_recovery_report_keeps_failures_without_claiming_an_older_success(self):
        self.check_script(r'''
systemctl(){
    case "$1" in
        is-failed) [[ $failed == yes ]] ;;
        is-active|is-enabled) [[ $enabled == yes ]] ;;
        *) exit 91 ;;
    esac
}
enabled=yes
failed=yes
printf '· Offline recovery · services checked\n' > "$REC_STATUS"
out=$(recovery_status)
[[ $out == *'Last recovery failed'* && $out != *'services checked'* ]]
for names in 'Tailscale' 'AdGuard DNS HTTPS' 'startup timer updates' 'stopliga'; do
    printf '· Check recovery · %s\n' "$names" > "$REC_STATUS"
    out=$(recovery_status)
    [[ $out == *'Last recovery failed'* && $out == *"Check recovery · $names" ]]
done
printf '· Check recovery · https://private.test\n' > "$REC_STATUS"
out=$(recovery_status)
[[ $out != *private* ]]
printf '· Offline recovery · services checked\n' > "$REC_STATUS"
failed=no
out=$(recovery_status)
[[ $out == *'services checked'* && $out != *'Last recovery failed'* ]]
mv "$REC_STATUS" "$D/other"
ln -s "$D/other" "$REC_STATUS"
enabled=no
out=$(recovery_status)
[[ $out == *'use Repair'* && $out != *'services checked'* ]]
''')

    def test_alert_identity_survives_skipped_checks_but_not_a_repeat_failure(self):
        self.check_script(r'''
systemctl(){
    case "$1" in
        is-failed) [[ $failed == yes ]] ;;
        is-active|is-enabled) return 0 ;;
        *) exit 91 ;;
    esac
}
if [[ $(uname) == Darwin ]]; then
    ln(){ if [[ $1 == -fT && $2 == -- ]]; then shift 2; command ln -f "$@"; else command ln "$@"; fi; }
fi
failed=yes
alert='· Check recovery · Tailscale HTTPS'
prior=$REC_STATUS.previous
remember_recovery_alert
[[ ! -e $prior ]]
printf '%s\n' "$alert" > "$REC_STATUS"
[[ $(recovery_status) != *predates* && ! -e $prior ]]
remember_recovery_alert
remember_recovery_alert
out=$(recovery_status)
[[ $out == *'Last recovery failed'* && $out == *"$alert"* && $out == *predates* ]]
# A skipped pass may clear the unit failure without replacing its report.
failed=no
out=$(recovery_status)
[[ $out != *'Last recovery failed'* && $out == *"$alert"* && $out == *predates* ]]
# Same bytes and timestamp, but a new check. The alert is current again.
failed=yes
cp -p "$REC_STATUS" "$REC_STATUS.tmp"
mv -f "$REC_STATUS.tmp" "$REC_STATUS"
out=$(recovery_status)
[[ $out == *'Last recovery failed'* && $out == *"$alert"* && $out != *predates* ]]
remember_recovery_alert
printf '· Offline recovery · services checked\n' > "$REC_STATUS.tmp"
mv -f "$REC_STATUS.tmp" "$REC_STATUS"
failed=no
out=$(recovery_status)
[[ $out == *'services checked'* && $out != *'Check recovery'* && $out != *predates* ]]
''')

    def test_alert_hint_is_optional_and_never_follows_links(self):
        self.check_script(r'''
systemctl(){ [[ $1 != is-failed ]]; }
prior=$REC_STATUS.previous
printf '· Check recovery · HTTPS\n' > "$REC_STATUS"
TEST=1
remember_recovery_alert
[[ ! -e $prior ]]
TEST=0
ln -s "$REC_STATUS" "$prior"
out=$(recovery_status)
[[ $out == *'Check recovery · HTTPS'* && $out != *predates* ]]
rm "$prior"
ln(){ return 1; }
remember_recovery_alert
out=$(recovery_status)
[[ $out == *'Check recovery · HTTPS'* && $out != *predates* ]]
unset -f ln
mv "$REC_STATUS" "$D/other"
ln -s "$D/other" "$REC_STATUS"
remember_recovery_alert
[[ ! -e $prior && $(recovery_status) != *HTTPS* ]]
''')

    def test_batch_inventory_one_ip_call_excludes_aliases_tunnels_and_all_uplinks(self):
        source=(ucg.GATEWAY/'manage').read_text()
        fake_ip=r'''
ip() {
    [[ $* == '-4 -o -batch -' ]] || return 2
    [[ $(cat) == $'route show table all exact 0.0.0.0/0\naddr show scope global' ]] || return 3
    printf '%s\n' 'default proto static\ nexthop via 10.1.0.1 dev eth0 weight 1\ nexthop via 10.2.0.1 dev eth1 weight 2' \
        '0.0.0.0/0 dev br5 table 8' '10.77.0.0/16 dev br0' '1: eth0 inet 10.1.0.2/24' \
        '2: eth1 inet 10.2.0.2/24' '3: br0 inet 10.77.0.1/16' '4: br4@eth2 inet 172.16.0.1/24' \
        '5: br5 inet 10.4.0.1/24' '6: tun3 inet 10.5.0.1/24' '7: eth3 inet 203.0.113.1/28' \
        '8: tlprt0 inet 10.6.0.1/24' '9: wt0 inet 10.7.0.1/24' '10: teleport0 inet 10.8.0.1/24'
    [[ $FAIL != yes ]]
}
'''
        script=source.replace('D=/data/ucg-fiber\n','D=$3\nFAIL=$4\n'+fake_ip)
        with tempfile.TemporaryDirectory() as tmp:
            for mode in ('no','yes'):
                result=sp.run(['bash','-s','--','lan-records','--batch',tmp,mode],input=script,
                              text=True,capture_output=True,timeout=10)
                if mode=='no':
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual(result.stdout,'br0 10.77.0.1/16\nbr4 172.16.0.1/24\n')
                else:self.assertNotEqual(result.returncode,0)

    def test_unit_properties_are_read_together_and_must_be_complete(self):
        script=r'''
systemctl(){
    [[ $1 == show && $* == *FragmentPath* && $* == *DropInPaths* ]] || exit 91
    echo query >>"$D/calls"
    printf '%s\n' "$REPLY"
    return "$RC"
}
check_unit_files sample.service
[[ $(cat "$D/calls") == query ]]
'''
        for reply,rc,ok in [('FragmentPath=\nDropInPaths=',0,True),
                ('DropInPaths=\nFragmentPath=',0,True),
                ('DropInPaths=/etc/override.conf\nFragmentPath=',0,False),
                ('FragmentPath=/etc/something\nDropInPaths=',0,False),
                ('FragmentPath=\nFragmentPath=\nDropInPaths=',0,False),
                ('FragmentPath=',0,False),('',0,False),
                ('FragmentPath=\nDropInPaths=',1,False)]:
            with self.subTest(reply=reply,rc=rc):
                self.check_script("REPLY='"+reply+"'\nRC="+str(rc)+"\n"+script,ok)

    def test_unit_batch_matches_every_expected_unit(self):
        script="""
systemctl(){
    [[ $1 == show && $* == *"-p Id"* && $* == *"first.service second.socket"* ]] || exit 91
    echo query >>"$D/calls"
    printf '%s\\n' "$REPLY"
}
check_unit_files first.service second.socket
[[ $(cat "$D/calls") == query ]]
"""
        a='Id=first.service\nFragmentPath=\nDropInPaths='
        b='Id=second.socket\nDropInPaths=\nFragmentPath='
        for rows,ok in [([a,b],True),([b,a],False),([a],False),([a,a],False),
                ([a,b,a],False),([a,b+'unexpected'],False),([a,b+'\nId=second.socket'],False),
                ([a,b.replace('DropInPaths=','DropInPaths=/etc/override')],False),
                ([a,b.split('\n',1)[1]],False),([a,b.rsplit('\n',1)[0]],False)]:
            with self.subTest(rows=rows):
                self.check_script("REPLY='"+'\n\n'.join(rows)+"'\n"+script,ok)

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

    def test_lan_inventory_covers_vlan_names_host_addresses_and_tunnel_families(self):
        source=(ucg.GATEWAY/'manage').read_text()
        fake_ip=r'''
ip() {
    if [[ $1 == -4 ]]; then
        printf '%s\n' 'unicast default dev br4093@if200 table 43' '0.0.0.0/0 dev wan.9'
        if [[ $3 != -batch ]]; then return 0; fi
    fi
    printf '%s\n' '2: br2@if5 inet 10.77.2.1/24' '2: br2@if5 inet 10.77.2.22/32 scope global secondary' \
        '3: bond0.30@bond0 inet 192.168.213.1/24' '4: br-lab_2 inet 172.31.0.1/20' \
        '5: br4093 inet 10.77.9.1/24' '6: br4094 inet 10.78.1.1/24' '7: eth1.4@eth1 inet 10.73.1.1/24'
    for dev in tlprt0 wt0 wgclt1 wgsrv1 WG2 Tailscale0 netbird0 veth0 ZT123 ovpn1 l2tp4 wan.9 tun0 tap1 br+; do
        echo "8: $dev inet 10.77.210.1/24"
    done
}
'''
        script=source.replace('D=/data/ucg-fiber\n','D=$TEST_DIR\n'+fake_ip)
        expected=['br2 10.77.2.1/24','br2 10.77.2.22/32','bond0.30 192.168.213.1/24',
                  'br-lab_2 172.31.0.1/20','br4094 10.78.1.1/24','eth1.4 10.73.1.1/24']
        with tempfile.TemporaryDirectory() as tmp:
            for args in ([],['--batch']):
                result=sp.run(['bash','-s','--','lan-records',*args],input=script,
                              env=dict(os.environ,TEST_DIR=tmp),text=True,capture_output=True,timeout=10)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(result.stdout.splitlines(),expected)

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
            self.assertEqual(invoke('both'),[])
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
        script=script.replace('/run/ucgf-wg-dns.lock','"$D/wg.lock"')
        script=script.replace('/run/ucgf-ipv6.lock','"$D/test.lock"')
        script=script.replace('/run/ucgf-ipv6-tried','"$D/test.attempt"')
        script+=r'''
D=$1
C=$D/current
UNITS=$D/units
REC_STATUS=$D/state
source "$2"
if [[ $BASH_VERSINFO -lt 4 ]]; then set +u; fi
if [[ $(uname) == Darwin ]]; then mv(){ if [[ $1 == -T || $1 == -fT ]]; then shift; fi; command mv "$@"; }; fi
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

    def wg_steps(self,action,success=True):
        return self.check_script(r'''
mkdir -p "$C"
touch "$D/lan.json" "$D/wg-dns.json"
ln -s "$(type -P true)" "$C/AdGuardHome"
verify_files(){ :; }
check_units(){ :; }
verify_release(){ :; }
check_addresses(){ :; }
boot_base(){ :; }
flock(){ [[ $* != *' -E 73 '* ]] || return 73; }
systemctl(){ echo "$1 ${*: -1}"; }
clear_rules(){ echo detach; }
wait_rules(){ :; }
check_local_dns(){ echo local-check; }
multi_dns(){
    echo "$*" >&2
    case "$1" in
        wg-dns-plan|wg-dns-transition) if [[ ${paused:-no} != yes ]]; then echo plan; fi ;;
        wg-dns-added) echo server ;;
        wg-dns-guard) [[ ${guards:-ok} == ok ]] ;;
        wg-dns-clear) [[ ${cleanup:-ok} == ok ]] ;;
        wg-dns-settings)
            case "$2" in
                check|verify) [[ ${acl:-ok} == ok ]] ;;
                stage) touch "$D/wg-dns-pending" ;;
                commit|recover|rollback) rm "$D/wg-dns-pending" ;;
                *) exit 85 ;;
            esac ;;
        wg-dns-verify|save-config|verify) : ;;
        *) exit 86 ;;
    esac
}
'''+action,success)

    def test_wireguard_startup_restricts_clients_even_if_cleanup_is_unavailable(self):
        log=self.wg_steps('guards=missing; cleanup=failed; wg_dns_startup; test ! -f "$D/wg-dns-pending"')
        self.assertIn('wg-dns-settings stage plan',log)
        self.assertIn('wg-dns-settings commit',log)
        self.assertIn('WireGuard DNS paused',log)
        self.assertNotIn('wg-dns-settings rollback',log)

    def test_wireguard_startup_never_ignores_unknown_adguard_clients(self):
        log=self.wg_steps('guards=missing; acl=custom; wg_dns_startup',False)
        self.assertIn('wg-dns-settings check',log)
        self.assertNotIn('wg-dns-clear',log)
        self.assertNotIn('wg-dns-settings stage',log)

    def test_wireguard_paused_without_lan_retries_stale_rule_cleanup(self):
        setup='rm "$D/lan.json"; paused=yes; '
        for outcome in ('ok','failed'):
            with self.subTest(outcome=outcome):
                log=self.wg_steps(setup+'cleanup='+outcome+'; wg_dns_startup')
                self.assertIn('wg-dns-clear',log)
                self.assertLess(log.index('wg-dns-settings verify'),log.index('wg-dns-clear'))
                self.assertNotIn('wg-dns-guard',log)
                self.assertNotIn('wg-dns-settings stage',log)
                self.assertEqual('Retry WireGuard DNS cleanup' in log,outcome=='failed')
        log=self.wg_steps(setup+'acl=custom; wg_dns_startup',False)
        self.assertNotIn('wg-dns-clear',log)

    def test_wireguard_transaction_checks_dns_before_commit(self):
        log=self.wg_steps('wg_dns_manage wg-dns-set revision server; test ! -e "$D/wg-dns-pending"')
        self.assertIn('wg-dns-verify server',log)
        self.assertIn('wg-dns-settings commit',log)
        self.assertNotIn('wg-dns-settings recover',log)
        self.assertLess(log.index('wg-dns-clear'),log.index('wg-dns-settings stage'))
        self.assertLess(log.index('wg-dns-verify'),log.index('wg-dns-settings commit'))

    def test_wireguard_refuses_linked_change_marker_before_stopping_dns(self):
        log=self.wg_steps('ln -s unrelated "$D/ipv6-changed"; wg_dns_manage wg-dns-set revision server',False)
        self.assertIn('Invalid DNS change marker',log)
        self.assertNotIn('stop ucgf-',log)
        self.assertNotIn('wg-dns-settings stage',log)

    def test_wireguard_transaction_restores_after_a_failed_config_check(self):
        log=self.wg_steps('ln -sf "$(type -P false)" "$C/AdGuardHome"; wg_dns_manage wg-dns-set revision server',False)
        self.assertIn('wg-dns-settings recover',log)
        self.assertIn('Previous WireGuard DNS selection restored',log)
        self.assertNotIn('wg-dns-settings commit',log)
        self.assertNotIn('save-config',log)

    def test_teleport_probe_failure_does_not_disappear_when_lan_https_is_ready(self):
        source=(ucg.GATEWAY/'manage').read_text()
        start=source.index('        # Reuse the recovery timer and update lock.')
        stop=source.index(' ;;\n    check-lan)',start)
        check=source[start:stop]
        setup=r"""
APPS=both
DASH_ACTIVE=yes
fail_case=none
trap_dir="$D/stage"
mkdir "$D/tls" "$D/current" "$D/beta-technitium" "$D/beta-zerotier"
printf '%s\n' fake > "$D/tls/key.pem"
printf '%s\n' fake > "$D/tls/cert.pem"
printf '%s\n' '10.73.0.1/24 10.73.0.2/32,teleport@tlprt0@10.73.40.1/24@10.73.40.3/32' > "$D/panel.conf"
systemctl(){
    case $1 in
        is-active)
            if [[ $3 == "$WEB.service" && $DASH_ACTIVE == no ]]; then return 1; fi
            return 0 ;;
        is-enabled) return 0 ;;
        is-failed) return 1 ;;
        start) DASH_ACTIVE=yes ;;
        *) echo "Unexpected systemctl $*" >&2; exit 92 ;;
    esac
}
verify_files(){
    if [[ $* == lan.py ]]; then [[ $fail_case != script ]] || die 'Invalid IPv6 script'; return 0; fi
    [[ $fail_case != damaged ]] || die 'Dashboard checksum mismatch'
    [[ " $* " == *' ui/panel_access.py ui/compat.py '* ]]
}
check_addresses(){ :; }
ensure_definition(){ [[ $fail_case != unit ]] || die 'Review changed unit'; }
read_ports(){
    [[ $fail_case != ports ]] || die 'Invalid ports'
    PANEL_PORT=13443
}
panel_setup(){ touch "$1/panel.service" "$1/panel.socket"; }
mktemp(){ mkdir "$trap_dir" && echo "$trap_dir"; }
openssl(){
    [[ $fail_case != expiry || $* != *'-checkend 2592000'* ]]
}
python3(){
    case $3 in
        recover-tunnel)
            echo probe
            case $fail_case in tunnel|both|expiry|ipv6) return 1 ;; esac ;;
        validate|ready) return 0 ;;
        *) echo "Unexpected Python command" >&2; exit 92 ;;
    esac
}
recover_tailscale(){ echo vpn; [[ $fail_case != vpn ]]; }
recover_adguard(){ echo adguard; [[ $fail_case != badapp ]]; }
recover_filter(){ echo dns; [[ $fail_case != both && $fail_case != dns ]]; }
updates_needed(){ return 0; }
technitium_recover(){ echo beta1; }
zerotier_recover(){ echo beta2; }
ipv6_resume(){ echo resume6; [[ $fail_case != prefix ]]; }
trap 'echo receipt; recovery_status' EXIT
"""
        for mode,expected in [('tunnel','HTTPS'),('both','DNS HTTPS'),('expiry','HTTPS'),
                              ('none',''),('local',''),('inactive',''),('ipv6','HTTPS'),
                              ('damaged','HTTPS'),('ports','HTTPS'),('unit','HTTPS'),('dns','DNS'),
                              ('prefix','ipv6'),('script','ipv6'),('vpn','Tailscale'),('badapp','AdGuard')]:
            with self.subTest(mode=mode):
                config='fail_case='+mode+'\n'
                if mode=='inactive':config+='DASH_ACTIVE=no\n'
                if mode=='local':config+='echo "10.73.0.1/24 10.73.0.2/32" > "$D/panel.conf"\n'
                if mode in ('ipv6','prefix','script','dns','badapp','vpn'):config+='echo saved > "$D/lan6.json"\n'
                output=self.check_script(setup+config+check+'\n',success=not expected)
                detail,_,receipt=output.partition('receipt\n')
                self.assertEqual(detail.splitlines().count('resume6'),int(mode in ('ipv6','prefix','vpn')))
                for label in ('timer','vpn','adguard','dns','updates','beta1','beta2'):
                    self.assertEqual(detail.splitlines().count(label),1)
                self.assertIn('· Check recovery · '+expected if expected else '· Offline recovery · services checked',receipt)
                self.assertEqual(output.splitlines().count('probe'),int(mode not in ('local','inactive','damaged','ports','unit')))
                if mode=='expiry':self.assertIn('HTTPS certificate expires in less than 30 days',output)
                self.assertIn('updates',output)
                self.assertEqual('Check Teleport in Dashboard access' in output,
                                 mode in ('tunnel','expiry','both','ipv6'))
                if expected:
                    self.assertIn('Check recovery · '+expected,output)
                    self.assertNotIn('services checked',output)
                else:
                    self.assertIn('Offline recovery · services checked',output)
                    self.assertNotIn('Check recovery ·',output)

        for marker in ('pending','site-dns','tsdns.json'):
            with self.subTest(blocked=marker):
                output=self.check_script(setup+'touch "$D/'+marker+'"\n'+check+'\n',success=False)
                for label in ('probe','beta1','beta2','timer','vpn','dns','updates','resume6'):
                    self.assertNotIn(label,output.splitlines())

    def test_optional_workers_are_skipped_or_isolated_individually(self):
        setup=r"""
APPS=@store
technitium_recover(){ echo tried-dns; false; echo unsafe; }
zerotier_recover(){ echo tried-vpn; false; echo unsafe; }
"""
        for mode,expected in [('absent',''),('regular','technitium zerotier'),('unfinished','zerotier')]:
            with self.subTest(mode=mode):
                config=setup
                if mode!='absent':config+='mkdir "$D/beta-technitium" "$D/beta-zerotier"\n'
                if mode=='unfinished':config+='touch "$D/ipv6-pending"\n'
                output=self.check_script(config+'recover\n',success=not expected)
                self.assertNotIn('unsafe',output)
                self.assertEqual('tried-dns' in output,mode=='regular')
                self.assertEqual('tried-vpn' in output,mode!='absent')
                if expected:self.assertIn('Check recovery · '+expected,output)

    def test_interrupted_dns_change_does_not_block_independent_boot_jobs(self):
        source=(ucg.GATEWAY/'manage').read_text()
        start=source.index('        verify_files on-boot\n')
        # check_script already sourced on-boot before replacing service commands.
        entry=source[start:source.index(' ;;\n    check-lan)',start)].replace('source "$C/on-boot"',':')
        setup=r'''
APPS=both
EXTRAS=(stopliga)
mkdir "$D/beta-technitium" "$D/beta-zerotier"
touch "$D/wg-dns-pending" "$D/lan.json" "$D/panel.conf" "$D/autoupdate" "$D/manager-auto"
verify_files(){ :; }
install_menu_link(){ :; }
systemctl(){
    case "$1" in
        show) echo loaded ;;
        stop) echo "stop $2" ;;
        *) exit 92 ;;
    esac
}
multi_dns(){
    case "$*" in
        clear) echo detach ;;
        'wg-dns-settings recover')
            echo rollback
            [[ $MODE == restorable ]] || return 1
            rm "$D/wg-dns-pending" ;;
        *) exit 93 ;;
    esac
}
recover_tailscale(){ echo vpn; [[ $MODE != both ]]; }
recover_adguard(){ echo resolver; }
recover_filter(){ echo filter; }
recover_dashboard(){ echo dashboard; }
technitium_recover(){ echo beta-dns; }
zerotier_recover(){ echo beta-vpn; }
trap 'if [[ -f $REC_STATUS ]]; then cat "$REC_STATUS"; fi' EXIT
'''
        for mode in ('damaged','both','pending','restorable'):
            with self.subTest(mode=mode):
                ok=mode=='restorable'
                config='MODE='+mode+'\n'
                if mode=='pending':config+='mkdir "$D/pending"; echo rel.old > "$D/pending/previous"\n'
                output=self.check_script(setup+config+entry+'\n',ok)
                lines=output.splitlines()
                for step in ('timer','vpn','local','updates','beta-vpn','offline'):
                    self.assertEqual(step in lines,mode!='pending')
                for step in ('resolver','filter','dashboard','beta-dns'):
                    self.assertEqual(step in lines,ok)
                actions=[i for i in lines if i.startswith('stop ') or i in ('detach','rollback')]
                self.assertEqual(actions,['stop ucgf-dns.service','detach','stop ucgf-adguard.service','rollback'])
                if ok:
                    self.assertLess(lines.index('rollback'),lines.index('resolver'))
                    self.assertIn('· Offline recovery · services checked',lines)
                else:
                    self.assertIn('· Check recovery · DNS'+(' Tailscale' if mode=='both' else ''),lines)
                    self.assertNotIn('services checked',output)

    def test_healthy_recovery_groups_only_adaptive_filter_work(self):
        setup=r"""
read_ports(){ :; }
verify_files(){ :; }
check_addresses(){ :; }
render_adguard(){ echo template; }
echo template > "$D/adguard.service"
check_unit_files(){ :; }
ensure_definition(){ :; }
systemctl(){ [[ $1 == is-active ]]; }
ensure_running(){ :; }
dns_check(){ echo "probe $1"; }
curl(){ echo 401; }
multi_dns(){ echo "$1"; }
"""
        for adaptive in (True,False):
            with self.subTest(adaptive=adaptive):
                script=setup+'adaptive_memory(){ '+('true' if adaptive else 'false')+'; }\nrecover_adguard'
                output=self.check_script(script)
                before=['memory-recover','cache-repair'] if adaptive else []
                after='save-and-review' if adaptive else 'save-config'
                self.assertEqual(output.splitlines(),before+['probe udp','probe tcp',after])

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

    def test_new_install_enables_one_watcher_for_all_apps(self):
        # Exercise the actual install and unit selection without touching systemd.
        script=r'''
cd "$D"
mkdir units ui
ARCH=arm64
echo arm64 > architecture
touch on-boot versions manage SHA256SUMS updates.py updates.service open abrir
touch tailscale tailscaled tailscale.service ts_options.py netbird
install(){
    if [[ $* == "-d -m 700 -o 65534 -g 65534 $D/nb" ]]; then mkdir -m 700 "$D/nb"
    else command install "$@"; fi
}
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
parse_apps
for key in "${EXTRAS[@]}"; do
    mkdir -p local
    echo null >"init-$key.json"
    touch "local/$key.py" "local/$key.service"
done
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
        import itertools
        for app in (ucg.REGISTRY.encode(keys) for n in range(1,len(ucg.REGISTRY.keys)+1)
                    for keys in itertools.combinations(ucg.REGISTRY.keys,n)):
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
touch "$D/manager-auto"
updates_needed
APPS=movistar
echo movistar+tailscale > "$C/components"
updates_needed
[[ $APPS == movistar ]]
rm "$D/autoupdate"
touch "$D/manager-auto"
if updates_needed; then exit 91; fi
echo tailscale > "$C/components"
if updates_needed; then exit 91; fi
touch "$D/autoupdate"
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
touch "$D/autoupdate" "$D/manager-auto"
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

    def test_beta_failure_after_interrupted_change_has_a_fresh_report(self):
        out=self.check_script(r"""
APPS=tailscale
mkdir "$D/pending" "$D/beta-zerotier"
echo rel.test > "$D/pending/removal"
echo '· Offline recovery · services checked' > "$REC_STATUS"
check_units(){ :; }
verify_release(){ :; }
finish_removal(){ echo finished; }
zerotier_recover(){ return 1; }
trap 'cat "$REC_STATUS"' EXIT
recover
""",False)
        self.assertIn('finished',out)
        self.assertNotIn('timer',out)
        self.assertIn('· Check recovery · zerotier',out)
        self.assertNotIn('services checked',out)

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

    def test_ipv6_rebind_keeps_running_process_if_an_ipv4_listener_is_missing(self):
        setup=r'''
printf '%s\n' 172.24.0.1/24 >"$D/address"
printf '%s' 172.24.1.1/24 >"$D/extra-lans"
lan_records(){ echo "br0 172.24.0.1/24"; }
multi_dns(){
    case "$1" in
        ipv6-settings) [[ $2 == check ]] || exit 82 ;;
        ipv6-auto) echo '[{"dev":"br0"}]' ;;
        *) exit 83 ;;
    esac
}
flock(){ echo unexpected-lock >&2; exit 84; }
'''
        for action in ('edit','disable','resume','apply'):
            with self.subTest(action=action):
                result=self.check_script(setup+'echo previous >"$D/lan6.json"\nipv6_sync '+action+" '[{}]'",False)
                self.assertIn('IP 172.24.1.1/24 does not match exactly one available LAN',result)
                self.assertNotIn('unexpected-lock',result)
        # A pause with no IPv6 listeners needs no restart or rebind.
        self.check_script(setup+'touch "$D/test.attempt"\nipv6_sync disable\ntest ! -e "$D/test.attempt"')

    def test_initial_ipv6_skip_reports_verified_ipv4_after_missing_listener(self):
        setup=r"""
echo 172.24.0.1/24 >"$D/address"
echo 172.24.1.1/24 >"$D/extra-lans"
lan_records(){ echo "br0 172.24.0.1/24"; }
multi_dns(){
    case "$1" in
        ipv6-settings) [[ $2 == check ]] || exit 82 ;;
        ipv6-auto) echo '[{"dev":"br0"}]' ;;
        *) exit 83 ;;
    esac
}
flock(){ echo unexpected-lock >&2; exit 84; }
check_local_dns(){ echo validated; [[ $healthy == yes ]]; }
trap 'ipv6_abort initial' EXIT
ipv6_sync initial
"""
        for healthy in ('yes','no'):
            with self.subTest(healthy=healthy):
                out=self.check_script('healthy='+healthy+'\n'+setup,healthy=='yes')
                self.assertIn('Check the configured LAN addresses before retrying IPv6.',out)
                self.assertIn('validated',out)
                self.assertNotIn('unexpected-lock',out)
                self.assertNotIn('ERROR:',out)
                self.assertEqual('IPv4 is active. IPv6 could not be verified and stays with UniFi.' in out,
                                 healthy=='yes')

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
