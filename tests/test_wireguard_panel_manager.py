"""Offline shell boundary checks for optional dashboard peers."""
import os
from pathlib import Path
import subprocess as sp
import tempfile
import unittest

from compat import Facts

ROOT = Path(__file__).resolve().parents[1]
MANAGER = (ROOT / 'gateway/manage').read_text()
BOOT = (ROOT / 'gateway/on-boot').read_text()
IDENTITY = 'ab' * 32
PEER = '172.24.1.2/32'
RECORD = f'wgsrv1 {PEER} {IDENTITY}'
LAN = '10.73.0.2/32'
POLICY = f'{LAN},wireguard@wgsrv1@{IDENTITY}@{PEER}'
REPORT = """UCG_ARCH=arm64
UCG_OS=6.0.19
UCG_NETWORK=11.1.61
UCG_EXISTS=1
UCG_APPS=adguard
UCG_BUSY=53
"""


def function(name, source=MANAGER):
    start = source.index(name + '() {')
    return source[start:source.index('\n}', start) + 2] + '\n'


class DashboardManager(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root/'current/ui').mkdir(parents=True)
        (self.root/'current/ui/panel_access.py').touch()
        (self.root/'panel.conf').write_text('10.73.0.1/24 ' + POLICY + '\n')

    def shell(self, script, **kwargs):
        return sp.run(['bash', '-euo', 'pipefail', '-c', script], text=True, timeout=10,
                      capture_output=True, cwd=self.root, env=dict(PATH=os.environ['PATH'],
                      D=str(self.root), C=str(self.root/'current'), RECORD=RECORD, **kwargs))

    def inventory(self, devices='tlprt0 wgsrv1', fail=''):
        script = function('lan_records') + function('panel_networks') + r"""
ip(){
    if [[ $1 == -4 ]]; then echo 'default dev eth0'
    else printf '%s\n' '1: br0 inet 10.73.0.1/24' '2: wgsrv1 inet 172.24.1.1/24'; fi
}
iptables(){
    printf '%s\n' '-A UBIOS_INPUT_USER_HOOK -i br0 -j UBIOS_LAN_LOCAL_USER' \
        '-A UBIOS_INPUT_USER_HOOK -i wgsrv1 -j UBIOS_CUSTOM8_LOCAL_USER'
}
wg(){ [[ $* == 'show interfaces' ]] || return 1; echo "$DEVICES"; [[ $FAIL != wg ]]; }
verify_files(){ [[ $* == 'ui/gateway/__init__.py ui/gateway/lan.py' && $FAIL != manifest ]]; }
timeout(){ [[ $1 == 4 ]] || return 1; shift; "$@"; }
python3(){
    case $3 in
        teleport) echo 'UCG_PANEL_TELEPORT=tlprt0 10.72.0.1/24' ;;
        wireguard) echo "UCG_PANEL_WIREGUARD=$RECORD" ;;
        *) return 1 ;;
    esac
    [[ $FAIL != "$3" ]]
}
panel_networks
"""
        result = self.shell(script, DEVICES=devices, FAIL=fail)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('UCG_ZONE=wgsrv', result.stdout)
        facts = Facts.parse(REPORT + result.stdout)
        self.assertEqual(facts.addresses, {'10.73.0.1/24': ['br0']})
        self.assertEqual(facts.zones, {'br0': 'UBIOS_LAN_LOCAL_USER'})
        self.assertFalse(facts.wg_dns)
        self.assertNotIn(IDENTITY, repr(facts))
        return facts

    def test_inventory_does_not_depend_on_dns_or_teleport(self):
        for devices in ('wgsrv1', 'wgclt2 wgsrv1 tlprt0', 'tlprt0\nwgsrv1'):
            with self.subTest(devices=devices):
                facts = self.inventory(devices)
                self.assertEqual(facts.panel_wireguard, (RECORD,))
                self.assertEqual(bool(facts.teleport), 'tlprt0' in devices)
        old = Facts.parse(REPORT + 'UCG_ZONE=wgsrv1 UBIOS_LAN_LOCAL_USER\n')
        self.assertFalse(old.zones)
        self.assertEqual(old.panel_wireguard, ())

    def test_no_partial_or_unrelated_interface_discovery(self):
        for fail in ('wg', 'manifest', 'wireguard', 'teleport'):
            with self.subTest(fail=fail):
                facts = self.inventory(fail=fail)
                self.assertEqual(bool(facts.panel_wireguard), fail == 'teleport')
                self.assertEqual(bool(facts.teleport), fail not in ('teleport', 'wg'))
        self.assertFalse(self.inventory('wg0 wgclt0 xwgsrv1 wgsrv1x wgsrv12345678901').panel_wireguard)
        (self.root/'panel.conf').unlink()
        self.assertFalse(self.inventory().panel_wireguard)

    def test_status_omits_peer_identity(self):
        result = self.shell(function('panel_status') + """
panel_ready(){ :; }
openssl(){ :; }
log(){ echo "$*"; }
PANEL_PORT=13443
panel_status
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'{LAN},WireGuard {PEER}', result.stdout)
        self.assertNotIn(IDENTITY, result.stdout)

    def test_rollback_requires_support_only_while_opted_in(self):
        folder = self.root/'old/ui'
        folder.mkdir(parents=True)
        old = folder/'panel_access.py'
        old.write_text("SUFFIX = ',teleport@'\n")
        start = MANAGER.index('    if has_ag && [[ -f $D/panel.conf && ! -f $D/$prev/ui/panel_access.py')
        end = MANAGER.index('    if has_ag && [[ -f $D/lan.json', start)
        script = 'has_ag(){ :; }\ndie(){ echo "$*"; exit 1; }\nprev=old\n' + MANAGER[start:end]
        result = self.shell(script)
        self.assertEqual(result.returncode, 1)
        self.assertIn('Remove WireGuard', result.stdout)
        old.write_text("WG_SUFFIX = ',wireguard@'\n")
        self.assertEqual(self.shell(script).returncode, 0)
        old.write_text('')
        (self.root/'panel.conf').write_text('10.73.0.1/24 ' + LAN + '\n')
        self.assertEqual(self.shell(script).returncode, 0)

    def test_recovery_checks_only_opted_in_dashboard(self):
        (self.root/'tls').mkdir()
        for filename in ('cert.pem','key.pem'):
            (self.root/'tls'/filename).write_text('fixture')
        script = function('recover_dashboard', BOOT) + r"""
read_ports(){ PANEL_PORT=13443; }
verify_files(){ :; }
systemctl(){ [[ $1 == is-active ]]; }
check_addresses(){ :; }
mktemp(){ mkdir "$D/tmp"; echo "$D/tmp"; }
panel_setup(){ touch "$1/panel.service" "$1/panel.socket"; }
ensure_definition(){ :; }
ensure_running(){ :; }
log(){ echo "$*"; }
panel_status(){ echo 'LAN OK'; }
python3(){
    case $3 in
        validate) : ;;
        recover-tunnel) echo "check $4"; return "$RESULT" ;;
        *) return 2 ;;
    esac
}
AG=adguard
WEB=panel
recover_dashboard
"""
        for status in (0,1):
            result = self.shell(script, RESULT=str(status))
            self.assertEqual(result.returncode, status, result.stderr)
            self.assertIn('check 13443', result.stdout)
            self.assertIn('LAN OK', result.stdout)
            self.assertEqual('Check WireGuard' in result.stdout, bool(status))
        (self.root/'panel.conf').write_text('10.73.0.1/24 ' + LAN + '\n')
        result = self.shell(script, RESULT='1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'LAN OK')
