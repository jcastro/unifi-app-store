"""Run real identification functions with simulated system responses."""
import subprocess
import unittest
import shutil
import os
import tempfile
from pathlib import Path

import ucg


@unittest.skipUnless(shutil.which("bash"), "Bash required")
class Identification(unittest.TestCase):
    def probe(self, operation="platform", *, cwd=None, **overrides):
        text = (ucg.GATEWAY / 'manage').read_text()
        block = text[text.index("platform() {"):text.index("check_units() {")]
        block+=text[text.index("doctor() {"):text.index("panel_networks() {")]
        block+=text[text.index("connectivity() {"):text.index("remember_recovery_alert() {")]
        block+=text[text.index("startup_check() {"):text.index("restore_units() {")]
        block+=text[text.index("check_local() {"):text.index("addition_paths() {")]
        # Extract only read-only diagnostics. Simulate
        # root, Linux, /data and systemd without local privileges.
        block = (block.replace("$EUID", "0").replace("-d /data", "-d /")
                 .replace("-d /run/systemd/system", "-d /").replace("-w /data", "-w /tmp"))
        stub = r'''
set -eu
die() { echo "$*"; exit 1; }
log() { echo "· $*"; }
need() { :; }
uname() { if [[ $1 == -m ]]; then echo "$CHIP"; else echo Linux; fi; }
ubnt-device-info() {
    if [[ $1 == model ]]; then echo "$MODEL"; return "${MODEL_RC:-0}"; fi
    echo "$FW"; return "${FW_RC:-0}"
}
dpkg-query() {
    shift 2
    [[ $# == 3 && $* == 'unifi-native unifi unifi-network' ]] || return 2
    if [[ $PKG == none ]]; then return "${DB_RESULT:-1}"; fi
    for package in "$@"; do
        if [[ $package == "$PKG" ]]; then echo "$STATUS $NET"
        elif [[ $package == unifi ]]; then echo "deinstall ok config-files 10.1.0"
        elif [[ -n ${SECOND:-} ]]; then echo "hold ok installed $SECOND"; fi
    done
    return "${DB_RESULT:-1}"
}
systemctl() { echo "systemd ${SYSTEMD:-252}"; }
findmnt() { echo "$MOUNT_OPTS"; }
ss() { echo 'ESTAB 0 0 test:1234 peer:8883'; }
curl() { return "${WEB_RESULT:-0}"; }
ip() { echo 'default route'; }
external_rules() { echo 'local rule'; }
sha256sum() { if [[ $# == 0 ]]; then cat >/dev/null; fi; printf '%064d  placeholder\n' 0; }
boot_base() { platform boot; }
marked() { [[ ${INSTALLED:-0} == 1 ]]; }
preflight() { platform; }
load_apps() { :; }
menu_features() { echo 'manager'; }
app_modes() { :; }
busy() { echo 53; }
has_ag() { return 0; }
panel_networks() { echo 'UCG_LAN=br0 10.77.0.1/24'; }
verify_files() { echo "verify $*"; }
python3() {
    if [[ $1 == -IBSc ]]; then command python3 "$@"; else
        echo "command $*"
        return "${IDENTITY_RESULT:-0}"
    fi
}
D=${TEST_ROOT:-/dev/null/test}
C=$D/current APPS=both EXTRAS=(stopliga netbird movistar)
'''
        fake = dict(CHIP="aarch64", MODEL="UniFi Cloud Gateway Fiber", FW="6.0.19",
                    PKG="unifi-native", STATUS="install ok installed", NET="11.1.61-38169-1", MOUNT_OPTS="rw,noatime")
        fake.update(overrides)
        proc = subprocess.run(["bash","-s"], input=stub+block+"\n"+operation+"\n", capture_output=True,
                              text=True, cwd=cwd, env={"PATH": os.environ["PATH"], **fake}, timeout=5)
        return proc.returncode, proc.stdout + proc.stderr

    def test_gateway_families(self):
        for m in ("UCG-Fiber", "Cloud Gateway Max", "UniFi Cloud Gateway Ultra","UDM-Pro",
                  "UniFi Dream Router 7","UniFi Express 7","Dream Machine SE", "UniFi Dream Wall","EFG"):
            rc,out=self.probe(MODEL=m)
            self.assertEqual(rc,0,out)

    def test_external_fiber_diagnostics_and_boot(self):
        for model in ("UXG-Fiber", "UniFi UXG Fiber", "Gateway Fiber", "UniFi Gateway Fiber", "UXGA6AA"):
            with self.subTest(model=model):
                rc,out=self.probe("platform boot; connectivity",MODEL=model,PKG="none",MOUNT_OPTS="ro")
                self.assertEqual(rc,0,out)
                self.assertIn("Firmware 6.0.19 · Network external",out)
                self.assertIn("UCG_LINK=unknown yes ",out)
                self.assertNotIn("UCG_LINK=yes",out)
                self.assertNotIn("external controller",out)
                rc,out=self.probe("connectivity status",MODEL=model,PKG="none",WEB_RESULT="1")
                self.assertEqual(rc,0,out)
                self.assertIn("· UniFi Network · external controller\nUCG_LINK=unknown unknown ",out)
        rc,out=self.probe("connectivity status")
        self.assertEqual(rc,0,out)
        self.assertTrue(out.startswith("UCG_LINK=yes yes "),out)
        rc,out=self.probe("connectivity standalone",MODEL="UXG-Fiber",MODEL_RC="1")
        self.assertEqual(rc,0,out)
        self.assertTrue(out.startswith("UCG_LINK=unknown yes "),out)

    def test_gateway_fiber_end_to_end_diagnostics(self):
        for installed in ("0","1"):
            for model,expected in (("UniFi Gateway Fiber","GATEWAYFIBER"),("UXG-Fiber","UXGFIBER"),
                                   ("UniFi NeXt-Gen Gateway Fiber","NEXTGENGATEWAYFIBER"),
                                   ("UXGA6AA","UXGA6AA"),("UXGF","UXGF")):
                with self.subTest(model=model,installed=installed):
                    rc,out=self.probe("doctor",MODEL=model,PKG="none",FW="4.1.10",INSTALLED=installed)
                    self.assertEqual(rc,0,out)
                    f=ucg.Facts.parse(out)
                    self.assertTrue(f.external_controller)
                    self.assertEqual(f.existing,installed=="1")
                    self.assertEqual(f.model,expected)
                    self.assertEqual(f.os_version,"4.1.10")
                    self.assertEqual(f.link[:2],("unknown","yes"))
                    self.assertEqual(f.addresses,{"10.77.0.1/24":["br0"]})

    def test_gateway_fiber_firmware_versions(self):
        full="UXGA6AA.ipq9574.v4.1.10.c7664cb.250205.1446"
        for fw in (full,"UBNT"+full,"4.1.10","4.1.10-7342","4.1.10.7342"):
            with self.subTest(fw=fw):
                rc,out=self.probe(MODEL="UXG-Fiber",PKG="none",FW=fw)
                self.assertEqual(rc,0,out)
                self.assertIn("Firmware 4.1.10 · Network external",out)
        for fw in (full+"-rc",full.replace("UXGA6AA","UXGA6AB"),full.replace("ipq9574","ipq9999"),
                   full.replace("c7664cb","broken"),full.replace("v4.1.10","v4.1"),
                   "v4.1.10","Firmware: "+full,"UBNT4.1.10","UBNT"+full.replace("UXGA6AA","UCGF")):
            with self.subTest(fw=fw):
                self.assertNotEqual(self.probe(MODEL="UXG-Fiber",PKG="none",FW=fw)[0],0)
        self.assertNotEqual(self.probe(FW=full)[0],0)

    def test_external_fiber_keeps_platform_checks(self):
        for change in (dict(MODEL="UCG-Fiber"),dict(MODEL="UniFi Cloud Gateway Fiber"),
                       dict(MODEL="UXG-Fiber-RevB"),dict(MODEL="UXGA6AB"),dict(MODEL="UXG-Max"),
                       dict(MODEL="UXG-Fiber!"),dict(MODEL="Gateway Fiber Pro"),dict(MODEL="UniFi NeXt-Gen Gateway Max"),
                       dict(MODEL_RC="1"),dict(FW_RC="1"),
                       dict(CHIP="armv7l"),dict(CHIP="x86_64"),dict(FW="bad"),
                       dict(DB_RESULT="2"),dict(MOUNT_OPTS="rw,noexec"),dict(MOUNT_OPTS="ro"),
                       dict(SYSTEMD="242"),dict(PKG="unifi"),dict(PKG="unifi",NET="bad"),
                       dict(PKG="unifi",STATUS="install ok unpacked")):
            with self.subTest(change=change):
                self.assertNotEqual(self.probe(**dict({"MODEL":"UXG-Fiber","PKG":"none"},**change))[0],0)
        self.assertEqual(self.probe(MODEL="UXG-Fiber",PKG="absent")[0],0)

    def test_stopliga_start_checks_management_mode_after_verifying_files(self):
        for model,package,app,mode in (("UXG-Fiber","none","stopliga","external"),
                                       ("UCG-Fiber","unifi","stopliga","local"),
                                       ("UXG-Fiber","none","netbird",""),
                                       ("UXG-Fiber","none","movistar","")):
            with self.subTest(model=model,app=app):
                rc,out=self.probe("startup_check local "+app,MODEL=model,PKG=package,IDENTITY_RESULT="1")
                self.assertEqual(rc!=0,bool(mode),out)
                self.assertEqual("command " in out,bool(mode),out)
                if mode:
                    self.assertIn("verify local/stopliga.py local/stopliga.service\n"
                                  "command -IB /dev/null/test/current/local/stopliga.py --identity "+mode,out)
                    rc,out=self.probe("startup_check local stopliga",MODEL=model,PKG=package)
                    self.assertEqual(rc,0,out)

    def test_stopliga_preflight_checks_the_actual_candidate_and_settings(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve()
            (root/'apps').mkdir()
            (root/'local').mkdir()
            for name in ('init-stopliga.json','apps/stopliga.json','local/stopliga.py','local/stopliga.service'):
                (root/name).write_text('null\n')
            for model,pkg,mode in (("UCG-Fiber","unifi","local"),("UXG-Fiber","none","external")):
                for action in ('install','trial','update'):
                    with self.subTest(model=model,action=action):
                        rc,out=self.probe("platform; EXTRAS=(stopliga); check_local "+action,
                                          cwd=root,TEST_ROOT=str(root),MODEL=model,PKG=pkg,IDENTITY_RESULT="1")
                        self.assertNotEqual(rc,0,out)
                        settings=root/('apps/stopliga.json' if action=='update' else 'init-stopliga.json')
                        self.assertIn(f"command -IB local/stopliga.py --identity {mode} {settings}",out)
                        self.assertNotIn("StopLiga settings checked",out)

    def test_numeric_software_is_not_locked_to_the_reference(self):
        for fw,network in (("4.1.12","9.2.4"),("6.0.20.9221","1:12.0.6-44455-1"),
                           ("8.0.0-123","15.0.0")):
            rc,out=self.probe(FW=fw,NET=network)
            self.assertEqual(rc,0,out)
            self.assertIn("UniFi OS "+'.'.join(fw.split('-')[0].split('.')[:3]),out)
            self.assertIn("Network "+network.split(':')[-1].split('-')[0],out)

    def test_architecture(self):
        for chip,name in (("x86_64","amd64"),("armv7l","arm"),("armv8l","arm"),("aarch64","arm64")):
            rc,out=self.probe(CHIP=chip)
            self.assertEqual(rc,0,out)
            self.assertIn(f"Linux {name} ·",out)

    def test_package_variants(self):
        for pkg in ("unifi", "unifi-native", "unifi-network"):
            rc,out=self.probe(PKG=pkg,NET="1:11.1.61-49001-1",STATUS="hold ok installed")
            self.assertEqual(rc,0,out)

    def test_one_package_scan_accepts_missing_aliases_and_rejects_conflicts(self):
        self.assertEqual(self.probe(SECOND="11.1.61")[0],0)
        self.assertNotEqual(self.probe(SECOND="11.1.62")[0],0)
        self.assertNotEqual(self.probe(SECOND="invalid")[0],0)
        self.assertNotEqual(self.probe(DB_RESULT="2")[0],0)

    def test_reject_incompatible(self):
        for override in (dict(CHIP="mips"),dict(MODEL="UniFi Switch 8"),dict(PKG="absent"),
                         dict(MODEL="UCG Fiber\nUCG_NETWORK=external"),
                         dict(FW="6.0.x"),dict(SYSTEMD="242"),dict(FW=""),dict(NET="11.1..61"),
                         dict(NET=""),dict(NET="11.1.61-rc1"),dict(STATUS="deinstall ok config-files"),
                         dict(MOUNT_OPTS="ro"),dict(MOUNT_OPTS="rw,noexec,nosuid")):
            with self.subTest(**override):
                self.assertNotEqual(self.probe(**override)[0],0)

