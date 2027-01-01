"""Local diagnostics and configuration generation matrix."""
import unittest
import io
import ipaddress
import json
import tempfile
from pathlib import Path
from unittest.mock import patch
from contextlib import redirect_stdout

import compat
import ucg

REPORT = """UCG_ARCH=arm64
UCG_OS=6.0.19
UCG_NETWORK=11.1.61
UCG_EXISTS=0
UCG_BUSY=53 1053 13443 13000
UCG_LAN=br0 10.77.0.1/23
UCG_ZONE=br0 UBIOS_LAN_LOCAL_USER
UCG_LAN=br20 172.22.9.33/27
"""
HOST = ipaddress.IPv4Address("10.77.0.1")


class Compatibility(unittest.TestCase):
    def test_reference_requires_the_model_chip_and_both_versions(self):
        ref=REPORT+"UCG_MODEL=CLOUDGATEWAYFIBER\n"
        self.assertEqual(compat.Facts.parse(ref).compatibility,"Verified")
        for changed in (REPORT,ref.replace("FIBER","MAX"),ref.replace("arm64","amd64"),
                        ref.replace("6.0.19","7.0.0"),ref.replace("11.1.61","12.0.0")):
            self.assertEqual(compat.Facts.parse(changed).compatibility,"Compatible")

    def test_gateway_fiber_reports_an_external_controller_without_betas(self):
        raw=REPORT.replace("11.1.61","external")
        for model in ("UXGFIBER","GATEWAYFIBER","NEXTGENGATEWAYFIBER","UXGA6AA","UXGF"):
            with self.subTest(model=model):
                f=compat.Facts.parse(raw+f"UCG_MODEL={model}\n")
                self.assertTrue(f.external_controller)
                self.assertEqual(f.network_version,"external")
                self.assertEqual(f.compatibility,"Experimental")
                self.assertFalse(compat.beta_apps(f.arch,f.model))
        self.assertFalse(compat.Facts.parse(REPORT+"UCG_MODEL=UCGFIBER\n").external_controller)

    def test_external_controller_must_match_an_unambiguous_gateway_fiber(self):
        raw=REPORT.replace("11.1.61","external")
        external=raw+"UCG_MODEL=UXGFIBER\n"
        for report in (raw,raw+"UCG_MODEL=UCGFIBER\n",raw+"UCG_MODEL=GATEWAY\n",
                       external.replace("arm64","arm"),external.replace("6.0.19","unknown"),
                       external+"UCG_MODEL=UXGFIBER\n",external+"UCG_NETWORK=external\n",
                       external+"UCG_NETWORK=11.1.61\n",external.replace("external","11.1.61"),
                       external.replace("external","EXTERNAL"),external.replace("external","")):
            with self.subTest(report=report),self.assertRaises(ValueError):
                compat.Facts.parse(report)

    def test_ambiguous_singleton_fields_do_not_select_the_first_result(self):
        for name, a, b in [('LINK','yes yes routes dns','unknown yes routes dns'),
                           ('MODEL','UXGFIBER','UCGFIBER'),
                           ('PEER','10.77.0.2','10.77.0.3'),('NETBIRD','ready','paused'),
                           ('MOVISTAR','active','empty'),('STOPLIGA','active','empty')]:
            with self.subTest(name=name),self.assertRaises(ValueError):
                compat.Facts.parse(REPORT+f'UCG_{name}={a}\nUCG_{name}={b}\n')

    def test_diagnostics_keep_exact_fields_in_discovery_order(self):
        report=REPORT.replace("UCG_BUSY=53 1053 13443 13000","UCG_BUSY=")
        report+=("UCG_ARCH_HINT=amd64\n UCG_ARCH=amd64\nUCG_BUSY\nUCG_BUSY_COUNT=9\n"
                 "UCG_PANEL_CLIENT=br20 172.22.9.34\nUCG_LAN=br3 10.77.0.1/23\n"
                 "UCG_PANEL_CLIENT_EXTRA=ignored\nUCG_UNKNOWN=UCG_PANEL_CLIENT=ignored\n"
                 "UCG_PANEL_CLIENT\nUCG_PANEL_CLIENT=\nUCG_MODEL=lab=one\n"
                 "UCG_ZONE=br0 UBIOS_LAN_LOCAL_USER\nUCG_PANEL_CLIENT=invalid=value\n"
                 "UCG_PANEL_CLIENT=br0 10.77.0.3\nUCG_PANEL_CLIENT=br20 172.22.9.34")
        facts=compat.Facts.parse(report.replace("\n","\r\n"))
        self.assertEqual(facts.neighbours,("br20 172.22.9.34","","invalid=value",
                                           "br0 10.77.0.3","br20 172.22.9.34"))
        self.assertEqual(facts.model,"lab=one")
        self.assertEqual(facts.busy,set())
        self.assertEqual(facts.addresses["10.77.0.1/23"],["br0","br3"])
        self.assertIsNone(facts.zones["br0"])

    def test_empty_or_identical_duplicates_remain_ambiguous(self):
        for extra in ("UCG_BUSY=\n","UCG_ARCH=arm64\n","UCG_PEER=\nUCG_PEER=\n"):
            with self.subTest(extra=extra),self.assertRaises(ValueError):
                compat.Facts.parse(REPORT+extra)

    def test_platform_match(self):
        for arch in compat.PLATFORMS:
            self.assertEqual(compat.Facts.parse(REPORT.replace("arm64", arch)).arch, arch)
            self.assertEqual(len(compat.artifacts(arch)), 2)
            for url, digest, entries in compat.artifacts(arch).values():
                self.assertRegex(digest, r"^[0-9a-f]{64}$")
                self.assertTrue(url.startswith("https://"))
                self.assertTrue(entries)
            binary = ucg.ROOT / "helper" / ("ucg-" + arch)
            ucg.verified(binary, compat.PLATFORMS[arch].helper_digest)
            for target in compat.PLATFORMS:
                if target != arch:
                    with self.assertRaises(ValueError):
                        compat.check_binary(binary.read_bytes()[:64], target, 'helper')
            compat.check_binary(binary.read_bytes()[:64], arch, 'helper')

    def test_incomplete_or_ambiguous_info(self):
        for output in (REPORT + REPORT, "", REPORT.replace("arm64", "mips"), REPORT.replace("6.0.19", "6.0.bad"),
                       REPORT.replace("11.1.61", "unknown"), REPORT.replace("UCG_BUSY", "OTHER"),
                       REPORT.replace("UCG_NETWORK", "MISSING"), REPORT.replace("br0", "../not-a-device")):
            with self.assertRaises(ValueError):
                compat.Facts.parse(output)

    def test_legacy_zone_patterns_cannot_grant_access_to_a_lan(self):
        for pattern in ('tlprt+', 'br+', 'br20+', 'wg+', '+', 'a'*14+'+'):
            with self.subTest(pattern=pattern):
                facts=compat.Facts.parse(REPORT+f'UCG_ZONE={pattern} UBIOS_LAN_LOCAL_USER\n')
                self.assertEqual(facts.zones,{'br0':'UBIOS_LAN_LOCAL_USER'})
                self.assertNotIn('br20',facts.zones)
        for record in ('br+1', 'br++', 'br@x+', 'a'*15+'+', 'a'*16, 'br/2', ''):
            with self.subTest(record=record), self.assertRaisesRegex(ValueError,'Unknown local zone'):
                compat.Facts.parse(REPORT+f'UCG_ZONE={record} UBIOS_LAN_LOCAL_USER\n')
        with self.assertRaisesRegex(ValueError,'Unknown local zone'):
            compat.Facts.parse(REPORT+'UCG_ZONE=tlprt+ UBIOS_WAN_LOCAL_USER\n')
        with self.assertRaisesRegex(ValueError,'Invalid interface'):
            compat.Facts.parse(REPORT+'UCG_LAN=br+ 10.77.1.1/24\n')

    def test_lan_matching(self):
        f = compat.Facts.parse(REPORT)
        self.assertEqual(str(f.resolve("auto", HOST)), "10.77.0.1/23")
        self.assertEqual(str(f.resolve(compat.lan("172.22.9.33/27"), HOST)), "172.22.9.33/27")
        for value in (compat.lan("10.77.0.1/24"), compat.lan("10.77.0.2/23")):
            with self.assertRaises(ValueError):
                f.resolve(value, HOST)
        with self.assertRaises(ValueError):
            f.resolve("auto", ipaddress.IPv4Address("192.168.1.1"))
        with self.assertRaises(ValueError):
            compat.Facts.parse(REPORT + "UCG_LAN=br30 10.77.0.1/23\n").resolve("auto", HOST)

    def test_prefixes(self):
        for value in ["192.168.9.1/24","172.16.0.1/12","10.0.0.1/8","10.0.0.2/30"]:
            self.assertEqual(str(compat.lan(value)), value)
        for value in ["100.64.1.1/24", "192.168.1.0/24", "192.168.1.255/24",
                      "172.32.0.1/16", "10.0.0.1/31", "fe80::1/64", "10.0.0.1/32"]:
            with self.assertRaises(ValueError):
                compat.lan(value)

    def test_wide_lan_requires_narrow_sources(self):
        a = compat.lan("10.0.0.1/8")
        with self.assertRaises(ValueError):
            ucg.config("hash", a)
        cfg = ucg.config("hash", a, origins=['10.55.2.0/24'])
        self.assertIn(b'10.55.2.0/24',cfg)
        self.assertNotIn(b'10.0.0.0/8',cfg)

    def test_collision_policy(self):
        self.assertEqual(compat.choose_ports((None,)*3, {1053,1054,13000,13443}, True), (1055,13001,13444))
        self.assertEqual(compat.choose_ports((None,1053,None), set(), True), (1054,1053,13443))
        for requested, busy, panel in [((1053,None,None),{1053},True), ((1053,1053,None),set(),False),
                              ((None,None,14443),set(),False), ((None,None,None),set(range(1053,1181)),True)]:
            with self.assertRaises(ValueError):
                compat.choose_ports(requested,busy,panel)
        for value in ("0", "53", "08080", "10.5", "13000;ls", "-1", 65536):
            with self.assertRaises(ValueError):
                compat.port(value)

    def test_dns_access_and_upstreams(self):
        a, b = map(compat.lan, ("10.77.0.1/23","172.22.9.33/27"))
        cfg = ucg.config("hash",a,extra=[b],origins=["10.77.1.33","172.22.9.32/27"],
                         ports=(1054,13001,13444),upstreams=["10.77.0.10","https://1.1.1.1/dns-query"]).decode()
        self.assertIn('address: 127.0.0.1:13001',cfg)
        self.assertIn("port: 1054", cfg)
        self.assertIn('["127.0.0.1", "10.77.0.1", "172.22.9.33"]',cfg)
        self.assertIn('["127.0.0.1/32", "10.77.1.33/32", "172.22.9.32/27"]',cfg)
        for kw in (dict(extra=[a]), dict(origins=["10.77.0.1"]),dict(origins=["10.1.1.1"]),
                   dict(extra=[b],zones=["local.test=172.22.9.33"]),dict(upstreams=["10.77.0.1"]),
                   dict(upstreams=["http://yourdomain.com"]),dict(upstreams=["127.0.0.1"])):
            with self.assertRaises(ValueError):
                ucg.config("hash",a,**kw)

    def test_no_overlapping_announcements(self):
        with self.assertRaises(ValueError):
            compat.advertised(["10.2.0.0/16", "10.2.1.0/24"])

    def test_plan_never_writes(self):
        with patch.object(ucg,"execute",return_value=compat.Facts.parse(REPORT)) as remote, \
             patch.object(ucg,"credentials") as pw, patch.object(ucg,"package") as pkg, \
             patch.object(ucg,"upload") as put, redirect_stdout(io.StringIO()) as out:
            ucg.main(["--host",str(HOST),"--ssh-port","2222","plan","--lan","auto","--panel-from","10.77.1.33"])
            self.assertIn("13444",out.getvalue())
            self.assertIn("2222",remote.call_args.args[0])
            self.assertEqual(remote.call_count,1)
            pw.assert_not_called()
            pkg.assert_not_called()
            put.assert_not_called()

    def test_existing_protected_before_password(self):
        f=compat.Facts.parse(REPORT.replace("EXISTS=0","EXISTS=1"))
        with patch.object(ucg,"execute",return_value=f), patch.object(ucg,"credentials") as pw, \
             patch.object(ucg,"upload") as put:
            for a in ('install','trial'):
                with self.assertRaises(ValueError):
                    ucg.main([a])
            pw.assert_not_called()
            put.assert_not_called()

    def test_unavailable_platform_never_uploaded(self):
        proc = ucg.sp.CompletedProcess([],1,stdout=b"")
        with patch.object(ucg.sp,"run",return_value=proc), patch.object(ucg,"upload") as put:
            with self.assertRaises(ValueError):
                ucg.main(["install"])
            put.assert_not_called()

