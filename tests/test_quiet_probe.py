"""Preserve local AdGuard preferences on upgrades."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from gateway import lan
import ucg

CONFIG="""dns:
  ratelimit: 0
querylog:
  ignored:
    - private.test
    - 'another.test'
  enabled: false
  ignored_enabled: true
statistics:
  ignored: []
  enabled: true
  ignored_enabled: false
user_rules:
  - '||dns-healthcheck.test^'
"""


class FilterCheck(unittest.TestCase):
    def check_reply(self, fragments, *, tcp=True):
        with patch.object(lan.os,'urandom',return_value=b'ID'),patch.object(lan.socket,'socket') as factory:
            sock=factory.return_value.__enter__.return_value
            sock.recv.side_effect=fragments
            lan.probe('127.0.0.1',1053,tcp)

    answer=(b'ID\x81\x80\0\1\0\1\0\0\0\0\x0fdns-healthcheck\x04test\0\0\1\0\1'
            b'\xc0\x0c\0\1\0\1\0\0\0\1\0\4\0\0\0\0')

    def test_fragmented_dns_answer_and_length(self):
        a=self.answer
        self.check_reply([b'\0',bytes([len(a)]),a[:7],a[7:34],a[34:]])
        self.check_reply([a],tcp=False)

    def test_short_or_truncated_answers_cannot_confirm_filtering(self):
        a=self.answer
        for reply in ([b'\0',b''],[b'\0\x37',a,b''],[b'\xff\xff']):
            with self.assertRaises(ValueError):
                self.check_reply(reply)
        with self.assertRaises(ValueError):
            self.check_reply([a[:2]+b'\x83'+a[3:]],tcp=False)

    def test_slow_fragments_share_the_original_read_deadline(self):
        with patch.object(lan.time,'monotonic',side_effect=[0,0.1,1.1,1.4]), \
                self.assertRaisesRegex(ValueError,'timed out'):
            self.check_reply([b'\0',b'\x36',self.answer])


class QuietProbe(unittest.TestCase):
    def test_seeded_ignore_list_and_last_line_without_newline(self):
        raw=('user_rules:\n'+'  - ||example.test^\n'*5000+
             'querylog:\n  ignored: [dns-healthcheck.test]\nstatistics:\n  enabled: true')
        new=lan.quiet_probe(raw)
        self.assertEqual(new.count(lan.PROBE_NAME),2)
        self.assertEqual(new.count('||example.test^'),5000)
        self.assertIn('  enabled: true\n  ignored_enabled: true\n',new)
        self.assertEqual(lan.quiet_probe(new),new)

    def test_duplicate_or_ambiguous_sections_leave_config_untouched(self):
        for extra in ('querylog: {}\n','statistics:\n','querylog: &alias\n'):
            with self.assertRaises(ValueError):lan.quiet_probe(CONFIG+extra)

    def test_upgrade_legacy_name(self):
        old=CONFIG.replace('dns-healthcheck.test','ucg-block.test').replace('private.test','ucg-block.test')
        new=lan.quiet_probe(old)
        self.assertNotIn('ucg-block.test',new)
        self.assertEqual(new.count('dns-healthcheck.test'),3)
        self.assertIn("'||dns-healthcheck.test^'",new)
        self.assertEqual(lan.quiet_probe(new),new)

    def test_seed(self):
        for trial in (False,True):
            raw=ucg.config('',trial=trial).decode()
            self.assertEqual(raw.count('  ignored: [dns-healthcheck.test]'),2)
            self.assertEqual(raw.count('  ignored_enabled: true'),2)
            self.assertIn("'||dns-healthcheck.test^'",raw)

    def test_upgrade(self):
        expected=CONFIG.replace('  ignored: []','  ignored:').replace('  ignored:\n','  ignored:\n    - dns-healthcheck.test\n')
        expected=expected.replace('ignored_enabled: false','ignored_enabled: true')
        self.assertEqual(lan.quiet_probe(CONFIG),expected)
        self.assertEqual(lan.quiet_probe(expected),expected)

    def test_missing_fields(self):
        raw='querylog:\n  enabled: false\nstatistics:\n  enabled: false\n'
        result=lan.quiet_probe(raw)
        self.assertEqual(result.count('ignored_enabled: true'),2)
        self.assertEqual(result.count('  enabled: false'),2)

    def test_json(self):
        raw=json.dumps(dict(querylog=dict(ignored=['keep.test']),statistics=dict(enabled=False)))
        cfg=json.loads(lan.quiet_probe(raw))
        self.assertEqual(cfg['querylog']['ignored'],['keep.test','dns-healthcheck.test'])
        self.assertEqual(cfg['statistics'],dict(enabled=False,ignored_enabled=True,ignored=['dns-healthcheck.test']))
        self.assertEqual(json.loads(lan.quiet_probe(json.dumps(cfg))),cfg)

    def test_safe_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'config'
            path.write_text(CONFIG)
            lan.migrate_probe(path)
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            ino=path.stat().st_ino
            lan.migrate_probe(path)
            self.assertEqual(path.stat().st_ino,ino)
            link=Path(tmp)/'link'
            link.symlink_to(path)
            with self.assertRaises(ValueError):lan.migrate_probe(link)
            for raw in ('invalid',CONFIG.replace('ignored: []','ignored: [other.test]'),
                        CONFIG.replace('statistics:','statistics:\n  ignored: []')):
                path.write_text(raw)
                with self.assertRaises(ValueError):lan.migrate_probe(path)
                self.assertEqual(path.read_text(),raw)
