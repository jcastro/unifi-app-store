"""Opt-in dashboard access for a single UniFi WireGuard client."""
import contextlib
import hashlib
import io
import os
import re
import unittest
from unittest.mock import patch

from compat import Facts, lan
import panel_access as panel
import wizard as w


PRIMARY = lan('10.73.0.1/24')
LAN = '10.73.0.3/32'
CLIENT = '172.24.1.2'
PIN = 'a' * 64
GRANT = f'{LAN},wireguard@wgsrv1@{PIN}@{CLIENT}/32'


class WireGuardPanelMenu(unittest.TestCase):
    def setUp(self):
        self.facts = Facts('arm64', {str(PRIMARY): ['br0']}, set(), True,
                           zones={'br0': 'UBIOS_LAN_LOCAL_USER'},
                           panel_wireguard=(f'wgsrv1 {CLIENT}/32 {PIN}',))
        self.output = io.StringIO()
        redirect = contextlib.redirect_stdout(self.output)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    def tearDown(self):
        self.assertNotIn(PIN, self.output.getvalue())

    def change(self, prior, answers, *, apply=False):
        raw = f'{PRIMARY} {prior}\n'.encode()
        with patch.object(w, 'read_panel_file', return_value=raw), \
             patch('builtins.input', side_effect=answers), \
             patch.object(w, 'actions', return_value=apply) as confirm, \
             patch.object(w.ucg, 'execute') as execute:
            w.change_panel([], self.facts)
        confirm.assert_called_once_with('Apply', safe_default=True)
        if apply:
            execute.assert_called_once_with([], 'panel-set', (hashlib.sha256(raw).hexdigest(), GRANT))
        else:
            execute.assert_not_called()
        return ' '.join(self.output.getvalue().split())

    def test_select_by_number_or_ip_preserves_lan_and_only_updates_panel(self):
        for choice in ('2', CLIENT):
            with self.subTest(choice=choice):
                text = self.change(LAN, [choice], apply=True)
                self.assertIn(f'{CLIENT} · wgsrv1 · WireGuard · one IP', text)
                self.assertIn(f'WireGuard · Only {CLIENT}', text)
                self.assertIn('LAN access · 10.73.0.3', text)
                self.assertIn('UniFi must allow HTTPS', text)
                self.assertIn('same dashboard URL', text)
                self.assertNotIn('Teleport', text)
                self.assertNotIn('previous WireGuard client', text)

    def test_initial_access_has_no_vpn_grant(self):
        with patch('builtins.input', side_effect=['1']):
            self.assertEqual(w.panel_prompt(self.facts, PRIMARY, peer='10.73.0.3'), '10.73.0.0/24')
        self.assertNotIn(CLIENT, self.output.getvalue())

    def test_all_means_lan_only_even_with_wireguard(self):
        text = self.change(GRANT, ['all'])
        self.assertIn('This also removes WireGuard dashboard access.', text)
        self.assertNotIn('Teleport', text)

    def test_replacing_client_requires_review_even_at_same_ip(self):
        text = self.change(GRANT.replace(PIN, 'b' * 64), [CLIENT])
        self.assertIn('This replaces the previous WireGuard client.', text)
        self.assertNotIn('b' * 64, text)

    def test_cannot_select_two_vpns_subnet_or_unknown_ip(self):
        self.facts.teleport = ('tlprt0 10.73.40.1/24',)
        text = self.change(LAN, ['2,3', '172.24.1.0/24', '172.24.1.3', CLIENT])
        self.assertEqual(text.count('Try again'), 3)
        self.assertIn(f'WireGuard · Only {CLIENT}', text)

    def test_replacing_teleport_is_explicit(self):
        self.facts.teleport = ('tlprt0 10.73.40.1/24',)
        old = panel.edit_policy(self.facts, PRIMARY, LAN, '10.73.40.7')
        text = self.change(old, [CLIENT], apply=True)
        self.assertIn('This also removes Teleport dashboard access.', text)

    def test_wireguard_scope_pinned_on_each_small_console_review_page(self):
        raw = f'{PRIMARY} {LAN}\n'.encode()
        for size in ((54, 12), (30, 10)):
            pages = []

            def read(fd, cap):
                view = self.output.getvalue().split('\033[J')[-1]
                self.assertLessEqual(len(view.splitlines()), size[1] - 2)
                pages.append(' '.join(view.split()))
                page, total = map(int, re.search(r'(\d+)/(\d+)  n Next  p Previous', view).groups())
                self.assertEqual(page, len(pages))
                return 'n' if page < total else ''

            with self.subTest(size=size), patch.object(w.selector, 'reserved_rows', 2), \
                 patch.object(w.selector, 'read_command', side_effect=read), \
                 patch.object(w.selector, 'terminal_size', return_value=os.terminal_size(size)), \
                 patch.object(w.selector, 'keyboard', return_value=contextlib.nullcontext(3)), \
                 patch.object(w, 'read_panel_file', return_value=raw), \
                 patch('builtins.input', side_effect=['1,2']), patch.object(w.ucg, 'execute') as execute:
                w.change_panel([], self.facts)
                execute.assert_not_called()
                self.assertGreater(len(pages), 1)
                for page in pages:
                    self.assertIn(f'WireGuard · Only {CLIENT}', page)
                    self.assertIn('› Cancel', page)
                self.assertIn('LAN access · 10.73.0.0/24', ' '.join(pages))
