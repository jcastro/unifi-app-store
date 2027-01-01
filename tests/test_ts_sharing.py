"""Changes to direct sharing must stay on the reviewed Tailscale or Headscale profile."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from gateway import ts_options as ts


LAN = '192.168.10.0/24'
HEADSCALE = 'https://control.example.test'
NODE = dict(state='Running', hostname='edge', incoming=True, exit_node=False,
            protected=True, subnets=[LAN], control_url=ts.OFFICIAL)


class DirectSharing(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(patch.object(ts, 'load_routes', return_value=None))
        self.profile = stack.enter_context(patch.object(ts, 'selected_profile', return_value='abcd'))
        self.info = stack.enter_context(patch.object(ts, 'info', return_value=NODE))
        self.lans = stack.enter_context(patch.object(ts, 'read_lans', return_value=(
            [('br0', '192.168.10.1/24')], {'br0': 'UBIOS_LAN_LOCAL_USER'})))
        self.wait = stack.enter_context(patch.object(ts, 'wait'))
        self.command = stack.enter_context(patch.object(ts, 'ts'))

    def test_gateway_primary_and_auxiliary_addresses_are_not_client_routes(self):
        for alias in ([], [('br0', '192.168.10.2/32')]):
            self.lans.return_value = ([('br0', '192.168.10.1/24')] + alias, {'br0': 'UBIOS_LAN_LOCAL_USER'})
            for _, address in self.lans.return_value[0]:
                with self.subTest(address=address), self.assertRaisesRegex(ValueError, 'router address'):
                    ts.connected(ts.checked_networks([address.split('/')[0] + '/32']))
            ts.connected(ts.checked_networks(['192.168.10.3/32']))
            ts.connected(ts.checked_networks([LAN]))
        self.command.assert_not_called()

    def test_account_switch_during_lan_lookup_cancels_the_write(self):
        def lookup():
            self.profile.return_value = 'beef'
            return self.lans.return_value
        self.lans.side_effect = lookup
        for command in [('routes', LAN, 'true'), ('ts-options', LAN, 'true', 'true', 'edge', ts.OFFICIAL),
                        ('ts-options', LAN, 'true', 'true', 'edge')]:
            self.profile.return_value = 'abcd'
            with self.subTest(command=command), self.assertRaises(ts.RouteContextChanged):
                ts.change(*command)
        self.command.assert_not_called()

    def test_recovery_cannot_overwrite_an_external_edit_or_pause_another_account(self):
        self.wait.side_effect = ValueError('lost reply')
        for server in (ts.OFFICIAL, HEADSCALE):
            before = dict(NODE, control_url=server)
            for edit, profile in [({'hostname': 'operator'}, 'abcd'), ({'incoming': False}, 'abcd'),
                                  ({'subnets': []}, 'abcd'), ({'exit_node': True}, 'beef')]:
                self.command.reset_mock()
                self.profile.return_value = 'abcd'
                def snapshot(**limits):
                    if not self.command.called:
                        return before
                    self.profile.return_value = profile
                    return dict(before, **edit)
                self.info.side_effect = snapshot
                with self.subTest(server=server, edit=edit), self.assertRaises(ts.RouteContextChanged):
                    ts.change('ts-options', LAN, 'true', 'true', 'edge', server)
                self.assertEqual([cmd.args[0] for cmd in self.command.call_args_list], ['set'])

    def test_recovery_can_still_restore_the_same_account_after_a_lost_reply(self):
        wanted = dict(NODE, exit_node=True)
        self.info.side_effect = lambda **kw: wanted if self.command.call_count == 1 else NODE
        self.wait.side_effect = [ValueError('lost reply'), NODE]
        with self.assertRaisesRegex(ValueError, 'Previous settings restored'):
            ts.change('ts-options', LAN, 'true', 'true', 'edge', ts.OFFICIAL)
        self.assertEqual([cmd.args[0] for cmd in self.command.call_args_list], ['set', 'set'])
        self.assertEqual(self.command.call_args.args, ('set', *ts.args_for('edge', [LAN], False, True)))

    def test_resume_cannot_pause_a_newly_selected_account(self):
        self.info.return_value = dict(NODE, state='Stopped', control_url=HEADSCALE)
        def switch(action, *args, **kwargs):
            if action == 'up':
                self.profile.return_value = 'beef'
        self.command.side_effect = switch
        self.wait.side_effect = ValueError('lost reply')
        with self.assertRaises(ts.RouteContextChanged):
            ts.change('ts-resume')
        self.command.assert_called_once_with('up', timeout=40)

    def test_resume_accepts_a_state_transition_when_sharing_is_unchanged(self):
        stopped = dict(NODE, state='Stopped')
        self.info.side_effect = lambda **kw: (stopped, dict(NODE, state='Starting'), NODE)[self.command.call_count]
        ts.change('ts-resume')
        self.assertEqual([cmd.args for cmd in self.command.call_args_list], [('up',), ('set', '--auto-update=false')])
        self.wait.assert_called_once_with(NODE)

    def test_controller_probe_cannot_switch_away_from_a_newly_selected_profile(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(ts, 'SWITCH', Path(folder) / 'pending'), \
                patch.object(ts, 'ROUTED', Path(folder) / 'routed'), patch.object(ts, 'check_tls') as probe, \
                patch.object(ts, 'sign_in') as login:
            for previous, before in [(ts.OFFICIAL, NODE), ('new', dict(NODE, state='NeedsLogin'))]:
                self.info.return_value = before
                self.profile.return_value = 'abcd'
                def switch(server):
                    self.profile.return_value = 'beef'
                    self.info.return_value = NODE
                probe.side_effect = switch
                with self.subTest(previous=previous), self.assertRaises(ValueError):
                    ts.enroll('edge', HEADSCALE, 'link', previous)
                self.assertFalse(ts.SWITCH.exists())
            login.assert_not_called()
            self.command.assert_not_called()
