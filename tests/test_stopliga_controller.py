"""Exercise controller failover and concurrent policy edits without network sockets."""
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import Mock, patch

from gateway import stopliga as sl
from test_external_controller import ACTIVE, ExternalNetwork
from test_stopliga import HOSTS, KEY, LEGACY, MockNetwork, SETUP


ADDRESS = ('controller.example', 11443)
URL = 'https://controller.example:11443'


def answer(host):
    family = socket.AF_INET6 if ':' in host else socket.AF_INET
    address = (host, ADDRESS[1], 0, 0) if family == socket.AF_INET6 else (host, ADDRESS[1])
    return family, socket.SOCK_STREAM, 6, '', address


class ControllerFailover(unittest.TestCase):
    def setUp(self):
        self.now = 0.
        self.attempts = []
        self.reachable = set()
        self.lookup = Mock()
        for module, attribute, value in ((sl.time, 'monotonic', lambda: self.now),
                                         (socket, 'getaddrinfo', self.lookup),
                                         (socket, 'socket', self.create)):
            guard = patch.object(module, attribute, value)
            guard.start()
            self.addCleanup(guard.stop)

    def create(self, family, kind, proto):
        conn = Mock()
        def connect(peer):
            timeout = conn.settimeout.call_args.args[0]
            self.attempts.append((peer[0], timeout, conn))
            if peer[0] not in self.reachable:
                self.now += timeout
                raise socket.timeout()
            conn.getpeername.return_value = peer
            conn.getpeercert.return_value = b'controller'
        conn.connect.side_effect = connect
        return conn

    def test_silent_first_address_cannot_consume_the_whole_timeout(self):
        for first, last in [('fd23::1', '192.168.10.2'), ('192.168.10.1', 'fd23::2'),
                            ('192.168.10.1', '192.168.10.2')]:
            self.attempts.clear()
            self.now = 0.
            self.reachable = {last}
            self.lookup.return_value = [answer(first), answer(last)]
            with self.subTest(first=first, last=last):
                conn = sl.private_socket(ADDRESS, 8, None)
                self.assertEqual([peer for peer, _, _ in self.attempts], [first, last])
                self.assertLess(self.now, 8)
                self.attempts[0][2].close.assert_called_once()
                conn.settimeout.assert_called_with(8)

    def test_failed_attempts_share_one_deadline_and_try_both_families(self):
        self.lookup.return_value = [answer('fd23::1')] * 3 + [
            answer('fd23::' + str(i)) for i in range(2, 6)] + [answer('192.168.10.2')]
        with self.assertRaises(sl.Problem):
            sl.private_socket(ADDRESS, 8, None)
        hosts = [host for host, _, _ in self.attempts]
        self.assertIn('192.168.10.2', hosts)
        self.assertEqual(len(hosts), len(set(hosts)))
        self.assertLessEqual(len(hosts), 4)
        self.assertAlmostEqual(self.now, 8)
        for _, _, conn in self.attempts:
            conn.close.assert_called_once()

    def test_fresh_dns_checks_even_when_the_last_peer_is_preferred(self):
        good, changed = '192.168.10.2', '192.168.10.3'
        self.reachable = {good, changed}
        self.lookup.return_value = [answer('fd23::1'), answer(good)]
        api = sl.Controller(KEY, sl.hashlib.sha256(b'controller').hexdigest(), URL)
        with patch.object(sl.http.client, 'HTTPSConnection') as transport:
            conn = transport.return_value
            def connect():
                conn.sock = conn._create_connection(ADDRESS, 8, None)
            conn.connect.side_effect = connect
            conn.getresponse.return_value = Mock(status=200, length=0, read=Mock(return_value=b'[]'))
            for _ in range(2):
                self.assertEqual(api.records('/api/self/sites'), [])
            self.assertEqual([peer for peer, _, _ in self.attempts], ['fd23::1', good, good])
            self.lookup.return_value = [answer(changed)]
            self.assertEqual(api.records('/api/self/sites'), [])
            self.assertEqual(self.attempts[-1][0], changed)
            self.lookup.return_value = [answer(changed)] * 4 + [answer('1.1.1.1')]
            with self.assertRaises(sl.Problem):
                api.records('/api/self/sites')
            self.assertEqual(len(self.attempts), 4)
            self.assertEqual(conn.request.call_count, 3)
            self.assertEqual(self.lookup.call_count, 4)


class PolicyChanges(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        work = patch.object(sl, 'WORK', Path(directory.name))
        work.start()
        self.addCleanup(work.stop)
        self.api = ExternalNetwork()
        self.now = int(sl.time.time())

    def test_external_creation_aborts_if_a_policy_appears_during_adoption_check(self):
        foreign = dict(sl.make_route(ACTIVE, HOSTS, False), _id='manual')
        def intervene(*args):
            self.api.rows.append(foreign)
        with patch.object(sl, 'verify_gateway', side_effect=intervene), self.assertRaises(sl.Problem):
            sl.reconcile(self.api, ACTIVE, HOSTS, updated=self.now)
        self.assertIsNone(sl.binding())
        self.assertFalse(self.api.writes)
        self.assertEqual(self.api.rows, [foreign])

    def test_external_update_preserves_manual_changes_during_adoption_check(self):
        sl.reconcile(self.api, ACTIVE, HOSTS, updated=self.now)
        before = sl.binding()
        self.api.writes.clear()
        def intervene(*args):
            self.api.rows[0]['network_id'] = 'edited'
        with patch.object(sl, 'verify_gateway', side_effect=intervene), self.assertRaises(sl.Problem):
            sl.reconcile(self.api, ACTIVE, HOSTS[:1], updated=self.now)
        self.assertEqual(sl.binding(), before)
        self.assertFalse(self.api.writes)
        self.assertEqual(self.api.rows[0]['network_id'], 'edited')

    def test_external_deletion_does_not_remove_a_policy_edited_after_disabling(self):
        sl.reconcile(self.api, ACTIVE, HOSTS, updated=self.now)
        self.api.writes.clear()
        def intervene(*args):
            if not self.api.rows[0]['enabled']:
                self.api.rows[0]['description'] = 'Manual'
        with patch.object(sl, 'verify_gateway', side_effect=intervene), self.assertRaises(sl.Problem):
            sl.relinquish(self.api, ACTIVE)
        self.assertEqual([method for method, *_ in self.api.writes], ['PUT'])
        self.assertEqual(self.api.rows[0]['description'], 'Manual')
        self.assertIsNotNone(sl.binding())

    def test_activation_follows_the_verified_creation_after_an_api_switch(self):
        for api, config in [(MockNetwork(), SETUP), (ExternalNetwork(), ACTIVE)]:
            request = api.request
            def switch(method, *args, **kwargs):
                result = request(method, *args, **kwargs)
                if method == 'POST':
                    api.v2, api.legacy = False, True
                return result
            with self.subTest(api=type(api)), patch.object(api, 'request', side_effect=switch):
                sl.reconcile(api, config, HOSTS, updated=self.now)
                self.assertEqual(api.writes[-1][:2], ('PUT', LEGACY + '/id1'))
                self.assertEqual(sl.binding()['path'], LEGACY)
            sl.remember(None)

    def test_local_deletion_follows_the_verified_disabled_route_after_an_api_switch(self):
        api = MockNetwork()
        sl.reconcile(api, SETUP, HOSTS, updated=self.now)
        request = api.request
        def switch(method, *args, **kwargs):
            result = request(method, *args, **kwargs)
            if method == 'PUT':
                api.v2, api.legacy = False, True
            return result
        with patch.object(api, 'request', side_effect=switch):
            sl.relinquish(api, SETUP)
        self.assertEqual(api.writes[-1][:2], ('DELETE', LEGACY + '/id1'))
        self.assertIsNone(sl.binding())
