"""StopLiga on independently adopted gateways. No radio, key or live API required."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import Mock, patch

from gateway import stopliga as sl
from test_stopliga import KEY, MAC, PIN, SETUP, HOSTS, MockNetwork
import wizard as ui

URL = 'https://controller.example:11443'
SITE = dict(name='default', desc='Example site', _id='site1')
DEVICE = dict(type='ugw', model='UXGFIBER', mac=MAC, state=1, adopted=True, site_id='site1')
ACTIVE = dict(SETUP, controller=URL, site_id='site1', gateway=MAC)


class Transport(unittest.TestCase):
    def test_select_api_path_explicitly(self):
        for url, normal in [('HTTPS://Controller.Example:11443/proxy/network/', URL),
                            ('https://[fd23::1]:443/api/', 'https://[fd23::1]/api'),
                            ('https://172.22.1.1/', 'https://172.22.1.1')]:
            self.assertEqual(sl.controller_url(url), normal)
        for url, prefix in [(URL, '/proxy/network'), (URL+'/api','')]:
            self.assertEqual(sl.Controller(KEY, PIN, url).prefix, prefix)
            with self.assertRaises(sl.Problem):
                sl.Controller(KEY, '', url)
        for url in ('http://controller.example', URL+'/api/site/default', URL+'#', URL+'?site',
                    URL+'/../api', 'https://user@192.168.0.2', 'https://127.0.0.1',
                    'https://[::1]', 'https://[::ffff:192.168.2.3]', 'https://169.254.1.2',
                    'https://[ff02::1]', 'https://[fe80::a%25en0]', 'https://8.8.8.8',
                    'https://192.168.3.2:0', 'https://a\n.example', 'https://127.1',
                    'https://0x7f000001', 'https://localhost', URL+'//', '', None):
            with self.subTest(url=url), self.assertRaises(sl.Problem):
                sl.controller_url(url)

    def test_reject_all_dns_answers_before_opening_a_socket(self):
        def answer(addr):
            return socket.AF_INET, socket.SOCK_STREAM, 6, '', (addr, 11443)
        local = answer('192.168.1.30')
        with patch.object(socket,'getaddrinfo') as lookup, patch.object(socket,'socket') as create:
            for addrs in ([], [local, answer('1.1.1.1')], [answer('127.0.0.1'), local]):
                lookup.return_value=addrs
                with self.assertRaises(sl.Problem):
                    sl.private_socket(('controller.example', 11443), 8, None)
                create.assert_not_called()
            lookup.return_value=[(socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('fd23::1',11443,0,0)), local]
            sock=Mock()
            create.side_effect=[OSError('IPv6 unavailable'), sock]
            self.assertIs(sl.private_socket(('controller.example',11443),8,None), sock)
            sock.connect.assert_called_once_with(local[-1])

    def test_no_http_before_trust_no_key_on_rotation_or_retry_after_redirect(self):
        with patch.object(sl.http.client, 'HTTPSConnection') as factory:
            conn=factory.return_value
            conn.sock.getpeercert.return_value=b'first'
            _, approved=sl.connect_controller(URL)
            self.assertIs(conn._create_connection, sl.private_socket)
            self.assertEqual(factory.call_args.args, ('controller.example',11443))
            self.assertFalse(conn.auto_open)
            conn.request.assert_not_called()
            api=sl.Controller(KEY, approved, URL)
            conn.sock.getpeercert.return_value=b'changed'
            with self.assertRaisesRegex(sl.Problem, 'certificate changed'):
                api.records('/api/self/sites')
            conn.request.assert_not_called()
            conn.sock.getpeercert.return_value=b'first'
            conn.getresponse.return_value.status=307
            with self.assertRaisesRegex(sl.Problem, '307'):
                api.records('/api/self/sites')
            self.assertEqual(conn.request.call_count,1)
            self.assertEqual(conn.request.call_args.args[1], '/proxy/network/api/self/sites')

    def test_mac_must_come_from_gateway_hardware(self):
        with patch('subprocess.check_output') as read:
            read.return_value='Model: UXG-Fiber\nDefault MAC address: '+MAC.upper()+'\n'
            self.assertEqual(sl.gateway_mac(), MAC)
            read.return_value+='MAC: 02:00:00:00:01:03\n'
            with self.assertRaises(sl.Problem):
                sl.gateway_mac()
            read.side_effect=[FileNotFoundError(), MAC.replace(':','')+'\n']
            self.assertEqual(sl.gateway_mac(), MAC)
            read.side_effect=[OSError(), OSError()]
            with self.assertRaises(sl.Problem):
                sl.gateway_mac()


class ExternalNetwork(MockNetwork):
    def __init__(self):
        super().__init__()
        self.site=SITE.copy()
        self.gateway=DEVICE.copy()

    def records(self,path):
        if path=='/api/self/sites':
            return [self.site]
        if path=='/api/s/default/stat/device/'+MAC:
            return [self.gateway]
        return super().records(path)


class ExternalPolicy(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base=Path(tmp.name)
        self.api=ExternalNetwork()
        self.changes=patch.multiple(sl, ROOT=base, RUN=base/'run', WORK=base/'work',
                                    CONFIG=base/'config.json', Controller=Mock(return_value=self.api),
                                    gateway_mac=Mock(return_value=MAC))
        self.changes.start()
        self.addCleanup(self.changes.stop)
        sl.RUN.mkdir()
        sl.WORK.mkdir()
        sl.atomic(sl.CONFIG,None)

    def install(self):
        sl.configure(dict(new=ACTIVE, revision=sl.revision(), key=KEY))
        self.assertEqual(sl.saved()['active'], ACTIVE)
        self.assertNotIn(KEY, json.dumps(sl.snapshot()))

    def test_site_gateway_and_adoption_must_all_match(self):
        for model in ('UXGF','UXGA6AA','UniFi NeXt-Gen Gateway Fiber','UXG-Fiber','UniFi Gateway Fiber'):
            self.api.gateway=dict(DEVICE, model=model)
            sl.verify_gateway(self.api, ACTIVE)
        for changes in (dict(state=0),dict(state=True),dict(mac='02:00:00:00:01:03'),
                        dict(site_id='another'),dict(adopted=False),dict(disabled=True),dict(model='UXG-Fiber!'),
                        dict(type='usw'),dict(model='UCG-Fiber')):
            with self.subTest(changes=changes), self.assertRaises(sl.Problem):
                self.api.gateway=dict(DEVICE, **changes)
                self.install()
        self.api.gateway=DEVICE.copy()
        self.api.site['_id']='different'
        with self.assertRaises(sl.Problem):
            self.install()
        self.assertIsNone(sl.saved())
        self.assertFalse(self.api.writes)

    def test_device_fallback_only_for_unsupported_endpoint(self):
        api=Mock()
        compact=dict(DEVICE,mac=MAC.replace(':',''))
        api.records.side_effect=[[SITE], sl.Unsupported(), [compact]]
        sl.verify_gateway(api,ACTIVE)
        self.assertEqual(api.records.call_args.args[0],'/api/s/default/stat/device-basic')
        api.records.side_effect=[[SITE], [DEVICE,compact]]
        with self.assertRaises(sl.Problem):
            sl.verify_gateway(api,ACTIVE)
        for inventory in ([SITE,SITE], [dict(SITE,name='other'), SITE]):
            api.records.side_effect=[inventory]
            with self.assertRaises(sl.Problem):
                sl.controller_sites(api)
        api.records.side_effect=[[SITE], sl.Denied('key denied')]
        with self.assertRaises(sl.Denied):
            sl.verify_gateway(api, ACTIVE)

    def test_mixed_settings_and_cross_controller_key_reuse_refused(self):
        self.assertEqual(sl.validate(SETUP),SETUP)
        for field in sl.EXTERNAL:
            with self.assertRaises(sl.Problem):
                sl.validate({k:v for k,v in ACTIVE.items() if k!=field})
        self.install()
        sl.Controller.reset_mock()
        for change in (dict(controller=URL+'/api'),dict(controller='https://192.168.1.1'),
                       dict(site_id='another'),dict(gateway='02:00:00:00:01:03'),dict(pin='b'*64)):
            with self.assertRaises(sl.Problem):
                sl.configure(dict(new=dict(ACTIVE,**change),revision=sl.revision(),reconnect=True))
        self.assertEqual(sl.saved()['active'],ACTIVE)
        sl.Controller.assert_not_called()

    def test_mode_and_mac_checked_before_background_sync(self):
        self.install()
        with patch('signal.alarm'):
            sl.main(['--identity','external',str(sl.CONFIG)])
            with self.assertRaises(sl.Problem):
                sl.main(['--identity','local'])
            sl.gateway_mac.return_value='02:00:00:00:01:03'
            with self.assertRaises(sl.Problem):
                sl.main(['--identity','external'])
            sl.atomic(sl.CONFIG,dict(key=KEY,active=SETUP))
            sl.main(['--identity','local'])
            with self.assertRaises(sl.Problem):
                sl.main(['--identity','external'])

    def test_site_changed_while_feed_in_flight(self):
        self.install()
        def fetch(*args):
            self.api.site['_id']='different'
            return dict(hosts=HOSTS,updated=int(sl.time.time()),blocked=True)
        with patch.object(sl,'download',side_effect=fetch):
            self.assertIn('unconfirmed',sl.sync(True))
        self.assertFalse(self.api.writes)
        self.assertIsNone(sl.binding())

    def test_recheck_before_enabling_and_deleting(self):
        self.install()
        original=self.api.request
        def move(method,*args,**kwargs):
            result=original(method,*args,**kwargs)
            self.api.gateway['adopted']=False
            return result
        with patch.object(self.api,'request',side_effect=move),self.assertRaises(sl.Problem):
            sl.reconcile(self.api,ACTIVE,HOSTS,updated=int(sl.time.time()))
        self.assertEqual([w[0] for w in self.api.writes],['POST'])
        self.assertEqual(sl.binding()['target'],sl.target(ACTIVE))
        self.api.gateway['adopted']=True
        sl.reconcile(self.api,ACTIVE,HOSTS,updated=int(sl.time.time()))
        with patch.object(self.api,'request',side_effect=move),self.assertRaises(sl.Problem):
            sl.clear()
        self.assertFalse(self.api.rows[0]['enabled'])
        self.assertIn('Removal pending',sl.sync(True))
        self.api.gateway['adopted']=True
        sl.clear()
        self.assertEqual([w[0] for w in self.api.writes],['POST','PUT','PUT','DELETE'])
        self.assertIsNone(sl.saved())

    def test_deferred_cleanup_does_not_reactivate_the_policy(self):
        self.install()
        sl.reconcile(self.api,ACTIVE,HOSTS,updated=int(sl.time.time()))
        self.api.site['_id']='another'
        with self.assertRaises(sl.Problem):
            sl.clear()
        self.assertIn('Removal pending',sl.sync(False))
        self.assertIsNotNone(sl.saved())
        self.api.site=SITE.copy()
        sl.clear()
        self.assertIsNone(sl.binding())

    def test_old_local_journal_cannot_authorize_an_external_write(self):
        self.install()
        sl.reconcile(self.api,ACTIVE,HOSTS,updated=int(sl.time.time()))
        owner=sl.binding()
        del owner['target']
        sl.remember(owner)
        before=list(self.api.writes)
        with self.assertRaises(sl.Problem):
            sl.clear()
        self.assertEqual(self.api.writes,before)


class Wizard(unittest.TestCase):
    def test_no_key_or_site_request_on_default_cancel(self):
        with patch.object(ui,'ask',return_value=URL), patch.object(ui,'stopliga_key') as key, \
                patch.object(ui,'stopliga_call',return_value=dict(controller=URL,pin=PIN)) as call, \
                patch.object(ui,'actions',return_value=False) as button,redirect_stdout(io.StringIO()):
            self.assertIsNone(ui.stopliga_external([]))
            self.assertTrue(button.call_args.kwargs['safe_default'])
            call.assert_called_once_with([],'certificate',dict(controller=URL))
            key.assert_not_called()

    def test_site_selection_key_stays_out_of_preview_and_arguments(self):
        result=dict(ACTIVE,vpns={'vpn1':dict(available=True,name='Tunnel')})
        calls=[dict(controller=URL,pin=PIN),
               dict(sites=[dict(site='other',site_id='other',name='Other'),
                           dict(site='default',site_id='site1',name='Example')]),
               result, dict(count=0,providers={})]
        with patch.object(ui,'ask',return_value=URL), patch.object(ui,'stopliga_key',return_value=KEY), \
                patch.object(ui,'stopliga_call',side_effect=calls) as call, \
                patch.object(ui,'choice',side_effect=[2,1]), patch.object(ui,'actions',return_value=True), \
                redirect_stdout(io.StringIO()) as output:
            plan=ui.configure('stopliga',Mock(external_controller=True,gateway_python=True),'',ssh=[])
            self.assertTrue(plan.summary())
            self.assertEqual(plan.steps['stopliga'].answers,ACTIVE)
            self.assertNotIn(KEY,repr((plan,plan.options,output.getvalue())))
            self.assertIn(URL,output.getvalue())
            self.assertEqual(call.call_args_list[2].args[2]['site_id'],'site1')

    def test_external_diagnostics_do_not_claim_cloud_success(self):
        report='· UniFi Network · external controller\nUCG_LINK=unknown yes unknown unknown\n'
        rows=ui.status_summary(report)
        self.assertIn(('UniFi','External controller','plain'),rows)
        self.assertIn(('Internet','HTTPS available','green'),rows)
        self.assertNotIn('Site Manager',str(rows))
        before=Mock(external_controller=True,link=('unknown','yes','route','dns'))
        with redirect_stdout(io.StringIO()):
            ui.ensure_link(before,before)
            with self.assertRaises(RuntimeError):
                ui.ensure_link(before,Mock(external_controller=True,link=('unknown','yes','changed','dns')))
            with self.assertRaises(RuntimeError):
                ui.ensure_link(before,Mock(external_controller=False,link=before.link))
