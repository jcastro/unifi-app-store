"""StopLiga gateway tests. No real API key, account, network or privileges."""
from contextlib import redirect_stdout
import copy
import datetime as dt
import getpass
import io
import itertools
import json
from pathlib import Path
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch, Mock

from gateway import stopliga as sl, updates
import ucg
import wizard

NOW = 1776000000
KEY = 'local-test-credential'
PIN = 'a' * 64
SETUP = dict(vpn='vpn1', site='default', pin=PIN, clients=[], isp='', existing=None)
HOSTS = ['1.1.1.1','2606:4700:4700::1111']
MAC = '02:00:00:00:01:02'
V2, LEGACY = [path.format('default') for path in sl.COLLECTIONS]


def stamp(t):
    return dt.datetime.fromtimestamp(t,dt.timezone.utc).isoformat().replace('+00:00','Z')


def row(host='1.1.1.1',name='DIGI',active=True,when=NOW):
    return dict(ip=host,isp=name,description='Cloudflare',
                stateChanges=[{'state':active,'timestamp':stamp(when)}])


def feed(rows, **kwargs):
    data = {'lastUpdate':stamp(NOW),'data':rows}
    return io.BytesIO(json.dumps(dict(data,**kwargs)).encode())


class Feed(unittest.TestCase):
    def test_large_policy_hash_matches_legacy_json_at_every_batch_edge(self):
        for size in (0,1,255,256,257,511,512,513,1024,1025,sl.MAX_HOSTS):
            entries = [sl.destination(f'93.1.{i//256}.{i%256}') for i in range(size)]
            obj = sl.policy(dict(vpn='vpn1', clients=[]), entries, True)
            # Exercise unsorted keys, escaping, non-ASCII and non-policy metadata.
            obj.update({'a':'quōte " } ] ,', 'z': [None,True,False,{}, 'é']})
            for value in (obj,{'ip_addresses':entries}):
                expected=sl.hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()
                self.assertEqual(sl.digest(value),expected,size)
        entries[-1]['ports']=[53]
        self.assertNotEqual(sl.digest({'ip_addresses':entries}),expected)

    def test_policy_hash_bounds_each_serialized_list(self):
        obj={'ip_addresses':[sl.destination('93.0.0.1')]*1025}
        sizes=[]
        dumps=json.dumps
        def observed(v,*args,**kwargs):
            if isinstance(v,dict):sizes.append(len(v.get('ip_addresses',())))
            if isinstance(v,list):sizes.append(len(v))
            return dumps(v,*args,**kwargs)
        with patch.object(sl.json,'dumps',side_effect=observed):
            sl.digest(obj)
        self.assertLessEqual(max(sizes),256)

    def test_record_separators_and_whitespace_across_read_boundaries(self):
        obj=json.dumps(row()).encode()
        head=b'{"lastUpdate":"'+stamp(NOW).encode()+b'","data":['
        for offset in (-1,0,1):
            prefix=head+obj+b' '*(65536-len(head)-len(obj)+offset)
            valid=prefix+b',\r\n\t'+obj+b']}'
            self.assertEqual(sl.parse_feed(io.BytesIO(valid),NOW)['records'],2)
            for bad in (b','+obj+b',',b',,'+obj,obj,b',false',b','):
                with self.assertRaises(sl.Problem):
                    sl.parse_feed(io.BytesIO(prefix+bad+b']}'),NOW)

    def test_all_timestamps_validated_even_for_expired_rows(self):
        first=row(when=NOW-172800)
        for invalid in (None,False,[],{},'2024-01-01T00:00:00','0'*41):
            second=copy.deepcopy(first)
            second['stateChanges'].append(dict(state=False,timestamp=invalid))
            with self.assertRaises(sl.Problem):
                sl.parse_feed(feed([first,second]),NOW)

    def test_short_reads_do_not_decode_a_large_partial_record_repeatedly(self):
        class Short(io.BytesIO):
            def read(self,n):
                return super().read(min(n,37))
        value=dict(row(),description='é'*40000)
        stream=sl.Stream(Short(json.dumps(value,ensure_ascii=False).encode()))
        with patch.object(stream.decoder,'raw_decode',wraps=stream.decoder.raw_decode) as decode:
            self.assertEqual(stream.value(),value)
            self.assertLessEqual(decode.call_count,3)

    def test_304_cannot_revalidate_expired_data_after_clock_change(self):
        old={'etag':'"test"','updated':NOW}
        with patch.object(sl.http.client,'HTTPSConnection') as conn, \
                patch.object(sl.time,'time',side_effect=[NOW,NOW-301]):
            conn.return_value.getresponse.return_value.status=304
            with self.assertRaises(sl.Problem):sl.download('',old)

    def test_expired_leading_metadata_stops_before_reading_the_history(self):
        for updated in (NOW-sl.MAX_AGE-1,NOW+301):
            source=feed([row()]*2048,lastUpdate=stamp(updated))
            with self.subTest(updated=updated):
                with self.assertRaisesRegex(sl.Problem,'expired'):
                    sl.parse_feed(source,NOW)
                self.assertLessEqual(source.tell(),65536)
            trailing=io.BytesIO(json.dumps(dict(data=[row()],lastUpdate=stamp(updated))).encode())
            with self.assertRaisesRegex(sl.Problem,'expired'):
                sl.parse_feed(trailing,NOW)
        for updated in (NOW-sl.MAX_AGE,NOW+300):
            result=sl.parse_feed(feed([row()],lastUpdate=stamp(updated),blocked=True),NOW)
            self.assertEqual(result['hosts'],HOSTS[:1])

    def test_expiry_checked_after_downloading_a_full_response(self):
        for start,end,valid in ((NOW,NOW+sl.MAX_AGE,True),
                                (NOW+sl.MAX_AGE-1,NOW+sl.MAX_AGE+1,False),
                                (NOW,NOW-301,False)):
            response=feed([row()],blocked=True)
            response.status=200
            response.length=None
            response.getheader=lambda name, default: default
            with self.subTest(end=end), patch.object(sl.http.client,'HTTPSConnection') as conn, \
                    patch.object(sl.time,'time',side_effect=[start,end]):
                conn.return_value.getresponse.return_value=response
                if valid:
                    self.assertTrue(sl.download('')['blocked'])
                else:
                    with self.assertRaisesRegex(sl.Problem,'expired'):
                        sl.download('')
                conn.return_value.close.assert_called_once()

    def test_same_batch_does_not_share_per_address_changes(self):
        rows=[row(a) for a in HOSTS]
        # A newer observation changes only one of two identical reports.
        rows.append(row(HOSTS[0],active=False,when=NOW+.25))
        got=sl.parse_feed(feed(rows,blocked=True),NOW,preview=True)
        self.assertEqual(got['hosts'],HOSTS[1:])
        self.assertEqual(got['providers'],{'DIGI':1})
        rows.extend([row(HOSTS[1],name='Other'),row(HOSTS[0],name='Other')])
        got=sl.parse_feed(feed(rows,blocked=True),NOW,'DIGI',preview=True)
        self.assertEqual(got['hosts'],HOSTS[1:])
        self.assertEqual(got['providers'],{'DIGI':1,'Other':2})

    def test_newest_instant_across_timezones_and_out_of_order_history(self):
        offset=dt.timezone(dt.timedelta(hours=2))
        earlier=dt.datetime.fromtimestamp(NOW-.01,offset).isoformat()
        same=dt.datetime.fromtimestamp(NOW,offset).isoformat()
        changes=[dict(timestamp=stamp(NOW),state=True),dict(timestamp=earlier,state=False)]
        for history in (changes,changes[::-1]):
            entry=dict(row(),stateChanges=history)
            self.assertEqual(sl.parse_feed(feed([entry],blocked=True),NOW)['hosts'],HOSTS[:1])
        for raw in (same,stamp(NOW+301),None,'invalid',stamp(NOW)[:-1]):
            for history in ([dict(timestamp=raw,state=False)]+changes,changes+[dict(timestamp=raw,state=False)]):
                with self.subTest(raw=raw),self.assertRaises(sl.Problem):
                    sl.parse_feed(feed([dict(row(),stateChanges=history)]),NOW)

    def test_repeated_isp_labels_are_parsed_once_per_feed(self):
        rows=[row(name='DIGI'),row(name=' digi ')]*20
        with patch.object(sl,'provider',wraps=sl.provider) as normalize:
            got=sl.parse_feed(feed(rows,blocked=True),NOW,'digi',preview=True)
            self.assertEqual(normalize.call_count,3)
            self.assertEqual(got['providers'],{'DIGI':1})
        with self.assertRaisesRegex(sl.Problem,'Invalid ISP'):
            sl.parse_feed(feed(rows+[row(name=[])]),NOW)

    def test_only_canonical_hosts_are_reused_across_provider_batches(self):
        rows=[row(h,isp) for isp in ('A','B','C') for h in HOSTS]
        rows.append(row('2606:4700:4700:0:0:0:0:1111','B',False,NOW+.1))
        with patch.object(sl,'public_host',wraps=sl.public_host) as validate:
            for attempt in (1,2):
                result=sl.parse_feed(feed(rows,blocked=True),NOW,'B',preview=True)
                self.assertEqual(result['hosts'],HOSTS[:1])
                self.assertEqual(result['providers'],{'A':2,'B':1,'C':2})
                self.assertEqual(validate.call_count,3*attempt)
        with self.assertRaises(sl.Problem):
            sl.parse_feed(feed(rows+[row(HOSTS[1]+'%bridge')]),NOW)

    def test_reference_threshold_and_isp_scope(self):
        rows=[row('1.1.1.'+str(i),isp) for i in range(1,12) for isp in ('ISP 1','ISP 2','DIGI')]
        self.assertFalse(sl.parse_feed(feed(rows[:-1]+[row('1.1.1.11',' isp 2 ')]),NOW)['blocked'])
        data=sl.parse_feed(feed(rows+[row('8.8.8.8','ISP 1')]),NOW,' digi ')
        self.assertTrue(data['blocked'])
        self.assertEqual(len(data['hosts']),11)
        self.assertNotIn('8.8.8.8',data['hosts'])
        self.assertFalse(sl.parse_feed(feed(rows,blocked=False),NOW)['hosts'])

    def test_sentinels_and_active_window(self):
        data=[row(a) for a in sl.SENTINELS]+[row(HOSTS[1]),row(when=NOW-86401),row('8.8.8.8',active=False)]
        self.assertEqual(set(sl.parse_feed(feed(data),NOW)['hosts']),sl.SENTINELS | {HOSTS[1]})
        self.assertEqual(sl.parse_feed(feed([row()],state=True),NOW)['hosts'],HOSTS[:1])
        with self.assertRaises(ValueError):sl.parse_feed(feed(data),NOW,'Other')

    def test_out_of_order_and_live_provider_menu(self):
        item = row(name='New ISP')
        item['stateChanges'].append(dict(state=False,timestamp=stamp(NOW-1)))
        rows = [item, item, row(HOSTS[1]), row('8.8.8.8', 'Previous', False)]
        got = sl.parse_feed(feed(rows, blocked=True),NOW,preview=True)
        self.assertEqual(got['hosts'],HOSTS)
        self.assertEqual(got['providers'],{'New ISP':1,'DIGI':1,'Previous':0})
        self.assertEqual(sl.parse_feed(feed(rows,blocked=True),NOW,'new isp')['hosts'],HOSTS[:1])
        self.assertNotIn('providers',sl.parse_feed(feed(rows),NOW))

    def test_expired_evidence_cannot_activate_a_fresh_unrelated_destination(self):
        stale = [row(host,when=NOW-86401) for host in sl.SENTINELS]
        stale += [row('1.1.1.'+str(i),isp,when=NOW-86401) for i in range(1,12) for isp in ('A','B','C')]
        result=sl.parse_feed(feed(stale+[row('8.8.8.8')]),NOW,preview=True)
        self.assertFalse(result['blocked'])
        self.assertEqual(result['hosts'],[])
        self.assertFalse(any(result['providers'].values()))

    def test_latest_state_per_provider_wins_in_any_order(self):
        rows=[row(when=NOW-.8),row(active=False,when=NOW-.1),row(name='Other')]
        for order in itertools.permutations(rows):
            got=sl.parse_feed(feed(order,blocked=True),NOW,preview=True)
            self.assertEqual(got['hosts'],HOSTS[:1])
            self.assertEqual(got['providers'],{'DIGI':0,'Other':1})
            self.assertFalse(sl.parse_feed(feed(order,blocked=True),NOW,'DIGI')['hosts'])
        for order in itertools.permutations([row(),row(active=False)]):
            single=dict(row(),stateChanges=[v['stateChanges'][0] for v in order])
            for records in ([single],list(order)):
                with self.assertRaisesRegex(sl.Problem,'Contradictory'):
                    sl.parse_feed(feed(records,blocked=True),NOW)
                latest=row(when=NOW+.2)
                for resolved in (records+[latest],[latest]+records):
                    self.assertEqual(sl.parse_feed(feed(resolved,blocked=True),NOW)['hosts'],HOSTS[:1])
            single['stateChanges'].append(row(when=NOW+.2)['stateChanges'][0])
            self.assertEqual(sl.parse_feed(feed([single],blocked=True),NOW)['hosts'],HOSTS[:1])

    def test_metadata_after_history_and_duplicate_confirmations(self):
        rows=[row(a) for a in sl.SENTINELS]+[row()]*4
        data=io.BytesIO(json.dumps(dict(data=rows,lastUpdate=stamp(NOW))).encode())
        got=sl.parse_feed(data,NOW,preview=True)
        self.assertTrue(got['blocked'])
        self.assertEqual(got['providers'],{'DIGI':3})

    def test_untrusted_or_empty_input(self):
        for bad in [feed([]),feed([row()],lastUpdate=stamp(NOW-sl.MAX_AGE-1)),
                    feed([row()],lastUpdate=stamp(NOW+301)),feed([row()],blocked=True,isBlocked=False),
                    feed([row(when=NOW+301)]),feed([row(active='false')]),io.BytesIO(b'{}'),
                    io.BytesIO(feed([row()]).getvalue()[:-2]),io.BytesIO(feed([row()]).getvalue()+b'{}')]:
            with self.assertRaises((ValueError,TypeError)):sl.parse_feed(bad,NOW)
        for ip in ('0.0.0.0/0','::/0','192.168.3.8','127.0.0.1','100.64.0.1','224.0.0.1',
                   '169.254.169.254','fd00::1','fe80::1%lo','::ffff:8.8.8.8','::','\n'):
            with self.subTest(ip=ip),self.assertRaises(ValueError):sl.parse_feed(feed([row(ip)]),NOW)

    def test_provider_promotion_preserves_conflict_and_recovery(self):
        conflict=[row(),dict(row(),description='Other'),row(name='Other')]
        for records in itertools.permutations(conflict):
            with self.assertRaisesRegex(sl.Problem,'Contradictory'):
                sl.parse_feed(feed(records,blocked=True),NOW)
            for resolved in ([row(when=NOW+.2),*records],[*records,row(when=NOW+.2)]):
                result=sl.parse_feed(feed(resolved,blocked=True),NOW,preview=True)
                self.assertEqual(result['providers'],{'DIGI':1,'Other':1})
                self.assertEqual(result['hosts'],HOSTS[:1])

    def test_batched_times_and_addresses_are_still_validated(self):
        history=[row(when=NOW-i) for i in range(260)]
        result=sl.parse_feed(feed(history+history[::-1],blocked=True),NOW)
        self.assertEqual(result['hosts'],HOSTS[:1])
        for entry in (dict(row(),ip=None),dict(row(),ip=[]),row('127.0.0.1'),
                      dict(row(),stateChanges=[dict(timestamp=[],state=False)]),row(when=NOW+301)):
            with self.assertRaises(sl.Problem):sl.parse_feed(feed([row(),entry]),NOW)

    def test_utc_suffix_matches_offsets_and_preserves_fractional_order(self):
        precise=stamp(NOW+.125)
        for native in (False,sl.NATIVE_UTC_SUFFIX):
            with patch.object(sl,'NATIVE_UTC_SUFFIX',native):
                for iso in (precise,precise.replace('Z','+00:00')):
                    self.assertEqual(sl.timestamp(iso,precise=True),NOW+.125)
                with self.assertRaises(sl.Problem):sl.timestamp(precise[:-1])
                with self.assertRaises(sl.Problem):sl.timestamp(None)

    def test_record_limit_also_applies_to_complete_json(self):
        raw=json.dumps(dict(row(),description='A'*1000)).encode()
        with patch.object(sl,'MAX_RECORD',len(raw)):
            self.assertEqual(sl.Stream(io.BytesIO(raw)).value(),json.loads(raw))
            with self.assertRaisesRegex(sl.Problem,'[Oo]versized'):
                sl.Stream(io.BytesIO(raw.replace(b'AAA',b'AAAA',1))).value()

    def test_streaming_and_bounds(self):
        class Small(io.BytesIO):
            def read(self,n):
                assert n<=65536
                return super().read(min(n,17))
        payload=feed([row()]*1000,blocked=True).getvalue()
        self.assertEqual(sl.parse_feed(Small(payload),NOW)['hosts'],['1.1.1.1'])
        with patch.object(sl,'MAX_BYTES',1000), self.assertRaises(ValueError):
            sl.parse_feed(io.BytesIO(payload),NOW)
        with patch.object(sl,'MAX_HOSTS',1), self.assertRaises(ValueError):
            sl.parse_feed(feed([row(h) for h in HOSTS]),NOW)

    def test_tls_pin_verified_before_key_and_redirect_denied(self):
        with patch.object(sl.http.client,'HTTPSConnection') as conn:
            c=conn.return_value
            c.sock.getpeercert.return_value=b'certificate'
            with self.assertRaisesRegex(sl.Problem,'certificate changed'):
                sl.Controller(KEY,PIN).request('GET','/api/self/sites')
            c.request.assert_not_called()
            c.getresponse.return_value.status=302
            with self.assertRaisesRegex(sl.Problem,'302'):
                sl.Controller(KEY).request('GET','/api/self/sites')
            self.assertEqual(conn.call_args.args[0],'127.0.0.1')
            self.assertEqual(c.request.call_count,1)
            self.assertEqual(c.request.call_args.args[3]['X-API-Key'],KEY)

    def test_fiber_legacy_collection_invalid_object_after_empty_v2(self):
        retired={'meta':{'rc':'error','msg':'api.err.InvalidObject'},'data':[]}
        def response(status,data):
            return Mock(status=status,length=0,read=Mock(return_value=json.dumps(data).encode()))
        with patch.object(sl.http.client,'HTTPSConnection') as conn:
            c=conn.return_value
            c.sock.getpeercert.return_value=b'certificate'
            api=sl.Controller(KEY)
            c.getresponse.side_effect=[response(200,[]),response(400,retired)]
            self.assertEqual(sl.find_route(api,'default'),(V2,None))
            c.getresponse.side_effect=[response(404,{}),response(400,retired)]
            with self.assertRaisesRegex(sl.Problem,'No supported'):sl.find_route(api,'default')
            for method,path,data in [('GET',V2,retired),('PUT',LEGACY,retired),('DELETE',LEGACY,retired),
                    ('GET',LEGACY,dict(retired,data=[{}])),('GET',LEGACY,{'meta':{'msg':'unknown'}})]:
                c.getresponse.side_effect=[response(400,data)]
                with self.assertRaisesRegex(sl.Problem,'400'):api.request(method,path)

    def test_partial_api_responses_cannot_authorize_creation(self):
        api=sl.Controller(KEY)
        for obj in ({'data':[],'totalCount':1},{'meta':{'hasMore':True},'data':[]},{'data':[1]}, {},
                    {'data':[], 'total':False}, {'data':[], 'meta':None}, {'data':[], 'nextPageToken':'more'},
                    {'data':[], 'pagination':{'total':2}}, {'data':[], 'meta':{'has_more':True}}):
            with patch.object(api,'request',return_value=obj), self.assertRaises(ValueError):
                api.records(V2)

    def test_explicit_vpn_disconnection_overrides_the_admin_flag(self):
        api=Mock()
        for extra in ({'enabled':0}, {'enabled':'FALSE'}, {'connected':None}, {'connected':'0'},
                      {'state':'Down'}, {'status':' DISCONNECTED '}, {'status':'reconnecting'},
                      {'is_connected':False}, {'is_connected':'false'}, {'connected':True,'status':'offline'}):
            with self.subTest(extra=extra):
                api.records.return_value=[dict(dict(_id='vpn1',purpose='vpn-client',enabled=True),**extra)]
                self.assertFalse(sl.vpn_clients(api,'default')['vpn1']['available'])
        for extra in ({'enabled':1},{'enabled':True}, {'connected':'true','is_connected':1,'status':'Connected'}):
            api.records.return_value=[dict(_id='vpn1',purpose='vpn-client',**extra)]
            self.assertTrue(sl.vpn_clients(api,'default')['vpn1']['available'])

    def test_denial_is_distinct_from_an_ambiguous_controller_error(self):
        with patch.object(sl.http.client,'HTTPSConnection') as conn:
            c=conn.return_value
            c.sock.getpeercert.return_value=b'certificate'
            for code in (401,403,500,502):
                c.getresponse.return_value.status=code
                with self.assertRaises(sl.Problem) as failure:
                    sl.Controller(KEY).request('POST',V2,{})
                self.assertEqual(isinstance(failure.exception,sl.Denied),code in (401,403))
                self.assertNotIn(KEY,str(failure.exception))

    def test_etag_does_not_extend_expiry_or_send_the_controller_key(self):
        old={'etag':'"test"','updated':NOW}
        with patch.object(sl.http.client,'HTTPSConnection') as conn,patch.object(sl.time,'time',return_value=NOW):
            c=conn.return_value
            c.getresponse.return_value.status=304
            self.assertIs(sl.download('',old),old)
            self.assertEqual(conn.call_args.args[0],'hayahora.futbol')
            headers=c.request.call_args.kwargs['headers']
            self.assertEqual(headers['If-None-Match'],old['etag'])
            self.assertNotIn('X-API-Key',headers)
            with self.assertRaises(ValueError):sl.download('',dict(old,updated=NOW-2000))


class MockNetwork:
    """A local policy table simulator. No HTTP traffic."""
    def __init__(self):
        self.pin=PIN
        self.rows=[]
        self.v2=True
        self.legacy=False
        self.connected=True
        self.writes=[]
        self.fail=''
        self.reads=[]

    def records(self,path):
        self.reads.append(path)
        if path.endswith('/self/sites'):return [{'name':'default'}]
        if path.endswith('/networkconf'):
            return [dict(_id='vpn1',name='Test',purpose='vpn-client',enabled=self.connected),
                    dict(_id='lan',name='main',purpose='corporate')]
        if path.endswith('/stat/sta'):return [dict(mac=MAC,name='Laptop')]
        if path not in (V2,LEGACY):raise AssertionError(path)
        if (path==V2 and not self.v2) or (path==LEGACY and not self.legacy):
            raise sl.Unsupported
        return copy.deepcopy(self.rows)

    def request(self,method,path,body=None,*,updated=None):
        self.writes.append((method,path,copy.deepcopy(body)))
        if method=='POST':
            assert not self.rows and not body['enabled']
            self.rows.append(dict(body,_id='id1'))
            if self.fail=='post':raise OSError('lost response')
            return {'data':copy.deepcopy(self.rows)}
        assert path.endswith('/id1') and len(self.rows)==1
        if method=='DELETE':
            self.rows=[]
        elif method=='PUT':
            self.rows[0]=dict(body,_id='id1')
            if self.fail=='put':raise OSError('lost reply')
            if self.fail=='alter':self.rows[0]['network_id']='foreign'
        else:raise AssertionError(method)


class Policy(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base=Path(tmp.name)
        for key,p in [('ROOT',base),('RUN',base/'run'),('WORK',base/'work'),('CONFIG',base/'config.json')]:
            stub=patch.object(sl,key,p)
            stub.start()
            self.addCleanup(stub.stop)
        sl.RUN.mkdir()
        sl.WORK.mkdir()
        sl.atomic(sl.CONFIG,None)
        self.real_controller=sl.Controller
        self.api=MockNetwork()
        for key,kw in [('Controller',dict(return_value=self.api)),
                       ('download',dict(side_effect=lambda *a:self.payload))]:
            stub=patch.object(sl,key,**kw)
            stub.start()
            self.addCleanup(stub.stop)
        self.payload=dict(hosts=HOSTS,updated=int(sl.time.time()),blocked=True)

    def enable(self,**changes):
        settings=dict(SETUP,**changes)
        sl.configure(dict(new=settings,revision=sl.revision(),key=KEY))
        self.assertEqual(sl.CONFIG.stat().st_mode & 0o777,0o600)
        self.assertNotIn(KEY,json.dumps(sl.snapshot()))

    def test_first_block_only_and_repeated_checks(self):
        self.enable()
        self.payload.update(blocked=False,hosts=[])
        sl.sync(True)
        self.assertFalse(self.api.writes)
        self.payload.update(blocked=True,hosts=HOSTS)
        self.assertIn('2 destinations',sl.sync(True))
        self.assertEqual([w[0] for w in self.api.writes],['POST','PUT'])
        self.assertEqual(sl.binding()['id'],'id1')
        self.assertEqual(self.api.rows[0]['target_devices'],[{'type':'ALL_CLIENTS'}])
        self.assertFalse(self.api.rows[0]['kill_switch_enabled'])
        sl.sync(True)
        self.assertEqual(len(self.api.writes),2)
        self.payload.update(hosts=HOSTS[:1])
        sl.sync(True)
        self.assertEqual(len(self.api.rows[0]['ip_addresses']),1)
        self.payload.update(hosts=[],blocked=False)
        sl.sync(True)
        self.assertFalse(self.api.rows[0]['enabled'])
        sl.sync(True)
        self.assertEqual(len(self.api.writes),4)
        sl.clear()
        self.assertEqual(self.api.writes[-1][0],'DELETE')
        self.assertIsNone(sl.saved())
        self.assertFalse(sl.binding())

    def test_policy_normalization_preserves_order_on_input_and_drops_metadata(self):
        desired=sl.make_route(SETUP,HOSTS,True)
        source=copy.deepcopy(desired)
        entries=source['ip_addresses']
        entries.reverse()
        entries[0]['extra']='controller metadata'
        del entries[0]['ip_version']
        before=copy.deepcopy(source)
        self.assertEqual(sl.normalize(source),desired)
        self.assertEqual(source,before)
        entries.append(dict(entries[0],ip_or_subnet='2606:4700:4700:0:0:0:0:1111'))
        with self.assertRaises(sl.Problem):
            sl.normalize(source)
        with self.assertRaises(sl.Problem):
            sl.make_route(SETUP,HOSTS+HOSTS,True)

    def test_verified_destinations_are_reused_without_skipping_policy_changes(self):
        self.enable()
        sl.sync(True)
        config=sl.saved()['active']
        self.api.writes.clear()
        with patch.object(sl,'make_route',side_effect=AssertionError('copied verified destinations')):
            self.assertFalse(sl.reconcile(self.api,config,HOSTS))
            self.assertFalse(self.api.writes)
            changed=dict(config,clients=[MAC],vpn='vpn2')
            self.assertTrue(sl.reconcile(self.api,changed,HOSTS))
        self.assertEqual(len(self.api.writes),1)
        self.assertEqual(self.api.writes[0][0],'PUT')
        self.assertEqual(self.api.rows[0]['network_id'],'vpn2')
        self.assertEqual(self.api.rows[0]['target_devices'],[{'type':'CLIENT','client_mac':MAC}])
        self.api.rows[0]['ip_addresses'][0]['ports']=[443]
        with self.assertRaises(sl.Problem):
            sl.reconcile(self.api,changed,HOSTS)
        self.assertEqual(len(self.api.writes),1)

    def test_manual_check_does_not_skip_the_next_scheduled_check(self):
        self.enable()
        start = int(sl.time.time())
        with patch.object(sl.time, 'time', return_value=start) as clock:
            sl.sync(True)
            self.assertTrue(self.api.rows[0]['enabled'])
            self.payload.update(blocked=False, hosts=[])
            clock.return_value = start + 1
            sl.sync()
            self.assertEqual(sl.download.call_count, 1)
            clock.return_value = start + 90
            sl.sync()
            self.assertEqual(sl.download.call_count, 2)
            self.assertFalse(self.api.rows[0]['enabled'])

    def test_expiry_takes_priority_over_startup_grace(self):
        self.enable()
        self.payload['updated']=NOW-sl.MAX_AGE+1
        with patch.object(sl.time,'time',return_value=NOW) as clock:
            sl.sync(True)
            self.assertTrue(self.api.rows[0]['enabled'])
            clock.return_value=NOW+2
            sl.download.side_effect=OSError('offline')
            sl.sync()
            self.assertFalse(self.api.rows[0]['enabled'])
            self.assertEqual(sl.download.call_count,2)

    def test_expiry_during_inventory_prevents_creation_or_destination_changes(self):
        self.enable()
        self.payload['updated']=NOW-sl.MAX_AGE+1
        original=self.api.records
        def delayed(path):
            result=original(path)
            if path==V2:clock.return_value=NOW+2
            return result
        with patch.object(sl.time,'time',return_value=NOW) as clock:
            with patch.object(self.api,'records',side_effect=delayed):
                self.assertIn('Routing off',sl.sync(True))
            self.assertFalse(self.api.writes)
            self.assertIsNone(sl.binding())
            clock.return_value=NOW+1  # Exactly the 20-minute limit.
            self.assertIn('policy active',sl.sync(True))
            self.payload['hosts']=HOSTS[:1]
            with patch.object(self.api,'records',side_effect=delayed):
                self.assertIn('Routing off',sl.sync(True))
            self.assertEqual(self.api.rows,[dict(sl.make_route(SETUP,HOSTS,False),_id='id1')])
            self.assertEqual([m for m,_,_ in self.api.writes],['POST','PUT','PUT'])

    def test_expiry_during_creation_readback_does_not_enable_or_duplicate(self):
        self.enable()
        self.payload['updated']=NOW-sl.MAX_AGE+1
        original=self.api.records
        def delayed(path):
            result=original(path)
            if path==V2 and result:clock.return_value=NOW+2
            return result
        with patch.object(sl.time,'time',return_value=NOW) as clock:
            with patch.object(self.api,'records',side_effect=delayed):
                self.assertIn('Routing off',sl.sync(True))
            self.assertEqual([m for m,_,_ in self.api.writes],['POST'])
            self.assertFalse(self.api.rows[0]['enabled'])
            self.assertEqual(sl.binding()['id'],'id1')
            self.payload['updated']=NOW+2
            self.assertIn('policy active',sl.sync())
            self.assertEqual([m for m,_,_ in self.api.writes],['POST','PUT'])

    def test_expiry_during_activation_readback_never_overwrites_a_manual_edit(self):
        self.enable()
        self.payload['updated']=NOW-sl.MAX_AGE+1
        original=self.api.records
        def edited(path):
            result=original(path)
            if path==V2 and result and result[0]['enabled']:
                clock.return_value=NOW+2
                self.api.rows[0]['network_id']='changed'
            return result
        with patch.object(sl.time,'time',return_value=NOW) as clock, \
                patch.object(self.api,'records',side_effect=edited):
            self.assertIn('Routing unconfirmed',sl.sync(True))
        self.assertEqual(self.api.rows[0]['network_id'],'changed')
        self.assertEqual([m for m,_,_ in self.api.writes],['POST','PUT'])

    def test_expiry_during_activation_disables_the_verified_policy(self):
        self.enable()
        self.payload['updated']=NOW-sl.MAX_AGE+1
        original=self.api.request
        def delayed(method,path,body,*,updated=None):
            result=original(method,path,body,updated=updated)
            if body['enabled']:clock.return_value=NOW+2
            return result
        with patch.object(sl.time,'time',return_value=NOW) as clock, \
                patch.object(self.api,'request',side_effect=delayed):
            self.assertIn('Routing off',sl.sync(True))
        self.assertEqual([m for m,_,_ in self.api.writes],['POST','PUT','PUT'])
        self.assertFalse(self.api.rows[0]['enabled'])
        self.assertNotIn('pending',sl.binding())

    def test_clock_correction_during_vpn_check_cannot_authorize_creation(self):
        self.enable()
        self.payload['updated']=NOW
        original=sl.vpn_clients
        def corrected(api,site):
            clock.return_value=NOW-301
            return original(api,site)
        with patch.object(sl.time,'time',return_value=NOW) as clock, \
                patch.object(sl,'vpn_clients',side_effect=corrected):
            sl.sync(True)
        self.assertFalse(self.api.writes)
        self.assertEqual(sl.runtime_data('status.json')['routed'],0)

    def test_expiry_while_saving_a_pending_write_restores_the_journal(self):
        self.enable()
        self.payload['updated']=NOW-sl.MAX_AGE+1
        original=sl.remember
        def delayed(owner):
            original(owner)
            if owner and 'pending' in owner:clock.return_value+=2
        with patch.object(sl.time,'time',return_value=NOW) as clock:
            with patch.object(sl,'remember',side_effect=delayed):
                self.assertIn('Routing off',sl.sync(True))
            self.assertFalse(self.api.writes)
            self.assertIsNone(sl.binding())
            self.payload['updated']=clock.return_value-sl.MAX_AGE+1
            self.assertIn('policy active',sl.sync(True))
            self.payload['hosts']=HOSTS[:1]
            with patch.object(sl,'remember',side_effect=delayed):
                self.assertIn('Routing off',sl.sync(True))
        self.assertNotIn('pending',sl.binding())
        self.assertEqual([m for m,_,_ in self.api.writes],['POST','PUT','PUT'])
        self.assertEqual(self.api.rows,[dict(sl.make_route(SETUP,HOSTS,False),_id='id1')])

    def test_expiry_during_tls_never_sends_or_strands_a_creation(self):
        self.enable()
        self.payload['updated'] = NOW - sl.MAX_AGE + 1
        with patch.object(sl.time, 'time', return_value=NOW) as clock:
            with patch.object(self.api, 'request', self.real_controller(KEY).request), \
                    patch.object(sl.http.client, 'HTTPSConnection') as transport:
                conn = transport.return_value
                conn.sock.getpeercert.return_value = b'certificate'
                conn.connect.side_effect = lambda: setattr(clock, 'return_value', NOW + 2)
                result = sl.sync(True)
                conn.request.assert_not_called()
                conn.close.assert_called_once()
                self.assertIsNone(sl.binding())
                self.assertIn('Routing off', result)
            self.payload['updated'] = NOW + 2
            self.assertIn('policy active', sl.sync(True))
            self.assertEqual([m for m, _, _ in self.api.writes], ['POST', 'PUT'])

    def test_expiry_while_encoding_an_update_allows_only_verified_cleanup(self):
        self.enable()
        self.payload['updated'] = NOW - sl.MAX_AGE + 1
        with patch.object(sl.time, 'time', return_value=NOW) as clock:
            self.assertIn('policy active', sl.sync(True))
            self.api.writes.clear()
            self.payload['hosts'] = HOSTS[:1]
            encode, write = sl.json.dumps, self.api.request
            def slow_encode(data, **options):
                result = encode(data, **options)
                if conn.connect.called and isinstance(data, dict) and data.get('enabled'):
                    clock.return_value = NOW + 2
                return result
            with patch.object(self.api, 'request', self.real_controller(KEY).request), \
                    patch.object(sl.http.client, 'HTTPSConnection') as transport, \
                    patch.object(sl.json, 'dumps', side_effect=slow_encode):
                conn = transport.return_value
                conn.sock.getpeercert.return_value = b'certificate'
                conn.request.side_effect = lambda method, path, raw, headers: write(
                    method, path.removeprefix(sl.PREFIX), json.loads(raw))
                conn.getresponse.return_value = Mock(status=204, length=0, read=Mock(return_value=b''))
                self.assertIn('Routing off', sl.sync(True))
            self.assertEqual(self.api.writes, [('PUT', V2 + '/id1', sl.make_route(SETUP, HOSTS, False))])
            self.assertNotIn('pending', sl.binding())

    def test_expiry_after_send_cannot_discard_an_unconfirmed_creation(self):
        self.enable()
        self.payload['updated'] = NOW - sl.MAX_AGE
        def lost_reply():
            clock.return_value = NOW + 1
            raise TimeoutError()
        with patch.object(sl.time, 'time', return_value=NOW) as clock, \
                patch.object(self.api, 'request', self.real_controller(KEY).request), \
                patch.object(sl.http.client, 'HTTPSConnection') as transport:
            conn = transport.return_value
            conn.sock.getpeercert.return_value = b'certificate'
            conn.getresponse.side_effect = lost_reply
            self.assertIn('Routing unconfirmed', sl.sync(True))
            self.assertIn('pending', sl.binding())
            self.payload['updated'] = NOW + 1
            self.assertIn('Unconfirmed creation', sl.sync(True))
            conn.request.assert_called_once()

    def test_interruption_after_fetch_cannot_skip_next_reconciliation(self):
        self.enable()
        with patch.object(sl.time, 'time', return_value=self.payload['updated']):
            sl.sync(True)
            self.payload.update(blocked=False, hosts=[])
            # The prior success and interrupted check can share a timestamp.
            with patch.object(sl,'reconcile',side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    sl.sync(True)
            self.assertTrue(self.api.rows[0]['enabled'])
            self.assertIn('policy off',sl.sync())
            self.assertFalse(self.api.rows[0]['enabled'])

    def test_missing_status_or_failed_check_cannot_suppress_a_retry(self):
        self.enable()
        with patch.object(sl.time,'time',return_value=self.payload['updated']):
            self.api.connected=False
            self.assertIn('Routing off',sl.sync(True))
            self.api.connected=True
            self.assertIn('policy active',sl.sync())
            (sl.RUN/'status.json').unlink()
            self.assertIn('policy active',sl.sync())
            self.assertEqual(sl.download.call_count,3)

    def test_unreadable_runtime_cache_is_rebuilt_from_the_source(self):
        self.enable()
        sl.sync(True)
        path=sl.RUN/'feed.json'
        original=sl.read(path)
        for blob in ('{', '[1]', 'null', '[]', '{}', '[[['*800,
                     json.dumps(dict(original,hosts=['192.168.1.1'])),
                     json.dumps(dict(original,hosts=HOSTS[::-1])),
                     json.dumps(dict(original,hosts=HOSTS[:1]*2)),
                     json.dumps(dict(original,blocked=False)),
                     json.dumps(dict(original,checked='yesterday')),
                     json.dumps(dict(original,updated=original['updated']+10000)),
                     json.dumps(dict(original,etag='bad\nheader'))):
            with self.subTest(blob=blob[:20]):
                path.write_text(blob)
                self.assertIn('policy active',sl.sync())
                self.assertIsNone(sl.download.call_args.args[1])
                self.assertEqual(sl.read(path)['hosts'],HOSTS)
        self.assertEqual(len(self.api.writes),2)

    def test_broken_status_does_not_lock_out_the_menu(self):
        self.enable()
        for bad in (b'{',b'false',b'[]',b'{"checked":null}',b'{"checked":1e300}',b'\xff'):
            (sl.RUN/'status.json').write_bytes(bad)
            self.assertNotIn('active',sl.summary())
            self.assertEqual(sl.snapshot()['settings'],SETUP)
        now=int(sl.time.time())
        for obj in (dict(checked=now),dict(checked=now,routed=-1,blocked=True),
                    dict(checked=now,routed=1,blocked=False),dict(checked=now,warning='bad\nmessage')):
            sl.atomic(sl.RUN/'status.json',obj)
            self.assertIn('Sync now',sl.summary())
        self.payload.update(hosts=HOSTS[:1])
        self.assertIn('1 destination ·',sl.sync(True))

    def test_bad_cache_with_unavailable_feed_disables_then_recovers(self):
        self.enable()
        sl.sync(True)
        (sl.RUN/'feed.json').write_text('[')
        with patch.object(sl,'download',side_effect=TimeoutError):
            self.assertIn('Routing off',sl.sync(True))
        self.assertFalse(self.api.rows[0]['enabled'])
        self.assertIn('policy active',sl.sync(True))
        self.assertEqual(sum(m=='POST' for m,_,_ in self.api.writes),1)

    def test_vpn_inventory_error_disables_only_the_verified_policy(self):
        self.enable()
        sl.sync(True)
        with patch.object(sl,'vpn_clients',side_effect=sl.Unsupported):
            self.assertIn('Routing off',sl.sync(True))
            self.assertFalse(self.api.rows[0]['enabled'])
            self.assertIn('Cannot verify',sl.sync(True))
        self.assertIn('policy active',sl.sync(True))
        self.assertEqual([m for m,_,_ in self.api.writes],['POST','PUT','PUT','PUT'])
        before=copy.deepcopy(self.api.rows)
        with patch.object(self.api,'records',side_effect=TimeoutError):
            self.assertIn('Routing unconfirmed',sl.sync(True))
            self.assertEqual(self.api.rows,before)
        self.assertIn('policy active',sl.sync(True))
        self.assertEqual(len(self.api.writes),4)

    def test_malformed_persistent_record_cannot_trigger_creation_or_deletion(self):
        self.enable()
        for broken in (None, {}, [], [1], {'site':'default'}, {'id':None,'site':'default','original':None,'verified':None}):
            sl.atomic(sl.WORK/'route.json',broken)
            self.assertIn('unconfirmed',sl.sync(True))
            with self.assertRaises(sl.Problem):sl.clear()
            self.assertTrue(sl.saved())
            (sl.WORK/'removing').unlink(missing_ok=True)
        self.assertFalse(self.api.writes)

    def test_torn_import_record_never_turns_into_a_deletable_route(self):
        original=dict(sl.make_route(SETUP,HOSTS,False),_id='id1')
        self.api.rows=[original]
        self.enable(existing=sl.discover(KEY)['existing'])
        sl.sync(True)
        saved=sl.binding()
        active=copy.deepcopy(self.api.rows)
        for extra in ({'original':None}, {'original':dict(saved['original'],network_id='other')},
                      {'id':'other'},{'path':'/other'}):
            sl.remember(dict(saved,**extra))
            with self.assertRaises(sl.Problem):sl.clear()
            self.assertEqual(self.api.rows,active)
            self.assertTrue(sl.saved())
        sl.remember(saved)
        sl.clear()
        self.assertEqual(self.api.rows,[original])
        self.assertNotIn('DELETE',[m for m,_,_ in self.api.writes])

    def test_conflicting_controller_identifiers_do_not_authorize_changes(self):
        self.enable()
        sl.sync(True)
        self.api.rows[0]['id']='different'
        self.payload.update(hosts=[])
        self.assertIn('unconfirmed',sl.sync(True))
        with self.assertRaises(sl.Problem):sl.clear()
        self.assertEqual(len(self.api.writes),2)

    def test_lost_journal_cannot_silently_leave_a_live_policy_behind(self):
        self.enable()
        sl.sync(True)
        backup=sl.binding()
        sl.remember(None)
        with self.assertRaisesRegex(sl.Problem,'without a saved ID'):sl.clear()
        self.assertTrue(sl.saved())
        self.assertIn('Removal pending',sl.sync(True))
        self.assertTrue(self.api.rows[0]['enabled'])
        self.assertEqual(len(self.api.writes),2)
        sl.remember(backup)
        sl.clear()
        self.assertFalse(self.api.rows)

    def test_lost_journal_cannot_confirm_routing_off_or_suspend(self):
        self.enable()
        sl.sync(True)
        backup=sl.binding()
        sl.remember(None)
        self.payload.update(blocked=False,hosts=[])
        self.assertIn('Routing unconfirmed',sl.sync(True))
        self.api.connected=False
        self.payload.update(blocked=True,hosts=HOSTS)
        self.assertIn('Routing unconfirmed',sl.sync(True))
        with patch.object(sl,'download',side_effect=TimeoutError):
            self.assertIn('Routing unconfirmed',sl.sync(True))
        with self.assertRaises(sl.Problem):sl.clear(keep=True)
        self.assertFalse((sl.RUN/'suspended').exists())
        self.assertTrue(self.api.rows[0]['enabled'])
        self.assertEqual(len(self.api.writes),2)
        sl.remember(backup)
        self.assertIn('Routing off',sl.sync(True))
        self.assertFalse(self.api.rows[0]['enabled'])

    def idle_controller(self):
        """Use the real loopback response parser with a scripted transport."""
        self.enable()
        self.payload.update(blocked=False,hosts=[],updated=NOW)
        def start(stub):
            self.addCleanup(stub.stop)
            return stub.start()
        self.clock=start(patch.object(sl.time,'time',return_value=NOW))
        self.epoch=start(patch.object(sl.os,'readlink',return_value='b'*32))
        self.primary=(200,[])
        self.retired=(400,{'meta':{'rc':'error','msg':'api.err.InvalidObject'},'data':[]})
        self.urls=[]
        start(patch.object(sl,'client',side_effect=lambda config:self.real_controller(KEY)))
        conn=start(patch.object(sl.http.client,'HTTPSConnection')).return_value
        conn.sock.getpeercert.return_value=b'certificate'
        def reply():
            method,path=conn.request.call_args.args[:2]
            self.assertEqual(method,'GET')
            uri=path[len(sl.PREFIX):]
            self.assertIn(uri,(V2,LEGACY))
            self.urls.append(uri)
            code,data=self.primary if uri==V2 else self.retired
            return Mock(status=code,length=0,read=Mock(return_value=json.dumps(data).encode()))
        conn.getresponse.side_effect=reply
        self.assertIn('policy off',sl.sync(True))
        self.assertEqual(self.urls,[V2,LEGACY])
        self.urls.clear()

    def advance_idle(self,steps=4):
        for _ in range(steps):
            self.clock.return_value+=sl.INTERVAL
            self.payload['updated']=self.clock.return_value
            status=sl.sync()
        return status

    def test_idle_legacy_invalid_object_is_not_repeated_every_twenty_minutes(self):
        self.idle_controller()
        self.assertIn('policy off',self.advance_idle(12))
        self.assertEqual(self.urls,[V2]*3)
        self.assertFalse(self.api.writes)
        self.primary=200,[dict(sl.make_route(SETUP,HOSTS,True),_id='foreign')]
        self.assertIn('Routing unconfirmed',self.advance_idle())
        self.assertEqual(self.urls,[V2]*4)
        self.assertIsNone(sl.binding())

    def test_idle_legacy_hint_does_not_authorize_manual_or_failed_check(self):
        self.idle_controller()
        self.assertIn('policy off',sl.sync(True))
        self.assertEqual(self.urls,[V2,LEGACY])
        self.urls.clear()
        self.clock.return_value+=sl.INTERVAL
        with patch.object(sl,'download',side_effect=TimeoutError):
            self.assertIn('Feed unavailable',sl.sync())
        self.assertEqual(self.urls,[V2,LEGACY])
        self.urls.clear()
        self.assertIn('policy off',self.advance_idle(1))
        self.assertEqual(self.urls,[V2,LEGACY])

    def test_idle_legacy_hint_does_not_hide_a_controller_switch(self):
        self.idle_controller()
        self.primary=(404,{})
        self.retired=(200,[dict(sl.make_route(SETUP,HOSTS,True),_id='foreign')])
        self.assertIn('Routing unconfirmed',self.advance_idle())
        self.assertEqual(self.urls,[V2,LEGACY])
        self.assertIsNone(sl.binding())

    def test_idle_legacy_hint_needs_a_matching_network_process(self):
        self.idle_controller()
        self.epoch.return_value='c'*32
        self.assertIn('policy off',self.advance_idle())
        self.assertEqual(self.urls,[V2,LEGACY])
        self.urls.clear()
        self.epoch.side_effect=FileNotFoundError
        self.assertIn('policy off',self.advance_idle(8))
        self.assertEqual(self.urls,[V2,LEGACY]*2)

    def test_idle_legacy_hint_rejects_non_specific_errors(self):
        self.idle_controller()
        self.retired=(404,{})
        self.assertIn('policy off',sl.sync(True))
        self.assertIn('policy off',self.advance_idle(8))
        self.assertEqual(self.urls,[V2,LEGACY]*3)
        self.retired=(403,{})
        self.assertIn('Routing unconfirmed',self.advance_idle())
        self.assertEqual(self.urls,[V2,LEGACY]*4)

    def test_idle_legacy_hint_never_hides_an_incomplete_inventory(self):
        self.idle_controller()
        self.primary=(200,dict(data=[],total=2))
        self.assertIn('Routing unconfirmed',self.advance_idle())
        self.assertEqual(self.urls,[V2])
        self.primary=(200,[])
        self.assertIn('policy off',self.advance_idle(1))
        self.assertEqual(self.urls,[V2,V2,LEGACY])

    def test_idle_legacy_hint_dropped_when_the_other_inventory_works(self):
        self.idle_controller()
        self.primary=(404,{})
        self.retired=(200,[])
        self.assertIn('policy off',self.advance_idle())
        self.assertNotIn('legacy_checked',sl.runtime_data('status.json'))
        self.primary=(200,[])
        self.retired=(200,[dict(sl.make_route(SETUP,HOSTS,True),_id='foreign')])
        self.assertIn('Routing unconfirmed',self.advance_idle())
        self.assertEqual(self.urls,[V2,LEGACY]*2)

    def test_idle_rechecks_both_inventories_when_network_restarts_during_read(self):
        self.idle_controller()
        self.retired=(200,[dict(sl.make_route(SETUP,HOSTS,True),_id='foreign')])
        records=self.real_controller.records
        def switch(controller,path):
            result=records(controller,path)
            if path==V2:
                self.epoch.return_value='c'*32
            return result
        with patch.object(self.real_controller,'records',switch):
            self.assertIn('Routing unconfirmed',self.advance_idle())
        self.assertEqual(self.urls,[V2,LEGACY])
        self.assertIsNone(sl.binding())

    def test_idle_network_change_invalidates_recent_absence(self):
        self.idle_controller()
        self.epoch.return_value='c'*32
        self.primary=200,[dict(sl.make_route(SETUP,HOSTS,True),_id='foreign')]
        self.assertIn('Routing unconfirmed',self.advance_idle(1))
        self.assertEqual(self.urls,[V2])

    def test_idle_retired_hint_expires_even_if_worker_never_restarts(self):
        self.idle_controller()
        self.assertIn('policy off',self.advance_idle(86400//sl.INTERVAL))
        self.assertEqual(self.urls,[V2]*(86400//sl.MAX_AGE)+[LEGACY])

    def test_idle_controller_appearing_or_disappearing_cannot_confirm_absence(self):
        self.idle_controller()
        for old,new in ((None,'e'*32),('f'*32,None),('e'*32,'a'*32)):
            with self.subTest(old=old,new=new):
                self.epoch.side_effect=[old or FileNotFoundError(),new or FileNotFoundError()]
                self.urls.clear()
                self.assertIn('Routing unconfirmed',sl.sync(True))
                self.assertEqual(self.urls,[V2,LEGACY])
                self.assertNotIn('absent',sl.runtime_data('status.json'))
                self.epoch.side_effect=None
                self.assertIn('policy off',sl.sync(True))

    def test_idle_hint_cannot_be_used_to_create_a_policy(self):
        self.idle_controller()
        self.assertIn('policy off',self.advance_idle())
        self.urls.clear()
        self.retired=(200,[dict(sl.make_route(SETUP,HOSTS,True),_id='foreign')])
        self.payload.update(blocked=True,hosts=HOSTS)
        self.clock.return_value+=sl.INTERVAL
        with patch.object(sl,'vpn_clients',return_value={'vpn1':{'available':True}}):
            self.assertIn('Routing unconfirmed',sl.sync())
        self.assertEqual(self.urls,[V2,LEGACY])
        self.assertIsNone(sl.binding())

    def test_idle_api_hint_must_be_well_formed(self):
        self.idle_controller()
        for token in ('', '.', 'b'*31, 'b'*33, '/'+'b'*31, 'x'*32, '0'*32):
            with self.subTest(token=token):
                self.epoch.return_value=token
                self.urls.clear()
                self.assertIn('policy off',sl.sync(True))
                self.assertIn('policy off',self.advance_idle())
                self.assertEqual(self.urls,[V2,LEGACY,V2,LEGACY])
                self.assertNotIn('legacy_checked',sl.runtime_data('status.json'))

    def test_idle_confirmations_expire_and_never_adopt_a_foreign_policy(self):
        self.enable()
        self.payload.update(blocked=False,hosts=[],updated=NOW)
        with patch.object(sl.time,'time',return_value=NOW) as clock:
            self.assertIn('policy off',sl.sync(True))
            self.api.reads.clear()
            clock.return_value+=sl.INTERVAL
            self.assertIn('policy off',sl.sync())
            self.assertFalse(self.api.reads)
            self.api.rows=[dict(sl.make_route(SETUP,HOSTS,True),_id='foreign')]
            while clock.return_value < NOW+sl.MAX_AGE:
                clock.return_value+=sl.INTERVAL
                self.payload['updated']=clock.return_value
                status=sl.sync()
            self.assertIn('Routing unconfirmed',status)
            with self.assertRaises(sl.Problem):sl.clear(keep=True)
        self.assertFalse(self.api.writes)
        self.assertIsNone(sl.binding())

    def test_idle_confirmation_cannot_replace_manual_or_failed_checks(self):
        self.enable()
        self.payload.update(blocked=False,hosts=[],updated=NOW)
        with patch.object(sl.time,'time',return_value=NOW) as clock:
            for manual in (True,False):
                self.api.rows.clear()
                self.assertIn('policy off',sl.sync(True))
                self.api.rows=[dict(sl.make_route(SETUP,HOSTS,True),_id='foreign')]
                clock.return_value+=sl.INTERVAL
                if manual:
                    self.assertIn('Routing unconfirmed',sl.sync(True))
                else:
                    with patch.object(sl,'download',side_effect=TimeoutError):
                        self.assertIn('Routing unconfirmed',sl.sync())
        self.assertFalse(self.api.writes)

    def test_prior_idle_check_cannot_hide_interrupted_creation_or_edit(self):
        self.enable()
        self.payload.update(blocked=False,hosts=[])
        sl.sync(True)
        self.payload.update(blocked=True,hosts=HOSTS)
        atomic=sl.atomic
        def interrupt(path,value):
            if path==sl.RUN/'status.json':raise KeyboardInterrupt
            atomic(path,value)
        with patch.object(sl,'atomic',side_effect=interrupt),self.assertRaises(KeyboardInterrupt):
            sl.sync(True)
        backup=sl.binding()
        self.payload.update(blocked=False,hosts=[])
        for edit in (False,True):
            if edit:self.enable(clients=[MAC])
            sl.remember(None)
            self.assertIn('Routing unconfirmed',sl.sync())
            self.assertTrue(self.api.rows[0]['enabled'])
            self.assertEqual(len(self.api.writes),2)
            sl.remember(backup)

    def test_malformed_route_is_never_imported(self):
        for key in ('family','duplicates','clients'):
            route=dict(sl.make_route(dict(SETUP,clients=[MAC]),HOSTS,False),_id='id1')
            if key=='family':route['ip_addresses'][0]['ip_version']='v6'
            elif key=='duplicates':route['ip_addresses']*=2
            else:route['target_devices']*=2
            self.api.rows=[route]
            with self.assertRaises(sl.Problem):sl.discover(KEY)
        self.assertFalse(self.api.writes)

    def test_permission_denied_at_creation_allows_key_recovery(self):
        self.enable()
        with patch.object(self.api,'request',side_effect=sl.Denied('Key denied')):
            self.assertIn('Key denied',sl.sync(True))
        self.assertIsNone(sl.binding())
        self.assertFalse(self.api.rows)
        sl.configure(dict(new=SETUP,revision=sl.revision(),key='replacement-test-key',reconnect=True))
        self.assertIn('policy active',sl.sync(True))
        self.assertEqual([m for m,_,_ in self.api.writes],['POST','PUT'])

    def test_lost_delete_confirmation_retries_without_another_delete(self):
        self.enable()
        sl.sync(True)
        original=self.api.request
        def lose(method,*args):
            result=original(method,*args)
            if method=='DELETE':raise TimeoutError()
            return result
        with patch.object(self.api,'request',side_effect=lose),self.assertRaises(TimeoutError):sl.clear()
        self.assertIn('Removal pending',sl.sync(True))
        self.assertFalse(self.api.rows)
        sl.clear()
        self.assertFalse(sl.saved())
        self.assertEqual(sum(m=='DELETE' for m,_,_ in self.api.writes),1)

    def test_legacy_reboot_and_backend_switch(self):
        self.api.v2=False
        self.api.legacy=True
        self.enable(clients=[MAC])
        sl.sync(True)
        self.assertEqual(self.api.writes[0][1],LEGACY)
        self.assertEqual(self.api.rows[0]['target_devices'],[dict(type='CLIENT',client_mac=MAC)])
        self.api.v2=True
        self.api.legacy=False
        for file in sl.RUN.iterdir():file.unlink()
        sl.sync()
        self.assertEqual(len(self.api.writes),2)
        self.api.rows[0]['_id']='another'
        self.assertIn('identity',sl.sync(True))
        self.assertEqual(len(self.api.writes),2)
        with self.assertRaises(ValueError):sl.clear()
        self.assertTrue(sl.saved())

    def test_no_takeover_and_no_duplicates(self):
        self.api.rows=[dict(sl.make_route(SETUP,HOSTS,False),_id='id1')]
        with self.assertRaises(ValueError):self.enable()
        original=copy.deepcopy(self.api.rows)
        offer=sl.discover(KEY)
        self.api.rows*=2
        with self.assertRaises(ValueError):self.enable(existing=offer['existing'])
        self.api.rows=copy.deepcopy(original)
        self.enable(existing=offer['existing'])
        sl.sync(True)
        self.assertTrue(self.api.rows[0]['enabled'])
        sl.clear()
        self.assertEqual(self.api.rows,original)
        self.assertNotIn('DELETE',[w[0] for w in self.api.writes])

    def test_no_unapproved_changes_to_an_existing_policy(self):
        self.api.rows=[dict(sl.make_route(SETUP,HOSTS,True),_id='id1')]
        with self.assertRaisesRegex(ValueError,'old sync'):sl.discover(KEY)
        self.api.rows[0]['enabled']=False
        before=sl.discover(KEY)['existing']
        self.api.rows[0]['network_id']='other'
        with self.assertRaisesRegex(ValueError,'changed'):self.enable(existing=before)
        self.assertFalse(self.api.writes)
        self.api.rows[0]['trafficMatchingListId']='external'
        with self.assertRaises(ValueError):sl.discover(KEY)

    def test_vpn_loss_stale_feed_and_recovery(self):
        self.enable()
        sl.sync(True)
        self.api.connected=False
        self.assertIn('Routing off',sl.sync(True))
        self.assertFalse(self.api.rows[0]['enabled'])
        self.api.connected=True
        sl.sync(True)
        with patch.object(sl,'download',side_effect=sl.Problem('Invalid feed')):
            self.assertIn('Routing off',sl.sync(True))
        self.assertFalse(self.api.rows[0]['enabled'])
        self.assertIn('active',sl.sync(True))
        self.assertEqual(sum(m=='POST' for m,_,_ in self.api.writes),1)

    def test_readback_failure_does_not_authorize_overwrite(self):
        self.enable()
        self.api.fail='alter'
        self.assertIn('unconfirmed',sl.sync(True))
        self.api.fail=''
        self.assertIn('outside',sl.sync(True))
        with self.assertRaises(ValueError):sl.clear()
        self.assertEqual(len(self.api.writes),2)

    def test_lost_create_reply_never_posts_twice(self):
        self.enable()
        self.api.fail='post'
        sl.sync(True)
        self.assertIn('Unconfirmed creation',sl.sync(True))
        self.assertEqual(len(self.api.writes),1)
        self.assertFalse(self.api.rows[0]['enabled'])

    def test_lost_update_reply_is_reconciled_without_writing(self):
        self.enable()
        self.api.fail='put'
        sl.sync(True)
        self.assertIn('active',sl.sync(True))
        self.assertEqual(len(self.api.writes),2)

    def test_manual_changes_and_missing_id_stop_writes(self):
        self.enable()
        sl.sync(True)
        old=self.api.rows.pop()
        self.assertIn('missing',sl.sync(True))
        self.api.rows=[dict(old,description='Replacement')]
        self.assertIn('identity',sl.sync(True))
        self.assertEqual(len(self.api.writes),2)

    def test_configuration_revision_and_rotation(self):
        self.enable()
        rev=sl.revision()
        sl.configure(dict(new=dict(SETUP,clients=[MAC]),key='replacement-test-key',revision=rev))
        with self.assertRaises(ValueError):sl.clear(dict(revision=rev))
        self.assertEqual(sl.saved()['active']['clients'],[MAC])
        with self.assertRaises(ValueError):sl.configure({'new':SETUP,'revision':rev})
        self.assertEqual(sl.clients(self.api,'default'),{MAC:'Laptop'})

    def test_rollback_if_credential_cannot_be_saved(self):
        self.api.rows=[dict(sl.make_route(SETUP,HOSTS,False),_id='id1')]
        offer=sl.discover(KEY)
        original=sl.atomic
        def fail(path,data):
            if path==sl.CONFIG:raise OSError('disk full')
            original(path,data)
        with patch.object(sl,'atomic',side_effect=fail),self.assertRaises(OSError):
            self.enable(existing=offer['existing'])
        self.assertFalse(sl.binding())
        self.assertFalse(self.api.writes)

    def test_unconfirmed_post_requires_review_then_allows_cleanup(self):
        self.enable()
        self.api.fail='post'
        sl.sync(True)
        with self.assertRaisesRegex(sl.Problem,'Unconfirmed creation'):
            sl.clear()
        self.assertIn('Removal pending',sl.sync(True))
        self.assertEqual(len(self.api.writes),1)
        self.api.rows.clear()  # The operator reviewed and removed the disabled policy.
        self.api.v2,self.api.legacy=False,True
        with self.assertRaisesRegex(sl.Problem,'previous UniFi API'):sl.clear()
        self.api.v2=True
        sl.clear()
        self.assertIsNone(sl.saved())
        self.assertFalse(sl.binding())
        self.assertEqual(len(self.api.writes),1)

    def test_interrupted_removal_cannot_recreate_policy(self):
        self.enable()
        sl.sync(True)
        original=sl.atomic
        def fail(path,data):
            if path==sl.CONFIG:raise OSError('disk full')
            original(path,data)
        with patch.object(sl,'atomic',side_effect=fail),self.assertRaises(OSError):
            sl.clear()
        self.assertFalse(self.api.rows)
        self.assertTrue(sl.saved())
        self.assertIn('Removal pending',sl.sync(True))
        sl.clear()
        self.assertFalse(sl.saved())
        self.assertEqual(sum(m=='POST' for m,_,_ in self.api.writes),1)

    def test_uncommitted_import_does_not_lock_out_the_wizard(self):
        item=sl.make_route(SETUP,HOSTS,False)
        self.api.rows=[dict(item,_id='id1')]
        sl.remember(dict(site='default',original=[item],verified=sl.digest(item),id='id1'))
        with self.assertRaisesRegex(sl.Problem,'Unresolved policy'):
            sl.clear()
        self.assertEqual(sl.binding()['original'],[item])
        sl.remember(dict(site='default',original=item,verified=sl.digest(item),id='id1'))
        self.enable(existing=sl.discover(KEY)['existing'])
        self.assertEqual(self.api.writes,[])
        sl.clear()
        self.assertEqual(self.api.writes,[])

    def test_renew_credential_for_cleanup_after_vpn_removal(self):
        self.enable()
        sl.sync(True)
        self.api.connected=False
        rev=sl.revision()
        with self.assertRaisesRegex(sl.Problem,'Reconnecting'):
            sl.configure(dict(revision=rev,new=dict(SETUP,vpn='vpn2'),key=KEY,reconnect=True))
        sl.configure(dict(revision=rev,new=SETUP,key='another-test-key',reconnect=True))
        self.assertEqual(sl.saved()['key'],'another-test-key')
        sl.clear()
        self.assertFalse(self.api.rows)

    def test_missing_import_record_never_recreates_or_overwrites(self):
        item=sl.make_route(SETUP,HOSTS,False)
        self.api.rows=[dict(item,_id='id1')]
        self.enable(existing=sl.discover(KEY)['existing'])
        sl.remember(None)
        self.api.rows.clear()
        self.assertIn('Original policy record missing',sl.sync(True))
        with self.assertRaises(ValueError):sl.clear()
        self.api.rows=[dict(item,_id='id1')]
        sl.clear()
        self.assertFalse(self.api.writes)

    def test_corrupt_gzip_disables_an_active_policy(self):
        self.enable()
        sl.sync(True)
        with patch.object(sl,'download',side_effect=sl.zlib.error('invalid compressed data')):
            self.assertIn('Routing off',sl.sync(True))
        self.assertFalse(self.api.rows[0]['enabled'])

    def test_delayed_tick_unlocks_and_syncs_once_after_a_switch(self):
        self.enable()
        (sl.ROOT/'enabled').touch()
        pending=sl.ROOT/'pending'
        pending.mkdir()
        def finish(_):
            with (sl.RUN/'lock').open('a') as lock:
                sl.fcntl.flock(lock,sl.fcntl.LOCK_EX | sl.fcntl.LOCK_NB)
                self.assertFalse(self.api.writes)
                pending.rmdir()
        with patch('signal.alarm'),patch.object(sl.time,'sleep',side_effect=finish) as wait:
            sl.main(['tick'])
            wait.assert_called_once()
            sl.main(['tick'])
        self.assertEqual([m for m,_,_ in self.api.writes],['POST','PUT'])

    def test_delayed_tick_is_bounded_and_respects_disabled_apps(self):
        (sl.ROOT/'enabled').touch()
        (sl.ROOT/'pending').mkdir()
        with patch('signal.alarm'),patch.object(sl.time,'sleep') as wait,patch.object(sl,'sync') as sync:
            sl.main(['tick'])
            self.assertGreater(wait.call_count,0)
            self.assertLess(sum(c.args[0] for c in wait.call_args_list),60)
            for marker in (sl.RUN/'suspended',sl.WORK/'removing',sl.ROOT/'enabled'):
                wait.reset_mock()
                wait.side_effect=lambda _,p=marker: p.unlink() if p.name=='enabled' else p.touch()
                sl.main(['tick'])
                wait.assert_called_once()
                marker.unlink(missing_ok=True)
            sync.assert_not_called()

    def test_suspending_keeps_credentials_and_stops_background_sync(self):
        self.enable()
        sl.sync(True)
        (sl.ROOT/'enabled').touch()
        sl.clear(keep=True)
        self.assertFalse(self.api.rows[0]['enabled'])
        self.assertTrue(sl.saved())
        with patch('signal.alarm'):
            sl.main(['tick'])
            self.assertFalse(self.api.rows[0]['enabled'])
            (sl.RUN/'suspended').unlink()
            sl.main(['tick'])
            self.assertTrue(self.api.rows[0]['enabled'])


class Menu(unittest.TestCase):
    def test_short_key_returns_to_setup_without_contacting_unifi(self):
        with patch('getpass.getpass',return_value='bad'),redirect_stdout(io.StringIO()) as out, \
                patch.object(wizard,'stopliga_call') as command:
            result=wizard.menu_step(wizard.configure,'stopliga',Mock(gateway_python=True),'',ssh=[])
            self.assertEqual(result,'again')
            self.assertIn('valid local UniFi API key',out.getvalue())
            self.assertIn('No settings changed.',out.getvalue())
            command.assert_not_called()

    def test_reconnect_and_stale_device_settings_return_without_a_write(self):
        saved=dict(settings=SETUP,revision='a'*64,route=None)
        options=dict(pin=PIN,site='default',vpns={'vpn1':dict(available=False,name='Offline')})
        for action,secret,second,expected in [
                ('stopliga-key','bad',None,'valid local UniFi API key'),
                ('stopliga-key',KEY,dict(site='other',pin=PIN),'Different site'),
                ('stopliga-edit','',options,'Connect a VPN client')]:
            replies=[sp.CompletedProcess([],0,json.dumps(row).encode(),b'') for row in (saved,second) if row]
            with self.subTest(action=action,expected=expected),redirect_stdout(io.StringIO()) as out, \
                    patch.object(wizard,'maintenance_choice',return_value=('StopLiga',action,'')), \
                    patch.object(sp,'run',side_effect=replies) as cmd,patch('getpass.getpass',return_value=secret), \
                    patch.object(wizard,'actions') as confirm:
                wizard.maintenance([],None,Mock(gateway_python=True),'')
                self.assertIn(expected,out.getvalue())
                self.assertNotIn(KEY,out.getvalue())
                self.assertEqual(cmd.call_count,len(replies))
                confirm.assert_not_called()

    def test_empty_reconnect_returns_to_stopliga_without_contacting_controller(self):
        for reply in ('','  ','\x1b'):
            with self.subTest(reply=reply),wizard.navigation(),redirect_stdout(io.StringIO()) as out, \
                  patch('getpass.getpass',return_value=reply),patch.object(wizard,'actions') as confirm, \
                  patch.object(wizard,'stopliga_call',return_value={'settings':SETUP}) as remote:
                wizard.stopliga_menu('stopliga-key',[],None,None)
                self.assertTrue(wizard.return_to_catalog('again'))
                self.assertIn('Press Enter with no key to go back.',out.getvalue())
                remote.assert_called_once_with([],'info')
                confirm.assert_not_called()

    def test_empty_initial_key_cancels_setup_without_discovery(self):
        with patch('getpass.getpass',return_value=''),redirect_stdout(io.StringIO()), \
              patch.object(wizard,'stopliga_call') as remote:
            result=wizard.StopLigaStep.collect('stopliga',Mock(gateway_python=True),'',wizard.REGISTRY,
                                               ssh=[],sample=None)
            self.assertIsNone(result)
            remote.assert_not_called()

    def test_nonempty_key_still_requires_validation_and_is_not_printed(self):
        with redirect_stdout(io.StringIO()) as out,patch('getpass.getpass',side_effect=['bad',KEY]):
            with self.assertRaises(ValueError):wizard.stopliga_key()
            self.assertEqual(wizard.stopliga_key(),KEY)
            self.assertNotIn(KEY,out.getvalue())

    def test_removed_settings_do_not_prompt_for_a_new_key(self):
        with patch.object(wizard,'stopliga_call',return_value={'settings':None}) as remote, \
                patch.object(wizard,'stopliga_key') as key, redirect_stdout(io.StringIO()) as out:
            wizard.stopliga_menu('stopliga-key',[],None,None)
            key.assert_not_called()
            remote.assert_called_once_with([],'info')
            self.assertIn('Reopen StopLiga',out.getvalue())

    def test_gateway_model_check_does_not_relax_service_protection(self):
        # The Fiber's ubnt-device-info refuses to run with read-only /etc.
        for app in ('stopliga','movistar'):
            lines=(ucg.ROOT/'gateway'/(app+'.service')).read_text().splitlines()
            privileged=[s for s in lines if s.startswith('Exec') and '=+' in s]
            self.assertEqual(privileged,['ExecCondition=+/data/ucg-fiber/current/manage startup local '+app])
            self.assertIn('ProtectSystem=strict',lines)
            self.assertIn('NoNewPrivileges=yes',lines)
            self.assertFalse(any('/etc' in s for s in lines if s.startswith('ReadWritePaths=')))

    def test_installer_offline_default_custom_and_cancel(self):
        for inputs, expected in [(['1','1'],'All clients'),(['2','2','2','1','1'],'02:00:00:00:00:01'),
                                 (['3'],'Installation canceled')]:
            with self.subTest(inputs=inputs),patch('builtins.input',side_effect=['4',*inputs]), \
                 patch.object(wizard,'stopliga_call') as remote,patch.object(wizard,'stopliga_key') as key, \
                 redirect_stdout(io.StringIO()) as out:
                wizard.main(['--demo-wizard'])
                remote.assert_not_called()
                key.assert_not_called()
                for text in ('Jonatan Castro (@jcastro)',expected,'No changes were made'):
                    self.assertIn(text,out.getvalue())
                self.assertNotIn('Tailscale would ask',out.getvalue())

    def test_no_visible_secret_input_fallback(self):
        with patch('getpass.getpass',side_effect=getpass.GetPassWarning()),redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ValueError,'hidden input'):wizard.stopliga_key()

    def test_private_input_separated_from_logs_arguments_and_archive(self):
        step=wizard.StopLigaStep(SETUP,'VPN',0,KEY)
        plan=wizard.Setup('stopliga',wizard.REGISTRY,{'stopliga':step})
        self.assertNotIn(KEY,str((plan,plan.options)))
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp).resolve()
            ucg.package(ucg.LocalPayload(directory),apps='stopliga',settings={'stopliga':SETUP})
            self.assertIsNone(json.loads((directory/'init-stopliga.json').read_text()))
            self.assertFalse(any(KEY.encode() in p.read_bytes() for p in directory.rglob('*') if p.is_file()))
        with patch.object(wizard.sp,'run',return_value=Mock(returncode=0,stdout=b'ok')) as call, \
             redirect_stdout(io.StringIO()) as output:
            step.apply([],PIN)
            self.assertEqual(json.loads(call.call_args.kwargs['input'])['key'],KEY)
            self.assertNotIn(KEY,str(call.call_args.args))
            self.assertNotIn(KEY,output.getvalue())
            self.assertFalse(step.key)

    def test_add_and_remove_from_every_other_selection(self):
        # Use the real store manifest and controller code. Stand in only for
        # downloaded vendor executables so this also runs without a network.
        others=['adguard','tailscale','movistar']
        for n in range(1,4):
            for selected in itertools.combinations(others,n):
                profile=wizard.REGISTRY.encode(selected)
                with self.subTest(profile=profile),tempfile.TemporaryDirectory() as base, \
                     patch.object(ucg,'fetch'),patch.object(ucg,'selected_sources',return_value={}):
                    before,incoming,target,after=[Path(base).resolve()/name for name in ('old','new','full','back')]
                    for p in (before,incoming,target,after):p.mkdir()
                    ucg.package(ucg.LocalPayload(before),apps=profile,update=True)
                    files=updates.inventory(before)
                    for key in selected:
                        for item in updates.NAMES.get(key,()):
                            (before/item).write_text('test fixture')
                            files.append(item)
                    updates.refresh_manifest(before,files)
                    original=updates.verified_entries(before)
                    ucg.package(ucg.LocalPayload(incoming),apps='stopliga',existing=profile,
                                settings={'stopliga':SETUP})
                    combined=updates.extend(before,incoming,target)
                    self.assertEqual(set(wizard.REGISTRY.members(combined)),set(selected)|{'stopliga'})
                    self.assertNotIn('init-stopliga.json',updates.inventory(target))
                    self.assertTrue((target/'local/stopliga.service').is_file())
                    updates.without_app(target,'stopliga',after)
                    self.assertEqual(updates.verified_entries(after),original)
