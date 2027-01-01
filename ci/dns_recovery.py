"""Real AdGuard, iptables and a client in disposable Linux network namespaces."""
import contextlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'tests')]
import linux_panel
import ucg
from ci import dns_ipv6
from gateway import lan

GW='10.73.8.1'
ZONE='UBIOS_LAN_LOCAL_USER'
CLIENT="""
import socket, sys
name=sys.argv[1]
query=bytes.fromhex('012301000001000000000000')+b''.join(bytes([len(p)])+p.encode() for p in name.split('.'))+bytes.fromhex('0000010001')
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
    if len(sys.argv)>2:sock.bind((sys.argv[2],53535))
    sock.settimeout(4)
    sock.sendto(query,('10.73.8.1',53))
    print(socket.inet_ntoa(sock.recv(512)[-4:]))
"""


GUARD_CLIENT="""
import socket, sys
sys.path.insert(0,sys.argv[1])
from gateway import lan
gateway,source,proto=sys.argv[2:5]
blocked=sys.argv[5:]==['blocked']
tcp=proto=='tcp'
# Bind both source addresses explicitly. Keep the production DNS framing,
# transaction, question and answer checks for the permitted address.
class Peer(socket.socket):
    def connect(self,endpoint):
        if blocked:self.settimeout(.45)
        self.bind((source,0))
        super().connect(endpoint)
socket.socket=Peer
try:
    lan.probe(gateway,53,tcp)
except socket.timeout:
    if not blocked:raise
else:
    if blocked:raise AssertionError('Quarantined peer reached DNS')
"""


def guard_regression(ns,row,lookup):
    """Exercise the actual IPv4 firewall and resolver, before starting the watcher."""
    if os.getpid()!=1 or {d for _,d in socket.if_nameindex()}!={'lo','br8'}:
        raise RuntimeError('Expected the disposable DNS fixture')
    enter=['nsenter','-t',ns,'-n']
    allowed,blocked='10.73.8.2','10.73.8.3'
    mac=json.loads(lan.command(*enter,'ip','-j','link','show','dev','guest'))[0]['address']
    # br8 in this fixture is a veth. Model only UniFi's bridge and auxiliary
    # address inventory. Firewall decisions and peer traffic stay in the kernel.
    def address(addr,prefix):
        return dict(family='inet',scope='global',local=addr,prefixlen=prefix)
    alias='10.73.8.19'
    links=[dict(ifname='br8',linkinfo=dict(info_kind='bridge'),addr_info=[address(GW,24)]),
           dict(ifname='svc8',linkinfo=dict(info_kind='dummy'),flags=['UP','NOARP'],
                addr_info=[address(alias,32)])]
    with patch.object(lan,'command',return_value=json.dumps(links)):
        live=lan.service_hosts([['br8',row['addr']],['svc8',alias+'/32']])
    assert live==[['br8',row['addr']],['br8',alias+'/32']]

    def count():
        lines=lan.ipt('filter','-n','-v','-x','--line-numbers','-L',ZONE).splitlines()
        fourth,=[line.split() for line in lines if line.split()[:1]==['4']]
        assert fourth[3]=='DROP',fourth
        return int(fourth[1])

    def exercise(label,block):
        baseline=tuple(lan.ipt(table,'-S') for table in ('filter','nat'))
        # Keep the existing HTTPS drop first. Require explicit port 53 grants
        # and a terminal drop so the translated port needs a scoped grant.
        rules=[['-p','tcp','--dport','80','-j','DROP'],['-p','udp','--dport','123','-j','DROP'],
               block,*[['-p',p,'--dport','53','-j','ACCEPT'] for p in lan.PROTOS],['-j','DROP']]
        with contextlib.ExitStack() as cleanup:
            for i,rule in enumerate(rules,2):
                lan.ipt('filter','-I',ZONE,str(i),*rule)
                cleanup.callback(lan.ipt,'filter','-D',ZONE,*rule)
            before=tuple(lan.ipt(table,'-S') for table in ('filter','nat'))
            client=[*enter,sys.executable,'-IBc',GUARD_CLIENT,str(ROOT),GW]
            def expect_blocked(phase,proto):
                hits=count()
                sp.run([*client,blocked,proto,'blocked'],timeout=5,check=True)
                assert count()>hits,(label,phase,proto,'rule 4 saw no blocked traffic')
            for phase in ('enabled','resumed'):
                lan.check_policy([row],1053,live=live)
                lan.check_policy([row],1053,apply=True,live=live)
                lan.check_policy([row],1053,verify=True,live=live)
                for proto in lan.PROTOS:
                    sp.run([*client,allowed,proto],timeout=5,check=True)
                    expect_blocked(phase,proto)
                lan.clean([row],1053)
                assert tuple(lan.ipt(t,'-S') for t in ('filter','nat'))==before
                if phase=='enabled':
                    lookup('dns-healthcheck.test',fallback=True)
                    for proto in lan.PROTOS:expect_blocked('paused',proto)
        assert tuple(lan.ipt(t,'-S') for t in ('filter','nat'))==baseline
        print('Device Guard · '+label+' · UDP/TCP, pause, recovery and cleanup passed')

    # Two distinct IPv4 sources share the fixture's single client-side veth.
    # A bare overlapping -s DROP is deliberately ambiguous to the policy checker.
    exercise('source and MAC',['-s',blocked+'/32','-m','mac','--mac-source',mac,'-j','DROP'])
    name='UBIOS_fixture8'
    def supported(*args):
        return sp.run(args,capture_output=True,timeout=5).returncode==0
    if not shutil.which('ipset') or not supported('ipset','create',name,'hash:ip','family','inet'):
        print('::warning::Device Guard ipset branch unavailable (ipset or hash:ip).')
        return
    try:
        lan.command('ipset','add',name,blocked)
        match=['-m','set','--match-set',name,'src','-j','DROP']
        # Probe xt_set separately, behind the fixture's terminal ACCEPT.
        if not supported('iptables','-w','3','-t','filter','-A',ZONE,*match):
            print('::warning::Device Guard ipset branch unavailable (xt_set).')
            return
        lan.ipt('filter','-D',ZONE,*match)
        exercise('ipset with excluded destination',['!','-d','224.0.0.0/4',*match])
    finally:
        lan.command('ipset','destroy',name)

    # Real mixed-family groups, including a source that overlaps the selected
    # LAN. The native restriction must still count denied UDP and TCP packets.
    with contextlib.ExitStack() as sets:
        for root,member in [('clients',blocked),('gateways',GW)]:
            if not supported('ipset','create',root,'list:set'):
                print('::warning::Scoped address group branch unavailable (list:set).')
                return
            sets.callback(lan.command,'ipset','destroy',root)
            for family in ('inet','inet6'):
                child=root+'_'+family
                if not supported('ipset','create',child,'hash:net','family',family):
                    print('::warning::Scoped address group branch unavailable (hash:net).')
                    return
                sets.callback(lan.command,'ipset','destroy',child)
                lan.command('ipset','add',child,member if family=='inet' else 'fd73::/64')
                lan.command('ipset','add',root,child)
                sets.callback(lan.command,'ipset','del',root,child)
        exercise('mixed address groups',['-m','set','--match-set','clients','src',
                                         '-m','set','--match-set','gateways','dst','-j','DROP'])


    # Network 11.2 uses a list:set per source network. New flows from a
    # newly added source must stay native even before the next watcher pass.
    group='UBIOS_policy_src_net_81'
    child='UBIOS4policy_src_net_81'
    dest='UBIOS_fw_group_81'
    ports='UBIOS_fw_group_82'
    with contextlib.ExitStack() as cleanup:
        lan.command('ipset','create',ports,'bitmap:port','range','22-443')
        cleanup.callback(lan.command,'ipset','destroy',ports)
        for port in ('22','80','443'):lan.command('ipset','add',ports,port)
        for key,kind in [(child,'hash:net'),('UBIOS6policy_src_net_81','hash:net'),
                         ('gw4','hash:net'),(dest,'list:set'),(group,'list:set')]:
            args=['family','inet6' if key.startswith('UBIOS6') else 'inet'] if kind=='hash:net' else []
            if not supported('ipset','create',key,kind,*args):
                print('::warning::Network group fixture requires hash:net and list:set.')
                return
            cleanup.callback(lan.command,'ipset','destroy',key)
        for key,value in ((child,'10.73.20.0/24'),(group,child),(group,'UBIOS6policy_src_net_81'),
                          ('gw4','10.73.20.1'),(dest,'gw4')):
            lan.command('ipset','add',key,value)
        rule=['-m','set','--match-set',group,'src','-m','set','--match-set',ports,'dst',
              '-m','set','--match-set',dest,'dst','-j','DROP']
        lan.ipt('filter','-I',ZONE,'2',*rule)
        cleanup.callback(lan.ipt,'filter','-D',ZONE,*rule)
        before=tuple(lan.ipt(t,'-S') for t in ('filter','nat'))
        cleanup.callback(lan.clean,[row],1053)
        lan.check_policy([row],1053,apply=True,live=live)
        lan.check_policy([row],1053,verify=True,live=live)
        lookup('dns-healthcheck.test')
        lan.command('ipset','add',child,blocked+'/32')
        lookup('dns-healthcheck.test',fallback=True,source=blocked)
        lan.clean([row],1053)
        assert tuple(lan.ipt(t,'-S') for t in ('filter','nat'))==before
        print('Network groups · live exclusion and exact cleanup passed')


def api(path):
    conn=http.client.HTTPConnection('127.0.0.1',13000,timeout=3)
    try:
        conn.request('GET','/control/'+path)
        resp=conn.getresponse()
        assert resp.status==200
        return json.loads(resp.read())
    finally:
        conn.close()


def run(base,uid,gid,stack):
    linux_panel.ip('link','set','lo','up')
    ns=linux_panel.peer(stack,8,[2,3])
    for table,chain,parent,args in [('nat','UBIOS_PREROUTING_JUMP','PREROUTING',[]),
                                    ('filter',lan.HOOK,'INPUT',[]),('filter',ZONE,lan.HOOK,['-i','br8'])]:
        lan.ipt(table,'-N',chain)
        lan.ipt(table,'-A',parent,*args,'-j',chain)
    # An unrelated Internal-zone block must remain ahead of the grant.
    lan.ipt('filter','-A',ZONE,'-p','tcp','--dport','443','-j','DROP')
    lan.ipt('filter','-A',ZONE,'-j','ACCEPT')
    native=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
    native.bind((GW,53))
    native.settimeout(4)
    # Keep the root-owned manager records separate from the unprivileged app.
    lan.D=Path(stack.enter_context(tempfile.TemporaryDirectory()))
    lan.FILE=lan.D/'lan.json'
    row=dict(dev='br8',addr=GW+'/24',src='10.73.8.0/24',zone=ZONE)
    lan.FILE.write_text(json.dumps([row]))
    (lan.D/'ports.conf').write_text('1053 13000 13443')
    cfg=base/'quiet.yaml'
    raw=ucg.config('',ucg.lan(GW+'/24'),trial=True).decode()
    raw=raw.replace('users:\n  - name: admin\n    password: ""','users: []')
    raw=raw.replace('user_rules:\n',"user_rules:\n  - '||other.test^'\n")
    # Simulate only the UniFi inventory and systemd. The watcher, sockets and
    # rules are real. Select legacy IPv6 locally without changing alternatives.
    command=lan.command
    def dispatch(*args,**kwargs):
        if args[0]=='systemctl':return ''
        if args[0]=='ip6tables':args=('ip6tables-legacy',*args[1:])
        return command(*args,**kwargs)
    stack.enter_context(patch.object(lan,'available',return_value=[['br8',GW+'/24']]))
    stack.enter_context(patch.object(lan,'command',dispatch))
    dual,raw=dns_ipv6.prepare(stack,ns,row,raw)
    cfg.write_text(raw)
    def start():
        os.chown(cfg,int(uid),int(gid))
        proc=sp.Popen(['setpriv','--reuid='+uid,'--regid='+gid,'--clear-groups','--bounding-set=-all',
                       '--no-new-privs','./AdGuardHome','-c',str(cfg),'-w',str(base),'--no-check-update'],
                      cwd=base,stderr=sp.DEVNULL)
        def stop():
            proc.terminate()
            proc.wait(timeout=5)
        stack.callback(stop)
        for _ in range(100):
            assert proc.poll() is None
            try:
                lan.probe('127.0.0.1',1053,False)
                return stop
            except OSError:time.sleep(.05)
        raise RuntimeError('DNS did not start')
    sticky=[]
    def lookup(name,fallback=False,source=None):
        bound=[source] if source else sticky
        with sp.Popen(['nsenter','-t',ns,'-n',sys.executable,'-Ic',CLIENT,name,*bound],
                      text=True,stdout=sp.PIPE) as client:
            if fallback:
                q,addr=native.recvfrom(512)
                native.sendto(q[:2]+bytes.fromhex('81800001000100000000')+q[12:]+
                              bytes.fromhex('c00c00010001000000010004c000027b'),addr)
            out=client.communicate(timeout=6)[0].strip()
            assert out==('192.0.2.123' if fallback else '0.0.0.0'),out
    def verify():
        lookup('dns-healthcheck.test')
        lookup('other.test')
        stats=api('stats')
        names=[q['question']['name'] for q in api('querylog')['data']]
        assert names==['other.test'],names
        assert stats['num_dns_queries']==sum(x.get('other.test',0) for x in stats['top_blocked_domains'])>0,stats
    stop=start()
    guard_regression(ns,row,lookup)
    for verdict in ('RETURN','ACCEPT'):
        # A rule can be present in iptables -C but never receive packets.
        lan.check_policy([row],1053,apply=True)
        lookup('dns-healthcheck.test')
        effect=['-m','comment','--comment','Native end','-j',verdict]
        lan.ipt('nat','-I','PREROUTING','2',*effect)
        try:
            lan.check_policy([row],1053,verify=True)
        except ValueError as exc:
            assert 'unreachable' in str(exc),exc
        else:
            raise AssertionError('A terminal NAT rule hid the redirect')
        lookup('dns-healthcheck.test',fallback=True)
        lan.ipt('nat','-D','PREROUTING',*effect)
        lookup('dns-healthcheck.test')
        lan.clean([row],1053)
    print('IPv4 DNS · terminal NAT rules detected, native and filtered answers verified')
    if shutil.which('conntrack') and sp.run(['conntrack','-L','-f','ipv4','-p','udp'],
                                          capture_output=True,timeout=4).returncode==0:
        # A router keeps tracking connections even when our last rule is gone.
        # Use the same UDP tuple through pause, resume, outage and recovery.
        lan.ipt('filter','-I','INPUT','1','-m','conntrack','--ctstate','RELATED,ESTABLISHED','-j','ACCEPT')
        lan.ipt('nat','-A','UBIOS_PREROUTING_JUMP','-d',GW,'-p','udp','--dport','32001',
                '-j','DNAT','--to-destination',GW+':32002')
        sticky.append('10.73.8.2')
        # Two clients share the same port and resolver. Switching only one
        # of them must not discard the other client's entry.
        def tracked(source):
            return bool(lan.command('conntrack','-L','-f','ipv4','-p','udp','--orig-src',source,
                                    '--orig-dst',GW,'--orig-port-src','53535','--orig-port-dst','53').strip())
        first,other=sticky[0],'10.73.8.3'
        for source in (first,other):
            lookup('dns-healthcheck.test',fallback=True,source=source)
            assert tracked(source)
        lan.ipv4_retire([dict(row,src=first+'/32')],53)
        assert not tracked(first) and tracked(other)
        print('IPv4 DNS · a single-client change kept the other client flow')
    steps=[]
    def tick(seconds):
        nonlocal stop
        steps.append(seconds)
        if len(steps)<3:
            return  # Install rules, then validate them on a read-only pass.
        if len(steps)==3:
            # Simulate a partial controller refresh after a steady-state check.
            lookup('dns-healthcheck.test')
            table,chain,opts=lan.link(lan.actions(row,'udp',1053)[1])
            lan.ipt(table,'-D',chain,*opts)
        elif len(steps)==4:
            lookup('dns-healthcheck.test')  # The very next pass must repair it.
            if sticky:
                lan.main('clear')
                lookup('dns-healthcheck.test',fallback=True)
        elif len(steps)==5:
            verify()
            dns_ipv6.check(dual,ns,'filtered')
            dns_ipv6.check_quota(dual,ns)
            dns_ipv6.check_order(dual,ns)
            dns_ipv6.check_uplink(dual,ns)
            dns_ipv6.check(dual,ns,'private')
            stop()
            # Sync replaces the whole list. The manager owns the file while
            # AdGuard is stopped and must keep the user's other rule intact.
            raw=cfg.read_text()
            assert "  - '||dns-healthcheck.test^'" in raw
            os.chown(cfg,os.geteuid(),os.getegid())
            cfg.write_text(raw.replace("  - '||dns-healthcheck.test^'\n",'')
                           .replace('  ignored_enabled: true','  ignored_enabled: false')
                           .replace('    - dns-healthcheck.test','    - existing.test'))
            lan.migrate_probe(cfg)
            assert cfg.read_text().count(lan.PROBE_RULE)==1
        elif len(steps)==6:
            lookup('dns-healthcheck.test',fallback=True)
            dns_ipv6.check(dual,ns,'native')
            stop=start()
        else:
            verify()
            if dual:
                dns_ipv6.check(dual,ns,'filtered')
                stop()
                dns_ipv6.check(dual,ns,'cleanup')
            lan.FILE.unlink()
    # Skip only the watcher's waits. Socket deadlines and AdGuard startup use real time.
    with patch.object(lan,'time',wraps=time) as clock:
        clock.sleep.side_effect=tick
        lan.main('watch')
    assert steps==[15,15,15,15,15,3,15],steps
    if sticky:print('IPv4 DNS · the same UDP source port followed pause, resume, outage and recovery')
    print('Fresh and migrated AdGuard · quiet probes, rule repair, native fallback and automatic recovery passed')


if __name__=='__main__':
    if (len(sys.argv)!=5 or os.getpid()!=1 or os.stat('/proc/self/ns/net').st_ino==int(sys.argv[4])
            or socket.if_nameindex()!=[(1,'lo')] or os.getuid()!=0 or int(sys.argv[2])==0):
        sys.exit('Requires an isolated namespace and a non-root service account')
    with contextlib.ExitStack() as stack:
        run(Path(sys.argv[1]),sys.argv[2],sys.argv[3],stack)
