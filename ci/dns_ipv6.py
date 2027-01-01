"""Synthetic dual-stack fixture for dns_recovery.py, inside its disposable netns."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess as sp
import sys

from gateway import lan

GW='fd73:8:cc::1'
PEER='fd73:8:cc::2'
CLIENT=r"""
import socket, sys
gw,peer,mode,source_port=sys.argv[1:]
q=bytes.fromhex('012301000001000000000000')+b'\x0fdns-healthcheck\x04test\x00\x00\x1c\x00\x01'
if mode=='quota':
    with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.bind((peer,0))
        s.connect((gw,53))
        for i in range(32):
            query=i.to_bytes(2,'big')+q[2:]
            s.sendall(query)
            reply=s.recv(1024)
            assert reply[:2]==query[:2] and reply[4:8]==b'\0\1\0\1'
            assert reply[38:44]==bytes.fromhex('c00c001c0001') and reply[50:66]==bytes(16)
    sys.exit(0)
for kind in (socket.SOCK_DGRAM,socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET6,kind) as s:
        udp=kind==socket.SOCK_DGRAM
        # Reuse the same UDP tuple before, during and after recovery.
        s.bind((peer,int(source_port) if udp else 0))
        s.settimeout(.6 if mode in ('private','blocked') else 3)
        try:
            s.connect((gw,1053 if mode=='private' else 53))
            if udp:
                s.sendall(q)
                reply=s.recv(1024)
            else:
                s.sendall(len(q).to_bytes(2,'big')+q)
                with s.makefile('rb') as f:
                    reply=f.read(int.from_bytes(f.read(2),'big'))
        except socket.timeout:
            if mode in ('private','blocked'):continue
            raise
        assert mode not in ('private','blocked'),'Unexpected reply to restricted DNS query'
        assert reply[:2]==q[:2] and reply[2]&0x82==0x80 and not reply[3]&15
        assert reply[4:8]==b'\0\1\0\1' and reply[12:38]==q[12:]
        assert reply[38:44]==bytes.fromhex('c00c001c0001') and reply[48:50]==b'\0\x10'
        assert socket.inet_ntop(socket.AF_INET6,reply[50:66])==('2001:db8::123' if mode=='native' else '::')
"""


def prepare(stack,ns,row,raw):
    """Preflight optional kernel support before touching the namespace firewall."""
    if os.getpid()!=1 or {name for _,name in socket.if_nameindex()}!={'lo','br8'}:
        raise RuntimeError('Expected the isolated DNS fixture')
    tools=('ip6tables-legacy','conntrack')
    checks=[('ip6tables-legacy','-t',table,'-S') for table in ('filter','nat')]
    checks.append(('conntrack','-L','-f','ipv6','-p','udp'))
    if (not socket.has_ipv6 or not all(shutil.which(x) for x in tools) or
            any(not p.is_file() or p.read_text().strip()!='0' for p in
                (Path('/proc/sys/net/ipv6/conf')/dev/'disable_ipv6' for dev in ('lo','br8'))) or
            any(sp.run(args,capture_output=True,timeout=5).returncode for args in checks)):
        print('::warning::IPv6 DNS namespace unavailable. Check IPv6, ip6tables-legacy and conntrack.')
        return None,raw
    sp.run(['ip','-6','addr','add',GW+'/64','dev','br8','nodad'],check=True)
    sp.run(['nsenter','-t',ns,'-n','ip','-6','addr','add',PEER+'/64','dev','guest','nodad'],check=True)
    # Native pre-hooks run before UniFi, inside this disposable namespace only.
    lan.ip6t('filter','-N','ts-input')
    lan.ip6t('filter','-A','ts-input','-s','fd42:abcd::2/128','-i','lo','-j','ACCEPT')
    lan.ip6t('filter','-A','ts-input','-i','tailscale0','-j','ACCEPT')
    lan.ip6t('filter','-A','ts-input','-p','udp','--dport','41641','-j','ACCEPT')
    if tor_sets():
        lan.ip6t('filter','-N','TOR')
        lan.ip6t('filter','-N','TORLOGNDROP')
        lan.ip6t('filter','-A','TOR','-m','set','--match-set','TOR6','src','-j','TORLOGNDROP')
        for side in ('src','dst'):
            lan.ip6t('filter','-A','TORLOGNDROP','-m','set','--match-set',
                     'TOR6_WHITELIST_'+side.upper(),side,'-j','RETURN')
        lan.ip6t('filter','-A','TORLOGNDROP','-j','DROP')
        lan.ip6t('filter','-A','INPUT','-j','TOR')
    lan.ip6t('filter','-A','INPUT','-j','ts-input')
    for table,chain,parent,match in (
            ('nat','UBIOS_PREROUTING_JUMP','PREROUTING',[]),
            ('filter',lan.HOOK,'INPUT',[]),('filter',row['zone'],lan.HOOK,['-i','br8'])):
        lan.ip6t(table,'-N',chain)
        lan.ip6t(table,'-A',parent,*match,'-j',chain)
    # An unrelated Internal-zone block must remain ahead of the grant.
    lan.ip6t('filter','-A',row['zone'],'-p','tcp','--dport','443','-j','DROP')
    lan.ip6t('filter','-A',row['zone'],'-j','ACCEPT')
    native=[]
    for kind in (socket.SOCK_DGRAM,socket.SOCK_STREAM):
        sock=stack.enter_context(socket.socket(socket.AF_INET6,kind))
        sock.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
        sock.settimeout(4)
        sock.bind((GW,53))
        native.append(sock)
    native[1].listen(4)
    (lan.D/'address').write_text(row['addr'])
    out=io.StringIO()
    with contextlib.redirect_stdout(out):lan.main('ipv6-auto')
    plan=out.getvalue().strip().encode()
    assert json.loads(plan)==[dict(dev='br8',address=GW+'/64')],plan
    raw=lan._ag6_patch(raw.encode(),None,plan).decode()
    (lan.D/'lan6.json').write_bytes(plan)
    before=tables()
    lan.main('ipv6-guard')
    return (native,before),raw


def tor_sets():
    if shutil.which('ipset') and all(not sp.run(['ipset','create',key,'hash:ip','family','inet6'],
            capture_output=True,timeout=5).returncode for key in ('TOR6','TOR6_WHITELIST_SRC','TOR6_WHITELIST_DST')):
        return True
    print('::warning::IPv6 TOR fixture unavailable (ipset or hash:ip).')
    return False


def tables():
    return tuple(lan.ip6t(t,'-S') for t in ('nat','filter'))


def answer(query):
    return (query[:2]+bytes.fromhex('81800001000100000000')+query[12:]+
            bytes.fromhex('c00c001c0001000000010010')+
            socket.inet_pton(socket.AF_INET6,'2001:db8::123'))


def check_quota(fixture,ns):
    """Two clients on one /64 should each be able to use their own quota."""
    if not fixture:return
    for peer in ('fd73:8:cc::3','fd73:8:cc::4'):
        run=['nsenter','-t',ns,'-n']
        sp.run([*run,'ip','-6','addr','add',peer+'/64','dev','guest','nodad'],check=True)
        try:
            sp.run([*run,sys.executable,'-Ic',CLIENT,GW,peer,'quota','0'],check=True,timeout=10)
        finally:
            sp.run([*run,'ip','-6','addr','del',peer+'/64','dev','guest'],check=True)
    print('IPv6 DNS · 64 filtered UDP replies across two addresses on one LAN')


def check_order(fixture,ns):
    if not fixture:return
    before=tables()
    if '-A INPUT -j TOR' in before[1]:
        lan.command('ipset','add','TOR6',PEER)
        try:
            check(fixture,ns,'blocked',source_port=53539)
            lan.command('ipset','add','TOR6_WHITELIST_DST',GW)
            try:check(fixture,ns,'filtered',source_port=53540)
            finally:lan.command('ipset','del','TOR6_WHITELIST_DST',GW)
        finally:
            lan.command('ipset','del','TOR6',PEER)
        assert tables()==before
        print('IPv6 DNS · TOR drop and destination exception preserved over UDP/TCP with ts-input')
    lan.ip6t('nat','-I','PREROUTING','2','-j','RETURN')
    try:
        try:
            lan.main('ipv6-verify')
        except ValueError as exc:
            assert 'Unexpected IPv6 NAT rule' in str(exc),exc
        else:
            raise AssertionError('A terminal IPv6 NAT rule hid the redirect')
        # A fresh tuple sees the new rule. Keep the existing UDP client
        # alive for the separate outage and recovery test.
        check(fixture,ns,'native',source_port=53536)
    finally:
        lan.ip6t('nat','-D','PREROUTING','-j','RETURN')
    assert tables()==before
    check(fixture,ns,'filtered')
    print('IPv6 DNS · terminal NAT rule detected, native and filtered answers verified')


def check(fixture,ns,mode,*,source_port=53535,peer=PEER):
    if not fixture:return
    (udp,tcp),before=fixture
    if mode=='cleanup':
        lan.main('ipv6-clear')
        assert tables()==before,'IPv6 firewall cleanup left rules behind'
        print('AdGuard IPv6 · AAAA over UDP/TCP, protected port, fallback, recovery and cleanup passed')
        return
    if mode=='filtered':lan.main('ipv6-verify')
    with sp.Popen(['nsenter','-t',ns,'-n',sys.executable,'-Ic',CLIENT,GW,peer,mode,str(source_port)]) as proc:
        if mode=='native':
            q,addr=udp.recvfrom(1024)
            udp.sendto(answer(q),addr)
            conn,_=tcp.accept()
            with conn,conn.makefile('rb') as f:
                conn.settimeout(4)
                data=answer(f.read(int.from_bytes(f.read(2),'big')))
                conn.sendall(len(data).to_bytes(2,'big')+data)
        assert proc.wait(timeout=10)==0,mode

def check_uplink(fixture,ns):
    """Native NAT owns marked flows. Only new unmarked traffic should hit AdGuard."""
    if not fixture:return
    chain='UBIOS_WF_PRE_JUMP'
    root='UBIOS_PREROUTING_JUMP'
    before=tables()
    mangle=lan.ip6t('mangle','-S')
    with contextlib.ExitStack() as stack:
        def add(table,parent,*args):
            lan.ip6t(table,'-A',parent,*args)
            stack.callback(lan.ip6t,table,'-D',parent,*args)
        lan.ip6t('nat','-N',chain)
        stack.callback(lan.ip6t,'nat','-X',chain)
        add('nat',root,'-j',chain)
        cases=[]
        for i in (1,2):
            sockets=[]
            for kind in (socket.SOCK_DGRAM,socket.SOCK_STREAM):
                sock=stack.enter_context(socket.socket(socket.AF_INET6,kind))
                sock.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
                sock.settimeout(4)
                sock.bind(('::',20200+i))
                sockets.append(sock)
            sockets[1].listen(4)
            peer='fd73:8:cc::'+str(i+5)
            cmd=['nsenter','-t',ns,'-n','ip','-6','addr']
            sp.run([*cmd,'add',peer+'/64','dev','guest','nodad'],check=True)
            stack.callback(sp.run,[*cmd,'del',peer+'/64','dev','guest'],check=True)
            mark=hex(0x21940000+i*0x20000)
            add('mangle','PREROUTING','-s',peer+'/128','-j','MARK','--set-mark',mark)
            for proto in ('tcp','udp'):
                add('nat',chain,'-p',proto,'-m',proto,'--dport','53','-m','addrtype','--dst-type','LOCAL',
                    '-m','mark','--mark',mark+'/0x3ffe0000','-j','REDIRECT','--to-ports',str(20200+i))
            cases.append((peer,sockets))
        snapshot=tables()
        for peer,servers in cases:
            check((servers,None),ns,'native',source_port=54100,peer=peer)
        check(fixture,ns,'filtered',source_port=54101)
        assert tables()==snapshot
        print('UPLINK-PASS native 20201 and 20202 over UDP and TCP, unmarked client filtered')
    assert tables()==before and lan.ip6t('mangle','-S')==mangle
