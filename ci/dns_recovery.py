"""Real AdGuard, iptables and a client in disposable Linux network namespaces."""
import contextlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import time
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'tests')]
import linux_panel
import ucg
from gateway import lan

GW='10.73.8.1'
ZONE='UBIOS_LAN_LOCAL_USER'
CLIENT="""
import socket, sys
name=sys.argv[1]
query=bytes.fromhex('012301000001000000000000')+b''.join(bytes([len(p)])+p.encode() for p in name.split('.'))+bytes.fromhex('0000010001')
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
    sock.settimeout(4)
    sock.sendto(query,('10.73.8.1',53))
    print(socket.inet_ntoa(sock.recv(512)[-4:]))
"""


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
    ns=linux_panel.peer(stack,8,[2])
    for table,chain,parent,args in [('nat','UBIOS_PREROUTING_JUMP','PREROUTING',[]),
                                    ('filter',lan.HOOK,'INPUT',[]),('filter',ZONE,lan.HOOK,['-i','br8'])]:
        lan.ipt(table,'-N',chain)
        lan.ipt(table,'-A',parent,*args,'-j',chain)
    lan.ipt('filter','-A',ZONE,'-j','ACCEPT')
    native=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
    native.bind((GW,53))
    native.settimeout(4)
    lan.D=base
    lan.FILE=base/'lan.json'
    row=dict(dev='br8',addr=GW+'/24',src='10.73.8.0/24',zone=ZONE)
    lan.FILE.write_text(json.dumps([row]))
    (base/'ports.conf').write_text('1053 13000 13443')
    cfg=base/'quiet.yaml'
    raw=ucg.config('',ucg.lan(GW+'/24'),trial=True).decode()
    raw=raw.replace('users:\n  - name: admin\n    password: ""','users: []')
    raw=raw.replace('user_rules:\n',"user_rules:\n  - '||other.test^'\n")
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
    def lookup(name,fallback=False):
        with sp.Popen(['nsenter','-t',ns,'-n',sys.executable,'-Ic',CLIENT,name],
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
    # Simulate only the UniFi inventory and systemd. The watcher, sockets and rules are real.
    command=lan.command
    def dispatch(*args,**kwargs):
        return '' if args[0]=='systemctl' else command(*args,**kwargs)
    steps=[]
    def tick(seconds):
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
        elif len(steps)==5:
            verify()
            stop()
            cfg.write_text(cfg.read_text().replace('  ignored_enabled: true','  ignored_enabled: false')
                           .replace('    - dns-healthcheck.test','    - existing.test'))
            lan.migrate_probe(cfg)
        elif len(steps)==6:
            lookup('dns-healthcheck.test',fallback=True)
            start()
        else:
            verify()
            lan.FILE.unlink()
    # Skip only the watcher's waits. Socket deadlines and AdGuard startup use real time.
    with patch.object(lan,'available',return_value=[['br8',GW+'/24']]),patch.object(lan,'command',dispatch), \
         patch.object(lan,'time',wraps=time) as clock:
        clock.sleep.side_effect=tick
        lan.main('watch')
    assert steps==[15,15,15,15,15,3,15],steps
    print('Fresh and migrated AdGuard · quiet probes, rule repair, native fallback and automatic recovery passed')


if __name__=='__main__':
    if socket.if_nameindex()!=[(1,'lo')] or os.getuid()!=0 or int(sys.argv[2])==0:
        sys.exit('Requires an isolated namespace and a non-root service account')
    with contextlib.ExitStack() as stack:
        run(Path(sys.argv[1]),sys.argv[2],sys.argv[3],stack)
