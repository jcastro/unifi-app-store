#!/usr/bin/env python3
"""Node settings. Never transmit the full preferences over SSH."""
from __future__ import annotations
from bisect import bisect_left
import ipaddress as ip
import json
from pathlib import Path
import re
import shlex
import subprocess as sp
import sys
import time

C = Path('/data/ucg-fiber/current')
SOCK = '/run/ucg-fiber/ts.sock'
PROTECTED = ('--accept-routes=false', '--netfilter-mode=off', '--ssh=false')
PRIVATE = tuple(map(ip.ip_network, ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')))
DEFAULTS = {'0.0.0.0/0','::/0'}
HOST = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
OFFICIAL = 'https://controlplane.tailscale.com'
SWITCH = Path('/data/ucg-fiber/ts/pending-profile')
PROFILE_ID = r'[a-f0-9]{4,16}'

def require(yes, reason):
    if not yes: raise ValueError(reason)

def control_server(value):
    """Only an HTTPS origin. Never echo a pasted token or an invalid URL."""
    error='Use an HTTPS server address with an optional port, without credentials or a path.'
    require(isinstance(value,str) and len(value)<=275 and value.isascii(),error)
    m=re.fullmatch(r'https://(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]+)(?::([1-9][0-9]{0,4}))?/?',value)
    require(m and int(m[2] or 443)<=65535,error)
    host=m[1].lower()
    if host.startswith('[') or re.fullmatch(r'[0-9.]+',host):
        try:address=ip.ip_address(host.strip('[]'))
        except ValueError:raise ValueError(error) from None
        require((address.version==6)==host.startswith('[') and not address.is_unspecified
                and not address.is_multicast and not address.is_link_local
                and not getattr(address,'ipv4_mapped',None),error)
        host=f'[{address}]' if address.version==6 else str(address)
    else:
        require(len(host)<=253 and all(re.fullmatch(HOST,part) for part in host.split('.')),error)
    origin='https://'+host+(':'+m[2] if m[2] and m[2]!='443' else '')
    if origin=='https://login.tailscale.com':return OFFICIAL
    require(origin==OFFICIAL or not (host=='tailscale.com' or host.endswith('.tailscale.com')),
            'Choose Tailscale for the official service.')
    return origin

def headscale_key(data):
    # Headscale's current one-time keys and legacy hex keys. No file paths,
    # Tailscale OAuth secrets, API keys or extra lines.
    require(isinstance(data,bytes) and re.fullmatch(rb'(?:hskey-auth-[a-zA-Z0-9_-]{20,240}|[a-f0-9]{48})',data),
            'Enter a Headscale pre-authentication key.')
    return data

def run(*args, timeout=12):
    result=sp.run(args, text=True, capture_output=True, timeout=timeout)
    require(result.returncode == 0, 'Could not complete the operation. Check Tailscale status on the gateway.')
    return result.stdout

def ts(*args, deadline=None, **kwargs):
    if deadline is not None:
        kwargs['timeout']=min(kwargs.get('timeout',12),deadline-time.monotonic())
        require(kwargs['timeout']>0,'Tailscale check timed out.')
    return run(str(C/'tailscale'), '--socket='+SOCK, *args, **kwargs)

def checked_networks(routes):
    require(len(routes)<=16,'Up to 16 networks are supported.')
    nets=[]
    for raw in routes:
        n=ip.IPv4Network(raw, strict=True)
        require(n.prefixlen>=16 and any(n.subnet_of(p) for p in PRIVATE),'Only private IPv4 LANs with a prefix of /16 or longer.')
        require(not any(n.overlaps(old) for old in nets),'Duplicate or overlapping networks.')
        nets.append(n)
    return nets

# Only explicit Tailscale selections live here. LAN inventory is shared by
# other apps and must never acquire subnets reached through another router.
ROUTED = SWITCH.with_name('routed.json')
WATCH = 'ucgf-ts-routes.service'
ROUTE_ERRORS = (ValueError, OSError, sp.SubprocessError, KeyError, TypeError, RecursionError)

def via_paths(paths):
    require(isinstance(paths,dict) and len(paths)<=16,'Invalid routed networks.')
    require(all(str(n)==raw for n,raw in zip(checked_networks(list(paths)),paths)),
            'Use canonical subnet notation.')
    for path in paths.values():
        require(isinstance(path,str),'Invalid next hop.')
        hop,_,dev=path.partition('@')
        require(re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}',dev) and
                any(ip.IPv4Address(hop) in block for block in PRIVATE),'Invalid next hop.')
    return paths

def direct_route(row):
    """Apply the same checks to discovery and to the final kernel lookup."""
    return (row.get('table','main') in ('main',254,'254')
            and row.get('type','unicast')=='unicast'
            and row.get('protocol','boot') in ('boot','static',3,4,'3','4')
            and bool(row.get('gateway')) and not row.get('flags')
            and not any(k in row for k in ('nexthops','nhid','multipath','encap','via')))

def prefix_key(net):
    return int(net.network_address),net.prefixlen

def subnet_inventory(addresses):
    """Keep every local IP reserved, even when it isn't another subnet."""
    items=[(dev,ip.IPv4Interface(raw)) for dev,raw in addresses]
    hosts={addr.ip for _,addr in items}
    if not any(addr.network.prefixlen==32 for _,addr in items):return items,hosts
    from collections import Counter
    counts=Counter(a.ip for _,a in items)
    parents={}
    for dev,addr in items:
        if addr.network.prefixlen<=30:
            parents[dev]=addr.network if dev not in parents else None
    def auxiliary(dev,addr):
        parent=parents.get(dev)
        return (addr.network.prefixlen==32 and parent is not None and counts[addr.ip]==1
                and addr.ip in parent and addr.ip not in (parent.network_address,parent.broadcast_address))
    return [(dev,a) for dev,a in items if not auxiliary(dev,a)],hosts


def route_choices(rows,addresses,zones):
    """Offer explicit, unique IPv4 paths through one trusted on-link router."""
    require(isinstance(rows,list) and len(rows)<=16384,'Cannot verify the route table.')
    lans,local=subnet_inventory(addresses)
    options={}
    seen=[]
    for row in rows:
        require(isinstance(row,dict),'Invalid route record.')
        # Inactive policy tables are not part of the main route selection.
        # Check the effective rule and next hop separately before advertising.
        if row.get('dst') in (None,'default','0.0.0.0/0'):continue
        net=ip.IPv4Network(row['dst'])
        # Broader prefixes cannot be exceptions to a /16 or smaller network.
        if net.prefixlen<16:continue
        if row.get('table','main') not in ('main',254,'254'):
            if row.get('type')=='local':
                seen.append(prefix_key(net))
                # The gateway can own a host on a device excluded from LANs.
                if net.prefixlen==32 and row['table'] in ('local',255,'255'):
                    local.add(net.network_address)
            continue
        seen.append(prefix_key(net))
        dev=row.get('dev','')
        if (not direct_route(row) or not any(net.subnet_of(n) for n in PRIVATE)
            or any(net.overlaps(a.network) for _,a in lans)):continue
        if not re.fullmatch(r'UBIOS_(?:LAN|CUSTOM[0-9]+)_LOCAL_USER',zones.get(dev) or ''):continue
        hop=ip.IPv4Address(row['gateway'])
        match=[a for d,a in lans if d==dev]
        if len(match)!=1:continue
        addr=match[0]
        if (hop not in addr.network or hop in (addr.network.network_address,addr.network.broadcast_address,addr.ip)
            or not any(addr.network.subnet_of(n) for n in PRIVATE)
            or sum(addr.network.overlaps(a.network) for _,a in lans)!=1):continue
        options[net]=(hop,dev)
        require(len(options)<=256,'Too many routed networks to verify.')
    if not options:return {}
    # Sort by address, then shorter prefixes first. After the first exact
    # match, a duplicate or any more-specific route must precede the next
    # address outside this prefix. Keep every row, including excluded paths.
    seen.sort()
    result={}
    for net,(hop,dev) in options.items():
        if hop in local:continue
        next_index=bisect_left(seen,prefix_key(net))+1
        if next_index==len(seen) or seen[next_index][0]>int(net.broadcast_address):
            result[str(net)]=f'{hop}@{dev}'
    return result

def standalone_hosts(addresses):
    hosts={dev for dev,raw in addresses if raw.endswith('/32')}
    return hosts.difference(dev for dev,raw in addresses if not raw.endswith('/32')) if hosts else hosts

def read_lans():
    records=run(str(C/'manage'),'lan-records','--sharing').splitlines()
    addresses=[v.split() for v in records if v.strip()]
    zones={}
    for line in run('iptables','-w','3','-S','UBIOS_INPUT_USER_HOOK').splitlines():
        r=shlex.split(line)
        if r[:2]!=['-A','UBIOS_INPUT_USER_HOOK']:continue
        if len(r)==10 and '--comment' in r:
            j=r.index('--comment')
            if j>=4 and r[j-2:j]==['-m','comment']:r=r[:j-2]+r[j+2:]
        if len(r)==6 and r[2]=='-i' and r[-2]=='-j' and re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',r[3]):
            zones[r[3]]=r[-1] if r[3] not in zones else None
    # The passive LAN inventory is bundled even on Tailscale-only gateways.
    # Require the same live kernel evidence for standalone /32s as DNS does.
    # Aliases on the same interface already go through subnet_inventory.
    # Load the extra parser only for hosts on otherwise unnumbered devices.
    if standalone_hosts(addresses):
        if __name__=='__main__':
            ui=str(Path(__file__).resolve().parent/'ui')
            if ui not in sys.path:sys.path.insert(0,ui)
        try:
            from gateway.lan import service_hosts
        except ImportError:
            raise ValueError('Cannot verify local service addresses. Check the store installation.') from None
        addresses=service_hosts(addresses)
    return addresses,zones

def available(paths):
    """Never use the default route as evidence of subnet reachability."""
    if not paths:return set()
    rows=json.loads(run('ip','-4','-j','route','show','table','all'))
    options=route_choices(rows,*read_lans())
    ready=set()
    rules=json.loads(run('ip','-4','-j','rule','show'))
    require(isinstance(rules,list) and all(isinstance(r,dict) for r in rules),'Cannot verify policy routing.')
    destinations=[ip.IPv4Network(r['dst']) for r in rules if r.get('dst') not in (None,'all','default')]
    for subnet,path in paths.items():
        if options.get(subnet)!=path:continue
        net=ip.IPv4Network(subnet)
        # A destination-specific rule can divert just part of this network.
        if any(n!=net and n.subnet_of(net) for n in destinations):continue
        target=net.network_address+int(net.prefixlen<31)
        try:
            actual=json.loads(run('ip','-4','-j','route','get','fibmatch',str(target)))
            if not isinstance(actual,list) or len(actual)!=1:continue
            row=actual[0]
            if (isinstance(row,dict) and direct_route(row) and
                str(ip.IPv4Network(row['dst']))==subnet and
                f"{row['gateway']}@{row['dev']}"==path):ready.add(subnet)
        except ROUTE_ERRORS:
            continue
    return ready

def load_routes():
    if not ROUTED.exists() and not ROUTED.is_symlink():return None
    require(not ROUTED.is_symlink() and ROUTED.is_file() and ROUTED.stat().st_size<=8192,
            'Check saved routed networks.')
    plan=json.loads(ROUTED.read_text(encoding='ascii'))
    require(isinstance(plan,dict) and set(plan)=={'server','profile','paths'} and
            re.fullmatch(PROFILE_ID,plan['profile']) and control_server(plan['server'])==plan['server']
            and via_paths(plan['paths']),'Invalid saved routed networks.')
    return plan

def save_routes(plan):
    import os
    import tempfile
    if not plan:
        ROUTED.unlink(missing_ok=True)
        return
    with tempfile.NamedTemporaryFile(dir=ROUTED.parent,delete=False) as out:
        try:
            out.write(json.dumps(plan,sort_keys=True).encode('ascii'))
            out.flush()
            os.fsync(out.fileno())
            os.replace(out.name,ROUTED)
        finally:
            Path(out.name).unlink(missing_ok=True)

def owned_routes(plan,cur,**limits):
    return (plan and cur.get('control_url')==plan['server'] and
            selected_profile(**limits)==plan['profile'])

class RouteContextChanged(ValueError):
    """A recovery must not change or pause a different profile."""

def confirm_routes(plan,*expected):
    # External CLI changes do not take the store lock. A route lookup can
    # take time, and Tailscale replaces the entire list in a single write.
    if not plan:return
    deadline=time.monotonic()+3
    try:
        live=info(deadline=deadline)
        if ((not expected or any(matches(live,node) for node in expected))
                and owned_routes(plan,live,deadline=deadline)
                and time.monotonic()<=deadline):return
    except ROUTE_ERRORS:pass
    raise RouteContextChanged('Cannot confirm the active profile or settings. Review Tailscale sharing.')

def saved_info(cur):
    plan=load_routes()
    if owned_routes(plan,cur):return dict(cur,routed=plan['paths'])
    return cur

def active_subnets(current,paths,ready):
    other=[n for n in current if n not in paths]
    # An external edit must not cause a stale prefix to remain advertised.
    try:checked_networks(other+list(paths))
    except ValueError:return other
    return other+[n for n in paths if n in ready]

def route_target(cur,paths,*,withdraw=False):
    """Keep unverified next hops withdrawn during both refresh and rollback."""
    ready=set()
    if cur['protected'] and cur['incoming'] and not withdraw:
        try:ready=available(paths)
        except ROUTE_ERRORS:pass
    return active_subnets(cur['subnets'],paths,ready)

def refresh_routes(cur,plan,*,withdraw=False):
    """Change only the managed subset. Never change identity, pause, DNS or exit flags."""
    if not owned_routes(plan,cur):return cur
    paths=plan['paths']
    target=route_target(cur,paths,withdraw=withdraw)
    if set(target)==set(cur['subnets']):return cur
    if not withdraw:confirm_routes(plan,cur)
    ts('set','--advertise-routes='+','.join(target))
    expected=dict(cur,subnets=target)
    if withdraw:expected.pop('state',None)
    # Leave room for other apps in the 240s recovery job. Even an older
    # client can use three 12s reads to confirm a single change.
    actual=wait(expected,deadline=time.monotonic()+40)
    active=len(set(actual['subnets']).intersection(paths))
    print('Tailscale · Routed networks active',active,'of',len(paths),flush=True)
    return actual

def running_watch():
    # BindsTo queues a restart of the existing transient unit when tailscaled
    # restarts. During ExecStartPost it is still inactive with a pending job.
    try:details=run('systemctl','show',WATCH,'-p','Transient','-p','ActiveState','-p','Job','-p','ExecStart')
    except ValueError:return False
    fields=dict(line.split('=',1) for line in details.splitlines() if '=' in line)
    return (fields.get('Transient')=='yes' and str(C/'ts_options.py')+' watch-routes' in fields.get('ExecStart','')
            and (fields.get('ActiveState') in ('active','activating') or fields.get('Job') not in ('','0',None)))

def ensure_watch(*,starting=False):
    if running_watch():return
    properties=['BindsTo=ucgf-tailscale.service','After=ucgf-tailscale.service',
        'Restart=on-failure','RestartSec=4s','TimeoutStopSec=3s','NoNewPrivileges=yes',
        'ProtectHome=yes','ProtectSystem=strict','ReadWritePaths=/run','PrivateTmp=yes',
        'ProtectKernelTunables=yes','ProtectControlGroups=yes','MemoryMax=96M','UMask=0077',
        'CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW']
    # The gateway service itself may still be in ExecStartPost.
    run('/usr/bin/systemd-run','--collect','--quiet','--unit='+WATCH,
        *(['--no-block'] if starting else []),*('--property='+p for p in properties),
        '/usr/bin/python3','-IBS',str(C/'ts_options.py'),'watch-routes')

def watch_once():
    import fcntl
    # Serialize with profile switches, upgrades and all menu operations.
    with open('/run/ucg-fiber.lock','a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return 2
        plan=load_routes()
        if not plan:return 0
        if SWITCH.exists():return 3
        cur=info()
        if cur['state']=='Running':refresh_routes(cur,plan)
        return 3 if cur['state'] in ('Starting','NoState') else 60

def watch_routes():
    """Subscribe only while this node has opted in. Poll on older kernels."""
    import select
    import socket
    listener=None
    try:
        # RTMGRP_LINK | IPV4_IFADDR | IPV4_ROUTE | IPV4_RULE
        listener=socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,socket.NETLINK_ROUTE)
        listener.bind((0,1|16|64|128))
    except OSError:
        if listener:listener.close()
        listener=None
    warned=False
    while True:
        try:
            delay=watch_once()
            if not delay:return
            warned=False
        except ROUTE_ERRORS:
            if not warned:print('Tailscale · Retrying routed network check.',flush=True)
            warned=True
            delay=5
        if listener is None:
            time.sleep(min(delay,15))
            continue
        if select.select([listener],[],[],delay)[0]:
            # Coalesce notification bursts without waiting for the link to go quiet.
            time.sleep(.25)
            for _ in range(128):
                try:listener.recv(65536,socket.MSG_DONTWAIT)
                except OSError:break


def connected(nets):
    if not nets:return
    addresses,zones=read_lans()
    lans,local=subnet_inventory(addresses)
    inventory=[(dev,addr.network) for dev,addr in lans]
    for n in nets:
        require(n.prefixlen!=32 or n.network_address not in local,
                'A local router address cannot be advertised as a client.')
        matches=[(d,network) for d,network in inventory if n.subnet_of(network)]
        require(len(matches)==1 and sum(d==matches[0][0] or network.overlaps(matches[0][1])
                                        for d,network in inventory)==1,
                f'Network {n} does not match exactly one LAN on this gateway.')
        require(re.fullmatch(r'UBIOS_(?:LAN|GUEST|CUSTOM[0-9]+)_LOCAL_USER',zones.get(matches[0][0]) or ''),
                f'Cannot verify the local zone for {n}.')

def validate_node(current):
    require(current['protected'],'Check node protections')
    plan=load_routes()
    if owned_routes(plan,current):
        ensure_watch()
        if current['state']=='Running':current=refresh_routes(current,plan)
        current=dict(current,subnets=[n for n in current['subnets'] if n not in plan['paths']])
    connected(checked_networks(current['subnets']))

def public(state,prefs):
    require(isinstance(prefs,dict),'Incomplete Tailscale preferences.')
    require(state in ('Running','NeedsLogin','NeedsMachineAuth','Starting','Stopped','NoState'),
            'Unknown Tailscale state.')
    name=prefs.get('Hostname','')
    require(isinstance(name,str) and (not name or re.fullmatch(HOST,name)), 'Unrecognized node name.')
    for key in ('ShieldsUp','RunSSH','RouteAll'):
        require(type(prefs.get(key)) is bool,'Incomplete Tailscale preferences.')
    raw=prefs.get('AdvertiseRoutes')
    if raw is None:raw=[]
    require(isinstance(raw,list) and all(isinstance(s,str) for s in raw),'Unrecognized route format.')
    unique=set(raw)
    require(len(unique)==len(raw),'Duplicate advertised routes.')
    exit_routes=unique&DEFAULTS
    require(not exit_routes or exit_routes==DEFAULTS,'Incomplete exit node advertisement.')
    routes=checked_networks([s for s in raw if s not in DEFAULTS])
    connector=prefs.get('AppConnector',{})
    protected=(not prefs['RouteAll'] and not prefs['RunSSH'] and
               type(prefs.get('NetfilterMode')) is int and prefs['NetfilterMode']==0 and
               not prefs.get('ExitNodeID') and not prefs.get('ExitNodeIP') and
               not prefs.get('AdvertiseConnector') and isinstance(connector,dict) and
               connector.get('Advertise',False) is False)
    out=dict(state=state, hostname=name, incoming=not prefs['ShieldsUp'],
                subnets=[str(n) for n in routes], exit_node=bool(exit_routes), protected=protected)
    if 'ControlURL' in prefs:
        raw=prefs['ControlURL']
        out['control_url']=control_server(OFFICIAL if raw=='' else raw)
    return out

def local_status(**limits):
    # Only BackendState and Self are consumed. Older clients may lack the flag.
    try:
        raw=ts('status','--json','--peers=false',**limits)
    except ValueError:
        raw=ts('status','--json',**limits)
    status=json.loads(raw)
    require(isinstance(status,dict) and (status.get('Self') is None or isinstance(status['Self'],dict)),
            'Incomplete Tailscale status.')
    return status


def info(**limits):
    status=local_status(**limits)
    return public(status.get('BackendState'),json.loads(ts('debug','prefs',**limits)))

def primary_routes(node):
    routes=node.get('PrimaryRoutes')
    if routes is None:return []
    require(isinstance(routes,list) and all(isinstance(s,str) for s in routes),'Unknown primary route format.')
    return routes

def check():
    status=local_status()
    cur=public(status.get('BackendState'),json.loads(ts('debug','prefs')))
    node=status.get('Self') or {}
    primary=primary_routes(node)
    return dict(settings=saved_info(cur),online=node.get('Online') is True,
                primary=[route for route in cur['subnets'] if route in primary],
                exit_ready=node.get('ExitNodeOption') is True)


def report():
    """Separate what we advertise from the access seen by this node. Avoid peer data."""
    status=local_status()
    prefs=json.loads(ts('debug','prefs'))
    cur=public(status.get('BackendState'),prefs)
    cur=saved_info(cur)
    print(json.dumps(cur))
    for subnet in cur.get('routed',{}):
        if subnet not in cur['subnets']:print('Routed subnet ·',subnet,'· waiting for the saved route')
    if cur['state']!='Running':return
    node=status.get('Self') or {}
    if node.get('Online') is not True:
        print('Tailscale service connection unconfirmed.')
    if cur['subnets']:
        primary=primary_routes(node)
        for route in cur['subnets']:
            role='primary' if route in primary else 'primary status unconfirmed · check approval or standby status'
            print('Advertised subnet ·',route,'·',role)
    if cur['exit_node']:
        ok=node.get('ExitNodeOption') is True
        print('Exit node advertised ·', 'approved' if ok else 'approval pending or unconfirmed in the admin console')
        try:
            if not run('ip','-6','route','show','default').strip():
                print('No default IPv6 route in the main table. Test IPv6 exit traffic separately.')
        except (OSError,ValueError,sp.SubprocessError):
            print('IPv6 exit traffic unverified.')
    if node.get('KeyExpiry'):
        print('The node key expires. Check it on your control server.')
    if (prefs.get('AutoUpdate') or {}).get('Apply') is True:
        print('Another Tailscale updater is active. Check the node preferences.')
    if not cur['protected']:print('Check externally managed settings before making changes.')

def args_for(name, nets, exit_node, incoming):
    require(not name or re.fullmatch(HOST,name),'Invalid node name.')
    require(incoming or not (nets or exit_node),'Sharing subnets or an exit node requires incoming connections.')
    return [*PROTECTED, '--shields-up='+str(not incoming).lower(),
            '--advertise-routes='+','.join(map(str,nets)),
            '--advertise-exit-node='+str(exit_node).lower()]+(['--hostname='+name] if name else [])

def matches(actual,expected):
    """Subnet order is not a preference. Preserve multiplicity and every other field."""
    return all((actual.get(k)==v if k!='subnets' else sorted(actual[k])==sorted(v))
               for k,v in expected.items())

def wait(expected,*,deadline=None):
    for _ in range(12):
        actual=info() if deadline is None else info(deadline=deadline)
        remaining=1 if deadline is None else deadline-time.monotonic()
        if remaining<=0:break
        if matches(actual,expected):
            return actual
        if remaining<1:break
        time.sleep(1)
    raise ValueError('The node did not confirm the changes. Check its status before continuing.')

def check_tls(server):
    """Check reachability and trust before touching a working profile."""
    import http.client
    import ssl
    client=http.client.HTTPSConnection(server[8:],timeout=8,context=ssl.create_default_context())
    try:
        client.connect()
    except (OSError,http.client.HTTPException):
        raise ValueError('Cannot reach a trusted HTTPS server. Check its address and certificate.') from None
    finally:
        client.close()

def selected_profile(**limits):
    rows=json.loads(ts('switch','--list','--json',**limits))
    require(isinstance(rows,list) and all(isinstance(row,dict) for row in rows),
            'Cannot read the active Tailscale profile.')
    ids=[row.get('id') for row in rows if row.get('selected') is True]
    require(len(ids)==1 and isinstance(ids[0],str) and re.fullmatch(PROFILE_ID,ids[0]),
            'Cannot identify the active Tailscale profile. No changes made.')
    return ids[0]

def offline_ready():
    """Recognize a linked node waiting for its controller during gateway boot."""
    if SWITCH.exists():return False
    prefs=json.loads(ts('debug','prefs',timeout=3))
    current=public('NoState',prefs)
    updates=prefs.get('AutoUpdate')
    if not (current['protected'] and prefs.get('WantRunning') is True and
            prefs.get('LoggedOut') is False and isinstance(updates,dict) and
            updates.get('Apply') is False):
        return False
    # Fresh installations can have a socket and default preferences without
    # an identity. They still need the regular NeedsLogin restrictions.
    selected_profile()
    return not SWITCH.exists()

def sign_in_link(line,server):
    # Never relay arbitrary CLI output, terminal escapes or cross-origin links.
    address=line.strip(b' \t\r\n')
    if not address.startswith(b'https://'):return
    parts=re.fullmatch(rb'(https://[a-zA-Z0-9.:\[\]-]{1,267})/[A-Za-z0-9/_~.%-]{1,2048}',address)
    require(parts and control_server(parts[1].decode('ascii'))==server,
            'The sign-in link has an unexpected address. Check the control server.')
    return address.decode('ascii')

def sign_in(name,server,key,monitor=False):
    import os
    import select
    # login creates a separate native profile. Never use logout or reauthenticate
    # the current profile in place. In particular, never carry its routes across.
    timeout=45 if key else 900
    cmd=[str(C/'tailscale'),'--socket='+SOCK,'login','--login-server='+server,
         *args_for(name,[],False,False),'--timeout='+str(timeout)+'s']
    if key:cmd.append('--auth-key=file:/proc/self/fd/0')
    error=('Headscale did not accept the sign-in. Check the server and use a fresh key.'
           if key else 'Sign-in did not finish. Check the control server and device approval.')
    with sp.Popen(cmd,stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.STDOUT,start_new_session=True) as proc:
        try:
            if key:proc.stdin.write(key)
            proc.stdin.close()
            deadline=time.monotonic()+timeout+10
            readers=[proc.stdout,sys.stdin] if monitor else [proc.stdout]
            pending=b''
            while True:
                delay=deadline-time.monotonic()
                ready=select.select(readers,[],[],max(delay,0))[0]
                if sys.stdin in ready:raise KeyboardInterrupt
                require(ready and delay>0,error)
                chunk=os.read(proc.stdout.fileno(),4096)
                if not chunk:break
                *lines,pending=(pending+chunk).split(b'\n')
                require(len(pending)<=4096,error)
                for line in lines:
                    link=sign_in_link(line,server)
                    if link:
                        require(not key,error)
                        print(link,flush=True)
            require(proc.wait(timeout=5)==0,error)
        finally:
            if proc.poll() is None:proc.kill()

def begin_switch(profile):
    """Keep only the previous native profile ID across an interrupted switch."""
    import os
    import tempfile
    with tempfile.NamedTemporaryFile(dir=SWITCH.parent) as marker:
        marker.write(profile.encode('ascii'))
        marker.flush()
        os.fsync(marker.fileno())
        os.link(marker.name,SWITCH)

def restore_profile(profile,previous=None):
    require(re.fullmatch(PROFILE_ID,profile),'Invalid recovery profile.')
    ts('switch',profile,timeout=30)
    if previous is not None:wait(previous)
    require(selected_profile()==profile,'Profile could not be verified.')
    SWITCH.unlink(missing_ok=True)

def recover_profile():
    require(not SWITCH.is_symlink() and SWITCH.is_file() and SWITCH.stat().st_size<=16,
            'Check the Tailscale recovery marker.')
    restore_profile(SWITCH.read_text(encoding='ascii'))

def enroll(name,server,method,previous,monitor=False):
    """Run under the manager lock. The key travels only through anonymous pipes."""
    import signal
    server=control_server(server)
    require(re.fullmatch(HOST,name) and (method=='link' or (method=='key' and server!=OFFICIAL)),
            'Invalid Tailscale sign-in options.')
    key=None
    if method=='key':
        data=sys.stdin.buffer.readline(256) if monitor else sys.stdin.buffer.read(256)
        key=headscale_key(data.removesuffix(b'\n') if monitor else data)
    require(not SWITCH.exists() and not SWITCH.is_symlink(),
            'A previous switch was interrupted. Restart the Tailscale service to recover.')
    profile=None if previous=='new' else selected_profile()
    before=info()
    require(before['protected'],'Check external Tailscale settings before signing in.')
    if previous=='new':
        require(before['state']=='NeedsLogin','Node already linked or not ready. Check status.')
    else:
        require(before['state']=='Running' and control_server(previous)==before.get('control_url')
                and before['control_url']!=server,'Control server changed or unavailable. Check status first.')
    check_tls(server)
    # The HTTPS probe can outlast an independent sign-in or profile switch.
    # Check before creating a recovery marker or starting a new login.
    if profile:
        confirm_routes(dict(profile=profile,server=before['control_url']),before)
    else:
        require(matches(info(deadline=time.monotonic()+3),before),'Node settings changed. Check status first.')
    def cancel(*_):
        raise KeyboardInterrupt
    if profile:
        try:begin_switch(profile)
        except OSError:raise ValueError('Could not save the recovery profile. No changes made.') from None
    handlers={sig:signal.signal(sig,cancel) for sig in (signal.SIGHUP,signal.SIGTERM)}
    try:
        sign_in(name,server,key,monitor)
        ts('set','--auto-update=false')
        wait(dict(state='Running',hostname=name,protected=True,incoming=False,
                  exit_node=False,subnets=[],control_url=server))
        if profile:SWITCH.unlink()
    except (KeyboardInterrupt,ValueError,OSError,sp.SubprocessError) as exc:
        message=(str(exc) if isinstance(exc,ValueError) and not isinstance(exc,json.JSONDecodeError)
                 else 'Sign-in interrupted.')
        try:
            if profile:
                restore_profile(profile,before)
            else:
                ts('down')
        except (ValueError,OSError,sp.SubprocessError):
            raise ValueError('Could not confirm recovery. Check Tailscale from the local network.') from None
        raise ValueError(message+(' Previous profile restored.' if profile else ' No networks shared.')) from None
    finally:
        for sig,handler in handlers.items():signal.signal(sig,handler)
    if ROUTED.exists():save_routes(None)
    print('Control server verified. Sharing is off.')

def change(action,*args):
    if action=='ts-enroll':
        require(len(args)==4 or (len(args)==5 and args[4]=='session'),'Missing Tailscale sign-in options.')
        return enroll(*args[:4],monitor=len(args)==5)
    if action=='ts-check':
        print(json.dumps(check()))
        return
    # Pin reviewed accounts and saved routes before reading preferences.
    # Direct LAN and exit node changes also replace the whole routing list.
    paths=via_paths(json.loads(args[5])) if action=='ts-options' and len(args)==6 else {}
    recorded=load_routes() if action in ('routes','ts-options','ts-resume') else None
    profile=selected_profile() if recorded or (action=='ts-options' and len(args)>=5) else None
    old=info()
    if action=='ts-info':
        print(json.dumps(saved_info(old)))
        return
    if action=='ts-pause':
        require(old['state']=='Running','The node is offline.')
        ts('down')
        wait({'state':'Stopped'})
        print('Tailscale paused. Your account is still linked.')
        return
    require(old['protected'],'Check external Tailscale settings before changing this node.')
    # A CLI request without an explicit server can still be bound before
    # checking LANs. Older clients may omit ControlURL altogether.
    if not profile and old.get('control_url'):profile=selected_profile()
    if profile and not old.get('control_url'):
        raise RouteContextChanged('Cannot confirm the active control server. Review Tailscale sharing.')
    context=dict(profile=profile,server=old['control_url']) if profile else None
    prior=recorded if recorded and matches(recorded,context) else None
    if action=='ts-resume':
        require(old['state']=='Stopped','The node is not paused.')
        if prior:
            ensure_watch()
            old=refresh_routes(old,prior)
        connected(checked_networks([n for n in old['subnets'] if not prior or n not in prior['paths']]))
        confirm_routes(context,old)
        # A resume can change backend state, but it should not change sharing.
        preferences={k:v for k,v in old.items() if k!='state'}
        try:
            # A bare up resumes the saved node without resetting user preferences.
            ts('up', timeout=40)
            # 'up' resets AutoUpdate.Apply to the account default on some clients.
            confirm_routes(context,preferences)
            ts('set','--auto-update=false')
            wait(dict(old,state='Running'))
        except RouteContextChanged:raise
        except (ValueError,OSError,sp.SubprocessError) as err:
            confirm_routes(context,preferences)
            try:
                ts('down')
                wait({'state':'Stopped'})
            except (ValueError,OSError,sp.SubprocessError):
                raise ValueError('Resume incomplete. Check the node and its advertised routes.') from err
            raise ValueError('Cannot verify the connection. The node remains paused.') from err
        confirm_routes(context,dict(old,state='Running'))
        print('Node connected with its previous preferences.')
        return
    require(action in ('routes','ts-options') and old['state']=='Running','Link or resume the node first.')
    if action=='routes':
        require(len(args)==2,'Requested routes are missing.')
        routes,exit_flag=args
        inbound_flag=str(bool(routes) or exit_flag=='true').lower()
        name=old['hostname']
    else:
        require(len(args) in (4,5,6),'Missing node settings.')
        if len(args)>=5:
            require(control_server(args[4])==old.get('control_url'),'Control server changed. Check the node before sharing.')
        routes,exit_flag,inbound_flag,name=args[:4]
        name=name or old['hostname']
    require(exit_flag in ('true','false') and inbound_flag in ('true','false'),'Invalid Tailscale option.')
    nets=checked_networks(routes.split(',') if routes else [])
    selected=list(map(str,nets))
    require(set(paths)<=set(selected),'Select the routed network before sharing it.')
    plan=None
    if paths:
        require(inbound_flag=='true','Sharing routed networks requires incoming connections.')
        plan=dict(context,paths=paths)
    connected([n for n in nets if str(n) not in paths])
    if paths:
        ready=available(paths)
        saved=prior['paths'] if prior else {}
        require(all(n in ready or saved.get(n)==hop for n,hop in paths.items()),
                'The route changed. Review routed networks again.')
        nets=checked_networks(active_subnets(selected,paths,ready))
        ensure_watch()
    exit_node=exit_flag=='true'
    incoming=inbound_flag=='true'
    wanted=dict(old,hostname=name,subnets=list(map(str,nets)),exit_node=exit_node,incoming=incoming)
    options=args_for(name,nets,exit_node,incoming)
    # Record new opt-ins before advertising. Keep the old guard until a
    # withdrawal is confirmed so an interrupted removal stays supervised.
    changed=not matches(old,wanted)
    if prior!=plan or changed:confirm_routes(context,old)
    if plan and prior!=plan:save_routes(plan)
    if changed:
        sent=False
        try:
            ts('set',*options)
            sent=True
            wait(wanted)
        except (ValueError,OSError,sp.SubprocessError) as err:
            # A failed command can still have reached the daemon. If it did
            # nothing, avoid another write or pausing a healthy node.
            if plan and prior!=plan:save_routes(recorded)
            if not sent:
                try:
                    unchanged=matches(info(),old)
                except (ValueError,OSError,sp.SubprocessError):
                    unchanged=False
                if unchanged:
                    confirm_routes(context,old)
                    raise ValueError('Tailscale did not apply the change. Previous settings verified.') from err
            try:
                previous=route_target(old,prior['paths']) if prior else old['subnets']
                prev=checked_networks(previous)
                connected([n for n in prev if not prior or str(n) not in prior['paths']])
                revert=args_for(old['hostname'],prev,old['exit_node'],old['incoming'])
                if not old['hostname']:revert.append('--hostname=')
                # The first command may have applied despite a lost reply.
                # Any third state belongs to a separate change.
                confirm_routes(context,old,wanted)
                ts('set',*revert)
                restored=dict(old,subnets=previous)
                wait(restored)
                confirm_routes(context,restored)
            except RouteContextChanged:raise
            except (ValueError,OSError,sp.SubprocessError):
                confirm_routes(context,old,wanted)
                try:
                    ts('down')
                    wait({'state':'Stopped'})
                except (ValueError,OSError,sp.SubprocessError):
                    raise ValueError('Rollback and pause unconfirmed. Check the node manually.') from err
                raise ValueError('Rollback unconfirmed. Tailscale has been paused as a precaution.') from err
            if prior and set(old['subnets']).difference(previous):
                raise ValueError('Changes unconfirmed. Previous selection restored. '
                                 'Unverified routed networks remain withdrawn.') from err
            raise ValueError('Changes unconfirmed. Previous settings restored.') from err
        # Identical preferences may belong to another account. Check before
        # forgetting a selection, outside the block that can trigger rollback.
        confirm_routes(context,wanted)
    if prior and not plan:save_routes(None)
    print('Tailscale settings verified.')

# Linux userspace routing invokes "ping -c 1 -W 3 <IP>". Some gateways
# disallow unprivileged ping sockets. Keep the node's empty capability set.
ECHO_DIR=Path('/run/ucg-fiber')
ECHO_UNIT='ucgf-ts-echo'
ECHO_PING=('/usr/bin/ping','/bin/ping')
ECHO_SYSTEMCTL=('/usr/bin/systemctl','/bin/systemctl')

def echo_tool(*paths):
    """Use only fixed system paths. Never fall through an unsafe executable."""
    import os
    import stat
    for path in paths:
        try:meta=os.stat(path)
        except FileNotFoundError:continue
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid==0 and not meta.st_mode&0o022
                and os.access(path,os.X_OK),'Check system ping tools.')
        return path
    raise ValueError('Missing system ping tools.')

def echo_unit():
    import os
    invocation=os.getenv('INVOCATION_ID','')
    require(re.fullmatch('[a-f0-9]{32}',invocation),'Missing service invocation.')
    return ECHO_UNIT+'-'+invocation

def stop_echo():
    if (ECHO_DIR/'echo.sock').is_socket():
        run(echo_tool(*ECHO_SYSTEMCTL),'stop',echo_unit()+'.socket',timeout=5)

def prepare_echo():
    import os
    import socket
    import stat
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM,socket.IPPROTO_ICMP):
            return
    except PermissionError:
        pass
    echo_tool(*ECHO_PING)
    echo_tool(*ECHO_SYSTEMCTL)
    launcher=echo_tool('/usr/bin/systemd-run')
    python=echo_tool('/usr/bin/python3')
    client=echo_tool('/usr/bin/socat',python)
    meta=ECHO_DIR.lstat()
    require(stat.S_ISDIR(meta.st_mode) and meta.st_uid==0 and not meta.st_mode&0o077,
            'Unexpected Tailscale runtime directory.')
    folder=ECHO_DIR/'echo-bin'
    folder.mkdir(mode=0o700)
    # RuntimeDirectory may be on a noexec mount. Only link to verified code.
    name=echo_unit()
    props=['BindsTo='+name+'.socket','NoNewPrivileges=yes',
           'CapabilityBoundingSet=CAP_NET_RAW','RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6',
           'ProtectSystem=strict','ProtectHome=yes','PrivateDevices=yes','PrivateTmp=yes',
           'ProtectKernelTunables=yes','ProtectControlGroups=yes','RestrictNamespaces=yes',
           'MemoryMax=32M','TasksMax=5','UMask=0077','TimeoutStopSec=1s','KillMode=control-group']
    sock=['ListenStream='+str(ECHO_DIR/'echo.sock'),'SocketMode=0600','Backlog=4',
          'RemoveOnStop=yes']
    run(launcher,'--quiet','--collect','--unit='+name,
        *('--socket-property='+v for v in sock),*('--property='+v for v in props),
        python,'-IBS',str(C/'ts_options.py'),'serve-echo',timeout=5)
    if client==python:(folder/'python-client').touch(mode=0o600,exist_ok=False)
    (folder/'ping').symlink_to(C/'manage')

def echo_target(data):
    require(1<=len(data)<=40 and data.endswith(b'\n') and b'%' not in data,'Invalid echo target.')
    addr=ip.ip_address(data[:-1].decode('ascii'))
    if getattr(addr,'ipv4_mapped',None):addr=addr.ipv4_mapped
    require(not (addr.is_multicast or addr.is_unspecified or str(addr)=='255.255.255.255'),
            'Unicast required.')
    return str(addr)

def serve_echo():
    """Accept only local, single-address probes. Reply only after a real echo."""
    import os
    import select
    import socket
    require(os.getenv('LISTEN_PID')==str(os.getpid()) and os.getenv('LISTEN_FDS')=='1',
            'Missing local socket.')
    with socket.socket(fileno=3) as listener:
        require(listener.getsockname()==str(ECHO_DIR/'echo.sock'),'Unexpected socket.')
        echo_loop(listener,select.select)

def echo_loop(listener,select):
    import collections
    import os
    ping=echo_tool(*ECHO_PING)
    jobs={}
    recent=collections.deque(maxlen=8)
    idle=time.monotonic()+5
    while True:
        now=time.monotonic()
        for proc,(client,deadline,fd) in list(jobs.items()):
            if proc.poll() is None:
                if now<deadline:continue
                proc.kill()
                proc.wait()
            if fd is not None:os.close(fd)
            if proc.returncode==0:
                try:client.sendall(b'1')
                except OSError:pass
            client.close()
            del jobs[proc]
        if not jobs and now>=idle:return
        # Wake as soon as a child exits. Older kernels use a bounded poll.
        readers=[listener]
        wait=max(0,idle-now) if not jobs else 3.5
        for _,deadline,fd in jobs.values():
            if fd is None:wait=min(wait,0.02)
            else:readers.append(fd)
            wait=min(wait,max(0,deadline-now))
        if listener not in select(readers,[],[],wait)[0]:continue
        client,_=listener.accept()
        try:
            now=time.monotonic()
            if len(jobs)>=4 or (len(recent)==8 and now-recent[0]<1):
                client.close()
                continue
            data=b''
            while not data.endswith(b'\n') and len(data)<=40:
                remaining=now+0.2-time.monotonic()
                if remaining<=0:break
                client.settimeout(remaining)
                block=client.recv(41-len(data))
                if not block:break
                data+=block
            target=echo_target(data)
            proc=sp.Popen([ping,'-n','-c','1','-W','3','-w','3',target],
                          stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
            try:fd=os.pidfd_open(proc.pid)
            except (OSError,AttributeError):fd=None
            jobs[proc]=(client,now+3.5,fd)
            recent.append(now)
            idle=now+5
        except (ValueError,OSError):
            client.close()


if __name__=='__main__':
    try:
        if sys.argv[1:]==['prepare-echo']:
            try:prepare_echo()
            except (OSError,ValueError,sp.SubprocessError):
                print('Tailscale · Local echo helper unavailable. Using system ping.')
        elif sys.argv[1:]==['stop-echo']:stop_echo()
        elif sys.argv[1:]==['serve-echo']:serve_echo()
        elif sys.argv[1:]==['watch-routes']:watch_routes()
        elif sys.argv[1:]==['offline-ready']:
            if not offline_ready():sys.exit(1)
        elif sys.argv[1:]==['start-routes']:
            # Never keep a stale advertisement while waiting for the LAN inventory at boot.
            current=info()
            plan=load_routes()
            if owned_routes(plan,current):
                refresh_routes(current,plan,withdraw=True)
                try:ensure_watch(starting=True)
                except ROUTE_ERRORS:
                    # Optional paths are already withdrawn. The recovery timer
                    # will retry without taking the LAN or the exit node down.
                    print('Tailscale · Routed networks deferred until recovery.')
        elif sys.argv[1:]==['validate']:
            current=info()
            validate_node(current)
            print('Tailscale · '+current['state'])
        elif sys.argv[1:]==['report']:report()
        elif sys.argv[1:]==['recover-profile']:recover_profile()
        else:change(*sys.argv[1:])
    except (ValueError,OSError,sp.SubprocessError,KeyError,TypeError,AttributeError) as exc:
        sys.exit('Tailscale · '+(str(exc) if isinstance(exc,ValueError) and not isinstance(exc,json.JSONDecodeError)
                                 else 'Could not verify the configuration.'))

