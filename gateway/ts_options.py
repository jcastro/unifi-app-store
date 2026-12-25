#!/usr/bin/env python3
"""Node settings. Never transmit the full preferences over SSH."""
from __future__ import annotations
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

def require(yes, reason):
    if not yes: raise ValueError(reason)

def run(*args, timeout=12):
    result=sp.run(args, text=True, capture_output=True, timeout=timeout)
    require(result.returncode == 0, 'Could not complete the operation. Check Tailscale status on the gateway.')
    return result.stdout

def ts(*args, **kwargs):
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

def connected(nets):
    if not nets: return
    records=run(str(C/'manage'),'lan-records').splitlines()
    inventory=[(dev,ip.IPv4Interface(addr).network)
               for dev,addr in (v.split() for v in records if v.strip())]
    rules=[shlex.split(line) for line in run('iptables','-w','3','-S','UBIOS_INPUT_USER_HOOK').splitlines()]
    for n in nets:
        interfaces=[d for d,network in inventory if n.subnet_of(network)]
        require(len(interfaces)==1 and sum(1 for dev,a in inventory if dev==interfaces[0])==1,
                f'Network {n} does not match exactly one LAN on this gateway.')
        matches=[]
        for r in rules:
            if r[:4]!=['-A','UBIOS_INPUT_USER_HOOK','-i',interfaces[0]]:continue
            if r[4:7]==['-m','comment','--comment']:r=r[:4]+r[8:]
            if len(r)==6 and r[-2]=='-j':matches.append(r[-1])
        require(len(matches)==1 and re.fullmatch(r'UBIOS_(?:LAN|GUEST|CUSTOM[0-9]+)_LOCAL_USER',matches[0]),
                f'Cannot verify the local zone for {n}.')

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
    return dict(state=state, hostname=name, incoming=not prefs['ShieldsUp'],
                subnets=[str(n) for n in routes], exit_node=bool(exit_routes), protected=protected)

def local_status():
    # Only BackendState and Self are consumed. Older clients may lack the flag.
    try:
        raw=ts('status','--json','--peers=false')
    except ValueError:
        raw=ts('status','--json')
    status=json.loads(raw)
    require(isinstance(status,dict) and (status.get('Self') is None or isinstance(status['Self'],dict)),
            'Incomplete Tailscale status.')
    return status


def info():
    status=local_status()
    return public(status.get('BackendState'),json.loads(ts('debug','prefs')))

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
    return dict(settings=cur,online=node.get('Online') is True,
                primary=[route for route in cur['subnets'] if route in primary],
                exit_ready=node.get('ExitNodeOption') is True)


def report():
    """Separate what we advertise from the access seen by this node. Avoid peer data."""
    status=local_status()
    prefs=json.loads(ts('debug','prefs'))
    cur=public(status.get('BackendState'),prefs)
    print(json.dumps(cur))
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
        print('The node key expires. Check it in Tailscale.')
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
    return all((actual[k]==v if k!='subnets' else sorted(actual[k])==sorted(v))
               for k,v in expected.items())

def wait(expected):
    for _ in range(12):
        actual=info()
        if matches(actual,expected):
            return actual
        time.sleep(1)
    raise ValueError('The node did not confirm the changes. Check its status before continuing.')

def change(action,*args):
    if action=='ts-check':
        print(json.dumps(check()))
        return
    old=info()
    if action=='ts-info':
        print(json.dumps(old))
        return
    if action=='ts-pause':
        require(old['state']=='Running','The node is offline.')
        ts('down')
        wait({'state':'Stopped'})
        print('Tailscale paused. Your account is still linked.')
        return
    require(old['protected'],'Check external Tailscale settings before changing this node.')
    if action=='ts-resume':
        require(old['state']=='Stopped','The node is not paused.')
        nets=checked_networks(old['subnets'])
        connected(nets)
        try:
            # A bare up resumes the saved node without resetting user preferences.
            ts('up', timeout=40)
            # 'up' resets AutoUpdate.Apply to the account default on some clients.
            ts('set','--auto-update=false')
            wait(dict(old,state='Running'))
        except (ValueError,OSError,sp.SubprocessError) as err:
            try:
                ts('down')
                wait({'state':'Stopped'})
            except (ValueError,OSError,sp.SubprocessError):
                raise ValueError('Resume incomplete. Check the node and its advertised routes.') from err
            raise ValueError('Cannot verify the connection. The node remains paused.') from err
        print('Node connected with its previous preferences.')
        return
    require(action in ('routes','ts-options') and old['state']=='Running','Link or resume the node first.')
    if action=='routes':
        require(len(args)==2,'Requested routes are missing.')
        routes,exit_flag=args
        inbound_flag=str(bool(routes) or exit_flag=='true').lower()
        name=old['hostname']
    else:
        require(len(args)==4,'Missing node settings.')
        routes,exit_flag,inbound_flag,name=args
        name=name or old['hostname']
    require(exit_flag in ('true','false') and inbound_flag in ('true','false'),'Invalid Tailscale option.')
    nets=checked_networks(routes.split(',') if routes else [])
    connected(nets)
    exit_node=exit_flag=='true'
    incoming=inbound_flag=='true'
    wanted=dict(old,hostname=name,subnets=list(map(str,nets)),exit_node=exit_node,incoming=incoming)
    options=args_for(name,nets,exit_node,incoming)
    if not matches(old,wanted):
        sent=False
        try:
            ts('set',*options)
            sent=True
            wait(wanted)
        except (ValueError,OSError,sp.SubprocessError) as err:
            # A failed command can still have reached the daemon. If it did
            # nothing, avoid another write or pausing a healthy node.
            if not sent:
                try:
                    unchanged=matches(info(),old)
                except (ValueError,OSError,sp.SubprocessError):
                    unchanged=False
                if unchanged:
                    raise ValueError('Tailscale did not apply the change. Previous settings verified.') from err
            try:
                prev=checked_networks(old['subnets'])
                connected(prev)
                revert=args_for(old['hostname'],prev,old['exit_node'],old['incoming'])
                if not old['hostname']:revert.append('--hostname=')
                ts('set',*revert)
                wait(old)
            except (ValueError,OSError,sp.SubprocessError):
                try:
                    ts('down')
                    wait({'state':'Stopped'})
                except (ValueError,OSError,sp.SubprocessError):
                    raise ValueError('Rollback and pause unconfirmed. Check the node manually.') from err
                raise ValueError('Rollback unconfirmed. Tailscale has been paused as a precaution.') from err
            raise ValueError('Changes unconfirmed. Previous settings restored.') from err
    print('Tailscale settings verified.')

if __name__=='__main__':
    try:
        if sys.argv[1:]==['validate']:
            current=info()
            require(current['protected'],'Check node protections')
            connected(checked_networks(current['subnets']))
            print('Tailscale · '+current['state'])
        elif sys.argv[1:]==['report']:report()
        else:change(*sys.argv[1:])
    except (ValueError,OSError,sp.SubprocessError,KeyError,TypeError,AttributeError) as exc:
        sys.exit('Tailscale · '+(str(exc) if isinstance(exc,ValueError) and not isinstance(exc,json.JSONDecodeError)
                                 else 'Could not verify the configuration.'))

