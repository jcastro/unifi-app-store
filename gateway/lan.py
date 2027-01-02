#!/usr/bin/env python3
"""Scoped IPv4 and IPv6 DNS. UniFi rules take priority."""
from __future__ import annotations
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess as sp
import sys
import time

D = Path('/data/ucg-fiber')
FILE = D/'lan.json'
HOOK = 'UBIOS_INPUT_USER_HOOK'
OLD_TAG = 'ucgf-dns-lan-v2'
PRIVATE = tuple(map(ip.ip_network, ['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16']))
ZONES = r'UBIOS_(?:LAN|GUEST|CUSTOM[0-9]+)_LOCAL_USER'
PROTOS = ('udp','tcp')
FULL_CHECK_SECONDS = 120
CONFIRMED_LINKS = '--confirmed-links='

def require(ok, message):
    if not ok:
        raise ValueError(message)

def command(*args, absent=False, data=None):
    p=sp.run(args,text=True,capture_output=True,timeout=8,input=data)
    if absent and p.returncode==1:
        return None
    if p.returncode:
        raise RuntimeError(f'{args[0]} · could not check or apply rule ({p.returncode})')
    return p.stdout

def ipt(table,*args,absent=False):
    return command('iptables','-w','3','-t',table,*args,absent=absent)

def tokens(line):
    """Match shlex.split for bare iptables fields. Delegate all quoting and escaping."""
    if line.isascii() and '"' not in line and "'" not in line and '\\' not in line:
        return line.split()
    return shlex.split(line)


def rules(table,chain,entries=None):
    results=[]
    if entries is None:
        entries=map(tokens,ipt(table,'-S',chain).splitlines())
    for r in entries:
        if r[:2]!=['-A',chain]:
            continue
        r=r[2:]
        if '--comment' in r:
            j=r.index('--comment')
            if j>=2 and r[j-2:j]==['-m','comment']:
                r=r[:j-2]+r[j+2:]
        results.append(r)
    return results

def zone(dev,entries=None):
    require(re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',dev) and dev not in ('.','..'),
            'Invalid LAN interface')
    if entries is None:entries=rules('filter',HOOK)
    choices=[(i,r[3]) for i,r in enumerate(entries) if len(r)==4 and r[:3]==['-i',dev,'-j']]
    require(len(choices)<=1,f'Multiple UniFi zone assignments · {dev}')
    require(choices and re.fullmatch(ZONES,choices[0][1]),f'Unknown UniFi zone or external interface · {dev}')
    index,chain=choices[0]
    # A prefix cannot establish a LAN. An earlier jump may shadow the
    # concrete binding. A different VPN or VLAN must not affect this one.
    for r in entries[:index]:
        if len(r)>=2 and r[0]=='-i' and re.fullmatch(r'[A-Za-z0-9_.-]{1,15}\+?|\+',r[1]):
            pattern=r[1]
            if not (dev.startswith(pattern[:-1]) if pattern.endswith('+') else dev==pattern):
                continue
            if r[2:]==['-j',chain]:continue
        if r[-2:] in (['-j','LOG'],['-j','NFLOG']):continue
        raise ValueError(f'Another firewall rule precedes the UniFi zone · {dev}')
    return chain

def client_set(name):
    return re.fullmatch(r'UBIOS_[A-Za-z0-9_.-]{1,25}',name) is not None


def set_metadata(name):
    """Read kernel metadata only. Never infer access from client membership."""
    if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,30}',name):
        return '', ''
    try:
        info=command('ipset','list',name,'-terse')
    except (OSError,RuntimeError,sp.SubprocessError):
        return '', ''
    if re.findall(r'^Name: (\S+)$',info,re.M)!=[name]:return '', ''
    kinds=re.findall(r'^Type: (\S+)$',info,re.M)
    return (kinds[0],info) if len(kinds)==1 else ('','')


def set_type(name,sets=None):
    if sets is None:return set_metadata(name)[0]
    if name not in sets:sets[name]=set_metadata(name)
    return sets[name][0]


def address_group(name,info,sets):
    """Validate a small list:set by its child types, not today's IP contents."""
    counts=re.findall(r'^Number of entries: ([0-9]{1,2})$',info,re.M)
    if len(counts)!=1 or not 1<=int(counts[0])<=16:return False
    try:
        lines=command('ipset','save',name).splitlines()
    except (OSError,RuntimeError,sp.SubprocessError):
        return False
    if len(lines)!=1+int(counts[0]) or lines[0].split()[:3]!=['create',name,'list:set']:
        return False
    children=set()
    for line in lines[1:]:
        fields=line.split()
        if len(fields)!=3 or fields[:2]!=['add',name] or fields[2] in children:return False
        child=fields[2]
        children.add(child)
        if child==name:return False
        kind=set_type(child,sets)
        # Both IP families have the same invariance. Do not ignore a child
        # on guessed family, or accept a port, tuple or another list here.
        if kind not in ('hash:ip','hash:net'):return False
    return True


def guard_selector(name,direction,same_address,*,sets=None,permit_port=None):
    # A generated set name is not proof of what it matches. In particular a
    # destination selector could be a port, which changes during redirection.
    if direction=='src' and client_set(name):return 'client'
    if direction not in ('src','src,src','dst','src,dst'):return ''
    if 'dst' in direction and not same_address:return ''
    kind=set_type(name,sets)
    if sets is not None and direction in ('src','dst'):
        if kind=='list:set':
            if ('verified',name) not in sets:
                if not address_group(name,sets[name][1],sets):return ''
                sets['verified',name]=True
            return 'client' if direction=='src' else 'destination'
        if kind=='bitmap:port' and direction=='dst' and permit_port is not None:
            # Port groups are never grants. A prior exception cannot admit
            # translated DNS if its configured range excludes that port.
            ranges=re.findall(r'^Header: range ([0-9]{1,5})-([0-9]{1,5})(?: |$)',sets[name][1],re.M)
            if len(ranges)==1:
                lo,hi=map(int,ranges[0])
                if lo<=hi<=65535 and not lo<=permit_port<=hi:return 'excluded-port'
    if direction=='src' and kind in ('hash:ip','hash:net','hash:mac','bitmap:ip'):
        return 'client'
    if direction=='src,src' and kind in ('hash:ip,mac','bitmap:ip,mac'):
        return 'client'
    if direction=='dst' and kind in ('hash:ip','hash:net','bitmap:ip'):
        return 'destination'
    if direction=='src,dst' and kind in ('hash:ip,ip','hash:net,net'):
        return 'client'
    return ''


def guarded_exception(rule,scope):
    """Device Guard can exempt a destination prefix from a client block."""
    # Check the whole match. Never allow a negated set, a port match or an
    # unknown extension on the strength of the exception alone.
    if (len(rule)!=10 or rule[:2]!=['!','-d'] or rule[3:6]!=['-m','set','--match-set']
            or rule[7:]!=['src','-j','DROP']):
        return None
    _,source,original,target,_=scope
    try:
        exception=ip.ip_network(rule[2])
    except ValueError:
        return None
    # A legacy shared listener can move the packet into or out of the
    # exception. In either case leave DNS with UniFi.
    if (exception.version!=source.version or (original in exception)!=(target in exception)
            or guard_selector(rule[6],'src',original==target)!='client'):
        return None
    return 'unrelated' if original in exception else 'preserved'


def dns_deny_effect(rule,proto,scope,*,sets=None):
    """Return 'unrelated', 'preserved' or None when safety cannot be established.

    A source set may change while the watcher is asleep. Never infer permission
    from today's members. The original filter must still see the same inputs
    after DNAT, before any store grant. A separate native permit is required.
    """
    # Common UniFi block list, also checked without a LAN scope by older callers.
    if (len(rule)==7 and rule[:3]==['-m','set','--match-set'] and
            client_set(rule[3]) and rule[4:]==['src','-j','DROP']):
        return 'preserved'
    if not scope or '-j' not in rule:
        return None
    if '!' in rule:
        return guarded_exception(rule,scope)
    start=rule.index('-j')
    action=rule[start+1:]
    if action not in (['DROP'],['REJECT']) and not (
            len(action)==3 and action[:2]==['REJECT','--reject-with'] and
            re.fullmatch(r'[a-z0-9-]+',action[2])):
        return None
    return dns_match_effect(rule[:start],proto,scope,sets=sets)


def dns_match_effect(match,proto,scope,*,permit=False,sets=None):
    """Prove that a client block stays effective or that an earlier allow cannot expand."""
    dev,source,original,target,port=scope
    fields=iter(match)
    seen=set()
    excluded=False
    before=after=True
    icmp=False
    try:
        for option in fields:
            value=next(fields)
            if option=='-m':
                if value=='set':
                    if next(fields)!='--match-set':return None
                    kind=guard_selector(next(fields),next(fields),original==target,
                                        sets=sets,permit_port=port if permit else None)
                    if kind=='excluded-port':after=False
                    if not kind or kind in seen:return None
                    seen.add(kind)
                    continue
                if value=='mac':
                    if 'client' in seen or next(fields)!='--mac-source':return None
                    if not re.fullmatch(r'(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}',next(fields)):return None
                    seen.add('client')
                    continue
                if value in ('state','conntrack'):
                    name='--state' if value=='state' else '--ctstate'
                    if 'state' in seen or next(fields)!=name:return None
                    states=next(fields).split(',')
                    # In particular, SNAT and DNAT are translation-dependent.
                    if (len(states)!=len(set(states)) or
                            not set(states).issubset({'NEW','ESTABLISHED','RELATED','INVALID','UNTRACKED'})):
                        return None
                    seen.add('state')
                    continue
                if value not in ('tcp','udp','multiport','icmp','icmp6'):return None
                continue
            if option in seen:return None
            seen.add(option)
            if option=='-i':
                if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}\+?',value):return None
                match=dev.startswith(value[:-1]) if value.endswith('+') else dev==value
                excluded |= not match
            elif option in ('-s','-d'):
                network=ip.ip_network(value)
                if network.version!=source.version:return None
                if option=='-s':excluded |= not source.overlaps(network)
                else:
                    before &= original in network
                    after &= target in network
            elif option=='-p':
                if value not in ('tcp','udp','6','17','icmp','ipv6-icmp','icmpv6','1','58','all','0'):
                    return None
                excluded |= value not in (proto,'6' if proto=='tcp' else '17','all','0')
                icmp=value in ('icmp','1','icmpv6','ipv6-icmp','58')
            elif option in ('--icmp-type','--icmpv6-type'):
                if not icmp or not re.fullmatch(r'[0-9]{1,3}(?:/[0-9]{1,3})?',value):return None
                if any(int(n)>255 for n in value.split('/')):return None
            elif permit and option in ('--sport','--source-port'):
                # The DHCP exception can restrict the unmodified source port.
                if 'sport' in seen or not re.fullmatch(r'[0-9]{1,5}',value) or int(value)>65535:
                    return None
                seen.add('sport')
            elif option in ('--dport','--destination-port','--dports','--destination-ports'):
                if 'ports' in seen:return None
                seen.add('ports')
                parts=value.split(',') if option.endswith('s') else [value]
                native=translated=False
                for item in parts:
                    if not re.fullmatch(r'[0-9]{1,5}(?::[0-9]{1,5})?',item):return None
                    low,_,high=item.partition(':')
                    lo,hi=int(low),int(high or low)
                    if not 0<=lo<=hi<=65535:return None
                    native |= lo<=53<=hi
                    translated |= lo<=port<=hi
                before &= native
                after &= translated
            else:
                return None
    except (ValueError, StopIteration):
        return None
    # Each destination must match its own port. A shared listener can
    # change both, so a cross-pair need not match either packet.
    if excluded or not (before or after):return 'unrelated'
    if permit:return None if after and not before else 'preserved'
    # Only source, ingress, protocol and ordinary connection state survive
    # translation unconditionally. Ports and destinations need disjoint proof.
    if 'client' in seen and seen.isdisjoint(('-d','ports')):return 'preserved'
    return None


def policy_hint(rule):
    """Describe the unsupported match without exposing addresses, IDs or set names."""
    hints=[]
    for token,label in (('!', 'inverted'),('--match-set','address set'),('--mac-source','MAC'),
                        ('-s','source'),('-d','destination'),('-i','interface'),
                        ('--ctstate','connection state'),('--state','state')):
        if token in rule:hints.append(label)
    if any(t in rule for t in ('--dport','--dports','--destination-port','--destination-ports')):
        hints.append('port')
    return ', '.join(hints) or 'unconditional or unsupported match'


def direct_dns_grant(rule,proto):
    # Only spelling aliases of the same unconditional, single-port grant.
    if rule[-2:]!=['-j','ACCEPT'] or rule[:2] not in (['-p',proto],['-p','6' if proto=='tcp' else '17']):
        return False
    fields=rule[2:-2]
    if fields[:2]==['-m','multiport']:
        return fields[2:] in (['--dports','53'],['--destination-ports','53'])
    if fields[:2]==['-m',proto]:fields=fields[2:]
    return fields in (['--dport','53'],['--destination-port','53'])


NETWORK_SET=r'UBIOS_policy_src_net_[0-9]{1,8}'


def network_members(name,kind,sets):
    """Only inspect UniFi network definitions. Never log names or addresses."""
    # Reject large or ambiguous sets using -terse before reading members.
    # Cache only within this firewall snapshot, never across supervisor ticks.
    if ('members',name) in sets:return sets['members',name]
    counts=re.findall(r'^Number of entries: ([1-9][0-9]?)$',sets[name][1],re.M)
    require(len(counts)==1 and int(counts[0])<=64,'Invalid network set size')
    data=command('ipset','list',name)
    header,sep,body=data.partition('\nMembers:\n')
    members=body.splitlines()
    require(sep and len(data)<=16384 and len(members)==int(counts[0]) and
            re.findall(r'^Name: (\S+)$',header,re.M)==[name] and
            re.findall(r'^Type: (\S+)$',header,re.M)==[kind] and
            re.findall(r'^Number of entries: (\d+)$',header,re.M)==[str(len(members))],
            'Invalid network set')
    sets['members',name]=members
    return members


def other_network(rule,scope,verified,sets):
    """Recognize the scoped Internal policy emitted by Network 11.2.

    A disjoint snapshot is necessary for coverage, never sufficient for safety.
    Also exclude the live source selector on the redirect itself.
    """
    if (len(rule)!=17 or rule[:3]!=['-m','set','--match-set'] or
            not re.fullmatch(NETWORK_SET,rule[3]) or rule[4]!='src' or
            rule[-2:] not in (['-j','DROP'],['-j','ACCEPT'])):
        return None
    for i in range(5,len(rule)-2,5):
        if (rule[i:i+3]!=['-m','set','--match-set'] or rule[i+4]!='dst' or
                not re.fullmatch(r'UBIOS_fw_group_[0-9]{1,8}',rule[i+3])):
            return None
    # Leave ordinary address-only rules to the native group validator.
    if set_type(rule[8],sets)!='bitmap:port' or set_type(rule[13],sets)!='list:set':return None
    _,source,original,target,_=scope
    if original!=target or source.version!=4:return None
    name=rule[3]
    if name in verified:return name
    child=name.replace('UBIOS_','UBIOS4',1)
    try:
        if set_type(name,sets)!='list:set':return None
        names=network_members(name,'list:set',sets)
        if sorted(names)!=[child,name.replace('UBIOS_','UBIOS6',1)]:return None
        if set_type(child,sets)!='hash:net':return None
        nets=network_members(child,'hash:net',sets)
        if any(source.overlaps(ip.IPv4Network(net)) for net in nets):return None
    except (OSError,ValueError,sp.SubprocessError,RuntimeError):
        return None
    verified.add(name)
    return name


def privilege(chain,proto,entries=None,*,scope=None,sets=None,exclude=None,verified=None):
    # Only a plain permit for DNS qualifies. Never jump ahead of a block.
    if entries is None:entries=rules('filter',chain)
    if verified is None:verified=set()
    if exclude is not None and sets is None:sets={}
    permits=[]
    for i,r in enumerate(entries,1):
        if r==['-j','ACCEPT']:
            return 0
        if direct_dns_grant(r,proto):
            return i+1
        jump=r.index('-j') if '-j' in r else len(r)
        action=r[jump+1] if jump+1<len(r) else ''
        if action.startswith('UCGF_ACL_'):
            # Our own link for the other protocol can follow its grant.
            other='udp' if proto=='tcp' else 'tcp'
            if '!' not in r and '-p' in r and r[r.index('-p')+1:][:1]==[other]:
                continue
            raise ValueError(f'Managed rule precedes the UniFi DNS allowance · {chain}')
        if exclude is not None and chain=='UBIOS_LAN_LOCAL_USER' and scope:
            name=other_network(r,scope,verified,sets)
            if name:
                exclude.add(name)
                require(len(exclude)<=8,'Too many network exclusions')
                continue
        if action=='ACCEPT':
            permits.append((i,r))
            continue
        if action in ('LOG','NFLOG'):
            continue
        effect=dns_deny_effect(r,proto,scope,sets=sets) if action in ('DROP','REJECT') else None
        if effect=='unrelated':continue
        if effect=='preserved':
            # A permit for the translated port ahead of a quarantine could
            # let a blocked client reach the resolver. Check each permit once.
            if scope and permits:
                for pos,prior in permits:
                    if prior[-2:]!=['-j','ACCEPT'] or not dns_match_effect(prior[:-2],proto,scope,permit=True,sets=sets):
                        raise ValueError(f'Check the {proto.upper()} allowance before the client block for {scope[0]} · {chain} rule {pos} ({policy_hint(prior)})')
                permits.clear()
            continue
        # A RETURN, a goto or a jump to an unknown chain may bypass the grant.
        dev=scope[0] if scope else chain
        raise ValueError(f'Check the {proto.upper()} DNS deny policy for {dev} · {chain} rule {i} ({policy_hint(r)})')
    raise ValueError(f'Missing direct DNS allowance · {chain}')


def dns_access(row,parsed,port,proto,entries=None,*,sets=None,exclude=None,verified=None):
    addr,source=parsed
    target=ip.IPv4Address(row['target']) if 'target' in row else addr.ip
    return privilege(row['zone'],proto,entries,scope=(row['dev'],source,addr.ip,target,port),
                     sets={} if sets is None else sets,exclude=exclude,verified=verified)


def unreachable_dns_links(entries):
    # An exact iptables -C match says nothing about the order of the parent
    # chain after a UniFi refresh. Only an unconditional exit proves a jump
    # is unreachable. Leave conditional rules and other networks alone.
    ended=False
    for rule in entries:
        if ended:
            if len(rule)>=2 and rule[-2]=='-j' and rule[-1].startswith('UCGF_ACL_'):
                yield rule[-1]
        elif rule==['-j','ACCEPT']:
            return
        elif rule[:2] in (['-j','DROP'],['-j','REJECT'],['-j','RETURN']):
            ended=True


def device_mac(value):
    """Canonical unicast address. Never accept a blank, multicast or wildcard selector."""
    require(isinstance(value,str) and re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}',value)
            and value!='00:00:00:00:00:00' and not int(value[:2],16)&1,
            'Enter a unicast MAC address such as 02:00:00:00:00:01.')
    return value.upper()


def device_lan(row):
    return (ipv6_bridge(row['dev']) and row['zone']!='UBIOS_GUEST_LOCAL_USER'
            and ip.IPv4Interface(row['addr']).network==ip.IPv4Network(row['src']))


def device_matches(row):
    if 'native_macs' not in row:return []
    macs=row['native_macs'].split(',')
    require(device_lan(row) and 1<=len(macs)<=16 and
            macs==sorted({device_mac(m) for m in macs}),'Invalid DNS exceptions for this LAN.')
    return [arg for m in macs for arg in ('-m','mac','!','--mac-source',m)]


def device_plan(arg):
    rows=_ag6_json(_ag6_read(FILE))
    validate(rows)
    dev,sep,values=arg.partition('=')
    found=[r for r in rows if r['dev']==dev]
    require(sep and len(found)==1 and device_lan(found[0]),'Choose a fully filtered local network.')
    if values:found[0]['native_macs']=values
    else:found[0].pop('native_macs',None)
    validate_locations(rows,validate(rows),available())
    return rows


def preserve_devices(rows):
    # Keep exclusions only on the same selected LAN, including after a pause.
    path=FILE if FILE.exists() else D/'lan-paused.json'
    raw=_ag6_read(path,optional=True)
    if not raw or b'"native_macs"' not in raw:return
    saved=_ag6_json(raw)
    validate(saved)
    for row in rows:
        for old in saved:
            if old['addr']==row['addr'] and 'native_macs' in old:
                require(all(row[k]==old[k] for k in ('dev','src','zone')),
                        'A LAN with DNS exceptions changed. Review the network first.')
                row['native_macs']=old['native_macs']


def parse_row(row):
    fields={'dev','addr','src','zone'}
    if isinstance(row,dict) and 'native_macs' in row:fields.add('native_macs')
    require(isinstance(row,dict) and set(row) in (fields,fields|{'target'}) and
            all(isinstance(v,str) for v in row.values()),'Invalid LAN record')
    require(re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',row['dev']) and re.fullmatch(ZONES,row['zone']),'Invalid interface or zone')
    a=ip.IPv4Interface(row['addr'])
    n=ip.IPv4Network(row['src'])
    if 'target' in row:
        require(any(ip.IPv4Address(row['target']) in p for p in PRIVATE),'DNS destination is not local')
    require(any(a.network.subnet_of(x) for x in PRIVATE) and a.network.prefixlen<=30 and
            a.ip not in (a.network.broadcast_address,a.network.network_address),'Invalid gateway')
    require(n.subnet_of(a.network) and n.prefixlen>=16 and
            not (n.prefixlen==32 and n.network_address in (a.ip,a.network.broadcast_address,a.network.network_address)),
            'Source outside the LAN or too broad')
    device_matches(row)
    return a,n

def service_hosts(live, *, read=None):
    """Recognize an auxiliary address only with matching kernel link metadata."""
    # Do not incur another process in the ordinary case. A /32 already on
    # a LAN interface is checked directly by location_error.
    if not any(raw.endswith('/32') for _,raw in live):return live
    lans={dev for dev,raw in live if not raw.endswith('/32')}
    if all(dev in lans for dev,_ in live):return live
    from collections import Counter
    records=lan_inventory(live)
    counts=Counter(dev for dev,_,_ in records)
    ip_counts=Counter(a.ip for _,_,a in records)
    gateways=[(dev,a) for dev,_,a in records if a.network.prefixlen<=30]
    candidates={}
    for dev,_,host in records:
        if dev in lans or counts[dev]!=1 or ip_counts[host.ip]!=1:continue
        owners=[(d,a) for d,a in gateways if host.ip in a.network]
        if len(owners)!=1:continue
        parent,addr=owners[0]
        if host.ip not in (addr.network.network_address,addr.network.broadcast_address):
            candidates[dev]=(host.ip,parent,addr)
    if not candidates:return live
    try:
        # Never trust a label or accept the host as a gateway. Recheck even
        # on cache hits, since a link can be recreated with the same address.
        links=json.loads((read or command)('ip','-j','-d','-4','addr','show','scope','global'))
        devices={r['ifname']:r for r in links}
        if len(devices)!=len(links):return live
        # A reprovision between reads can add a second LAN or address.
        # Compare the complete relevant snapshot, including duplicates.
        delta=Counter((d,a) for d,_,a in records)
        delta.subtract((r['ifname'],ip.IPv4Interface((a['local'],a['prefixlen'])))
                       for r in links for a in r['addr_info']
                       if a['family']=='inet' and a['scope']=='global')
        # Compare once per snapshot, then inspect only changed addresses
        # once per affected bridge. Nothing survives into the next poll.
        changes=[(d,a.network) for (d,a),count in delta.items() if count]
        unstable=set()
        if changes:
            owners={(d,a.network) for _,d,a in candidates.values()}
            unstable={d for d,net in owners if any(dev==d or n.overlaps(net) for dev,n in changes)}
        aliases={}
        for dev,(address,parent,addr) in candidates.items():
            link=devices.get(dev,{})
            owner=devices.get(parent,{})
            if parent in unstable or owner.get('linkinfo',{}).get('info_kind')!='bridge':
                continue
            flags=link.get('flags',[])
            data=link.get('addr_info',[])
            if (not isinstance(flags,list) or not isinstance(data,list) or len(data)!=1
                    or data[0].get('family')!='inet' or data[0].get('scope')!='global'
                    or data[0].get('local')!=str(address) or data[0].get('prefixlen')!=32
                    or 'peer' in data[0] or 'master' in link or 'link_netnsid' in link
                    or 'POINTOPOINT' in flags or 'UP' not in flags):
                continue
            kind=link.get('linkinfo',{}).get('info_kind')
            if ((kind=='dummy' and 'NOARP' in flags and 'link' not in link)
                    or (kind=='macvlan' and link.get('link')==parent)):
                aliases[dev]=parent
        # Keep every host visible to the client-IP and duplicate checks.
        # Only the LAN address may ever become a DNAT destination.
        return [[aliases.get(d,d),a] for d,a in live]
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,sp.SubprocessError):
        return live


def available(*,manager=None):
    args=(str(manager or D/'current/manage'),'lan-records')
    try:
        listing=command(*args,'--batch')
    except RuntimeError:
        # Older ip tools may lack batch mode. Discard all partial output and
        # require a fresh, successful read of both routes and addresses.
        listing=command(*args)
    return service_hosts([line.split() for line in listing.splitlines() if line.strip()])

def validate(rows):
    require(isinstance(rows,list) and 1<=len(rows)<=16,'Select one to sixteen networks')
    devs=set()
    networks=[]
    parsed=[]
    for r in rows:
        a,n=parse_row(r)
        parsed.append((a,n))
        require(r['dev'] not in devs and not any(a.network.overlaps(n) for n in networks),
                'Overlapping networks or multiple aliases on the same interface')
        networks.append(a.network)
        devs.add(r['dev'])
    if any('target' in r for r in rows):
        primary=str(ip.IPv4Interface(rows[0]['addr']).ip)
        require(all(r.get('target')==primary for r in rows),
                'Shared destination must match the first selected LAN')
    return parsed

def lan_inventory(live):
    return [(dev,raw,ip.IPv4Interface(raw)) for dev,raw in live]


def location_error(row,addr,source,inventory):
    """A /32 on this bridge can be a local service IP, never another gateway."""
    dev=row['dev']
    found=False
    for other,raw,item in inventory:
        if other!=dev:
            if addr.network.overlaps(item.network):
                label=other if re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',other) else 'unknown'
                return f'The LAN overlaps another interface ({label} /{item.network.prefixlen})'
        elif raw==row['addr']:
            if found:return 'Duplicate gateway address'
            found=True
        elif (raw.endswith('/32') and item.ip in addr.network and
              item.ip not in (addr.ip,addr.network.network_address,addr.network.broadcast_address)):
            # The redirect matches the exact gateway IP, never this host.
            if source.prefixlen==32 and item.ip==source.network_address:
                return 'The selected client is a local router address'
        else:
            return 'Multiple LAN addresses or a changed gateway'
    if not found:return 'The selected gateway is missing'
    return None


def validate_locations(rows,parsed,live):
    # Re-check all interfaces, including unselected networks, before any write.
    inventory=lan_inventory(live)
    for row,(addr,source) in zip(rows,parsed):
        error=location_error(row,addr,source,inventory)
        if error:raise ValueError(f"{error} · {row['dev']}")

def plan(args):
    if len(args)==1 and args[0].startswith('--native-device='):
        return device_plan(args[0].partition('=')[2])
    expected=None
    if args and args[0].startswith(CONFIRMED_LINKS):
        expected=args[0][len(CONFIRMED_LINKS):]
        args=args[1:]
    addresses=(D/'address').read_text().split()
    require(len(addresses)==1,'No unique management address')
    shared=bool(args and args[0]=='--shared-listener')
    if shared:args=args[1:]
    if (D/'extra-lans').exists():
        addresses.extend((D/'extra-lans').read_text().split())
    allowed=[]
    if (D/'allowed-dns').exists():
        allowed=[ip.IPv4Network(v) for v in (D/'allowed-dns').read_text().split()]
    present=available()
    hooks=rules('filter',HOOK)
    rows=[]
    for arg in args:
        addr,sep,src=arg.partition('=')
        require(sep and addr in addresses,'LAN IP was not included during installation')
        candidates=[d for d,v in present if v==addr]
        require(len(candidates)==1,'Missing or ambiguous interface')
        dev=candidates[0]
        r=dict(dev=dev,addr=addr,src=src,zone=zone(dev,hooks))
        if shared:r['target']=str(ip.IPv4Interface(addresses[0]).ip)
        _,n=parse_row(r)
        require(not allowed or any(n.subnet_of(x) for x in allowed),'Source not allowed by AdGuard')
        r['src']=str(n)
        rows.append(r)
    preserve_devices(rows)
    validate_locations(rows,validate(rows),present)
    if expected is not None:
        require(expected==','.join(r['dev']+':'+r['zone'] for r in rows),
                'A selected network changed interface or zone. Reopen AdGuard Home.')
    return rows

def actions(row,proto,port,parsed=None,*,exclude=()):
    a,n=parsed if parsed is not None else parse_row(row)
    require(1024<=port<=65535,'Invalid port')
    gw=str(a.ip)
    target=row.get('target',gw)
    def base(destination):
        return ['-i',row['dev'],'-s',str(n),'-d',destination+'/32','-p',proto,'--dport']
    allow=('filter',row['zone'],base(target)+[str(port),'-m','conntrack','--ctdir','ORIGINAL',
           '--ctorigdst',gw,'--ctorigdstport','53']+['-j','ACCEPT'])
    guards=[v for name in sorted(exclude) for v in ('-m','set','!','--match-set',name,'src')]
    redirect=('nat','PREROUTING',base(gw)+['53']+guards+device_matches(row)+['-j','DNAT','--to-destination',f'{target}:{port}'])
    return allow,redirect

def chain_id(rule):
    """Use a scoped chain instead of attaching a foreign comment to a UniFi rule."""
    table, parent, opts = rule
    kind = 'TS' if parent == 'OUTPUT' else 'LAN' if table == 'nat' else 'ACL'
    # The label is stable across reboot, update and recovery. The full rules,
    # including match conditions, are still checked before use or deletion.
    raw = json.dumps([table, parent, opts], separators=(',', ':')).encode('ascii')
    return 'UCGF_' + kind + '_' + hashlib.sha256(raw).hexdigest()[:16]


def link(rule):
    table, parent, opts = rule
    return table, parent, opts[:opts.index('-j')] + ['-j', chain_id(rule)]


def exact(rule):
    table, chain, opts = rule
    return ipt(table, '-C', chain, *opts, absent=True) is not None


def inventory(table, chains=None, *, listing=None):
    """Collect just the definitions and references in our own namespace."""
    state = {}
    if listing is None:
        listing = ipt(table, '-S')
    # Even an empty table has built-in chains. A blank command response
    # must not suppress the exact-match cleanup path.
    require(listing and not listing.isspace(),'Empty firewall listing · '+table)
    for line in listing.splitlines():
        # Collect only the requested parent chains for this pass.
        row = None
        if chains is not None and line.startswith('-A '):
            parts = line.split(None, 2)
            require(len(parts) == 3, 'Incomplete rule listing')
            parent = parts[1]
            if parent in chains:
                row = tokens(line)
                chains[parent].append(row)
        if 'UCGF_' not in line:
            continue
        if row is None:
            row = tokens(line)
        if len(row) < 2:
            continue
        if row[0] == '-N' and row[1].startswith('UCGF_'):
            state.setdefault(row[1], [0, 0, 0])[0] += 1
        if row[0] != '-A':
            continue
        if row[1].startswith('UCGF_'):
            state.setdefault(row[1], [0, 0, 0])[1] += 1
        for jump in ('-j', '-g'):
            if jump in row:
                index = row.index(jump) + 1
                if index < len(row) and row[index].startswith('UCGF_'):
                    state.setdefault(row[index], [0, 0, 0])[2] += 1
    return state


def inspect_rule(rule, state=None):
    """Check both sides of a jump, including empty chains left by an interruption."""
    table, _, opts = rule
    name = chain_id(rule)
    if state is None:
        state = inventory(table)
    if name not in state:
        return False, False, False
    defined, children, links = state[name]
    require(defined == 1 and children <= 1 and links <= 1 and
            (not children or exact((table, name, opts))) and
            (not links or exact(link(rule))),
            'Modified DNS chain or external reference · ' + name)
    return True, bool(children), bool(links)


def exists(rule, state=None):
    return all(inspect_rule(rule, state))


def reserve(rule, state):
    table, _, _ = rule
    require(chain_id(rule) not in state,
            'A chain already exists for this source · ' + chain_id(rule))
    # Also validate DNAT and owner/conntrack match support before writing state.
    require(not exact(rule), 'A direct rule already exists for this source')


def detach(rule, state=None):
    # Detach our exact hook first, even if a different rule was added to the
    # child. Never flush a chain, remove by line number or alter foreign rules.
    table = rule[0]
    if state is not None and chain_id(rule) not in state:
        return False
    entry = link(rule)
    removed = False
    for _ in range(4):
        if not exact(entry):
            break
        ipt(table, '-D', entry[1], *entry[2])
        removed = True
    return removed


def retire(rule, state=None):
    table, _, opts = rule
    name = chain_id(rule)
    defined, ready, connected = inspect_rule(rule, state)
    if not defined:
        return
    require(not connected, 'Could not remove the DNS jump · ' + name)
    if ready:
        ipt(table, '-D', name, *opts)
    ipt(table, '-X', name)


def remove(rule, state=None):
    if state is None:
        state = inventory(rule[0])
    if chain_id(rule) in state:
        detach(rule, state)
        retire(rule)
        return True
    return False


def ensure(rule, position=None, state=None):
    table, parent, opts = rule
    name = chain_id(rule)
    defined, ready, connected = inspect_rule(rule, state)
    if not defined:
        ipt(table, '-N', name)
    if not ready:
        # Keep every restriction in both the parent and the child. Even a
        # detached chain may only act on the precise, authorized traffic.
        ipt(table, '-A', name, *opts)
    if not connected:
        _, _, entry = link(rule)
        if position:
            ipt(table, '-I', parent, str(position), *entry)
        else:
            ipt(table, '-A', parent, *entry)
    return not (ready and connected)

def guarded_redirects(listing,rows,port):
    """Recover exact rule variants after a reboot or policy edit, not by index.

    The hook or the child may be all that survived a partial install/removal.
    Treat the listing only as a hint. Rebuild the full rule from the selected
    LAN and require its content-derived chain ID and the usual kernel -C checks.
    """
    seen=set()
    bydev={row['dev']:row for row in rows}
    for line in listing.splitlines():
        if not (line.startswith('-A ') and 'UCGF_LAN_' in line and '--match-set' in line):
            continue
        fields=tokens(line)
        if '-i' not in fields[:-1] or '-p' not in fields[:-1]:continue
        row=bydev.get(fields[fields.index('-i')+1])
        proto=fields[fields.index('-p')+1]
        names={fields[i+1] for i,t in enumerate(fields[:-1]) if t=='--match-set'}
        if (not row or proto not in PROTOS or not 1<=len(names)<=8 or
                not all(re.fullmatch(NETWORK_SET,name) for name in names)):continue
        pair=actions(row,proto,port,exclude=names)
        name=chain_id(pair[1])
        if name in seen or name not in (fields[1],fields[-1]):continue
        seen.add(name)
        yield pair,row if proto=='udp' else None


def clean(rows,port):
    """Stop forwarding all VLANs first. Inspect each table once per phase."""
    errors=(OSError,ValueError,RuntimeError,sp.TimeoutExpired)
    failures=[]
    pairs=[]
    for row in rows:
        addr=parse_row(row)
        pairs.extend((actions(row,proto,port,addr),row if proto=='udp' else None) for proto in PROTOS)
    empty=set()
    removed=[]
    guarded={}
    for phase in (detach,retire):
        for table,index,prefix in (('nat',1,'UCGF_LAN_'),('filter',0,'UCGF_ACL_')):
            if table in empty:continue
            try:
                if table=='nat':
                    listing=ipt(table,'-S')
                    state=inventory(table,listing=listing)
                    for pair,udp in guarded_redirects(listing,rows,port):
                        guarded[chain_id(pair[1])]=(pair,udp)
                else:state=inventory(table)
                # With no owned chains or references, neither phase has work.
                # Re-read both tables next time, even while the app stays down.
                if not any(name.startswith(prefix) for name in state):
                    empty.add(table)
                    continue
            except errors as e:
                # A failed inventory must not prevent an exact-match removal.
                failures.append(str(e))
                state=None
            for pair,udp in (pairs+list(guarded.values()) if table=='nat' else pairs):
                try:
                    if phase(pair[index],state) and table=='nat' and udp:
                        removed.append(udp)
                except errors as e:failures.append(str(e))
    require(not failures,'Could not remove all managed DNS rules')
    return removed

def check_policy(rows,port,apply=False,verify=False,*,previous=None,live=None,attached=None):
    """Reuse exact checks only for a recent, unchanged, read-only watcher pass."""
    parsed=validate(rows)
    if 'target' in rows[0]:
        require((D/'address').read_text().strip()==rows[0]['addr'],'The LAN serving DNS has changed')
    devs=available() if live is None else live
    listings={}
    if apply:
        # Always read both live tables. Check their bytes before parsing the
        # rules, and only carry the digests across passes. A hit never renews
        # the full verification deadline. A write never seeds this cache.
        listings={table:ipt(table,'-S') for table in ('nat','filter')}
        fingerprints=tuple(hashlib.sha256(body.encode()).digest() for body in listings.values())
        key=(fingerprints,port,json.dumps([rows,devs],sort_keys=True))
        now=time.monotonic()
        if previous is not None and previous[0]==key and previous[1]<=now<previous[1]+FULL_CHECK_SECONDS:
            return previous
        changed=False
    validate_locations(rows,parsed,devs)
    parents={'PREROUTING':[]}
    zones={row['zone']:[] for row in rows}
    zones[HOOK]=[]
    listing=listings.pop('nat',None)
    data={'nat':inventory('nat',parents,listing=listing),
          'filter':inventory('filter',zones,listing=listings.pop('filter',None))}
    order=parents['PREROUTING']
    require(not any(OLD_TAG in token for rule in order for token in rule),'Rules from a previous manager remain. Check DNS before continuing.')
    own=[i for i,r in enumerate(order) if len(r)>=4 and r[-2]=='-j' and r[-1].startswith('UCGF_LAN_')]
    permissions={name:rules('filter',name,lines) for name,lines in zones.items()}
    # Only unconditional jumps matter here. A comment can mention a verdict,
    # and a scoped exception must stay in place for the clients it selects.
    jumps=[(i,r[-1]) for i,r in enumerate(order) if r[:2]==['-A','PREROUTING'] and
           len(r)>=4 and r[-2]=='-j' and
           (len(r)==4 or (len(r)==8 and r[2:5]==['-m','comment','--comment']))]
    native=[i for i,target in jumps if target=='UBIOS_PREROUTING_JUMP']
    require(len(native)==1,'Cannot verify the order of native UniFi rules')
    require(not own or min(own)>native[0],'Native UniFi rules must take priority')
    end=next((i for i,target in jumps if target in ('RETURN','ACCEPT')),None)
    sets={}  # Share metadata only within this pass.
    # Validate the entire selection before writing the first redirect. A later
    # network in the same zone may be subject to a different source policy.
    positions={}
    pairs={}
    exclusions={}
    unreachable={name for chain in zones if chain!=HOOK for name in unreachable_dns_links(permissions[chain])}
    for row,addr in zip(rows,parsed):
        dev=row['dev']
        require(zone(dev,permissions[HOOK])==row['zone'],
                f'The UniFi firewall zone has changed · {dev}')
        verified=set()  # One source network, one snapshot for both protocols.
        for proto in PROTOS:
            excluded=set()
            positions[dev,proto]=dns_access(row,addr,port,proto,permissions[row['zone']],
                                            exclude=excluded,verified=verified,sets=sets)
            exclusions[dev,proto]=excluded
            pairs[dev,proto]=actions(row,proto,port,addr,exclude=excluded)
            if unreachable and positions[dev,proto]:
                require(chain_id(pairs[dev,proto][0]) not in unreachable,
                        f'The {proto.upper()} DNS allowance is unreachable · {dev}')
    allowed={chain_id(redirect) for _,redirect in pairs.values()}
    # A UniFi reprovision may remove all our hooks but leave child chains
    # holding references to obsolete source sets. Request normal exact cleanup
    # before rebuilding so UniFi can release those sets.
    if apply and any(name.startswith('UCGF_LAN_') and name not in allowed and
                     children and not links for name,(_,children,links) in data['nat'].items()):
        require(all(chain_id(pair[1]) in allowed for pair,_ in guarded_redirects(listing,rows,port)),
                'Stale DNS network exclusions require cleanup')
    require(all(order[i][-1] in allowed for i in own),'DNS rules from another selection remain. Check the sources before continuing.')
    if end is not None:
        # New hooks append at the end. Never move them ahead of a native rule.
        require({order[i][-1] for i in own if i<end}==allowed,
                'DNS redirect is unreachable. Check the end of the UniFi NAT rules.')
    for row,addr in zip(rows,parsed):
        dev,chain=row['dev'],row['zone']
        for proto in PROTOS:
            pos=positions[dev,proto]
            if chain not in permissions:
                excluded=set()
                pos=dns_access(row,addr,port,proto,exclude=excluded)
                require(excluded==exclusions[dev,proto],'Network exclusions changed during DNS setup')
            allow,nat_rule=pairs[dev,proto]
            if apply:
                # An insertion or removal shifts the following rule numbers.
                # Re-read this zone for subsequent protocols and LANs.
                linked=bool(data['filter'].get(chain_id(allow),(0,0,0))[2])
                if pos: changed |= ensure(allow,pos,data['filter'])
                else: changed |= remove(allow,data['filter'])
                if linked!=bool(pos):permissions.pop(chain,None)
                if ensure(nat_rule,state=data['nat']):
                    changed=True
                    if proto=='udp' and attached is not None:attached.append(row)
            elif verify:
                present = exists(allow,data['filter']) if pos else chain_id(allow) not in data['filter']
                require(exists(nat_rule,data['nat']) and present,'Incomplete rules')
            else:
                reserve(nat_rule,data['nat'])
                reserve(allow,data['filter'])
    if apply and not changed and not sets:
        return key,now

PROBE_NAME='dns-healthcheck.test'
OLD_PROBE='ucg-block.test'
PROBE_RULE='||'+PROBE_NAME+'^'


def yaml_block(text,key):
    """Locate a unique top-level block in AdGuard output without splitting every rule."""
    header=key+':'
    marker='\n'+header
    start=0 if text.startswith(header) else text.find(marker)+1
    require(text.startswith(header,start) and text.find(marker,start)==-1,
            'Expected one AdGuard section for '+key)
    newline=text.find('\n',start)
    first=newline+1 if newline>=0 else len(text)
    require(not text[start+len(header):first].strip(),'Expected standard AdGuard settings for '+key)
    next_key=re.compile(r'^[^ #\r\n]',re.MULTILINE).search(text,first)
    return first,next_key.start() if next_key else len(text)


def ensure_probe_rule(raw):
    """Keep the one local test rule when Sync has replaced the custom rules."""
    header=re.compile(r'^user_rules:([^\n]*)',re.M)
    match=header.search(raw)
    entry="  - '"+PROBE_RULE+"'\n"
    if not match:
        # Do not add a duplicate key to a hand-edited document.
        require(not re.search(r"""^['"]?user_rules['"]?\s*:""",raw,re.M),'Unsupported AdGuard custom rules')
        return raw+('' if raw.endswith('\n') else '\n')+'user_rules:\n'+entry
    require(not header.search(raw,match.end()),'Duplicate AdGuard custom rules')
    if match[1].strip() in ('[]','null'):
        return raw[:match.start()]+'user_rules:\n'+entry+raw[match.end():].removeprefix('\n')
    start,end=yaml_block(raw,'user_rules')
    # Scope the search to this list. Ignore lists and comments cannot prove blocking.
    def find_rule(name):
        return re.compile(r"""^  - [ \t]*(['"]?)\|\|"""+re.escape(name)+r"""\^\1[ \t\r]*$""",re.M).search(raw,start,end)
    if find_rule(PROBE_NAME):return raw
    require(not re.compile(r'^  - .*dns-healthcheck\.test',re.I|re.M).search(raw,start,end),
            'Review conflicting rules for dns-healthcheck.test')
    found=find_rule(OLD_PROBE)
    if found:
        return raw[:found.start()]+found[0].replace(OLD_PROBE,PROBE_NAME)+raw[found.end():]
    return raw[:start]+('' if raw[start-1]=='\n' else '\n')+entry+raw[start:]


def quiet_probe(raw):
    """Restore the reserved check and keep it out of both reporting lists."""
    sections=('querylog','statistics')
    if raw.lstrip().startswith('{'):
        data=_ag6_json(raw)
        rules=data.setdefault('user_rules',[])
        require(isinstance(rules,list) and all(isinstance(r,str) for r in rules),'Invalid AdGuard custom rules')
        if PROBE_RULE not in rules:
            require(not any(PROBE_NAME in r.lower() for r in rules),'Review conflicting rules for dns-healthcheck.test')
            if '||'+OLD_PROBE+'^' in rules:rules[rules.index('||'+OLD_PROBE+'^')]=PROBE_RULE
            else:rules.append(PROBE_RULE)
        for key in sections:
            section=data.setdefault(key,{})
            require(isinstance(section,dict),'Invalid AdGuard settings')
            names=section.setdefault('ignored',[])
            require(isinstance(names,list) and all(isinstance(s,str) for s in names),'Invalid ignore list')
            names[:]=[s for s in names if s!=OLD_PROBE]
            if PROBE_NAME not in names:names.append(PROBE_NAME)
            section['ignored_enabled']=True
        return json.dumps(data,ensure_ascii=False,allow_nan=False)
    raw=ensure_probe_rule(raw)
    for key in sections:
        start,end=yaml_block(raw,key)
        original=raw[start:end]
        body=original.splitlines(keepends=True)
        if body and not body[-1].endswith('\n'):body[-1]+='\n'
        for field in ('ignored_enabled','ignored'):
            indices=[i for i,line in enumerate(body) if line.startswith('  '+field+':')]
            require(len(indices)<=1,'Duplicate AdGuard ignore setting')
            i=indices[0] if indices else len(body)
            value=body[i].partition(':')[2].strip() if indices else ''
            if field=='ignored_enabled':
                require(value in ('true','false',''),'Unexpected AdGuard ignore switch')
                body[i:i+len(indices)]=['  ignored_enabled: true\n']
            else:
                require(value in ('','[]','null','['+PROBE_NAME+']'),'Expected a standard AdGuard ignore list')
                body[i:i+len(indices)]=['  ignored:\n']
                j=i+1
                while j<len(body) and body[j].startswith('    - '):j+=1
                keep=[line for line in body[i+1:j] if line[6:].strip().strip("'\"")!=OLD_PROBE]
                body[i+1:j]=keep
                j=i+1+len(keep)
                if not any(line[6:].strip() in (PROBE_NAME,"'"+PROBE_NAME+"'",json.dumps(PROBE_NAME))
                           for line in body[i+1:j]):
                    body.insert(i+1,'    - '+PROBE_NAME+'\n')
        updated=''.join(body)
        if updated!=original:
            separator='' if raw[start-1]=='\n' else '\n'
            raw=''.join((raw[:start],separator,updated,raw[end:]))
    return raw


def probe_settings(previous):
    """A replica may have lost both the local filter and its client restrictions."""
    updated=quiet_probe(previous.decode('utf-8')).encode('utf-8')
    scope=_ag6_read(D/'lan6.json',4096,optional=True)
    lost_access=False
    if scope is None and PROBE_RULE.encode() not in previous and (D/'address').is_file():
        if previous.lstrip().startswith(b'{'):
            dns=_ag6_json(previous).get('dns',{})
            lost_access=isinstance(dns,dict) and dns.get('allowed_clients')==[] and dns.get('disallowed_clients')==[]
        else:
            lost_access=all(b'\n  '+name+b': []\n' in previous for name in (b'allowed_clients',b'disallowed_clients'))
    if scope is not None or os.path.lexists(D/'wg-dns.json') or lost_access:
        # Refuse incompatible IPv6 settings before the manager stops live DNS.
        try:
            checked=_ag6_patch(updated,scope,scope,restore_empty=True)
            lost_access=checked!=updated
            updated=checked
        except (ValueError,TypeError,KeyError,AttributeError,RecursionError,IndexError):
            raise ValueError('Check AdGuard DNS access and listeners. Exclude dns.accessLists from Sync.') from None
    require(len(updated)<=16*MIB,'AdGuard settings too large')
    return updated,lost_access


def probe_plan(path):
    """Compare the exact bytes a migration would write, without touching live DNS."""
    require(not path.parent.is_symlink() and not path.is_symlink() and path.is_file(),'Invalid AdGuard configuration')
    previous=_ag6_read(path,16*MIB)
    candidate,restored_clients=probe_settings(previous)
    return previous,candidate,restored_clients


def migrate_probe(path,*,repair=False,preview=False):
    """Upgrades already stopped AdGuard. Explicit Repair stops only a changed resolver."""
    previous,candidate,restored_clients=probe_plan(path)
    if candidate==previous:return
    temp=path.with_name('.probe-'+os.urandom(8).hex()+'.yaml')
    restart=False
    try:
        write_private(temp,candidate)
        if repair or preview:
            require(config_valid(temp) and _ag6_read(temp,16*MIB)==candidate,
                    'Could not validate the repaired AdGuard settings')
            if preview:return
            state=command('systemctl','show','-p','ActiveState','--value',AG_UNIT.name).strip()
            require(state in ('active','inactive','failed'),'Wait for AdGuard to finish starting or stopping')
            restart=state=='active'
            if restart:service_action('stop')
        try:
            require(_ag6_read(path,16*MIB)==previous,'AdGuard settings changed. Retry with Sync paused.')
            os.replace(temp,path)
            sync_dir(path.parent)
        finally:
            if restart:
                try:service_action('start')
                except (OSError,sp.SubprocessError):
                    _ag6_replace(path,candidate,previous)
                    service_action('start')
                    raise
        if restored_clients:
            print('AdGuard Home · Restored the saved DNS client restrictions. Exclude dns.accessLists from Sync.')
        print('AdGuard Home · Restored local DNS checks. Keep '+PROBE_RULE+' in any synced custom rules.')
    finally:
        temp.unlink(missing_ok=True)


def read_dns_frame(sock, size, deadline):
    """TCP may split even the two-byte length. Share one timeout across reads."""
    data=bytearray()
    while len(data)<size:
        remaining=deadline-time.monotonic()
        require(remaining>0,'DNS response timed out')
        sock.settimeout(remaining)
        part=sock.recv(size-len(data))
        require(part,'Incomplete DNS response')
        data.extend(part)
    return data


def marker_answer(query,out,expected):
    """Match a single local record, with a pointer or a literal answer owner."""
    owner=b'\xc0\x0c' if out.startswith(b'\xc0\x0c',len(query)) else query[12:-4]
    rr=len(query)+len(owner)
    width=len(expected)
    return (rr+10+width<=len(out)<=1024 and out[:2]==query[:2] and out[2]&0xfa==0x80 and not out[3]&0x4f
            and out[4:8]==b'\0\1\0\1' and out[12:len(query)]==query[12:]
            and out.startswith(owner,len(query)) and out[rr:rr+4]==query[-4:]
            and out[rr+8:rr+10+width]==width.to_bytes(2,'big')+expected)


def probe(host,port,tcp):
    # The same reserved test name verifies IPv4 A and IPv6 AAAA blocking.
    v6=':' in host
    kind=b'\x1c' if v6 else b'\x01'
    width=16 if v6 else 4
    minimum=50+width
    xid=os.urandom(2)
    query=xid+b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0fdns-healthcheck\x04test\x00\x00'+kind+b'\x00\x01'
    with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
        s.settimeout(1.3)
        s.connect((host,port))
        if tcp:
            s.sendall(len(query).to_bytes(2,'big')+query)
            deadline=time.monotonic()+1.3
            size=int.from_bytes(read_dns_frame(s,2,deadline),'big')
            require(minimum<=size<=1024,'Invalid DNS response length')
            out=read_dns_frame(s,size,deadline)
        else:
            s.sendall(query)
            out=s.recv(1025)
        require(marker_answer(query,out,bytes(width)),'Could not confirm DNS blocking')


def healthy(rows,port):
    command('systemctl','is-active','--quiet','ucgf-adguard.service')
    listeners=set()
    # Only request sockets on the configured DNS port. Some older builds
    # of ss lack filter expressions, so keep the full listing as a fallback.
    try:
        listing=command('ss','-H','-lntu','sport','=',f':{port}')
    except RuntimeError:
        listing=command('ss','-H','-lntu')
    for line in listing.splitlines():
        cols=line.split()
        if len(cols)>=5:
            listeners.add((cols[0],cols[4]))
    for r in rows:
        host=r.get('target') or str(parse_row(r)[0].ip)
        require(all((p,f'{host}:{port}') in listeners for p in PROTOS),'AdGuard is not listening on the selected LAN')
    # In single-client mode the gateway's LAN address is not an allowed client.
    # Check filtering via loopback, then confirm port 53 from the actual client.
    for tcp in (False,True):probe('127.0.0.1',port,tcp)


# IPv6 shares the IPv4 service. The receipt pins the selected addresses so
# a new delegated prefix cannot silently broaden the DNS policy.
V6_FAILURES=(OSError,ValueError,TypeError,KeyError,IndexError,AttributeError,
             RuntimeError,sp.SubprocessError,RecursionError)
V6_ULA=ip.IPv6Network('fd00::/8')
V6_PUBLIC=ip.IPv6Network('2000::/3')
V6_RESERVED=tuple(map(ip.IPv6Network,('2001::/23','2001:db8::/32','2002::/16','3fff::/20')))
V6_BAD={'tentative','dadfailed','deprecated','temporary','optimistic','secondary'}


def ipv6_bridge(dev):
    return (isinstance(dev,str) and re.fullmatch(r'br(?:0|[1-9][0-9]{0,3})',dev)
            and int(dev[2:])<=4094)


def ipv6_unicast(addr):
    return addr in V6_ULA or (addr in V6_PUBLIC and addr.is_global and
                              not any(addr in special for special in V6_RESERVED))


def ipv6_validate(records):
    require(isinstance(records,list) and 1<=len(records)<=16,'Invalid IPv6 selection')
    devices=set()
    networks=set()
    for r in records:
        require(isinstance(r,dict) and set(r)=={'dev','address'} and
                ipv6_bridge(r['dev']) and isinstance(r['address'],str) and '%' not in r['address'],
                'Invalid IPv6 interface')
        addr=ip.IPv6Interface(r['address'])
        require(str(addr)==r['address'] and ipv6_unicast(addr.ip) and addr.network.prefixlen==64
                and addr.ip!=addr.network.network_address,'A local or global unicast IPv6 /64 is required')
        require(r['dev'] not in devices and addr.network not in networks,'Duplicate IPv6 network')
        devices.add(r['dev'])
        networks.add(addr.network)
    return records


def ipv6_saved():
    try:
        return ipv6_validate(_ag6_json(_ag6_read(D/'lan6.json',4096)))
    except V6_FAILURES:
        raise ValueError('Invalid IPv6 selection file') from None


def ipv6_documents(addresses,routing):
    links=json.loads(addresses)
    routes=json.loads(routing)
    require(isinstance(links,list) and isinstance(routes,list),'Invalid IPv6 inventory')
    return links,routes


def ipv6_links(*,diagnostics=None):
    try:
        # Keep both complete inventories, including policy routes and ECMP.
        addresses,routing=command('ip','-j','-6','-batch','-',
                                  data='addr show\nroute show table all\n').splitlines()
        links,routes=ipv6_documents(addresses,routing)
    except (RuntimeError,ValueError):
        # Discard both batch results on command or format failure. Validate
        # actual interface and route contents only after choosing a full pair.
        links,routes=ipv6_documents(command('ip','-j','-6','addr','show'),
                                    command('ip','-j','-6','route','show','table','all'))
    for link in links:
        require(isinstance(link.get('addr_info'),list) and isinstance(link.get('ifname'),str),
                'Invalid IPv6 interface')
    wan=set()
    local={}
    for route in routes:
        if (route.get('type')=='local' and route.get('dev') and route.get('dst')
                and (route.get('table') in ('local',255,'255') or route.get('protocol') in ('kernel',2,'2'))):
            host=route['dst'].removesuffix('/128')
            if ':' in host and '/' not in host:local.setdefault(host,set()).add(route['dev'])
        if route.get('dst') not in ('default','::/0') or route.get('type','unicast')!='unicast':
            continue
        hops=route.get('nexthops',route.get('multipath',[route]))
        require(isinstance(hops,list) and hops,'Unknown IPv6 default route')
        for hop in hops:
            require(hop.get('dev'),'Unknown IPv6 default route')
            wan.add(hop['dev'])
    # Use local host routes when reported. This second read also catches
    # an address removed or moved after the interface list was read.
    if local:
        for link in links:link['_local_routes']=local
        if diagnostics is not None:diagnostics.extend(routes)
    return links,wan


def ipv6_route_warning(address,routes):
    # A specific return route might use policy routing, a wider prefix, a
    # single client or a nexthop group. Its absence is a hint, never a veto.
    if not routes:return False
    network=ip.IPv6Interface(address).network
    for route in routes:
        if route.get('type','unicast')!='unicast':continue
        dst=route.get('dst')
        if dst in ('default','::/0'):continue
        try:
            if ip.IPv6Network(dst,strict=False).overlaps(network):return False
        except (ValueError,TypeError):return False
    return True


def link_up(link):
    # An administratively UP interface can retain its address without carrier.
    # Older iproute2 builds may omit operational state. Tunnels often report UNKNOWN.
    flags=link.get('flags')
    return (isinstance(flags,list) and 'UP' in flags and 'NO-CARRIER' not in flags and link.get('carrier')!=0
            and link.get('operstate') not in ('DOWN','LOWERLAYERDOWN','DORMANT','NOTPRESENT','TESTING'))


def ipv6_address(dev,links,wan,*,networks=None):
    if dev in wan or not ipv6_bridge(dev):
        return '', 'unsupported'
    matches=[link for link in links if link['ifname']==dev]
    if len(matches)!=1:
        return '', 'missing'
    link=matches[0]
    if not link_up(link):
        return '', 'missing'
    candidates=[]
    for row in link['addr_info']:
        if (row.get('family')!='inet6' or row.get('scope')!='global' or row.get('prefixlen')!=64
                or any(row.get(flag) or flag in row.get('flags',[]) for flag in V6_BAD)
                or any(not (row.get(k)=='forever' or type(row.get(k)) is int and row[k]>FULL_CHECK_SECONDS)
                       for k in ('preferred_life_time','valid_life_time'))):
            continue
        address=ip.IPv6Address(row['local'])
        # A delegated gateway may have finite lifetimes. Trust a dynamic
        # address only with the conventional router ID, never a client SLAAC.
        dynamic=row.get('dynamic') or 'dynamic' in row.get('flags',[])
        host=int(address)&((1<<64)-1)
        if dynamic and (address not in V6_PUBLIC or host!=1):
            continue
        if ipv6_unicast(address) and address.scope_id is None and host:
            candidates.append(ip.IPv6Interface((address,64)))
    # Bind one address per bridge. Prefer a local prefix over a renumberable GUA.
    candidates=[addr for addr in candidates if addr.ip in V6_ULA] or candidates
    if len(candidates)!=1:
        return '', 'ambiguous' if candidates else 'missing'
    addr=candidates[0]
    if '_local_routes' in link:
        owners=link['_local_routes'].get(str(addr.ip))
        if not owners:return '', 'missing'
        if owners not in ({dev},{'lo'}):return '', 'ambiguous'
    for link in links:
        if link['ifname']==dev:
            continue
        for row in link['addr_info']:
            if row.get('family')=='inet6':
                other=networks.get(id(row)) if networks is not None else None
                if other is None:
                    other=ip.IPv6Network((row['local'],row['prefixlen']),strict=False)
                    if networks is not None:networks[id(row)]=other
                if other.overlaps(addr.network):
                    return '', 'ambiguous'
    return str(addr),'ready'


def ip6t(table,*args,absent=False):
    return command('ip6tables','-w','3','-t',table,*args,absent=absent)


def ipv6_backend():
    # The legacy ordering and exact matches are the tested contract.
    require('(legacy)' in command('ip6tables','--version'),'Unsupported IPv6 firewall backend')


def ipv6_sockets():
    # -6 matters: a wildcard IPv4 listener is not an IPv6 fallback.
    return {(r[0],r[4]) for line in command('ss','-H','-6','-lntu').splitlines()
            if len(r:=line.split())>=5}


def ipv6_native(gw,dev,listeners):
    # dnsmasq may bind [::]%br0:53 on one bridge and not on another.
    endpoints=(f'[{gw}]','[::]','*',f'[{gw}]%{dev}',f'[::]%{dev}',f'*%{dev}')
    return all(any((proto,a+':53') in listeners for a in endpoints)
               for proto in PROTOS)


def ipv6_conflict(address,port,listeners,managed):
    gw=str(ip.IPv6Interface(address).ip)
    wildcard={'*','[::]'}
    if not managed:
        wildcard.add(f'[{gw}]')
    return any(proto in PROTOS and endpoint.endswith(':'+str(port)) and
               endpoint.rsplit(':',1)[0].split('%',1)[0] in wildcard for proto,endpoint in listeners)


def ipv6_nat_paths(listing):
    """Index native jumps from the same NAT snapshot used to validate our rules."""
    paths={}
    if '-A UBIOS_PREROUTING_JUMP ' not in listing:return paths
    for line in listing.splitlines():
        if not line.startswith('-A '):continue
        _,chain,body=line.split(' ',2)
        if chain in ('PREROUTING','INPUT','OUTPUT','POSTROUTING'):continue
        fields=iter(tokens(body))
        conditions=[]
        for field in fields:
            if field=='--comment':
                next(fields,None)
            elif field in ('-j','-g'):
                target=next(fields,'')
                args=list(fields) if target=='REDIRECT' else ()
                paths.setdefault(chain,[]).append((conditions,target,field=='-g',args))
                break
            else:
                conditions.append(field)
    return paths


def ipv6_dns_match(conditions,dev,addr,proto):
    """True for every client, False for none, None for partial or unknown matches."""
    fields=iter(conditions)
    certain=True
    for option in fields:
        inverted=option=='!'
        if inverted:option=next(fields,'')
        if option=='-m':
            if next(fields,'') not in ('comment','udp','tcp','multiport'):certain=False
            continue
        if option not in ('-i','-p','-s','-d','--dport','--dports','--destination-port','--destination-ports'):
            certain=False
            continue
        value=next(fields,'')
        try:
            if option=='-i':
                if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}\+?|\+',value):return None
                hit=dev.startswith(value[:-1]) if value.endswith('+') else dev==value
            elif option=='-p':
                if value not in ('tcp','udp','6','17','icmp','ipv6-icmp','icmpv6','1','58','all','0'):
                    return None
                hit=value in (proto,'all','0','17' if proto=='udp' else '6')
            elif option in ('-s','-d'):
                network=type(addr.network)(value,strict=False)
                if option=='-d':hit=addr.ip in network
                elif addr.network.subnet_of(network):hit=True
                elif addr.network.overlaps(network):
                    certain=False
                    continue
                else:hit=False
            else:
                hit=False
                for part in value.split(','):
                    if not re.fullmatch(r'[0-9]{1,5}|[0-9]{0,5}:[0-9]{0,5}',part):return None
                    lo,sep,hi=part.partition(':')
                    start,end=int(lo or 0),int((hi if sep else lo) or 65535)
                    if not 0<=start<=end<=65535:return None
                    if start<=53<=end:hit=True
        except ValueError:
            certain=False
            continue
        if hit==inverted:return False
    return True if certain else None


def ipv6_uplink_redirect(fields,args,proto,port):
    """Recognize only positive, masked or exact UniFi uplink redirects to local DNS."""
    if (len(args)!=2 or args[0]!='--to-ports' or not re.fullmatch(r'[1-9][0-9]{3,4}',args[1])
            or not 1024<=int(args[1])<=65535 or int(args[1])==port):
        return False
    if fields[:2]!=['-p',proto]:return False
    # Match order varies across ip6tables releases. No negations or extra selectors.
    modules=set()
    i=2
    while i<len(fields):
        if fields[i:i+2]==['-m','comment']:
            i+=2
            continue
        if i+4>len(fields) or fields[i]!='-m':return False
        module,option,value=fields[i+1:i+4]
        if module in modules:return False
        if module==proto:
            if (option,value)!=('--dport','53'):return False
        elif module=='addrtype':
            if (option,value)!=('--dst-type','LOCAL'):return False
        elif (module=='mark' and option=='--mark' and
              re.fullmatch('0x[0-9a-f]{1,8}(/0x[0-9a-f]{1,8})?',value)):
            number,_,mask=value.partition('/')
            mark=int(number,16)
            if not mark or (mark & int(mask or 'ffffffff',16))!=mark:return False
        else:return False
        modules.add(module)
        i+=4
    return modules=={proto,'addrtype','mark'}


def ipv6_nat_conflict(paths,dev,address,port=None,details=None):
    return native_nat_conflict(paths,dev,ip.IPv6Interface(address),port,details)


def native_nat_conflict(paths,dev,addr,port=None,details=None):
    """Only follow chains reachable by DNS to this router. Never change UniFi rules."""
    if not paths:return False
    for proto in PROTOS:
        pending=['UBIOS_PREROUTING_JUMP']
        seen=set()
        while pending:
            chain=pending.pop()
            if chain in seen:continue
            seen.add(chain)
            for conditions,target,goto,args in paths.get(chain,()):
                # WireGuard rules explicitly skip all non-zero routing marks.
                # A native PBR redirect requiring a mark keeps its priority.
                if addr.version==4 and wg_marked_only(conditions):continue
                match=ipv6_dns_match(conditions,dev,addr,proto)
                if match is False:continue
                if target in ('DNAT','REDIRECT','NETMAP','ACCEPT','DROP','REJECT','QUEUE','NFQUEUE'):
                    # ipv6_redirects requires UniFi's hook first. Its matching REDIRECT
                    # terminates NAT before our rules. Unmatched packets still reach us.
                    if (addr.version==6 and port is not None and chain=='UBIOS_WF_PRE_JUMP' and target=='REDIRECT'
                            and not goto and ipv6_uplink_redirect(conditions,args,proto,port)):
                        if details is not None:details['marked_dns']=True
                        continue
                    if details is not None and re.fullmatch('UBIOS_[A-Z0-9_]{1,22}',chain):
                        details['nat_chain']=chain
                    return True
                if target in paths:pending.append(target)
                if match and (goto or target=='RETURN'):break
    return False


def ipv6_tor_policy(entries):
    """Port-only DNAT preserves all three address matches, including live edits."""
    links=rules('filter','TOR',entries)
    if links!=[['-m','set','--match-set','TOR6','src','-j','TORLOGNDROP']]:return False
    children=rules('filter','TORLOGNDROP',entries)
    if len(children) not in (3,4) or children[-1]!=['-j','DROP']:return False
    for rule,side in zip(children[:2],('src','dst')):
        name='TOR6_WHITELIST_'+side.upper()
        if rule!=['-m','set','--match-set',name,side,'-j','RETURN']:return False
    if len(children)==4:
        log=children[2]
        if log[:6]!=['-m','limit','--limit','1/min','-j','NFLOG']:return False
    return all(set_type(name)=='hash:ip' for name in ('TOR6','TOR6_WHITELIST_SRC','TOR6_WHITELIST_DST'))


def ipv6_tailscale_policy(entries,scope):
    """Require each Tailscale permit to miss both native and translated LAN DNS."""
    policy=rules('filter','ts-input',entries)
    if not policy:return False
    for rule in policy:
        if rule[-2:]!=['-j','ACCEPT']:return False
        match=rule[:-2]
        if not (match==['-i','tailscale0'] or
                len(match)==4 and match[0]=='-s' and match[2:]==['-i','lo'] or
                match==['-p','udp','-m','udp','--dport','41641']):return False
        if not all(dns_match_effect(match,p,scope,permit=True)=='unrelated' for p in PROTOS):
            return False
    return True


def input_path(entries,*,vpn=False,scope=None):
    # Native pre-hooks retain priority. Inspect VPN exceptions on the same
    # snapshot as the zone and listener guards, without moving any permits.
    path='INPUT'
    for parent,target in (('INPUT','UBIOS_INPUT_JUMP'),('UBIOS_INPUT_JUMP',HOOK)):
        if path==HOOK:
            break
        position=0
        for item in entries:
            if item[:2]!=['-A',parent]:
                continue
            position+=1
            rule=rules('filter',parent,[item])[0]
            if rule==['-j',target] or rule==['-j',HOOK]:
                path=rule[-1]
                break
            if parent=='INPUT' and (rule in (['-j','ALIEN'],['-i','lo','-j','LO_IPS'])
                                  or rule[-2:]==['-j','DROP'] and '--dport' in rule and
                                  re.fullmatch(r'ucgfw-[idgpx][0-9a-f]{16}-[0-9.]{7,15}' if vpn
                                               else 'ucgf6-[isdp][0-9a-f]{16}',ipv6_label(item))):
                continue
            if parent=='UBIOS_INPUT_JUMP' and rule==['-j','UBIOS_DNS_PBR_JUMP']:continue
            if not vpn and scope and parent=='INPUT':
                if rule==['-j','TOR'] and ipv6_tor_policy(entries):continue
                if rule==['-j','ts-input'] and ipv6_tailscale_policy(entries,scope):continue
            if vpn:
                if scope and parent=='UBIOS_INPUT_JUMP' and rule==['-j',WG_HONEYPOT]:
                    wg_honeypot(entries,scope)
                    continue
                if scope and wg_early_hook(parent,rule,entries,scope):continue
                if scope and wg_policy_safe(rule,scope):continue
                raise wg_policy_error(parent,position,rule)
            raise ValueError('Unsupported IPv6 input policy')
        else:
            raise ValueError('Missing UniFi VPN input path' if vpn else 'Missing UniFi IPv6 input path')


def ipv6_path(dev,entries,scope):
    input_path(entries,scope=scope)
    hooks=rules('filter',HOOK,entries)
    for rule in hooks:
        require(len(rule)==4 and rule[0]=='-i' and rule[2]=='-j' and
                re.fullmatch(r'[A-Za-z0-9_.-]{1,15}\+?',rule[1]),'Unsupported IPv6 input hook')
        if rule[1].endswith('+'):
            require(not dev.startswith(rule[1][:-1]),'Ambiguous IPv6 input hook')
        if rule[1]==dev:
            break
    return zone(dev,hooks)


def mdns_before_accept(rules):
    """The built-in mDNS permit cannot change a subsequent unconditional allow.

    Never infer a port or address from a set name. Any intervening verdict
    makes the exception unsafe, even if it looks unrelated to mDNS.
    """
    mdns=['-p','udp','-m','set','--match-set','UBIOS_mdns_ports_name','src',
          '-m','set','--match-set','UBIOS_mdns_addresses_name','dst',
          '-m','set','--match-set','UBIOS_mdns_ports_name','dst','-j','ACCEPT']
    if not rules or rules[0]!=mdns:return False
    for rule in rules[1:]:
        if rule==['-j','ACCEPT']:return True
        if '-j' not in rule or rule[rule.index('-j')+1:][:1] not in (['LOG'],['NFLOG']):return False
    return False


def ipv6_policy(row,entries,address,port):
    dev,chain=row['dev'],row['zone']
    addr=ip.IPv6Interface(address)
    scope=(dev,addr.network,addr.ip,addr.ip,port)
    require(chain!='UBIOS_GUEST_LOCAL_USER' and
            ipv6_path(dev,entries,scope)==chain,'Unsupported IPv6 zone')
    # Never install an ACCEPT rule on the translated port. A DNS-only grant
    # on 53 is not enough. Reject custom policies we cannot safely interpret.
    policy=rules('filter',chain,entries)
    for i,rule in enumerate(policy):
        if rule==['-j','ACCEPT']:
            return
        if rule[-2:]==['-j','ACCEPT'] and mdns_before_accept(policy[i:]):return
        if 'DROP' in rule or 'REJECT' in rule:
            if all(dns_deny_effect(rule,proto,scope) for proto in PROTOS):continue
        require('-j' in rule and rule[rule.index('-j')+1:][:1] in (['LOG'],['NFLOG']),
                'Unsupported IPv6 policy')
    raise ValueError('Missing IPv6 DNS permission')


def ipv6_rules(records,port,*,rows=()):
    """Emit only exact, tagged rules for the selected gateway and port."""
    require(type(port) is int and 1024<=port<=65535,'Invalid IPv6 listener port')
    guards=[]
    redirects=[]
    exceptions={r['dev']:device_matches(r) for r in rows if 'native_macs' in r}
    for r in ipv6_validate(records):
        addr=ip.IPv6Interface(r['address'])
        gw,src,dev=str(addr.ip),str(addr.network),r['dev']
        for proto in PROTOS:
            key=' '.join((dev,gw,proto,str(port)))
            suffix=hashlib.sha256(key.encode()).hexdigest()[:16]
            base=('-d',gw+'/128','-p',proto,'--dport')
            # Keep even untracked packets and other interfaces off the private
            # socket. A translated packet still passes through UniFi policy.
            for code,extra in (('i',('!','-i',dev)),('s',('!','-s',src)),
                               ('d',('-m','conntrack','!','--ctstate','DNAT')),
                               ('p',('-m','conntrack','!','--ctorigdstport','53'))):
                tag='ucgf6-'+code+suffix
                guards.append(('filter','INPUT',tag,*base,str(port),*extra,
                               '-m','comment','--comment',tag,'-j','DROP'))
            tag='ucgf6-n'+suffix
            redirects.append(('nat','PREROUTING',tag,'-i',dev,'-s',src,*base,'53',*exceptions.get(dev,()),
                              '-m','comment','--comment',tag,'-j','DNAT','--to-destination',
                              f'[{gw}]:{port}'))
    return guards,redirects


def ipv6_spare(rule):
    # A distinct comment lets us replace a displaced rule without ever
    # deleting by index or briefly exposing the socket during the move.
    return tuple(word+'-hold' if word==rule[2] else word for word in rule)


def ipv6_exact(rule):
    table,parent,tag,*opts=rule
    return ip6t(table,'-C',parent,*opts,absent=True) is not None


def ipv6_delete(rule):
    table,parent,tag,*opts=rule
    # Never delete by index, comment alone or a partial match.
    for _ in range(4):
        if not ipv6_exact(rule):
            return
        ip6t(table,'-D',parent,*opts)
    require(not ipv6_exact(rule),'Repeated IPv6 rules')


def retire_udp(source,gateway,target,old_port,*,check=False,timeout=4):
    # NAT only looks up the first packet. A client can keep the same UDP
    # source port across an outage, pause and restart. Match both directions.
    family='ipv'+str(source.version)
    args=['conntrack','-L' if check else '-D','-f',family,'-p','udp',
          '--orig-src',str(source),'--orig-dst',gateway,'--orig-port-dst','53',
          '--reply-src',target,'--reply-port-src',str(old_port)]
    result=sp.run(args,env=dict(os.environ,LC_ALL='C'),stdout=sp.DEVNULL,
                  stderr=sp.PIPE,text=True,timeout=timeout)
    if not check and result.returncode==1 and ' 0 flow entries have been deleted.' in result.stderr:
        return
    require(result.returncode==0,f'Could not verify or retire IPv{source.version} DNS connections')


def retire_pass(rows,old_port,end):
    """Return only unfinished LANs, putting a slow interface last on retry."""
    for i,row in enumerate(rows):
        address,source=parse_row(row)
        gw=str(address.ip)
        target=gw if old_port==53 else row.get('target',gw)
        try:
            left=end-time.monotonic()
            if left<=0:return rows[i:]
            retire_udp(source,gw,target,old_port,timeout=left)
        except (FileNotFoundError,PermissionError):
            raise
        except (OSError,ValueError,sp.TimeoutExpired):
            return rows[i+1:]+[row]
    return []


def ipv4_retire(rows,old_port,*,warn=True,finish=False):
    # On a final stop there is no next tick. Allow one retry within the
    # same four-second budget for the whole selection.
    now=time.monotonic()
    try:
        pending=retire_pass(rows,old_port,now+(2 if finish else 4))
        if pending and finish:
            pending=retire_pass(pending,old_port,now+4)
        if not pending:return []
    except (FileNotFoundError,PermissionError):
        pending=[]  # The connection tracking tool is optional on IPv4.
    if warn:
        print('IPv4 DNS · Could not clear old UDP connections. Some clients may need to reconnect.',flush=True)
    return pending


def detach_ipv4(rows,port):
    try:
        return clean(rows,port)
    except (OSError,ValueError,RuntimeError,sp.TimeoutExpired):
        # A foreign child may prevent deletion after the hook is already gone.
        # Release stale redirects without hiding the original firewall error.
        ipv4_retire(rows,port,finish=True)
        raise


def ipv6_retire(record,old_port,*,check=False):
    address=ip.IPv6Interface(record['address'])
    gw=str(address.ip)
    retire_udp(address.network,gw,gw,old_port,check=check)


def ipv6_cleanup(records,port,guards=False,*,retry=None):
    """Always detach the redirects first. Remove guards only after AdGuard stops."""
    raw=_ag6_read(FILE,optional=True)
    rows=_ag6_json(raw) if raw and b'"native_macs"' in raw else []
    if rows:validate(rows)
    drops,targets=ipv6_rules(records,port,rows=rows)
    failures=[]
    for rule in targets:
        try:ipv6_delete(rule)
        except V6_FAILURES as e:failures.append(e)
    for r in records:
        try:ipv6_retire(r,port)
        except (OSError,ValueError,sp.TimeoutExpired) as e:
            # Only the live partial watcher can retry a per-LAN UDP cleanup.
            # Rule errors, full fallback and shutdown always remain strict.
            if retry is None or guards:failures.append(e)
            else:retry.add(r['dev'])
        except V6_FAILURES as e:failures.append(e)
    if guards and not failures:
        for rule in drops:
            try:
                ipv6_delete(rule)
                ipv6_delete(ipv6_spare(rule))
            except V6_FAILURES as e:failures.append(e)
    require(not failures,'Could not retire all IPv6 DNS rules')


def ipv6_label(rule):
    return rule[rule.index('--comment')+1] if '--comment' in rule else ''


def ipv6_redirects(listing,targets):
    entries=[tokens(line) for line in listing.splitlines() if line.startswith('-A PREROUTING ')]
    require(entries and rules('nat','PREROUTING',entries[:1])==[['-j','UBIOS_PREROUTING_JUMP']],
            'Unexpected IPv6 NAT priority')
    expected={rule[2]:rule for rule in targets}
    found=set()
    for entry in entries[1:]:
        label=ipv6_label(entry)
        require(label in expected and label not in found and ipv6_exact(expected[label]),
                'Unexpected IPv6 NAT rule')
        found.add(label)
    return found


def ipv6_guards(drops,entries,apply,*,rollback=False):
    return listener_guards(drops,entries,apply,rollback=rollback,ipv6=True)


def listener_guards(drops,entries,apply,*,rollback=False,ipv6=False):
    """Protect bound DNS sockets before the resolver opens. Never move a permit."""
    firewall,check,delete,listing=(ip6t,ipv6_exact,ipv6_delete,ipv6_filter) if ipv6 else (
        ipt,wg_exact,wg_delete,wg_filter)
    family='IPv6' if ipv6 else 'WireGuard'
    expected={rule[2]:rule for rule in drops}
    seen=set()
    displaced=set()
    holds=set()
    ahead=True
    for row in entries:
        if row[:2]!=['-A','INPUT']:
            continue
        tag=ipv6_label(row)
        if tag.endswith('-hold') and tag[:-5] in expected:
            holds.add(tag[:-5])
            continue
        if tag not in expected:
            ahead=False
            continue
        if not ahead:
            displaced.add(tag)
        elif tag in seen:
            displaced.add(tag)
        elif (not ipv6 and wg_listed(expected[tag],row)) or check(expected[tag]):
            seen.add(tag)
    seen-=displaced
    missing=expected.keys()-seen
    if missing or holds:
        require(apply,f'Missing or displaced {family} listener protection')
        added=[]
        try:
            for tag in sorted(missing):
                rule=expected[tag]
                moved=tag in displaced and check(rule)
                if moved:
                    spare=ipv6_spare(rule)
                    firewall('filter','-I','INPUT',*spare[3:])
                    require(check(spare),f'Could not relocate {family} protection')
                    holds.add(tag)
                    delete(rule)
                firewall('filter','-I','INPUT',*rule[3:])
                if not moved:added.append(rule)
                require(check(rule),f'Could not protect the {family} listener')
            for tag in holds:
                delete(ipv6_spare(expected[tag]))
            return listener_guards(drops,listing(firewall('filter','-S')),False,ipv6=ipv6)
        except V6_FAILURES:
            # Only the pre-bind caller may remove new protections on failure.
            if rollback:
                for rule in added:
                    try:delete(rule)
                    except V6_FAILURES:pass
            raise
    return entries


def ipv6_filter(listing):
    # Do not tokenize or retain unrelated forwarding and VPN chains.
    prefixes=('-A INPUT ','-A UBIOS_INPUT_JUMP ','-A '+HOOK+' ',
              '-A UBIOS_LAN_LOCAL_USER ','-A UBIOS_CUSTOM',
              '-A TOR ','-A TORLOGNDROP ','-A ts-input ')
    return [tokens(line) for line in listing.splitlines() if line.startswith(prefixes)]


def ipv6_inventory(rows,records,port,*,reselect=False,preview=False):
    """Read-only compatibility report. Even stale choices can be switched off."""
    parsed=validate(rows) if rows else []
    selected={r['dev']:r['address'] for r in records}
    report={'networks':[],'orphaned':False}
    diagnostics=[] if records and not reselect and not preview else None
    try:
        topology=ipv6_links(diagnostics=diagnostics) if parsed else None
    except V6_FAILURES:
        topology=None
    shared=None
    for row,(addr,source) in zip(rows,parsed):
        dev=row['dev']
        expected=selected.pop(dev,None)
        details={}
        current=''
        try:
            if source!=addr.network:
                reason='partial'
            elif row['zone']=='UBIOS_GUEST_LOCAL_USER':
                reason='policy'
            elif topology is None:
                reason='unavailable'
            else:
                current,reason=ipv6_address(dev,*topology)
            if reason=='ready':
                if shared is None:
                    shared=False
                    ipv6_backend()
                    listeners=ipv6_sockets()
                    live=available(manager=Path(__file__).with_name('manage')) if preview else available()
                    locations=lan_inventory(live)
                    entries=ipv6_filter(ip6t('filter','-S'))
                    targets=ipv6_rules(records,port,rows=rows)[1] if records else []
                    nat=ip6t('nat','-S')
                    ipv6_redirects(nat,targets)
                    paths=ipv6_nat_paths(nat)
                    shared=True
                if not shared:
                    reason='unavailable'
                elif location_error(row,addr,source,locations):
                    reason='stale'
                elif not 1024<=port<=65535:
                    reason='unavailable'
                elif (ipv6_conflict(current,port,listeners,expected==current) or
                      not records and any((proto,f'[::1]:{port}') in listeners for proto in PROTOS)):
                    details['busy_port']=port
                    reason='conflict'
                elif ipv6_nat_conflict(paths,dev,current,port,details):
                    reason='conflict'
                elif not ipv6_native(str(ip.IPv6Interface(current).ip),dev,listeners):
                    reason='dns'
                else:
                    ipv6_retire(dict(address=current),port,check=True)
                    try:ipv6_policy(row,entries,current,port)
                    except V6_FAILURES:reason='policy'
        except V6_FAILURES:
            reason='unavailable'
        # A usable replacement prefix is different from a missing one.
        # In the latter case the UI must not offer to discard a saved LAN.
        waiting=bool(expected and reason!='ready')
        if expected and expected!=current and reason=='ready' and not reselect:
            reason='stale'
        if expected and reason!='ready':
            report['orphaned']=True
        report['networks'].append(dict(dev=dev,network=str(addr.network),
                address=current if reselect else expected or current,reason=reason,enabled=bool(expected)))
        if reason in ('conflict','ready'):
            report['networks'][-1].update(details)
        if expected and reason=='ready' and ipv6_route_warning(current,diagnostics):
            report['networks'][-1]['check_route']=True
        if waiting and not reselect:report['networks'][-1]['waiting']=True
    for dev,address in selected.items():
        report['orphaned']=True
        report['networks'].append(dict(dev=dev,network='',address=address,reason='stale',enabled=True,waiting=True))
    return report


def ipv6_plan(args,report):
    require(1<=len(args)<=16 and len(set(args))==len(args),'Select distinct IPv6 networks')
    choices={entry['dev']+'='+entry['address']:entry for entry in report['networks']
             if entry['reason']=='ready'}
    require(all(key in choices for key in args),'IPv6 network unavailable or changed')
    return ipv6_validate([dict(dev=choices[k]['dev'],address=choices[k]['address']) for k in args])


def ipv6_start(records,port):
    """Protect bound LAN sockets during startup, even before native DNS starts."""
    ipv6_backend()
    links=ipv6_links()
    drops,_=ipv6_rules(records,port)
    for r in records:
        require(ipv6_address(r['dev'],*links)==(r['address'],'ready'),'IPv6 address unavailable')
    ipv6_guards(drops,ipv6_filter(ip6t('filter','-S')),True,rollback=True)


def ipv6_check(rows,records,port,*,apply,previous=None,live=None,cold=False,report=False,retired=None):
    """Verify the complete transaction, but isolate per-LAN faults while watching."""
    # Protect the listener even while the DNS probe, native resolver, zone or
    # WAN check fails. Never let a full firewall reload leave port 1053 open.
    filtering=ip6t('filter','-S')
    guard_key=(hashlib.sha256(filtering.encode()).digest(),port,
               json.dumps([rows,records],sort_keys=True))
    now=time.monotonic()
    cached=bool(apply and previous and previous[0][0]==guard_key and
                previous[1]<=now<previous[1]+FULL_CHECK_SECONDS)
    if not cached:
        ipv6_backend()
        drops,targets=ipv6_rules(records,port,rows=rows)
        original=ipv6_filter(filtering)
        entries=ipv6_guards(drops,original,apply)
    bydev={r['dev']:r for r in rows}
    diagnostics=[] if report else None
    topology=ipv6_links(diagnostics=diagnostics)
    sockets=ipv6_sockets()
    # Reuse only parsing of the same rows within this fresh kernel snapshot.
    # Every selected bridge still checks all other interfaces for overlap.
    networks={} if len(records)>1 else None
    isolate=apply and len(records)>1
    failed={}
    for r in records:
        dev=r['dev']
        row=bydev.get(dev)
        gw=str(ip.IPv6Interface(r['address']).ip)
        if ipv6_address(dev,*topology,networks=networks)!=(r['address'],'ready'):
            reason='IPv6 address changed'
        elif not row or ip.IPv4Interface(row['addr']).network!=ip.IPv4Network(row['src']):
            reason='IPv6 selection does not match the enabled IPv4 LANs'
        elif not ipv6_native(gw,dev,sockets):
            reason='Native IPv6 DNS unavailable'
        elif not all((proto,f'[{gw}]:{port}') in sockets for proto in PROTOS):
            reason='Missing IPv6 AdGuard listener'
        else:
            continue
        require(isolate,reason)
        failed[dev]=reason
    require(all((proto,f'[::1]:{port}') in sockets for proto in PROTOS) and
            not ipv6_conflict(records[0]['address'],port,sockets,True),'Unsafe IPv6 listener')
    # Probe every pass. Cache only exact rule verification on unchanged tables.
    for tcp in (False,True):probe('::1',port,tcp)
    nat=ip6t('nat','-S')
    if live is None:live=available()
    key=(guard_key,hashlib.sha256(nat.encode()).digest(),json.dumps(live))
    if cached and not cold and not failed and previous[0]==key:
        return previous
    if cached:
        _,targets=ipv6_rules(records,port,rows=rows)
        entries=ipv6_filter(filtering)
    existing=ipv6_redirects(nat,targets)
    paths=ipv6_nat_paths(nat)
    locations=lan_inventory(live)
    for r in records:
        dev=r['dev']
        if dev in failed:continue
        row=bydev[dev]
        try:
            error=location_error(row,*parse_row(row),locations)
            if error:raise ValueError(f'{error} · {dev}')
            details={}
            if ipv6_nat_conflict(paths,dev,r['address'],port,details):
                raise ValueError('UniFi already handles IPv6 DNS · '+details.get('nat_chain','NAT conflict'))
            ipv6_policy(row,entries,r['address'],port)
        except ValueError as error:
            if not isolate:raise
            failed[dev]=str(error)
    if not apply:
        require(len(existing)==len(targets),'Missing IPv6 DNS redirect')
        if report and any(ipv6_route_warning(r['address'],diagnostics) for r in records):
            print('check-route')
        return
    complete=not failed and len(existing)==len(targets)
    # Never trust a digest from before a guard repair or extend its deadline
    # because a different LAN changed. A partial key cannot match a full key.
    verified=cached or entries is original
    checked=previous[1] if cached else now
    if cold or not complete:
        try:ipv6_apply(records,port,targets,existing,failed,cold,retired)
        except IPv6Partial as error:
            if verified:error.guards=((guard_key,),checked)
            raise
    if complete and verified:return key,checked


def ipv6_apply(records,port,targets,existing,failed,cold,retired):
    """Isolate a LAN's UDP transition. Any unverified firewall change stays global."""
    if retired is None:retired=set()
    # A receipt is valid only for a continuous outage. The NAT inventory was
    # read and verified on this pass, including after any firewall reload.
    retired.intersection_update(failed)
    retired.difference_update(rule[rule.index('-i')+1] for rule in targets if rule[2] in existing)
    retry=set()

    def retire(record,old_port,*,check=False):
        try:ipv6_retire(record,old_port,check=check)
        except (OSError,ValueError,sp.TimeoutExpired):
            if len(records)==1:raise
            failed[record['dev']]='IPv6 UDP transition pending'

    def detach(devices):
        if not devices:return
        require(len(failed)<len(records),' · '.join(f'{d} {s}' for d,s in failed.items()))
        ipv6_cleanup([r for r in records if r['dev'] in devices],port,retry=retry)
        retired.update(devices-retry)

    pending=[rule for rule in targets if rule[2] not in existing]
    # A missing TCP rule alone does not change any UDP client's resolver.
    changed={rule[rule.index('-i')+1] for rule in pending if 'udp' in rule}
    for r in records:
        if r['dev'] in changed and r['dev'] not in failed:retire(r,port,check=True)
    detach(failed.keys()-retired)
    for rule in pending:
        if rule[rule.index('-i')+1] in failed:continue
        ip6t('nat','-A','PREROUTING',*rule[3:])
        require(ipv6_exact(rule),'Incomplete IPv6 DNS redirect')
    # A previous watcher may have stopped between appending a rule and
    # releasing flows still mapped to the native listener.
    before=set(failed)
    for r in records:
        if r['dev'] not in failed and (cold or r['dev'] in changed):retire(r,53)
    detach(failed.keys()-before)
    if failed:
        reasons=' · '.join(f'{dev} {reason}' for dev,reason in failed.items())
        if retry:reasons+=' · Will retry IPv6 UDP cleanup on '+', '.join(sorted(retry))
        raise IPv6Partial(f'IPv6 filtering active on {len(records)-len(failed)}/{len(records)} LANs · {reasons}')


class IPv6Partial(ValueError):
    """Working LANs remain protected. The next watch pass must retry the others."""
    guards=None


def watch_ipv6(rows,port,previous=None,*,selected=None,live=None,cold=False,retired=None):
    records=selected if selected is not None else ipv6_saved()
    if cold and retired:retired.clear()
    try:
        require(selected is None or selected==ipv6_saved(),'IPv6 configuration changed')
        result=ipv6_check(rows,records,port,apply=True,previous=previous,live=live,cold=cold,retired=retired)
    except IPv6Partial:
        raise
    except V6_FAILURES:
        if retired:retired.clear()
        ipv6_cleanup(records,port)
        raise
    if retired:retired.clear()
    return result


def ipv6_guard_recovery(records,port):
    """Do not leave a listener running if a firewall reload removed its guards."""
    try:
        # Re-read after the attempted repair. A failed DNS probe or a missing
        # prefix alone should never require a service restart.
        guards,_=ipv6_rules(records,port)
        ipv6_guards(guards,ipv6_filter(ip6t('filter','-S')),False)
    except V6_FAILURES:
        # The AdGuard startup check restores protection before binding, or
        # removes the IPv6 listener. Never wait here for our own systemd stop.
        command('systemctl','--no-block','try-restart','ucgf-adguard.service')
        print('Rechecking AdGuard startup after losing IPv6 protection',flush=True)
        return True
    return False


def ipv6_command(action,args):
    mode=''
    proposed=None
    if action=='ipv6-edit-check':
        proposed=plan(args)
        action,mode,args='ipv6-auto','edit',()
    if action=='ipv6-auto' and args:
        require(len(args)==1 and args[0] in ('apply','edit'),'Unexpected IPv6 arguments')
        mode,args=args[0],()
    diagnostic=action=='ipv6-verify' and args==('report',)
    require(action in ('ipv6-plan','ipv6-info') or diagnostic or not args,'Unexpected IPv6 arguments')
    try:saved=ipv6_saved() if os.path.lexists(D/'lan6.json') else []
    except ValueError:
        if action!='ipv6-info':raise
        print(json.dumps({'networks':[],'orphaned':True}))
        return
    if action=='ipv6-clear' and not saved:return
    if action in ('ipv6-info','ipv6-auto'):
        if proposed is not None:
            rows=proposed
        elif args:
            rows=[]
            for item in args:
                dev,_,addr=item.partition('=')
                rows.append(dict(dev=dev,addr=addr,src=str(ip.IPv4Interface(addr).network),
                                 zone=zone(dev)))
            validate(rows)
        else:
            try:
                rows=_ag6_json(_ag6_read(FILE))
                validate(rows)
            except V6_FAILURES:
                if mode:raise
                rows=[]
        try:port=int(_ag6_read(D/'ports.conf').split()[0])
        except V6_FAILURES:port=1053 if args else 0
        report=ipv6_inventory(rows,saved,port,reselect=action=='ipv6-auto',preview=bool(args))
        # If a boot-time prefix was missing, the running resolver has no
        # IPv6 listeners. Its intended scope still lives in the recovery file.
        previous={r['dev'] for r in saved}
        if not saved and not args and os.path.lexists(D/'ipv6-deferred'):
            fingerprint,deferred,_=ipv6_deferred(port)
            origin=D/'dns-previous' if mode=='edit' and proposed is None else FILE
            require(fingerprint==hashlib.sha256(_ag6_read(origin)).hexdigest(),
                    'IPv6 recovery belongs to a different LAN selection')
            previous={r['dev'] for r in deferred}
            for item in report['networks']:
                if item['dev'] in previous and item['reason']!='ready':item['waiting']=True
        if mode and previous:
            # Apply may refresh addresses, never forget a temporarily down
            # LAN. Only an explicit LAN edit may remove or narrow a selection.
            if mode=='edit':
                previous.intersection_update(row['dev'] for row in rows
                    if ip.IPv4Interface(row['addr']).network==ip.IPv4Network(row['src']))
            ready={item['dev'] for item in report['networks'] if item['reason']=='ready'}
            require(previous<=ready,'A saved IPv6 network is unavailable. Try again when it returns.')
        if action=='ipv6-auto':
            options=[item['dev']+'='+item['address'] for item in report['networks']
                     if item['reason']=='ready']
            report=ipv6_plan(options,report) if options else []
        print(json.dumps(report,separators=(',',':')))
        return
    port=int(_ag6_read(D/'ports.conf').split()[0])
    require(1024<=port<=65535,'Invalid DNS port')
    if action=='ipv6-clear':
        return ipv6_cleanup(saved,port,guards=True)
    if action=='ipv6-guard':
        return ipv6_start(ipv6_validate(saved),port)
    rows=_ag6_json(_ag6_read(FILE))
    validate(rows)
    if action=='ipv6-plan':
        print(json.dumps(ipv6_plan(args,ipv6_inventory(rows,saved,port,reselect=True)),separators=(',',':')))
    elif action=='ipv6-verify':
        ipv6_check(rows,ipv6_validate(saved),port,apply=False,report=diagnostic)
    else:
        raise ValueError('Unknown IPv6 action')


def rate_summary(text, *, selected=()):
    """Report only explicit limits. Never echo settings or client addresses."""
    names = ('ratelimit','ratelimit_subnet_len_ipv4','ratelimit_subnet_len_ipv6')
    if text.lstrip().startswith('{'):
        try:
            section = _ag6_json(text).get('dns')
        except (ValueError,TypeError,AttributeError,RecursionError):
            return ''
        if not isinstance(section,dict):
            return ''
        values = [section.get(n) for n in names]
    else:
        # AdGuard writes a top-level dns mapping with space-indented keys.
        # Unknown layouts, aliases and duplicate keys are left to the web UI.
        try:
            start,end=yaml_block(text,'dns')
        except ValueError:
            return ''
        seen = {}
        width = 0
        for line in config_lines(text[start:end]):
            if not line.strip() or line.lstrip().startswith('#'):
                continue
            if not line.startswith(' '):
                break
            depth = len(line)-len(line.lstrip(' '))
            width = width or depth
            if depth < width:
                return ''
            if depth > width:
                continue
            key, _, value = line.strip().partition(':')
            if key in names:
                if key in seen or not re.fullmatch('[0-9]{1,10}',value.strip()):
                    return ''
                seen[key] = int(value.strip())
        values = [seen.get(n) for n in names]
    quota,prefix,prefix6 = values
    if type(quota) is not int or type(prefix) is not int or not (0 <= quota < 2**32 and 0 <= prefix <= 32):
        return ''
    if quota == 0:
        return 'Warning · The AdGuard UDP query limit is disabled.'
    dual=bool(selected) and type(prefix6) is int and 0<=prefix6<=128
    if prefix == 32:
        if dual and prefix6==128:
            return f'AdGuard · {quota} UDP queries per second per IPv4 or IPv6 address.'
        line=f'AdGuard · {quota} UDP queries per second per IPv4 address.'
    else:
        line=(f'Warning · AdGuard shares {quota} UDP queries per second across each /{prefix} IPv4 subnet.\n'
              '  One client can use the entire quota. Check the prefix under Settings → DNS.')
    if not dual:return line
    if prefix6==128:return line+f'\nAdGuard · {quota} UDP queries per second per IPv6 address.'
    line+=f'\nAdGuard · IPv6 limit of {quota} UDP queries per second per /{prefix6} subnet.'
    # Saved /64s are distinct. Larger buckets can span several selected LANs.
    if prefix6<64 and len(selected)>1:
        buckets={ip.IPv6Interface(row['address']).network.supernet(new_prefix=prefix6) for row in selected}
        if len(buckets)<len(selected):
            line+=' Multiple selected networks share this limit.'
    return line


def show_rate():
    config = D/'agh/AdGuardHome.yaml'
    if config.is_symlink() or not config.is_file() or config.stat().st_size > 8*1024*1024:
        return
    selected=()
    if os.path.lexists(D/'lan6.json'):
        try:selected=ipv6_saved()
        except ValueError:pass  # IPv6 verification reports invalid selections separately.
    line = rate_summary(config.read_text(encoding='utf-8'),selected=selected)
    if line:
        print(line)

# UniFi generates one IPv4 DHCP pool per file. Only read its range and
# option 6. Do not query clients, transmit reservations or contact a controller.
DHCP_DIRS=(Path('/run/dnsmasq.dhcp.conf.d'),Path('/run/dnsmasq.conf.d'))
DHCP_LIMIT=1024*1024


def dhcp_pool(text):
    """Match a DNS option to a single tagged range, never to a filename or router option."""
    ranges=[]
    offers=[]
    for line in text.splitlines():
        key,sep,data=line.partition('#')[0].partition('=')
        if not sep or key.strip() not in ('dhcp-range','dhcp-option','dhcp-option-force'):continue
        fields=[s.strip() for s in data.split(',',16)]
        if key.strip()=='dhcp-range':
            if len(fields)>=4 and fields[0].startswith('set:') and ':' not in fields[1]:
                ranges.append(fields)
            continue
        for i,value in enumerate(fields):
            if value.lower() in ('option:dns-server','6','option:6'):
                offers.append((fields[:i],fields[i+1:]))
                break
            if not value.startswith('tag:'):break
    if len(ranges)!=1:return None
    tag,start,end,mask=ranges[0][:4]
    tag=tag[4:]
    if not tag:return None
    # UniFi tags usually include a readable name, device and encoded subnet.
    # A name is a display hint only. Check both ends of the pool.
    name=''
    label=re.fullmatch(r'net_([\w .-]{1,64})_([\w.-]+)_([0-9-]+)',tag)
    if mask.startswith('255.'):
        network=ip.IPv4Network((start,mask),strict=False)
    elif label and re.fullmatch(r'\d+[smhdw]?|infinite',mask):
        # A lease time can immediately follow the pool if the mask is implicit.
        encoded,_,prefix=label[3].rpartition('-')
        network=ip.IPv4Network(encoded.replace('-','.')+'/'+prefix)
    else:return None
    first=ip.IPv4Address(start)
    last=first if end=='static' else ip.IPv4Address(end)
    if not network.network_address<=first<=last<=network.broadcast_address:return None
    if label:
        if label[3]!=str(network).replace('.','-').replace('/','-'):return None
        name=label[1].strip()
    if len(offers)!=1 or offers[0][0]!=['tag:'+tag]:return str(network),name,None
    servers=offers[0][1]
    if len(servers)>8:return str(network),name,None
    try:addresses=[ip.IPv4Address(v) for v in servers]
    except ValueError:return str(network),name,None
    if any(v.is_unspecified or v.is_multicast or int(v)==0xffffffff for v in addresses):
        return str(network),name,None
    return str(network),name,list(dict.fromkeys(map(str,addresses)))


def dhcp_records(networks):
    """Read only bounded regular files. Omitted networks have unconfirmed DHCP settings."""
    import stat
    wanted={str(n):n for n in map(ip.IPv4Network,networks)}
    if not 1<=len(wanted)<=16:return {}
    found={}
    pools=set()
    try:
        folder=next((d for d in DHCP_DIRS if d.exists()),None)
        if not folder or folder.is_symlink() or not folder.is_dir():return {}
        budget=4*DHCP_LIMIT
        for index,path in enumerate(folder.glob('dhcp.dhcpServers-net*.conf')):
            if index>=256:return {}
            # Do not follow links or block on special files under /run.
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as f:
                info=os.fstat(f.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size>min(budget,DHCP_LIMIT):return {}
                data=f.read(min(budget,DHCP_LIMIT)+1)
                if len(data)!=info.st_size:return {}
                budget-=len(data)
            try:
                record=dhcp_pool(data.decode('utf-8'))
            except ValueError:
                continue
            if not record:continue
            net,name,servers=record
            pools.add(ip.IPv4Network(net))
            if net not in wanted:continue
            # Multiple pools for one subnet may advertise different options.
            found[net]=['',None] if net in found else [name,servers]
    except OSError:
        return {}
    # During renumbering an old and a new prefix can coexist. Only keep
    # the exact network's label, never infer which DNS offer is active.
    for net,entry in found.items():
        if any(other!=wanted[net] and other.overlaps(wanted[net]) for other in pools):
            entry[1]=None
    return found


def config_binding():
    """Only reuse a snapshot for the same binary and saved listener settings."""
    h=hashlib.sha256()
    pins=(D/'current/SHA256SUMS').read_text().splitlines()
    pin=[line for line in pins if line.endswith('  AdGuardHome')]
    require(len(pin)==1,'Unknown AdGuard binary')
    h.update(pin[0].encode())
    files=('ports.conf','address','extra-lans','allowed-dns','panel.conf')
    if os.path.lexists(D/'lan6.json'):files+=('lan6.json',)
    if os.path.lexists(D/'wg-dns.json'):files+=('wg-dns.json',)
    for name in files:
        path=D/name
        require(not path.is_symlink(),'Unexpected configuration link')
        h.update(name.encode()+b'\0')
        h.update(path.read_bytes() if path.exists() else b'absent')
    return h.hexdigest()


def config_valid(path):
    result=sp.run([str(D/'current/AdGuardHome'),'--check-config','-c',str(path),'-w',str(D/'agh')],
                  stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=15)
    return result.returncode==0


def write_atomic(path,data,mode,*,exclusive=False):
    staging=path.with_name('.save-'+os.urandom(8).hex())
    try:
        with staging.open('xb') as f:
            os.fchmod(f.fileno(),mode)
            if isinstance(data,(bytes,memoryview)):
                f.write(data)
            else:
                f.writelines(data)
            f.flush()
            os.fsync(f.fileno())
        if exclusive:os.link(staging,path)
        else:os.replace(staging,path)
    finally:
        staging.unlink(missing_ok=True)


def write_private(path,data):
    write_atomic(path,data,0o600)


def snapshot_parts(path,binding,expected=None):
    """Emit the existing JSON format without keeping three copies of the YAML."""
    digest=hashlib.sha256()
    size=0
    yield b'{"config": "'
    # Keep CRLF and split at character boundaries, including multi-byte names.
    with path.open('r',encoding='utf-8',newline='') as src:
        for text in iter(lambda:src.read(65536),''):
            block=text.encode('utf-8')
            size+=len(block)
            require(size<=16*1024**2,'Check AdGuard settings manually')
            digest.update(block)
            yield json.dumps(text,ensure_ascii=False)[1:-1].encode('utf-8')
    pin=digest.hexdigest()
    require(size and (expected is None or pin==expected),'Settings changed or invalid')
    metadata=json.dumps(dict(binding=binding,digest=pin)).encode()
    yield b'", '+metadata[1:]


def snapshot_matches(snapshot,parts):
    with snapshot.open('rb') as current:
        return all(current.read(len(block))==block for block in parts) and not current.read(1)


def matches_bytes(path,view):
    # Compare bytes in native blocks. Equality against a memoryview walks
    # every element individually on the gateway's Python versions.
    return snapshot_matches(path,(view[i:i+65536].tobytes() for i in range(0,len(view),65536)))


def config_snapshot(save):
    """Restore only provable truncation with the complete original account block."""
    path=D/'agh/AdGuardHome.yaml'
    snapshot=D/'validated-adguard.json'
    require(not path.parent.is_symlink() and path.is_file() and not path.is_symlink()
            and 0<path.stat().st_size<=16*1024**2,'Check AdGuard settings manually')
    require(not snapshot.is_symlink(),'Unexpected recovery file')
    binding=config_binding()
    if save:
        # The normal, unchanged path does not write or start a second binary.
        if snapshot.is_file() and snapshot_matches(snapshot,snapshot_parts(path,binding)):return
        digest=hashlib.sha256()
        with path.open('rb') as src:
            for chunk in iter(lambda:src.read(65536),b''):digest.update(chunk)
        require(config_valid(path),'Settings changed or invalid')
        # A concurrent edit aborts the atomic write before os.replace.
        write_private(snapshot,snapshot_parts(path,binding,digest.hexdigest()))
        return
    before=path.stat()
    if config_valid(path):return
    after=path.lstat()
    require(os.path.samestat(before,after) and before.st_mtime_ns==after.st_mtime_ns
            and before.st_size==after.st_size,'Settings changed during validation')
    # A healthy start never needs the YAML in this process. For a truncation,
    # compare against the original in chunks, keeping just one copy in memory.
    # JSON escaping can expand each source byte to at most six bytes.
    require(snapshot.is_file() and snapshot.stat().st_size<=6*16*MIB+1024,'No validated AdGuard backup')
    with snapshot.open(encoding='utf-8') as backup:
        obj=json.load(backup)
    require(isinstance(obj,dict) and obj.get('binding')==binding and isinstance(obj.get('config'),str),
            'Gateway settings differ from backup')
    old=obj.pop('config').encode()
    size=before.st_size
    view=memoryview(old)
    prefix=view[:size]
    require(0<size<len(old)<=16*MIB and hashlib.sha256(old).hexdigest()==obj.get('digest')
            and old.find(b'\nusers:\n',0,size)>=0 and old.find(b'\nauth_attempts:',0,size)>=0
            and matches_bytes(path,prefix),
            'No safe automatic restore. Review the saved configuration.')
    candidate=D/('.validated-'+os.urandom(8).hex()+'.yaml')
    try:
        write_private(candidate,old)
        require(config_valid(candidate) and matches_bytes(candidate,view) and matches_bytes(path,prefix),
                'Cannot validate saved configuration')
        write_private(D/'agh/AdGuardHome.incomplete',prefix)
        require(matches_bytes(path,prefix),'Settings changed during recovery')
        os.replace(candidate,path)
        print('Recovered truncated AdGuard settings from the validated copy')
    finally:
        candidate.unlink(missing_ok=True)


# Keep the policy in this verified payload. Older on-device updaters only
# extract files that already exist in the installed app's manifest.
MIB=1024**2
MEMINFO=Path('/proc/meminfo')
SLICE=Path('/sys/fs/cgroup/system.slice')
AG_UNIT=Path('/etc/systemd/system/ucgf-adguard.service')
MEMORY_TAG=b'# adaptive-adguard-memory-v1\n'
DEFAULT_CAP=230


def config_lines(text):
    """Split large rule sets one block at a time, keeping whole YAML lines."""
    start=0
    while start<len(text):
        end=text.find('\n',start+65536)+1 or len(text)
        yield from text[start:end].splitlines()
        start=end


def filter_inputs(text):
    """Read enabled IDs and the weight of custom rules, never URLs or credentials."""
    groups=('filters','whitelist_filters')
    if text.lstrip().startswith('{'):
        values=json.loads(text)
        require(isinstance(values,dict),'Invalid AdGuard configuration')
        rules=values.get('user_rules',[])
        require(isinstance(rules,list) and all(isinstance(s,str) for s in rules),'Invalid custom rules')
        custom=sum(len(s.encode()) for s in rules)
    else:
        # Installer flow lists and the subset of block YAML emitted by AdGuard.
        # Unknown layouts go through the conservative fallback, never a YAML loader.
        values={}
        section=''
        custom=0
        for line in config_lines(text):
            if section=='user_rules' and line.startswith('  - '):
                custom+=len(line) if line.isascii() else len(line.encode())
                continue
            if not line.strip() or line.lstrip().startswith('#'):continue
            if not line.startswith(' '):
                section,_,body=line.partition(':')
                if section not in (*groups,'user_rules'):continue
                require(section not in values,'Duplicate filter section')
                values[section]=json.loads(body) if body.strip() else []
                if section=='user_rules':custom=len(body.encode())
                continue
            if section=='user_rules':
                custom+=len(line.encode())
            elif section in groups:
                seq=values[section]
                require(isinstance(seq,list) and len(seq)<=4096,'Invalid filter section')
                key=line.strip()
                if key.startswith('- '):
                    seq.append({})
                    key=key[2:].strip()
                name,_,entry=key.partition(':')
                if name in ('enabled','id'):
                    require(seq and isinstance(seq[-1],dict) and name not in seq[-1],'Ambiguous filter')
                    seq[-1][name]=json.loads(entry)
    require('filters' in values,'Missing filter section')
    ids=set()
    enabled=[]
    for group in groups:
        entries=values.get(group,[])
        require(isinstance(entries,list) and len(entries)<=4096,'Unknown list layout')
        for row in entries:
            require(isinstance(row,dict) and type(row.get('enabled')) is bool,'Missing filter state')
            fid=row.get('id')
            require(type(fid) is int and 0<fid<2**63 and fid not in ids,'Invalid filter ID')
            ids.add(fid)
            if row['enabled']:enabled.append(fid)
    return enabled,custom


def filter_snapshot(home):
    cfg=home/'AdGuardHome.yaml'
    require(not home.is_symlink() and not cfg.is_symlink() and cfg.is_file() and
            0<cfg.stat().st_size<=2*MIB,'Unsupported settings file')
    raw=cfg.read_text(encoding='utf-8')
    enabled,size=filter_inputs(raw)
    folder=home/'data/filters'
    require(not folder.parent.is_symlink() and not folder.is_symlink(),'Unexpected cache directory')
    missing=0
    for fid in enabled:
        path=folder/f'{fid}.txt'
        require(not path.is_symlink(),'Unexpected cache file')
        if path.is_file() and (length:=path.stat().st_size)>0:
            size+=length
        else:
            missing+=1
    return raw,enabled,size,missing


def filter_load(home):
    _,enabled,size,missing=filter_snapshot(home)
    return len(enabled),size,missing


def memory_capacity():
    """Read MiB of total RAM, spare RAM, resident anonymous memory and actual limit."""
    info={k:int(v)//1024 for k,v,*_ in (line.split() for line in MEMINFO.read_text().splitlines())
          if k in ('MemTotal:','MemAvailable:')}
    total,available=info['MemTotal:'],info['MemAvailable:']
    require(0<=available<=total and total>0,'Invalid memory readings')
    # Account for a stricter parent slice. Never count swap as available RAM.
    parent=(SLICE/'memory.max').read_text().strip()
    if parent!='max':
        used=int((SLICE/'memory.current').read_text())
        require(used>=0 and int(parent)>0,'Invalid slice readings')
        total=min(total,int(parent)//MIB)
        available=min(available,max(0,int(parent)-used)//MIB)
    group=SLICE/AG_UNIT.name
    if not group.exists():return total,available,0,None
    stats=dict(line.split() for line in (group/'memory.stat').read_text().splitlines())
    anon=int(stats['anon'])//MIB
    limit=(group/'memory.max').read_text().strip()
    require(0<=anon<=total,'Invalid memory usage')
    require(limit=='max' or limit.isdecimal(),'Invalid service limit')
    return total,available,anon,int(limit)//MIB if limit!='max' else 0


def memory_plan(total,available,anon,size,missing):
    """A ceiling, not a reservation. All inputs except cached bytes are in MiB."""
    # Retain space for UniFi and other services. MemAvailable already includes
    # reclaimable file cache, so only credit this service's resident anonymous RAM.
    reserve=max(160,min(1024,total//8))
    # On a nominal 1 GiB device Linux may expose less than 960 MiB.
    room=min(1024,max(192,total//5),total//4,anon+available-reserve)
    # Estimate index + reload space in 16 MiB steps. A first import may not have
    # downloaded its lists yet. Recheck the cache after those downloads finish.
    weight=(size+MIB-1)//MIB+8*missing
    demand=max(192,176+8*weight,48+(3*anon+1)//2)
    wanted=(demand+15)//16*16
    return wanted,max(0,min(wanted,room//16*16))


def go_target(cap):
    # Preserve the measured 200 MiB target at the previous service limit.
    return min(cap-30,max(200,cap//2))


def memory_unit(base,cap):
    require(MEMORY_TAG in base and base.count(b'\nMemoryMax=230M\n')==1 and
            base.count(b'\nEnvironment=GOMEMLIMIT=200MiB\n')==1 and
            (cap==DEFAULT_CAP or 192<=cap<=1024 and cap%16==0),'Invalid memory template')
    return base.replace(b'\nMemoryMax=230M\n',f'\nMemoryMax={cap}M\n'.encode()).replace(
        b'\nEnvironment=GOMEMLIMIT=200MiB\n',f'\nEnvironment=GOMEMLIMIT={go_target(cap)}MiB\n'.encode())


def managed_cap(base,unit,receipt):
    """Only numeric variants previously issued by this manager qualify for recovery."""
    require(not receipt.is_symlink() and receipt.is_file() and receipt.stat().st_size<=160,
            'Check the saved AdGuard memory settings')
    require(hashlib.sha256(unit).hexdigest() in receipt.read_text().splitlines(),
            'Review changed AdGuard unit')
    match=re.search(rb'\nMemoryMax=([0-9]{3,4})M\n',unit)
    require(match and unit==memory_unit(base,int(match[1])),'Review changed AdGuard unit')
    return int(match[1])


def raise_live_cap(base,receipt,previous,target):
    """Some systemd releases reload the unit but leave the running cgroup unchanged."""
    group=SLICE/AG_UNIT.name
    limit=group/'memory.max'
    try:
        if not previous or target<=previous:return
        expected=str(target*MIB)
        if limit.read_text().strip()==expected:return
        # A reload interrupted after the rename may be retried. Never replace
        # an unknown cap, a drop-in or an administrator's alternate service.
        managed_cap(base,memory_unit(base,previous),receipt)
        props=dict(line.split('=',1) for line in command(
            'systemctl','show','-p','ActiveState,ControlGroup,FragmentPath,DropInPaths,NeedDaemonReload',
            AG_UNIT.name).splitlines())
        require(props.get('ActiveState')=='active' and props.get('NeedDaemonReload')=='no' and
                props.get('FragmentPath')==str(AG_UNIT) and not props.get('DropInPaths') and
                props.get('ControlGroup')=='/system.slice/'+AG_UNIT.name and
                not group.is_symlink() and not AG_UNIT.is_symlink() and
                AG_UNIT.read_bytes()==memory_unit(base,target),'Unexpected AdGuard service')
        # Open the existing controller once, without creating or truncating a
        # file. The same descriptor must still hold the approved lower value.
        with os.fdopen(os.open(limit,os.O_RDWR|os.O_NOFOLLOW),'r+b',buffering=0) as f:
            require(f.read(64).strip()==str(previous*MIB).encode(),'AdGuard limit changed')
            f.seek(0)
            require(f.write(expected.encode())==len(expected),'Incomplete memory limit write')
        require(limit.read_text().strip()==expected,'AdGuard limit not applied')
        print(f'AdGuard · Running limit verified at {target} MiB')
    except (OSError,ValueError,RuntimeError,sp.TimeoutExpired):
        # Resource tuning must not interrupt the remaining DNS recovery checks.
        print('Warning · Could not verify the new running limit. Check AdGuard memory status.')


def memory_policy(action):
    """Called under the manager lock for deployment and recovery. Status only reads."""
    require(action in ('install','recover','status'),'Unknown memory action')
    saved=D/'adguard.service'
    require(not saved.is_symlink() and saved.is_file() and saved.stat().st_size<=65536,'Invalid AdGuard template')
    base=saved.read_bytes()
    receipt=D/'adguard-memory.sha256'
    require(not AG_UNIT.is_symlink() and not receipt.is_symlink(),'Unexpected AdGuard symlink')
    if AG_UNIT.exists():
        require(AG_UNIT.is_file() and AG_UNIT.stat().st_size<=65536,'Invalid AdGuard unit')
        old=AG_UNIT.read_bytes()
        require(b'# ucg-fiber-tools v1' in old.splitlines(),'Unmanaged AdGuard unit')
    else:old=None
    # Upgrades may replace an older template. The recovery path never adopts edits.
    current=managed_cap(base,old,receipt) if old is not None and action!='install' else None
    running=False
    if action!='status' and old is not None:
        # A previous power cut may have left a complete unit waiting to be loaded.
        properties=dict(line.split('=',1) for line in command(
            'systemctl','show','-p','NeedDaemonReload','-p','ActiveState',AG_UNIT.name).splitlines())
        running=properties.get('ActiveState') not in ('inactive','failed')
        if action=='recover' and properties.get('NeedDaemonReload')=='yes':
            command('systemctl','daemon-reload')
        # A repair also goes through the install path. Keep a live service's
        # approved limit even if the cgroup is missing during this particular read.
        if running and action=='install' and MEMORY_TAG in old:
            current=managed_cap(base,old,receipt)
    try:
        count,size,missing=filter_load(D/'agh')
        total,available,anon,actual=memory_capacity()
        wanted,budget=memory_plan(total,available,anon,size,missing)
    except (OSError,ValueError,TypeError,KeyError,RecursionError):
        if action=='status':
            print('Warning · Cannot size AdGuard automatically. Check the filter cache and memory controller.')
            return
        if current is not None:return
        if old is not None and receipt.is_file() and MEMORY_TAG in old:
            try:managed_cap(base,old,receipt)
            except ValueError:pass  # A stopped app may be upgrading its template.
            else:return
        print('AdGuard · Memory readings unavailable. Using the default limit.')
        budget=DEFAULT_CAP
        actual=None
        wanted=budget
    if action=='status':
        if (D/'filter-recovery/warning').exists():
            print('Warning · Previous AdGuard filters restored. Review list sizes.')
        if (D/'filter-recovery/window').exists():
            print('AdGuard · Temporary update headroom. Waiting for safe memory usage.')
        print(f'AdGuard memory · Active lists {count} · {size/MIB:.1f} MiB of filters')
        if actual:
            print(f'  Running limit {actual} MiB · Estimated need {wanted} MiB')
        else:print('Warning · No active AdGuard memory limit detected.')
        if missing:print(f'  Pending downloads {missing} · Estimate is provisional.')
        if wanted>budget and (not actual or actual<wanted):
            print('Warning · Limited RAM for list reloads. Review large or overlapping filters.')
        elif actual and actual<wanted:
            print('  Review the limit again after the next automatic check.')
        elif wanted>budget:
            print('  Running limit covers the estimate. Less spare RAM is available right now.')
        if current and actual and current!=actual:
            print(f'  Saved limit {current} MiB · Check again after the next service start.')
        return
    if budget<192:
        if current is not None:return
        if old is None and action=='install' and not receipt.exists():
            raise ValueError('Insufficient memory for AdGuard. Free RAM before installing it.')
        # Do not strand an existing installation after a firmware change.
        budget=DEFAULT_CAP
        print('Warning · Limited RAM for AdGuard recovery. Check filter sizes.')
    if action=='recover' and running and current and actual is not None and actual!=current:
        # Repair a missed live increase before considering any further growth.
        # Preserve the old receipt until the kernel has caught up.
        if actual and actual<current<=budget:raise_live_cap(base,receipt,actual,current)
        return
    # Do not shrink a running cgroup. A single busy interval must never cause
    # an OOM kill. Ignore small changes and leave the Go target for the next start.
    if current is not None and (running or actual is not None) and budget<current+32:
        # The provisional 230 MiB limit is off the 16 MiB grid. Allow a small
        # increase only when the verified live limit can reach the full estimate.
        if not (running and actual==current and current<budget==wanted
                and pressure_ok()):return
    if actual and 192<=actual<=1024 and (actual==DEFAULT_CAP or actual%16==0):
        budget=max(budget,actual)
    candidate=memory_unit(base,budget)
    if candidate==old and current is not None:return
    # Record both digests before the atomic rename so a power cut can leave
    # either complete unit. The verified template is still required on recovery.
    hashes=[hashlib.sha256(candidate).hexdigest()]
    if old is not None and old!=candidate:hashes.append(hashlib.sha256(old).hexdigest())
    write_private(receipt,('\n'.join(hashes)+'\n').encode())
    require(not AG_UNIT.is_symlink() and (AG_UNIT.read_bytes() if AG_UNIT.exists() else None)==old,
            'AdGuard unit changed during memory review')
    if candidate==old:return
    write_atomic(AG_UNIT,candidate,0o644)
    if action=='recover':
        command('systemctl','daemon-reload')
        if running and current and actual==current:
            raise_live_cap(base,receipt,actual,budget)
    print(f'AdGuard · Configured limit {budget} MiB · Go target {go_target(budget)} MiB at startup')
    if budget<wanted:print('Warning · Limited RAM for list reloads. Review large or overlapping filters.')


# Keep this code in the verified LAN payload so older manager updaters can
# install it without extending their executable allowlist.
REGISTRY_URL='https://adguardteam.github.io/HostlistsRegistry/assets/filter_'
CACHE_MAX=128*MIB


def update_sources(raw):
    """Only public, canonical registry IDs qualify for background downloads."""
    ids,_=filter_inputs(raw)
    return registry_sources(raw,ids)


def registry_sources(raw,ids):
    if raw.lstrip().startswith('{'):
        data=json.loads(raw)
        hours=data['filtering']['filters_update_interval']
        rows=data['filters']
    else:
        section=''
        hours=None
        rows=[]
        for line in config_lines(raw):
            if section not in ('filtering','filters') and line.startswith(' '):continue
            if not line.strip() or line.lstrip().startswith('#'):continue
            if not line.startswith(' '):
                section,_,body=line.partition(':')
                if section=='filters' and body.strip():rows=json.loads(body)
                continue
            key=line.strip()
            if section=='filtering' and key.startswith('filters_update_interval:'):
                require(hours is None,'Duplicate schedule')
                hours=int(key.split(':',1)[1])
            if section!='filters':continue
            if key.startswith('- '):
                rows.append({})
                key=key[2:].strip()
            name,_,entry=key.partition(':')
            if name in ('id','enabled','url'):
                require(rows and name not in rows[-1],'Ambiguous filter entry')
                rows[-1][name]=entry.strip().strip('"') if name=='url' else json.loads(entry)
    require(type(hours) is int and 0<hours<=168,'No supported schedule')
    sources={}
    for row in rows:
        if not row['enabled']:continue
        match=re.fullmatch(re.escape(REGISTRY_URL)+r'([1-9][0-9]{0,7})\.txt',row['url'])
        require(match,'Use native updates for custom sources')
        sources[row['id']]=int(match[1])
    require(ids and list(sources)==ids and len(ids)<=256,'Use native updates for this layout')
    return hours*3600,sources


def cache_signature(folder,ids):
    result=[]
    require(not folder.is_symlink() and not folder.parent.is_symlink(),'Unexpected cache')
    for key in ids:
        path=folder/f'{key}.txt'
        meta=path.lstat()
        require(path.is_file() and not path.is_symlink() and 0<meta.st_size<=32*MIB,'Invalid filter')
        result.append((key,meta.st_ino,meta.st_size,meta.st_mtime_ns))
    return result


def cache_exchange(active,spare):
    """One same-filesystem exchange. Never expose a partial directory."""
    import ctypes
    swap=getattr(ctypes.CDLL(None,use_errno=True),'renameat2',None)
    require(swap is not None,'Atomic directory exchange unavailable')
    for path in (active,spare):
        require(path.is_dir() and not path.is_symlink(),'Invalid cache directory')
    if swap(-100,os.fsencode(active),-100,os.fsencode(spare),2):
        raise OSError(ctypes.get_errno(),'Cannot exchange filter cache')
    for folder in (active.parent,spare.parent):
        sync_dir(folder)


def sync_dir(folder):
    fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def canonical_block(block):
    """Only boundary whitespace, blank lines and leading markers need parsing."""
    if not block.endswith(b'\n') or block.startswith(b'\n') or b'\n\n' in block:
        return False
    for symbol in b'!#[< \t\r\v\f':
        if symbol not in block:continue
        marker=bytes((symbol,))
        if block.startswith(marker) or b'\n'+marker in block:return False
        if symbol in b' \t\r\v\f' and marker+b'\n' in block:return False
    return True


def list_digest(path):
    """Hash normalized rules in bounded blocks, preserving the per-line size limit."""
    digest=hashlib.sha256()
    count=0
    with path.open('rb') as f:
        for block in iter(lambda:f.read(65536),b''):
            if not block.endswith(b'\n'):
                # Only the last line can exceed the limit. Include its newline.
                remaining=block.rfind(b'\n')+1
                tail=f.readline(remaining+1)
                require(len(tail)<=remaining,'Invalid filter line')
                block+=tail
            require(b'\x00' not in block,'Invalid filter line')
            # Hosts files can also be hashed unchanged, including inline spaces.
            if canonical_block(block):
                digest.update(block)
                count+=block.count(b'\n')
                continue
            for line in block.split(b'\n'):
                stripped=line.strip()
                if not stripped or stripped.startswith((b'!',b'#',b'[')):continue
                require(not stripped.startswith(b'<'),'Invalid filter content')
                digest.update(stripped+b'\n')
                count+=1
    require(count>0,'No filter rules')
    return digest.hexdigest(),count


def registry_download(number,path,seconds):
    require(type(number) is int and 0<number<10**8,'Invalid registry number')
    url=f'{REGISTRY_URL}{number}.txt'
    with path.open('xb') as f:
        result=sp.run(['curl','-q','-fs','--noproxy','*','--proto','=https','--connect-timeout','6',
                       '--max-time',str(seconds),'--max-filesize',str(32*MIB),'-o',str(path),
                       '-w','%{http_code}',url],stdout=sp.PIPE,timeout=seconds+1,check=True)
        require(result.stdout==b'200' and 1024<=path.stat().st_size<=32*MIB,'Incomplete download')
        os.fsync(f.fileno())


def service_action(verb):
    require(verb in ('start','stop'),'Invalid filter operation')
    sp.run(['systemctl',verb,AG_UNIT.name],check=True,timeout=35)


def filters_ready():
    port=int((D/'ports.conf').read_text().split()[0]) if (D/'ports.conf').exists() else 1053
    deadline=time.monotonic()+26
    while time.monotonic()<deadline:
        try:
            for _ in range(2):
                for tcp in (False,True):probe('127.0.0.1',port,tcp)
                time.sleep(.5)
            return True
        except (ValueError,OSError):time.sleep(.6)
    return False


def cache_paths():
    active=D/'agh/data/filters'
    root=D/'filter-recovery'
    require(not any(p.is_symlink() for p in (D/'agh',active.parent,active,root)),'Unexpected cache path')
    root.mkdir(mode=0o700,exist_ok=True)
    return active,root


def generation(path,key):
    # Overlay mounts can change inode numbers across renames. Use one changed
    # list as a witness to the atomic exchange, independent of mount layout.
    require(type(key) is int and key>0 and path.is_dir() and not path.is_symlink(),'Invalid cache ID')
    item=path/f'{key}.txt'
    require(not item.is_symlink() and item.is_file() and item.stat().st_size<=32*MIB,'Invalid filter')
    digest=hashlib.sha256()
    with item.open('rb') as f:
        for chunk in iter(lambda:f.read(65536),b''):digest.update(chunk)
    return digest.hexdigest()


def swapped(active,spare,record):
    before,after=record['old'],record['new']
    first=generation(active,record['key'])
    second=generation(spare,record['key'])
    require(before!=after and {first,second}=={before,after},'Check filter directories')
    return first==after


def finish_cache(active,root,record,rollback):
    spare=root/'next'
    switched=swapped(active,spare,record)
    require(rollback or switched,'Unconfirmed filter exchange')
    if rollback and switched:
        cache_exchange(active,spare)
    if rollback:
        # Keep the recovered generation fresh for the next native update cycle.
        if switched and record.get('files'):
            for key in record['files']:
                require(type(key) is int and key>0,'Invalid cache ID')
                item=active/f'{key}.txt'
                if item.is_file() and not item.is_symlink():os.utime(item,None,follow_symlinks=False)
        write_private(root/'warning',b'Previous filters restored. Review list sizes and available memory.\n')
    (root/'pending').unlink()
    sync_dir(root)


class FilterRestartError(RuntimeError):
    """A failed restart is not optional maintenance, even without a journal."""


def restart_after_filters():
    try:service_action('start')
    except (OSError,sp.SubprocessError) as err:
        raise FilterRestartError('AdGuard restart failed after filter maintenance') from err


def repair_cache():
    """Recover an interrupted swap before normal service recovery."""
    pending=D/'filter-recovery/pending'
    if not os.path.lexists(pending):return
    active,root=cache_paths()
    require(not pending.is_symlink() and pending.is_file() and pending.stat().st_size<=65536,
            'Invalid filter journal')
    record=json.loads(pending.read_text())
    swapped(active,root/'next',record)
    try:
        service_action('stop')
        finish_cache(active,root,record,True)
    finally:restart_after_filters()


def activate_cache(active,root,signature,sources,raw):
    """Retry a cold start once before restoring the complete previous set."""
    spare=root/'next'
    config=D/'agh/AdGuardHome.yaml'
    def unchanged():
        require(cache_signature(active,sources)==signature and not config.is_symlink() and
                config.is_file() and config.stat().st_size<=2*MIB and config.read_text(encoding='utf-8')==raw,
                'Settings or filters changed')
    # Do not stop a healthy resolver for edits made during the download.
    # Check again once it has stopped to catch edits in the intervening window.
    unchanged()
    for key in sources:
        if os.path.samefile(active/f'{key}.txt',spare/f'{key}.txt'):continue
        before=generation(active,key)
        after=generation(spare,key)
        if before!=after:break
    else:raise ValueError('No changed filters')
    record={'old':before,'new':after,'files':list(sources),'key':key}
    sync_dir(spare)
    pending=root/'pending'
    journal=json.dumps(record).encode()
    require(not os.path.lexists(pending),'Unfinished refresh')
    published=False
    try:
        service_action('stop')
        unchanged()
        # A native refresh during stop can invalidate the old generation.
        # Publish only a rechecked pair, before attempting the atomic swap.
        write_atomic(pending,journal,0o600,exclusive=True)
        published=True
        sync_dir(root)
    except Exception:
        try:
            if published and pending.is_file() and not pending.is_symlink() and snapshot_matches(pending,(journal,)):
                pending.unlink()
                sync_dir(root)
        finally:restart_after_filters()
        raise
    try:
        cache_exchange(active,spare)
        for _ in range(2):
            service_action('start')
            if filters_ready():
                finish_cache(active,root,record,False)
                (root/'warning').unlink(missing_ok=True)
                return
            service_action('stop')
        raise RuntimeError('Filter validation failed twice')
    except Exception:
        if pending.exists():
            try:repair_cache()
            except Exception:
                restart_after_filters()
                raise
        raise


def pressure_ok():
    try:
        text=Path('/proc/pressure/memory').read_text()
        return float(text.split('full avg10=')[1].split()[0])<1.0
    except (OSError,ValueError,IndexError):return False


def prepare_cache(active,root,sources,signature,due,download,*,reserve=0):
    import shutil
    spare=root/'next'
    pending=root/'pending'
    require(not spare.is_symlink() and not pending.exists() and not pending.is_symlink(),'Unfinished refresh')
    if spare.exists():shutil.rmtree(spare)
    spare.mkdir(mode=0o700)
    keep=False
    try:
        changed=stage_filters(active,spare,sources,signature,due,download)
        if changed and reserve:
            require(pressure_ok() and memory_capacity()[1]>=reserve,'Low memory')
        keep=changed
        return keep
    finally:
        # A failed transfer can leave up to a full cache on flash. Never
        # discard either generation once recovery has been journaled.
        if not keep and not pending.exists() and not pending.is_symlink():
            shutil.rmtree(spare)


def stage_filters(active,spare,sources,signature,due,download):
    changed=False
    deadline=time.monotonic()+55
    total=0
    for path in active.iterdir():
        require(re.fullmatch(r'[1-9][0-9]{0,18}\.txt',path.name) and not path.is_symlink()
                and path.is_file(),'Use native refresh for unknown files')
        key=int(path.stem)
        dest=spare/path.name
        if key in due:
            seconds=min(25,int(deadline-time.monotonic()))
            require(seconds>0 and pressure_ok(),'Refresh deferred')
            download(sources[key],dest,seconds)
            before,old_count=list_digest(path)
            after,count=list_digest(dest)
            require(old_count//2<=count<=2*old_count+1000,'Large change in rule count')
            changed |= before!=after
        else:os.link(path,dest)
        total+=dest.stat().st_size
        require(total<=CACHE_MAX,'Filter cache too large')
    require(cache_signature(active,sources)==signature,'Filter cache changed')
    cache_signature(spare,sources)
    return changed


def cache_weight(active,root,signature,size):
    """Count lines once per generation. Dense domain lists can be small on disk."""
    key=hashlib.sha256(repr(signature).encode()).hexdigest()
    stats=root/'weight'
    require(not stats.is_symlink(),'Unexpected cache metadata')
    if stats.is_file() and stats.stat().st_size<120:
        parts=stats.read_text().split()
        if len(parts)==2 and parts[0]==key and parts[1].isdecimal():
            return max(size,24*int(parts[1]))
    lines=0
    for fid,_,_,_ in signature:
        with (active/f'{fid}.txt').open('rb') as f:
            for chunk in iter(lambda:f.read(65536),b''):lines+=chunk.count(b'\n')
    write_private(stats,f'{key} {lines}\n'.encode())
    return max(size,24*lines)


def filter_cooldown(path,seconds,content):
    """Restart a private timer once after the gateway clock moves backwards."""
    import stat
    try:info=path.lstat()
    except FileNotFoundError:return False
    require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==os.geteuid(),
            'Unexpected filter timer')
    age=time.time()-info.st_mtime
    if age<0:write_private(path,content)
    return age<seconds


def safe_to_shrink(group,normal):
    return (int((group/'memory.current').read_text())<=(normal-64)*MIB and
            int((group/'memory.swap.current').read_text())<=MIB)


def review_cache():
    """Run after a healthy check under the manager lock. Preserve native settings."""
    home=D/'agh'
    had_window=(D/'filter-recovery/window').exists()
    if had_window and pressure_ok():
        total,available,anon,actual=memory_capacity()
        if actual:review_headroom(cache_paths()[1],actual,total,available,anon,False)
    raw,enabled,size,missing=filter_snapshot(home)
    if not enabled or missing or size>CACHE_MAX:return
    try:interval,sources=registry_sources(raw,enabled)
    except (KeyError,TypeError,ValueError,AttributeError):return
    active,root=cache_paths()
    signature=cache_signature(active,sources)
    now=time.time()
    due={key for key,_,_,stamp in signature if 120<stamp/1e9+interval-now<=900}
    if not due:return
    total,available,anon,actual=memory_capacity()
    if not actual or not pressure_ok():return
    size=cache_weight(active,root,signature,size)
    need,budget=memory_plan(total,available,anon,size,0)
    stage=size>=21*MIB or (size>=14*MIB and need>budget)
    if not had_window and not stage:review_headroom(root,actual,total,available,anon,True)
    if not stage:return
    reserve=max(300,min(1024,total//8))
    if available<reserve or budget<224:return
    import shutil
    if shutil.disk_usage(root).free<2*CACHE_MAX+64*MIB:return
    last=root/'attempt'
    if filter_cooldown(last,1800,b'1\n'):return
    write_private(last,b'1\n')
    if not prepare_cache(active,root,sources,signature,due,registry_download,reserve=reserve):return
    activate_cache(active,root,signature,sources,raw)
    print('AdGuard · Staged filters verified')


def review_headroom(root,actual,total,available,anon,near):
    """Borrow up to 64 MiB from safe headroom for one native update window."""
    state=root/'window'
    base=(D/'adguard.service').read_bytes()
    receipt=D/'adguard-memory.sha256'
    normal=managed_cap(base,AG_UNIT.read_bytes(),receipt)
    group=SLICE/AG_UNIT.name
    require(not state.is_symlink() and not group.is_symlink(),'Unexpected memory path')
    if state.exists():
        raw=_ag6_read(state,128,private=True)
        saved,peak=json.loads(raw)
        require(type(saved) is int and type(peak) is int,'Invalid filter window')
        if saved!=normal or actual==normal:
            state.unlink()
            return
        if actual!=peak or not normal<peak<=normal+64:return
        if filter_cooldown(state,5400,raw) or not safe_to_shrink(group,normal):return
        target=normal
    else:
        if not near or actual!=normal:return
        _,target=memory_plan(total,available,anon,CACHE_MAX,0)
        target=min(target,normal+64)
        if target<normal+16:return
        write_private(state,json.dumps([normal,target]).encode())
    props=dict(line.split('=',1) for line in command('systemctl','show','-p',
        'ActiveState,ControlGroup,FragmentPath,DropInPaths,NeedDaemonReload',AG_UNIT.name).splitlines())
    require(props.get('ActiveState')=='active' and props.get('NeedDaemonReload')=='no' and
            props.get('FragmentPath')==str(AG_UNIT) and props.get('DropInPaths')=='' and
            props.get('ControlGroup')=='/system.slice/'+AG_UNIT.name and
            not AG_UNIT.is_symlink() and AG_UNIT.read_bytes()==memory_unit(base,normal),
            'Unexpected AdGuard service')
    with os.fdopen(os.open(group/'memory.max',os.O_RDWR|os.O_NOFOLLOW),'r+b',buffering=0) as f:
        require(f.read(64).strip()==str(actual*MIB).encode(),'Service limit changed')
        # A filter reload may have started while systemd answered.
        if target<actual and not safe_to_shrink(group,normal):return
        f.seek(0)
        value=str(target*MIB).encode()
        require(f.write(value)==len(value),'Incomplete limit write')
    require(memory_capacity()[-1]==target,'Limit not applied')
    if target==normal:state.unlink()


def _ag6_read(path,limit=16384,*,optional=False,private=False):
    """Read only manager-owned regular files. Never follow links or block on a FIFO."""
    import stat
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        if optional:return None
        raise
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1 and
                not st.st_mode & (0o077 if private else 0o022) and st.st_size<=limit,
                'Unsafe AdGuard settings file')
        data=f.read(st.st_size+1)
        require(len(data)==st.st_size,'AdGuard settings changed during inspection')
        return data


def _ag6_json(raw):
    def unique(pairs):
        obj=dict(pairs)
        require(len(pairs)==len(obj),'Duplicate AdGuard setting')
        return obj
    def invalid(_):
        raise ValueError('Invalid numeric setting')
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)


def _ag6_scope(raw):
    if raw is None:return [],[]
    rows=ipv6_validate(_ag6_json(raw))
    addresses=[ip.IPv6Interface(row['address']) for row in rows]
    hosts=['::1']+[str(a.ip) for a in addresses]
    clients=['::1/128']+[str(a.network) for a in addresses]
    return hosts,clients


def _ag6_base(selection):
    ports=_ag6_read(D/'ports.conf').split()
    require(len(ports)==3 and all(p.isdigit() and 1024<=int(p)<=65535 for p in ports) and
            len(set(map(int,ports)))==3,'Invalid AdGuard ports')
    primary=_ag6_read(D/'address').split()
    require(len(primary)==1,'Expected one primary LAN')
    addresses=[ip.IPv4Interface(s.decode()) for s in primary+(_ag6_read(D/'extra-lans',optional=True) or b'').split()]
    networks=[a.network for a in addresses]
    require(len(addresses)<=16 and all(any(a.network.subnet_of(p) for p in PRIVATE) and
            a.network.prefixlen<=30 and a.ip not in (a.network.broadcast_address,a.network.network_address) and
            sum(n.overlaps(a.network) for n in networks)==1 for a in addresses),'Invalid AdGuard LANs')
    saved=_ag6_read(D/'allowed-dns',optional=True)
    sources=networks if saved is None else [ip.IPv4Network(s.decode()) for s in saved.split()]
    require(sources and len(set(sources))==len(sources) and
            all(n.prefixlen>=16 and any(n.subnet_of(net) for net in networks) for n in sources),
            'Invalid AdGuard sources')
    if selection:
        rows=_ag6_json(_ag6_read(D/'lan.json'))
        full={row['dev'] for row,(a,n) in zip(rows,validate(rows))
              if row['zone']!='UBIOS_GUEST_LOCAL_USER' and a in addresses and n==a.network and n in sources}
        require(all(r['dev'] in full for r in _ag6_json(selection)),'Select a full filtered LAN first')
    return int(ports[0]),['127.0.0.1']+[str(a.ip) for a in addresses],['127.0.0.1/32']+list(map(str,sources))


def _ag6_fields(raw,start,end,indent):
    """Offsets only. Accept the installer's YAML and AdGuard's canonical plain keys."""
    fields={}
    previous=None
    for hit in re.compile(rb'^'+indent+rb'(?=[^ #\r\n])',re.M).finditer(raw,start,end):
        key=re.compile(rb'[a-z][a-z0-9_]*:').match(raw,hit.end(),end)
        require(key is not None,'Unsupported AdGuard YAML key')
        name=key.group()[:-1].decode()
        require(name not in fields,'Duplicate AdGuard YAML key')
        if previous:fields[previous][1]=hit.start()
        fields[name]=[key.end(),end]
        previous=name
    return fields


def _ag6_patch(raw,old,new,*,restoring=False,restore_empty=False,wireguard=False):
    """Only edit the two managed DNS lists. All other YAML bytes remain intact."""
    # Both features share exactly one allowlist. Only the selected feature's
    # entries may change. WireGuard never adds a listener or a dashboard IP.
    port,hosts,clients=_ag6_base(None if restoring or wireguard else new)
    if wireguard:
        extra6=_ag6_scope(_ag6_read(D/'lan6.json',4096,optional=True))
        hosts.extend(extra6[0])
        clients.extend(extra6[1])
        before=[],wg_sources(old)
        after=[],wg_sources(new)
    else:
        clients.extend(wg_sources(_ag6_read(D/'wg-dns.json',4096,optional=True)))
        before=_ag6_scope(old)
        after=_ag6_scope(new)
    names=('bind_hosts','allowed_clients')
    activating=bool(new) and not restoring and (not wireguard or bool(after[1]))
    document=None
    if raw.lstrip().startswith(b'{'):
        document=_ag6_json(raw)
        dns=document['dns']
        require(type(document['schema_version']) is int and document['schema_version']==35 and
                isinstance(dns,dict),'Unsupported AdGuard settings')
        if activating and 'tls' in document:
            require(document['tls']['enabled'] is False,'Custom AdGuard TLS listeners detected')
    else:
        require(not re.search(rb'\r(?!\n)|\x00|^ *\t',raw,re.M),'Unsupported AdGuard YAML')
        top=_ag6_fields(raw,0,len(raw),b'')
        start,end=top['dns']
        require(raw[slice(*top['schema_version'])].strip()==b'35' and
                raw[start:start+1] in (b'\n',b'\r'),'Unsupported AdGuard schema')
        # DoT, DoQ and DNSCrypt would inherit bind_hosts on additional ports.
        if activating and 'tls' in top:
            a,b=top['tls']
            tls=_ag6_fields(raw,a,b,b'  ')
            require(raw[a:a+1] in (b'\n',b'\r') and raw[slice(*tls['enabled'])].strip()==b'false',
                    'Custom AdGuard TLS listeners detected')
        fields=_ag6_fields(raw,start,end,b'  ')
        dns={}
        policy=('serve_plain_dns','disallowed_clients','aaaa_disabled','use_dns64') if activating else ()
        if restore_empty and not activating:policy=('disallowed_clients',)
        for name in (*names,'port',*policy):
            if name not in fields:continue
            chunk=raw[slice(*fields[name])]
            require(len(chunk)<=16384,'Unrecognized DNS setting')
            if name in names and chunk.startswith((b'\n',b'\r\n')):
                dns[name]=[]
                for line in chunk.splitlines()[1:]:
                    item=re.fullmatch(rb"""    - (['"]?)([0-9a-fA-F.:/]+)\1""",line)
                    require(item is not None,'Unsupported DNS list item')
                    dns[name].append(item[2].decode())
            else:
                dns[name]=_ag6_json(chunk)
    require(type(dns['port']) is int and dns['port']==port,'Unexpected AdGuard DNS port')
    if activating:
        require(dns.get('serve_plain_dns',True) is True and dns.get('disallowed_clients',[])==[] and
                (wireguard or (dns.get('aaaa_disabled',False) is False and dns.get('use_dns64',False) is False)),
                'Custom AdGuard DNS policy detected')
    changes={}
    for name,base,prior,desired in zip(names,(hosts,clients),before,after):
        values=dns[name]
        # An empty allowlist with no deny rules permits every client. Only
        # narrow it to the saved scope, never replace a custom policy.
        if (restore_empty and old==new and name=='allowed_clients' and values==[]
                and dns.get('disallowed_clients')==[]):
            changes[name]=base+desired
            continue
        require(isinstance(values,list) and all(isinstance(s,str) for s in values) and
                sorted(values)==sorted(base+prior),'Custom AdGuard listener or access list detected')
        if prior!=desired:
            changes[name]=[v for v in values if v in base]+desired
    if not changes:return raw
    if document is not None:
        dns.update(changes)
        return json.dumps(document,ensure_ascii=False,allow_nan=False).encode()+b'\n'
    for name in sorted(changes,key=fields.get,reverse=True):
        a,b=fields[name]
        newline=b'\r\n' if raw[b-2:b]==b'\r\n' else b'\n' if raw[b-1:b]==b'\n' else b''
        if raw[a:a+1] in (b'\r',b'\n'):
            value=b''.join((newline or b'\n')+b'    - '+v.encode() for v in changes[name])
        else:
            value=b' '+json.dumps(changes[name]).encode()
        raw=raw[:a]+value+newline+raw[b:]
    return raw


def _ag6_replace(path,previous,data):
    if previous==data:return
    require(_ag6_read(path,16*1024**2,optional=True)==previous,'AdGuard files changed during the operation')
    if data is None:path.unlink()
    else:write_private(path,data)
    sync_dir(path.parent)


def _ag6_settings(action,args,*,wireguard=False):
    """The manager holds the service lock and stops AdGuard for stage and recovery."""
    import stat
    config=D/'agh/AdGuardHome.yaml'
    scope=D/('wg-dns.json' if wireguard else 'lan6.json')
    journal=D/('wg-dns-pending' if wireguard else 'ipv6-pending')
    def patch(raw,old,new,**kwargs):
        return _ag6_patch(raw,old,new,wireguard=wireguard,**kwargs)
    for folder in (D,config.parent):
        st=folder.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o022,
                'Unsafe AdGuard directory')
    require(action in ('check','stage','verify','commit','pending','rollback','recover') and
            len(args)==int(action in ('check','stage')),'Invalid IPv6 operation')
    pending=os.path.lexists(journal)
    if action=='pending':
        print('yes' if pending else 'no')
        return
    if not pending and action in ('recover','rollback'):return
    raw=_ag6_read(config,16*1024**2)
    current=_ag6_read(scope,4096,optional=True)
    if action=='verify' and not pending:
        patch(raw,current,current)
        return
    if action in ('check','stage'):
        require(not pending and not os.path.lexists(D/('ipv6-pending' if wireguard else 'wg-dns-pending')),
                'A DNS operation is pending recovery')
        require(len(args[0])<=4096,'IPv6 selection too large')
        plan=_ag6_json(args[0])
        proposed=None if plan==[] else json.dumps(plan,separators=(',',':')).encode()
        require(plan is not None,'Invalid IPv6 plan')
        changed=patch(raw,current,proposed)
        require(len(changed)<=16*1024**2,'AdGuard configuration too large')
        if action=='check':return
        header=json.dumps([1,current.decode() if current else None,proposed.decode() if proposed else None,
                           hashlib.sha256(changed).hexdigest()]).encode()+b'\n'
        digest=hashlib.sha256(header)
        digest.update(raw)
        write_private(journal,[digest.hexdigest().encode()+b'\n',header,raw])
        sync_dir(D)
        _ag6_replace(config,raw,changed)
        _ag6_replace(scope,current,proposed)
        return
    require(pending,'No pending IPv6 operation')
    saved=_ag6_read(journal,16*1024**2+32768,private=True)
    checksum,header,original=saved.split(b'\n',2)
    del saved
    digest=hashlib.sha256(header+b'\n')
    digest.update(original)
    require(digest.hexdigest().encode()==checksum,'Damaged IPv6 recovery record')
    version,prior,staged,after=_ag6_json(header)
    old=prior.encode() if prior is not None else None
    new=staged.encode() if staged is not None else None
    require(version==1 and current in (old,new),'IPv6 selection changed outside the manager')
    if action in ('verify','commit'):
        require(current==new,'Incomplete IPv6 operation')
        patch(raw,new,new)
        if action=='verify':return
    else:
        if wireguard and current is not None:
            # A stop may have occurred after the new guards were installed.
            wg_cleanup(wg_decode(current),guards=True)
        # AdGuard can legitimately reserialize YAML when started. Reverse only
        # our two fields if the user or AdGuard has changed anything else.
        if hashlib.sha256(raw).hexdigest()==after:
            restored=original
        elif raw==original:
            restored=raw
        else:
            try:restored=patch(raw,new,old,restoring=True)
            except ValueError:restored=patch(raw,old,old,restoring=True)
        _ag6_replace(config,raw,restored)
        _ag6_replace(scope,current,old)
    journal.unlink()
    sync_dir(D)


def ipv6_settings(action,*args):
    try:
        return _ag6_settings(action,args)
    except (ValueError,TypeError,KeyError,AttributeError,RecursionError,OverflowError,OSError):
        # Never pass parser diagnostics or snippets of a settings file to the UI.
        raise ValueError('Cannot safely apply IPv6. Check the AdGuard settings, selected LANs and recovery state.') from None


def dns_journal(action):
    """Make the LAN selection durable before the corresponding IPv6 listener change."""
    prior,accepted=D/'dns-previous',D/'dns-accepted'
    require(not prior.is_symlink() and not accepted.is_symlink(),'Unexpected DNS recovery link')
    if action=='begin':
        data=_ag6_read(FILE)
        validate(_ag6_json(data))
        require(not prior.exists() and not accepted.exists(),'Unfinished DNS change')
        write_private(prior,data)
    elif action=='accept':
        # Write this only after checking both families and the staged settings.
        ipv6_settings('verify')
        write_private(accepted,b'1\n')
    elif action=='restore':
        data=_ag6_read(prior,private=True)
        validate(_ag6_json(data))
        require(not FILE.is_symlink(),'Unexpected DNS selection link')
        write_private(FILE,data)
        sync_dir(D)
        prior.unlink()
    elif action=='finish':
        if prior.exists():
            prior.unlink()
            sync_dir(D)
        accepted.unlink(missing_ok=True)
    else:raise ValueError('Unknown DNS recovery action')
    sync_dir(D)


def ipv6_deferred(port):
    previous,oldport,saved,clean=_ag6_json(_ag6_read(D/'ipv6-deferred',8192,private=True))
    ipv6_validate(saved)
    require(isinstance(previous,str) and type(clean) is bool and type(oldport) is int and port==oldport,'IPv6 listener port changed')
    return previous,saved,clean


def ipv6_resume(action):
    """Resume only previously active bridges after delayed addressing or renumbering."""
    deferred=D/'ipv6-deferred'
    if action!='cleanup':fingerprint=hashlib.sha256(_ag6_read(FILE)).hexdigest()
    port=int(_ag6_read(D/'ports.conf').split()[0])
    active=os.path.lexists(D/'lan6.json')
    if action=='defer':
        saved=ipv6_saved()
        write_private(deferred,json.dumps([fingerprint,port,saved,False]).encode())
        sync_dir(D)
        return
    require(action in ('plan','cleanup','missing'),'Unknown IPv6 recovery action')
    if active:
        if action=='cleanup':return
        saved=ipv6_saved()
    else:
        previous,saved,clean=ipv6_deferred(port)
        if action=='cleanup':
            if not clean:
                ipv6_backend()
                ipv6_cleanup(saved,port,guards=True)
                write_private(deferred,json.dumps([previous,port,saved,True]).encode())
                sync_dir(D)
            return
        if fingerprint!=previous:return
    links,wan=ipv6_links()
    candidates=[ipv6_address(row['dev'],links,wan) for row in saved]
    if action=='missing':
        if any(reason=='missing' for _,reason in candidates):print('yes')
        return
    if any(reason!='ready' for _,reason in candidates):return
    if active and all(x['address']==a for x,(a,_) in zip(saved,candidates)):return
    # Ignore newly discovered networks. UI selections are the only way to widen scope.
    rows=_ag6_json(_ag6_read(FILE))
    report=ipv6_inventory(rows,saved if active else [],port,reselect=True)
    enabled={entry['dev']:entry['address'] for entry in report['networks'] if entry['reason']=='ready'}
    if not all(enabled.get(r['dev'])==addr for r,(addr,_) in zip(saved,candidates)):return
    plan=ipv6_plan([r['dev']+'='+addr for r,(addr,_) in zip(saved,candidates)],report)
    print(json.dumps(plan,separators=(',',':')))


def ipv6_worker(parent_net):
    """Test a disposable copy using loopback, without access to the live profile."""
    import tempfile
    require(os.geteuid()!=0 and parent_net.isdecimal() and
            os.stat('/proc/self/ns/net').st_ino!=int(parent_net) and
            not os.access(D.parent,os.X_OK),'A separate unprivileged network is required')
    # Some kernels create down, unaddressed VTI placeholders in every new netns.
    links=json.loads(command('ip','-j','addr','show'))
    require([r['ifname'] for r in links if 'UP' in r['flags'] or r['addr_info']]==['lo']
            and not command('ip','-4','route','show').strip()
            and not command('ip','-6','route','show','default').strip(),'Only loopback may be active')
    sample={'http':{'address':'127.0.0.1:13000'},'users':[],'schema_version':35,
            'dhcp':{'enabled':False},'dns':{'bind_hosts':['127.0.0.1','::1'],
            'allowed_clients':['127.0.0.1/32','::1/128'],'port':1053,
            'upstream_dns':['[::1]:53'],'ratelimit':0,'use_private_ptr_resolvers':False},
            'filtering':{'protection_enabled':True,'filtering_enabled':True,
                         'filters_update_interval':0,'blocking_mode':'default'},
            'filters':[],'user_rules':['||dns-healthcheck.test^']}
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
        config=Path(tmp)/'AdGuardHome.yaml'
        config.write_text(json.dumps(sample))
        with sp.Popen([str(Path(__file__).with_name('AdGuardHome')),'-c',str(config),
                       '-w',tmp,'--no-check-update'],cwd=tmp,stdin=sp.DEVNULL,
                      stdout=sp.DEVNULL,stderr=sp.DEVNULL) as child:
            try:
                end=time.monotonic()+18
                while time.monotonic()<end:
                    require(child.poll() is None,'Private DNS service stopped')
                    try:
                        for family in ('127.0.0.1','::1'):
                            for tcp in (False,True):probe(family,1053,tcp)
                        return
                    except (OSError,ValueError):
                        time.sleep(.25)
                raise ValueError('Private DNS test timed out')
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:child.wait(timeout=4)
                    except sp.TimeoutExpired:child.kill()


# WireGuard remote access is separate from the LAN inventory. Keep this in
# lan.py so an installed manager can upgrade its existing offline template.
WG_SERVER=re.compile(r'wgsrv[0-9]{1,10}')
WG_ZONE='UBIOS_VPN_LOCAL_USER'
WG_HONEYPOT='UBIOS_HONEYPOT_FILTER'
WG_DECOY='HONEYPOT_INPUT'


def wg_address(value):
    a=ip.IPv4Interface(value)
    require(str(a)==value and 16<=a.network.prefixlen<=30 and
            any(a.network.subnet_of(n) for n in PRIVATE) and
            a.ip not in (a.network.network_address,a.network.broadcast_address),
            'Unsupported WireGuard server address')
    return a


def wg_decode(raw,*,include_paused=False):
    if raw is None:return []
    rows=_ag6_json(raw)
    paused=isinstance(rows,dict) and set(rows)=={'paused'}
    if paused:rows=rows['paused']
    require(isinstance(rows,list) and 1<=len(rows)<=8,'Check the saved WireGuard servers')
    devices=set()
    networks=[]
    for row in rows:
        require(isinstance(row,dict) and set(row)=={'dev','addr','id'} and
                all(isinstance(v,str) for v in row.values()) and WG_SERVER.fullmatch(row['dev']) and
                re.fullmatch('[a-f0-9]{64}',row['id']),'Invalid WireGuard server')
        a=wg_address(row['addr'])
        require(row['dev'] not in devices and not any(a.network.overlaps(n) for n in networks),
                'Overlapping or duplicate WireGuard servers')
        devices.add(row['dev'])
        networks.append(a.network)
    require(len({r['id'] for r in rows})==len(rows),'Duplicate WireGuard selection')
    return rows if include_paused or not paused else []


def wg_saved(*,include_paused=False):
    return wg_decode(_ag6_read(D/'wg-dns.json',4096,optional=True,private=True),include_paused=include_paused)


def wg_sources(raw):
    if raw is None:return []
    addresses=_ag6_read(D/'address').split()+(_ag6_read(D/'extra-lans',optional=True) or b'').split()
    lans=[ip.IPv4Interface(a.decode()).network for a in addresses]
    networks=[wg_address(r['addr']).network for r in wg_decode(raw)]
    require(not any(a.overlaps(b) for a in lans for b in networks),'WireGuard overlaps a local network')
    return list(map(str,networks))


def wg_device(r):
    return (WG_SERVER.fullmatch(r.get('ifname','')) and
            r.get('linkinfo',{}).get('info_kind')=='wireguard' and
            link_up(r) and 'POINTOPOINT' in r['flags'])


def wg_inventory():
    """Never infer a server from a subnet, a key, or a WireGuard-like name alone."""
    links=json.loads(command('ip','-j','-d','-4','addr','show'))
    if not any(wg_device(r) for r in links):return []
    routes=json.loads(command('ip','-j','-4','route','show','table','all'))
    defaults=set()
    for r in routes:
        if r.get('dst') not in ('default','0.0.0.0/0'):continue
        if r.get('type') in ('throw','prohibit','blackhole','unreachable'):continue
        hops=r.get('nexthops',r.get('multipath',[r]))
        if not hops or not all(n.get('dev') for n in hops):return []
        if r.get('dev'):defaults.add(r['dev'])
        defaults.update(n['dev'] for n in hops)
    addresses={}
    for rec in links:
        addrs=[ip.IPv4Interface(f"{a['local']}/{a['prefixlen']}") for a in rec.get('addr_info',())
               if a.get('family')=='inet']
        require(rec['ifname'] not in addresses,'Ambiguous local interfaces')
        addresses[rec['ifname']]=addrs
    primary=ip.IPv4Interface(_ag6_read(D/'address').decode().strip())
    owners=[r for r in links for a in addresses[r['ifname']] if a.ip==primary.ip]
    if (len(owners)!=1 or primary not in addresses[owners[0]['ifname']] or
            owners[0]['ifname'] in defaults or not link_up(owners[0]) or
            'POINTOPOINT' in owners[0].get('flags',()) or
            owners[0].get('linkinfo',{}).get('info_kind')=='wireguard'):return []
    found=[]
    for rec in links:
        dev=rec['ifname']
        if not wg_device(rec) or dev in defaults or len(addresses[dev])!=1:continue
        try:
            a=wg_address(str(addresses[dev][0]))
            if any(a.network.overlaps(b.network) for name,group in addresses.items()
                   for b in group if name!=dev):continue
            # Reading only the public key prevents another server inheriting
            # this grant if its interface name and subnet are reused.
            public=command('wg','show',dev,'public-key').strip()
            if not re.fullmatch('[A-Za-z0-9+/]{43}=',public):continue
            identity=hashlib.sha256(f'{dev} {a} {public}'.encode()).hexdigest()
            found.append(dict(dev=dev,addr=str(a),id=identity))
        except V6_FAILURES:continue
    return sorted(found,key=lambda r:r['dev'])


def wg_filter(listing):
    prefixes=('-A '+HOOK+' ','-A '+WG_ZONE+' ','-A INPUT ','-A UBIOS_INPUT_JUMP ')
    # Include the child rules in the watchdog fingerprint. Their destinations
    # can change while every parent jump remains identical.
    if '-A '+WG_HONEYPOT+' ' in listing:
        prefixes+=('-A '+WG_HONEYPOT+' ','-A '+WG_DECOY+' ')
    lines=listing.splitlines()
    result=[tokens(line) for line in lines if line.startswith(prefixes)]
    children={r[3] for r in result if len(r)==4 and r[1]=='INPUT' and r[2]=='-j'
              and r[3] not in ('ALIEN','UBIOS_INPUT_JUMP',HOOK)}
    if '-A UBIOS_INPUT_GEOIP_PRECHK ' in listing:children.add('UBIOS_INPUT_GEOIP_PRECHK')
    if children:
        result.extend(tokens(line) for line in lines if line.startswith('-A ') and
                      line.split(' ',2)[1] in children and not line.startswith(prefixes))
    return result


def wg_tor_set(entries):
    """Match only the native source-only jump. Listed sources keep native DNS
    and the original destination even when the child uses a destination exception.
    Never copy the set contents or infer a permit from a chain name.
    """
    if not any(r==['-A','INPUT','-j','TOR'] for r in entries):return ''
    links=rules('filter','TOR',entries)
    if len(links)==1:
        rule=links[0]
        if (len(rule)==7 and rule[:3]==['-m','set','--match-set']
                and rule[3] in ('TOR','TOR4') and rule[4:]==['src','-j','TORLOGNDROP']):
            return rule[3]
    return ''


def wg_early_hook(parent,rule,entries,scope):
    """Check one pre-hook, including all its rules in the watchdog fingerprint."""
    if len(rule)!=2 or rule[0]!='-j':return False
    name=rule[1]
    if parent=='INPUT' and name=='TOR':
        source=wg_tor_set(entries)
        if source:
            require(set_type(source) in ('hash:ip','hash:net'),
                    'Unsupported VPN input policy · TOR source set unavailable or unsupported.')
            return True
    if parent=='UBIOS_INPUT_JUMP' and name!='UBIOS_INPUT_GEOIP_PRECHK':return False
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,28}',name) or name in ('INPUT',HOOK,WG_ZONE,'UBIOS_INPUT_JUMP'):return False
    child=rules('filter',name,entries)
    if not 1<=len(child)<=64:return False
    for part in child:
        if part==['-j','RETURN']:continue
        # Tailscale source exemptions and anti-spoofing rules see unchanged
        # client addresses and interfaces on either side of DNS translation.
        if (len(part)==7 and part[0]=='-s' and part[2:6]==['!','-i','tailscale0','-j']
                and part[-1] in ('RETURN','DROP')):
            try:ip.IPv4Network(part[1])
            except ValueError:return False
            continue
        if not wg_policy_safe(part,scope):return False
    return True


def wg_firewall():
    entries=wg_filter(ipt('filter','-S'))
    nat=ipt('nat','-S')
    order=[tokens(line) for line in nat.splitlines() if line.startswith('-A PREROUTING ')]
    return entries,order,ipv6_nat_paths(nat)


def wg_sockets():
    out=command('ss','-H','-4','-lntu')
    return {(r[0],r[4]) for line in out.splitlines() if len(r:=line.split())>=5}


def wg_marked_only(fields):
    for i,token in enumerate(fields):
        if (token=='--mark' and i>=2 and fields[i-2:i]==['-m','mark'] and i+1<len(fields)
                and (i==2 or fields[i-3]!='!') and re.fullmatch(r'0x[0-9a-f]+(/0x[0-9a-f]+)?',fields[i+1])):
            number,_,mask=fields[i+1].partition('/')
            if int(number,16)&int(mask or 'ffffffff',16):return True
    return False


def wg_source_deny(rule,dev):
    """A plain IP quarantine sees exactly the same source and interface after DNAT."""
    # iptables -S may spell out the default IPv4 REJECT response.
    if rule[-4:]==['-j','REJECT','--reject-with','icmp-port-unreachable']:rule=rule[:-2]
    if rule[-2:] not in (['-j','DROP'],['-j','REJECT']):return False
    match=rule[:-2]
    if match[:2]==['-i',dev]:match=match[2:]
    if match[-2:]==['-i',dev]:match=match[:-2]
    if len(match)!=2 or match[0]!='-s':return False
    try:ip.IPv4Network(match[1])
    except ValueError:return False
    return True


def wg_policy_error(chain,position,rule):
    # Only fixed chain names, an ordinal and generic match types leave the gateway.
    title=('Check the VPN to Gateway DNS policy in UniFi' if chain==WG_ZONE
           else 'Unsupported VPN input policy')
    action=rule[rule.index('-j')+1:][:1] if '-j' in rule else []
    label=action[0] if action and action[0] in ('DROP','REJECT','ACCEPT','RETURN') else 'other'
    if chain=='INPUT' and len(rule)==2 and rule[0]=='-j' and label=='other':
        label={'ts-input':'Tailscale','TOR':'TOR'}.get(rule[1],'unverified chain')
    if action==['UBIOS_INPUT_GEOIP_PRECHK']:label='GeoIP'
    return ValueError(f'{title} · {chain} rule {position} ({label}, {policy_hint(rule)})')


def wg_honeypot(entries,scope):
    """Prove that the native honeypot cannot match either DNS destination."""
    links=rules('filter',WG_HONEYPOT,entries)
    if links!=[['-j',WG_DECOY]]:
        raise ValueError('Unsupported VPN input policy · Check the UniFi Honeypot chain.')
    children=rules('filter',WG_DECOY,entries)
    require(children,'Unsupported VPN input policy · UniFi Honeypot rules are missing.')
    _,source,_,target,_=scope
    for pos,rule in enumerate(children,1):
        # A narrower service port is not enough. Each rule must be limited
        # to one other address, including the final catch-all DROP.
        if (len(rule)>=4 and rule[0]=='-d' and rule[-2]=='-j'
                and rule[-1] in ('ACCEPT','DROP') and '!' not in rule):
            try:dest=ip.IPv4Network(rule[1])
            except ValueError:pass
            else:
                # The original server address belongs to the tunnel subnet.
                if (dest.prefixlen==32 and dest.network_address not in source and target not in dest
                        and all(dns_match_effect(rule[:-2],p,scope,permit=True)=='unrelated'
                                for p in PROTOS)):
                    continue
        raise wg_policy_error(WG_DECOY,pos,rule)


def wg_other_interface(rule,dev):
    """Only trust a positive ingress selector in the native rule prefix."""
    if rule.count('-i')!=1:return False
    # iptables prints source and destination selectors ahead of the interface.
    # An inverted address does not invert a later interface selector.
    i=0
    try:
        for field in ('-s','-d'):
            start=i+int(rule[i]=='!')
            if rule[start]==field:
                ip.IPv4Network(rule[start+1])
                i=start+2
    except (ValueError,IndexError):return False
    if len(rule)<i+4 or rule[i]!='-i':return False
    pattern=rule[i+1]
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}\+?',pattern):return False
    return not (dev.startswith(pattern[:-1]) if pattern.endswith('+') else dev==pattern)


def wg_observer(rule):
    """LOG and NFLOG may include options after the jump."""
    if '-j' not in rule:return False
    index=rule.index('-j')
    return '-g' not in rule[:index] and rule[index+1:index+2] in (['LOG'],['NFLOG'])


def wg_policy_safe(rule,scope):
    """Keep the original rule in place. Never use an exception as the zone grant."""
    if wg_other_interface(rule,scope[0]) or wg_observer(rule):return True
    if rule.count('-j')!=1 or '-g' in rule:return False
    action=rule[rule.index('-j')+1:]
    if action==['ACCEPT']:
        match=rule[:-2]
        if (len(match)==4 and match[:3] in (['-m','conntrack','--ctstate'],['-m','state','--state'])
                and match[3] in ('ESTABLISHED,RELATED','RELATED,ESTABLISHED')):return True
        return all(dns_match_effect(match,p,scope,permit=True)=='unrelated' for p in PROTOS)
    return wg_source_deny(rule,scope[0]) or all(dns_deny_effect(rule,p,scope) for p in PROTOS)


def wg_ready(row,port,target,firewall,sockets):
    dev=row['dev']
    a=wg_address(row['addr'])
    gw=str(a.ip)
    endpoints=(gw,'0.0.0.0','*',gw+'%'+dev,'0.0.0.0%'+dev,'*%'+dev)
    require(all(any((proto,v+':53') in sockets for v in endpoints) for proto in PROTOS),
            'UniFi DNS must listen on this server over UDP and TCP.')
    entries,order,native=firewall
    scope=dev,a.network,a.ip,ip.IPv4Address(target),port
    input_path(entries,vpn=True,scope=scope)
    hooks=[]
    for rule in rules('filter',HOOK,entries):
        if wg_observer(rule) or wg_other_interface(rule,dev):continue
        hooks.append(rule)
    require(len(hooks)==1 and hooks[0] in (['-i',dev,'-j',WG_ZONE],['-i','wgsrv+','-j',WG_ZONE]),
            'Check the UniFi WireGuard server zone.')
    # Never widen the VPN-to-gateway policy. Even a specific port-53 grant
    # does not authorize an extra ACCEPT for a different destination.
    for pos,rule in enumerate(rules('filter',WG_ZONE,entries),1):
        if rule==['-j','ACCEPT']:break
        if not wg_policy_safe(rule,scope):raise wg_policy_error(WG_ZONE,pos,rule)
    else:raise ValueError('Missing UniFi VPN to Gateway permission.')
    require(not native_nat_conflict(native,dev,a),'UniFi already has a DNS rule for this VPN.')
    paths=rules('nat','PREROUTING',order)
    require(paths and paths[0]==['-j','UBIOS_PREROUTING_JUMP'] and
            sum(path==paths[0] for path in paths)==1,'Unknown UniFi DNS rule order.')
    expected={r[2] for r in wg_rules(row,port,['127.0.0.1',target])[1]}
    for line,path in zip(order[1:],paths[1:]):
        if len(path)==2 and path[0]=='-j' and path[-1] in ('ACCEPT','RETURN','DROP'):
            raise ValueError('An earlier rule prevents VPN DNS filtering.')
        if '-i' in path and '!' not in path:
            name=path[path.index('-i')+1]
            if not (dev.startswith(name[:-1]) if name.endswith('+') else name==dev):continue
        if '-j' in path and path[path.index('-j')+1] in ('LOG','NFLOG'):continue
        if '--dport' in path and '!' not in path:
            value=path[path.index('--dport')+1]
            if value.isdigit() and int(value)!=53:continue
        label=ipv6_label(line)
        require(label in expected,'A different NAT rule may handle WireGuard DNS.')


def wg_rules(row,port,hosts,*,exclude=''):
    """Only port 53 addressed to the server itself. Retain the peer's tunnel IP."""
    dev=row['dev']
    addr=wg_address(row['addr'])
    gw,src=str(addr.ip),str(addr.network)
    guards=[]
    redirects=[]
    target=hosts[1]
    require(exclude in ('','TOR','TOR4'),'Unknown WireGuard source exception')
    exception=('-m','set','!','--match-set',exclude,'src') if exclude else ()
    require(type(port) is int and 1024<=port<=65535,'Invalid DNS port')
    for proto in PROTOS:
        suffix=hashlib.sha256(f'{dev} {addr} {proto} {target} {port}'.encode()).hexdigest()[:16]
        tag='ucgfw-n'+suffix
        redirects.append(('nat','PREROUTING',tag,'-i',dev,'-s',src,'-d',gw+'/32','-p',proto,
                          '--dport','53','-m','mark','--mark','0',*exception,'-m','comment','--comment',tag,'-j','DNAT',
                          '--to-destination',f'{target}:{port}'))
        # A VPN subnet allowed by AdGuard must not also gain direct access
        # to any of its private LAN sockets, even while filtering is paused.
        for host in hosts[1:]:
            checks=(('i',('!','-i',dev)),('d',('-m','conntrack','!','--ctstate','DNAT')),
                    ('g',('-m','conntrack','!','--ctorigdst',gw)),
                    ('p',('-m','conntrack','!','--ctorigdstport','53'))) if host==target else (('x',()),)
            for code,extra in checks:
                tag='ucgfw-'+code+suffix+'-'+host
                guards.append(('filter','INPUT',tag,'-s',src,'-d',host+'/32','-p',proto,'--dport',
                               str(port),*extra,'-m','comment','--comment',tag,'-j','DROP'))
    return guards,redirects


def wg_listed(rule,entry):
    # Compare every field in the kernel's canonical -S output. Other
    # iptables variants fall back to -C. A comment alone is never proof.
    # This avoids spawning one process per listener, protocol and VPN.
    table,parent,tag,*opts=rule
    if table=='nat':
        opts[0:6]=opts[2:6]+opts[:2]
        opts[opts.index('--mark')+1]='0x0'
    elif '!' in opts and opts[opts.index('!')+1]=='-i':
        # The input interface is printed between the IPs and protocol.
        opts[4:11]=opts[8:11]+opts[4:8]
    i=opts.index('-p')+2
    opts[i:i]=['-m',opts[i-1]]
    return entry==['-A',parent,*opts]


def wg_exact(rule):
    table,parent,tag,*opts=rule
    return ipt(table,'-C',parent,*opts,absent=True) is not None


def wg_delete(rule):
    table,parent,tag,*opts=rule
    for _ in range(4):
        if not wg_exact(rule):return
        ipt(table,'-D',parent,*opts)
    require(not wg_exact(rule),'Repeated WireGuard DNS rule')


def wg_protect(rows,port,hosts,entries,*,apply,rollback=False):
    guards=[r for row in rows for r in wg_rules(row,port,hosts)[0]]
    return listener_guards(guards,entries,apply,rollback=rollback)


def wg_retire(row,target,old_port):
    a=wg_address(row['addr'])
    gw=str(a.ip)
    retire_udp(a.network,gw,gw if old_port==53 else target,old_port)


def wg_cleanup(rows,*,guards=False):
    if not rows:return
    port,hosts,_=_ag6_base(None)
    failed=False
    # A native hook can disappear before our rules. Discover the previous
    # variant from NAT, then delete only exact store-owned matches. Avoid -C
    # against missing sets on systems that do not have the ipset extension.
    try:
        order=[tokens(line) for line in ipt('nat','-S','PREROUTING').splitlines()
               if 'ucgfw-n' in line and '--match-set' in line]
    except V6_FAILURES:
        order=[]
        failed=True
    for row in rows:
        for name in ('','TOR','TOR4'):
            for rule in wg_rules(row,port,hosts,exclude=name)[1]:
                if name and not any(ipv6_label(r)==rule[2] and name in r for r in order):continue
                try:wg_delete(rule)
                except V6_FAILURES:failed=True
        try:wg_retire(row,hosts[1],port)
        except V6_FAILURES:failed=True
    if guards and not failed:
        for row in rows:
            for rule in wg_rules(row,port,hosts)[0]:
                try:
                    wg_delete(rule)
                    wg_delete(ipv6_spare(rule))
                except V6_FAILURES:failed=True
    require(not failed,'Check WireGuard DNS cleanup')


def wg_settings(action,*args):
    try:return _ag6_settings(action,args,wireguard=True)
    except V6_FAILURES:
        raise ValueError('Check the saved WireGuard servers, AdGuard access list and DNS recovery state.') from None


def wg_identities():
    """Only the live public identity can reattach, even after a reboot."""
    live=wg_inventory()
    require(len(live)<=32,'Too many WireGuard servers')
    return {r['id']:r for r in live}


def wg_redirects(row,port,hosts,order,*,exclude='',apply=False,allow_existing=True,cold=False):
    """Reuse a rule only if its full match is present exactly once."""
    missing=[]
    for rule in wg_rules(row,port,hosts,exclude=exclude)[1]:
        matches=[r for r in order if ipv6_label(r)==rule[2]]
        require(not matches or (allow_existing and len(matches)==1 and
                (wg_listed(rule,matches[0]) or wg_exact(rule))),'Review conflicting WireGuard DNS rules.')
        if not matches:missing.append(rule)
    if apply:
        for table,parent,tag,*opts in missing:ipt(table,'-A',parent,*opts)
        require(all(wg_exact(rule) for rule in missing),'Could not attach WireGuard DNS rules.')
        if cold or any('udp' in rule for rule in missing):
            wg_retire(row,hosts[1],53)
    return not missing


def wg_report():
    saved=wg_saved(include_paused=True)
    paused=bool(saved and not wg_saved())
    enabled=FILE.is_file() and not FILE.is_symlink()
    try:live=wg_identities()
    except V6_FAILURES:
        if not saved:raise ValueError('Could not inspect WireGuard servers. Check UniFi Network.') from None
        live={}
    active=False
    rows=[]
    # No probing, YAML parsing or firewall inspection for a gateway without servers.
    if live or saved:
        port,hosts,_=_ag6_base(None)
        try:
            firewall=wg_firewall()
            sockets=wg_sockets()
        except V6_FAILURES:
            firewall=None
        if enabled and saved and not paused and firewall:
            try:
                wg_settings('verify')
                wg_protect(saved,port,hosts,firewall[0],apply=False)
                active=all((p,hosts[1]+':'+str(port)) in sockets for p in PROTOS)
            except V6_FAILURES:pass
        for row in [*saved,*(item for item in live.values() if item not in saved)]:
            selected=row in saved
            item=dict(row,available=False,selected=selected,active=False,reason='')
            rows.append(item)
            if live.get(row['id'])!=row:
                item['reason']='Server offline or replaced. Saved selection kept.'
            elif paused and not selected:
                item['reason']='Resume DNS or remove paused servers before adding another.'
            elif not firewall:
                item['reason']='Could not verify the gateway DNS policy.'
            else:
                try:
                    wg_ready(row,port,hosts[1],firewall,sockets)
                    if not selected:
                        wg_sources(json.dumps([*saved,row]).encode())
                    present=wg_redirects(row,port,hosts,firewall[1],exclude=wg_tor_set(firewall[0]),allow_existing=selected)
                    if paused and selected:item['reason']='Paused. Resume local DNS or reselect this server.'
                    item.update(available=True,active=enabled and selected and active and present)
                except ValueError as exc:
                    item['reason']=str(exc)
                except V6_FAILURES:
                    item['reason']='Could not verify this WireGuard server.'
    # Ignore counters and whether an identical rule is being repaired. A new
    # identity, different selection or changed eligibility invalidates a click.
    view=[enabled,paused,[(r['id'],r['available'],r['selected']) for r in rows]]
    token=hashlib.sha256(json.dumps(view).encode()).hexdigest()
    return dict(revision=token,servers=rows,enabled=enabled)


def wg_plan(revision,*ids):
    report=wg_report()
    require(re.fullmatch('[a-f0-9]{64}',revision) and revision==report['revision'],
            'WireGuard servers changed. Reopen WireGuard DNS.')
    by_id={s['id']:s for s in report['servers']}
    before={k for k,s in by_id.items() if s['selected']}
    require(len(ids)==len(set(ids)) and len(ids)<=8 and set(ids)<=by_id.keys()
            and len(set(ids)^before)==1,'Change one WireGuard server at a time.')
    for key in set(ids)-before:
        require(report['enabled'] and by_id[key]['available'],'Check local DNS and the VPN server first.')
        a=wg_address(by_id[key]['addr'])
        retire_udp(a.network,str(a.ip),str(a.ip),53,check=True)
    result=[{k:by_id[key][k] for k in ('dev','addr','id')} for key in ids]
    if result and not (set(ids)-before) and not wg_saved():result={'paused':result}
    return json.dumps(result,separators=(',',':'))


def wg_transition(mode):
    require(mode in ('pause','resume'),'Invalid DNS transition')
    servers=wg_saved(include_paused=True)
    if not servers or bool(wg_saved())==(mode=='resume'):return ''
    return json.dumps(servers if mode=='resume' else {'paused':servers},separators=(',',':'))


class WireGuardRestart(RuntimeError):
    pass


def wg_watch(rows,previous,healthy):
    """Independent DNS fallback. No VPN error can remove a LAN DNS rule."""
    try:
        # Fingerprint live INPUT before any cached decision. A damaged or
        # displaced guard must be repaired even if the VPN inventory fails.
        port,hosts,_=_ag6_base(None)
        firewall=wg_firewall()
        # A pause or replacement can leave the same subnet and sockets in place.
        # Keep only identities approved both at startup and on this pass.
        selected=[r for r in wg_saved() if r in rows] if healthy else []
        live={k:r for k,r in wg_identities().items() if r in selected} if selected else {}
        sockets={s for s in wg_sockets() if s[1].endswith((':53',f':{port}'))} if live else set()
        config=(D/'agh/AdGuardHome.yaml').stat()
        key=hashlib.sha256(repr((rows,port,hosts,firewall,live,sorted(sockets),config.st_ino,
                                  config.st_mtime_ns,config.st_size)).encode()).digest()
        now=time.monotonic()
        if previous and key==previous[0] and 0<=now-previous[1]<FULL_CHECK_SECONDS:
            return previous
        # A repair verifies a fresh filter listing. Use that policy, including
        # any UniFi changes made while temporary guards were in place.
        entries=wg_protect(rows,port,hosts,firewall[0],apply=True)
        changed=entries is not firewall[0]
        if changed:firewall=(entries,firewall[1],firewall[2])
        if live:
            wg_settings('verify')
            require(all((p,hosts[1]+':'+str(port)) in sockets for p in PROTOS),'Check the AdGuard listener')
    except V6_FAILURES:
        # An INPUT flush and a transient 'ip' failure can happen together.
        # Never leave a running resolver with an unprotected VPN allowlist.
        try:
            port,hosts,_=_ag6_base(None)
            wg_protect(rows,port,hosts,wg_filter(ipt('filter','-S','INPUT')),apply=True)
        except V6_FAILURES:
            command('systemctl','--no-block','try-restart','ucgf-adguard.service')
            print('Rechecking WireGuard protection before starting AdGuard.',flush=True)
            raise WireGuardRestart()
        wg_cleanup(rows)
        return None
    active=set()
    retry=set()
    # Pending cleanup is per server. A guard repair or another server's
    # reconnect invalidates the cache without reviving already retired flows.
    cleanup_due=previous[2]|previous[3] if previous else {r['id'] for r in rows}
    for row in rows:
        attaching=False
        try:
            if row!=live.get(row['id']):raise ValueError('Inactive server')
            wg_ready(row,port,hosts[1],firewall,sockets)
            attaching=True
            cold=not previous or row['id'] not in previous[2]
            existed=wg_redirects(row,port,hosts,firewall[1],exclude=wg_tor_set(firewall[0]),apply=True,cold=cold)
            changed|=not existed
            active.add(row['id'])
        except V6_FAILURES:
            # A firewall reload can bring back a stale redirect at any time.
            listed=any(ipv6_label(r)==rule[2] for rule in wg_rules(row,port,hosts)[1] for r in firewall[1])
            if attaching or listed or row['id'] in cleanup_due:
                try:wg_cleanup([row])
                except V6_FAILURES:retry.add(row['id'])
                changed|=attaching or listed
    # Re-check all newly installed or removed rules on the next pass.
    return (None if changed or retry else key,now,active,retry)


def wg_command(action,args):
    if action=='wg-dns-settings':return wg_settings(*args)
    if action=='wg-dns-info':
        require(not args,'Unexpected server details')
        print(json.dumps(wg_report(),separators=(',',':')))
        return
    if action=='wg-dns-plan':
        require(1<=len(args)<=9,'Missing WireGuard selection')
        print(wg_plan(*args))
        return
    if action=='wg-dns-transition':
        print(wg_transition(*args))
        return
    if action=='wg-dns-added':
        require(len(args)==1,'Missing new server selection')
        before={r['id'] for r in wg_saved(include_paused=True)}
        after={r['id'] for r in (wg_decode(args[0],include_paused=True) if args[0]!='[]' else [])}
        require(len(before^after)==1,'Select one server at a time')
        print(next(iter(after-before),''))
        return
    if action=='wg-dns-verify':
        report=wg_report()
        require(args and set(args)<={r['id'] for r in report['servers'] if r['active']},
                'Check WireGuard filtering, DNS and firewall settings.')
        return
    require(not args and action in ('wg-dns-guard','wg-dns-clear'),'Unknown WireGuard DNS action')
    # A failed pre-bind cleanup preserves the paused rows for a later retry.
    if action=='wg-dns-clear':
        return wg_cleanup(wg_saved(include_paused=True),guards=True)
    rows=wg_saved()
    if not rows:
        if wg_saved(include_paused=True):
            wg_settings('verify')
            try:wg_cleanup(wg_saved(include_paused=True),guards=True)
            except V6_FAILURES:print('Retry WireGuard DNS cleanup on the next start.',flush=True)
        return
    wg_settings('verify')
    port,hosts,_=_ag6_base(None)
    wg_protect(rows,port,hosts,wg_filter(ipt('filter','-S','INPUT')),apply=True,rollback=True)


def main(action,*args):
    if action.startswith('wg-dns-'):
        os.umask(0o077)
        try:return wg_command(action,args)
        except (TypeError,KeyError,AttributeError,RecursionError,IndexError):
            raise ValueError('Check WireGuard DNS configuration.') from None
    if action=='dns-journal':return dns_journal(*args)
    if action=='ipv6-resume':return ipv6_resume(*args)
    if action=='ipv6-worker':return ipv6_worker(*args)
    if action=='ipv6-settings':return ipv6_settings(*args)
    if action in ('ipv6-info','ipv6-plan','ipv6-clear','ipv6-guard','ipv6-verify','ipv6-auto','ipv6-edit-check'):
        return ipv6_command(action,args)
    if action=='save-and-review':
        # One interpreter per healthy check. A failed snapshot is fatal and
        # must prevent maintenance, even when no filter exchange is pending.
        os.umask(0o077)
        config_snapshot(True)
        action='cache-review'
    if action in ('cache-review','cache-repair'):
        try:
            if action=='cache-repair':repair_cache()
            else:review_cache()
        except FilterRestartError:raise
        except (ValueError,OSError,RuntimeError,sp.SubprocessError,KeyError,TypeError,RecursionError):
            if os.path.lexists(D/'filter-recovery/pending'):raise RuntimeError('Filter recovery incomplete')
            print('Warning · Filter maintenance deferred. Check available resources and filter sources.')
        return
    if action=='dhcp-dns':
        print(json.dumps(dhcp_records(args)))
        return
    os.umask(0o077)
    if action in ('memory-install','memory-recover','memory-status'):
        memory_policy(action.split('-')[1])
        return
    if action in ('save-config','restore-config'):
        config_snapshot(action=='save-config')
        return
    if action=='probe-plan':
        previous,candidate,_=probe_plan(D/'agh/AdGuardHome.yaml')
        print('keep' if previous==candidate else 'migrate')
        return
    if action in ('quiet-probe','repair-probe','preview-probe'):
        migrate_probe(D/'agh/AdGuardHome.yaml',repair=action=='repair-probe',preview=action=='preview-probe')
        return
    if action=='quota':
        show_rate()
        return
    port=int((D/'ports.conf').read_text().split()[0])
    if action in ('preview','prepare','replace'):
        require(FILE.exists()==(action=='replace') and not FILE.is_symlink() and not (D/'scope').exists(),'Remove the current scope first')
        rows=plan(args)
        healthy(rows,port)
        check_policy(rows,port)
        for row in rows:
            gw=str(parse_row(row)[0].ip)
            print(row['dev'],row['src'],'→',gw+':53','→',row.get('target',gw)+':'+str(port),row['zone'])
        if action in ('prepare','replace'):
            temp=FILE.with_name('.lan.json.'+os.urandom(8).hex())
            try:
                with temp.open('x') as out:
                    json.dump(rows,out)
                    out.flush()
                    os.fsync(out.fileno())
                if action=='replace':os.replace(temp,FILE)
                else:os.link(temp,FILE)
            finally:
                temp.unlink(missing_ok=True)
        return
    try:
        require(not FILE.is_symlink(),'Invalid DNS configuration')
        rows=json.loads(FILE.read_text())
        validate(rows)
        if action=='clear':
            detach_ipv4(rows,port)
            ipv4_retire(rows,port,finish=True)
            return
    finally:
        if action=='clear':
            try:
                if os.path.lexists(D/'lan6.json'):ipv6_cleanup(ipv6_saved(),port)
            finally:
                if os.path.lexists(D/'wg-dns.json'):wg_cleanup(wg_saved())
    if action=='verify':
        check_policy(rows,port,verify=True)
        if args:
            # An edit must pass the new zone checks before the old supervisor
            # is stopped. replace reads live rules again after detaching it.
            proposed=plan(args)
            zones={r['zone']:[] for r in proposed}
            inventory('filter',zones)
            for row,addr in zip(proposed,validate(proposed)):
                chain=row['zone']
                entries=rules('filter',chain,zones[chain])
                for proto in PROTOS:dns_access(row,addr,port,proto,entries,exclude=set())
    elif action=='watch':
        last=''
        previous=None
        old4=None
        retry4=[]
        # A settings change restarts this service. Do no additional work on
        # IPv4-only installations beyond this single startup check.
        selected=None
        previous6=None
        retired6=set()
        cold=True
        failures6=0
        last6=''
        if os.path.lexists(D/'lan6.json'):
            try:selected=ipv6_saved()
            except V6_FAILURES:print('Native IPv6 DNS active · Invalid IPv6 selection',flush=True)
        servers=[]
        vpn=None
        last_vpn=''
        if os.path.lexists(D/'wg-dns.json'):
            try:servers=wg_saved()
            except V6_FAILURES:print('Check the saved WireGuard DNS selection.',flush=True)
        while FILE.exists():
            live=None
            try:
                healthy(rows,port)
                if selected:live=available()
                attached=[]
                previous=check_policy(rows,port,apply=True,previous=previous,live=live,attached=attached)
                stale=53
                changed=attached
                if last:print('Local DNS restored',flush=True)
                last=''
            except (OSError,ValueError,RuntimeError,sp.TimeoutExpired) as e:
                previous=None
                changed=detach_ipv4(rows,port)
                stale=port
                if str(e)!=last:print('Native DNS active ·',e,flush=True)
                last=str(e)
            # A restart may inherit an exact rule set, but active UDP clients
            # can still be using the previous resolver. Drop obsolete retries
            # on direction changes. Never inspect flows on a healthy idle pass.
            if stale!=old4:
                old4=stale
                changed=rows
                retry4=[]
            if changed:
                retry4=changed+[row for row in retry4 if row not in changed]
                attempts=3
            if retry4:
                retry4=ipv4_retire(retry4,stale,warn=attempts==3)
                attempts-=1
                if not attempts:retry4=[]
            if selected:
                try:
                    previous6=watch_ipv6(rows,port,previous6,selected=selected,live=live,cold=cold,retired=retired6)
                    cold=False
                    if failures6:print('IPv6 DNS restored',flush=True)
                    failures6=0
                    last6=''
                except V6_FAILURES as e:
                    previous6=None
                    if isinstance(e,IPv6Partial):
                        previous6=e.guards
                        cold=False
                        reason=str(e)
                    else:
                        reason='Native IPv6 DNS requested · '+str(e)
                        try:
                            if ipv6_guard_recovery(selected,port):return
                        except V6_FAILURES:
                            reason='Check IPv6 protection and restart AdGuard · '+str(e)
                    if reason!=last6:print(reason,flush=True)
                    last6=reason
                    failures6=min(failures6+1,3)
            if servers:
                try:
                    vpn=wg_watch(servers,vpn,not last)
                    state='ready' if vpn and len(vpn[2])==len(servers) else 'waiting'
                except WireGuardRestart:return
                except V6_FAILURES:
                    vpn=None
                    state='cleanup'
                if state!=last_vpn:
                    if state=='waiting':print('Native DNS requested for unavailable WireGuard servers.',flush=True)
                    elif state=='cleanup':print('Check WireGuard DNS rule cleanup.',flush=True)
                    elif last_vpn:print('WireGuard DNS restored.',flush=True)
                last_vpn=state
            # Retry a transient IPv6 failure promptly. A missing prefix may
            # persist indefinitely, so keep the idle cadence after two retries.
            time.sleep(3 if last or retry4 or 0<failures6<3 else 15)
    else:
        raise ValueError('Unknown DNS action')

if __name__=='__main__':
    try: main(*sys.argv[1:])
    except (OSError,ValueError,RuntimeError,sp.TimeoutExpired) as err:
        sys.exit(f'DNS · {err}')
