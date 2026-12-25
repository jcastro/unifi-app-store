#!/usr/bin/env python3
"""IPv4 DNS requests to the gateway. UniFi rules take priority."""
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

def require(ok, message):
    if not ok:
        raise ValueError(message)

def command(*args, absent=False):
    p=sp.run(args,text=True,capture_output=True,timeout=8)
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
    if entries is None:entries=rules('filter',HOOK)
    choices=[r[3] for r in entries if len(r)==4 and r[:3]==['-i',dev,'-j']]
    require(len(choices)==1 and re.fullmatch(ZONES,choices[0]),f'Unknown UniFi zone or external interface · {dev}')
    return choices[0]

def privilege(chain,proto,entries=None):
    # Only a plain permit for DNS qualifies. Never jump ahead of a block.
    if entries is None:entries=rules('filter',chain)
    for i,r in enumerate(entries,1):
        if (len(r)>2 and r[-2]=='-j' and r[-1].startswith('UCGF_ACL_')
                and '-p' in r and r[r.index('-p')+1]==proto):
            raise ValueError(f'Managed rule precedes the UniFi DNS allowance · {chain}')
        if r==['-j','ACCEPT']:
            return 0
        if r==['-p',proto,'-m',proto,'--dport','53','-j','ACCEPT']:
            return i+1
        if 'DROP' in r or 'REJECT' in r:
            blocked=(len(r)==7 and r[:3]==['-m','set','--match-set'] and
                     r[3].startswith('UBIOS_blocked_clients_') and r[4:]==['src','-j','DROP'])
            if not blocked:
                raise ValueError(f'Custom deny policy or missing DNS permission · {chain}')
    raise ValueError(f'Missing direct DNS allowance · {chain}')

def parse_row(row):
    fields={'dev','addr','src','zone'}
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
    return a,n

def available():
    return [l.split() for l in command(str(D/'current/manage'),'lan-records').splitlines() if l.strip()]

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

def plan(args):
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
    rows=[]
    for arg in args:
        addr,sep,src=arg.partition('=')
        require(sep and addr in addresses,'LAN IP was not included during installation')
        candidates=[d for d,v in present if v==addr]
        require(len(candidates)==1,'Missing or ambiguous interface')
        dev=candidates[0]
        r=dict(dev=dev,addr=addr,src=src,zone=zone(dev))
        if shared:r['target']=str(ip.IPv4Interface(addresses[0]).ip)
        _,n=parse_row(r)
        require(not allowed or any(n.subnet_of(x) for x in allowed),'Source not allowed by AdGuard')
        r['src']=str(n)
        rows.append(r)
    validate(rows)
    return rows

def actions(row,proto,port,parsed=None):
    a,n=parsed if parsed is not None else parse_row(row)
    require(1024<=port<=65535,'Invalid port')
    gw=str(a.ip)
    target=row.get('target',gw)
    def base(destination):
        return ['-i',row['dev'],'-s',str(n),'-d',destination+'/32','-p',proto,'--dport']
    allow=('filter',row['zone'],base(target)+[str(port),'-m','conntrack','--ctdir','ORIGINAL',
           '--ctorigdst',gw,'--ctorigdstport','53']+['-j','ACCEPT'])
    redirect=('nat','PREROUTING',base(gw)+['53']+['-j','DNAT','--to-destination',f'{target}:{port}'])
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
        return
    entry = link(rule)
    for _ in range(4):
        if not exact(entry):
            break
        ipt(table, '-D', entry[1], *entry[2])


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

def clean(rows,port):
    """Stop forwarding all VLANs first. Inspect each table once per phase."""
    errors=(OSError,ValueError,RuntimeError,sp.TimeoutExpired)
    failures=[]
    pairs=[actions(row,proto,port) for row in rows for proto in PROTOS]
    for phase in (detach,retire):
        for table,index in (('nat',1),('filter',0)):
            try:
                state=inventory(table)
            except errors as e:
                # A failed inventory must not prevent an exact-match removal.
                failures.append(str(e))
                state=None
            for pair in pairs:
                try:phase(pair[index],state)
                except errors as e:failures.append(str(e))
    require(not failures,'Could not remove all managed DNS rules')

def check_policy(rows,port,apply=False,verify=False,*,previous=None):
    """Reuse exact checks only for a recent, unchanged, read-only watcher pass."""
    parsed=validate(rows)
    if 'target' in rows[0]:
        require((D/'address').read_text().strip()==rows[0]['addr'],'The LAN serving DNS has changed')
    devs=available()
    listings={}
    if apply:
        # Always read both live tables. Check their bytes before parsing the
        # rules, and only carry the digests across passes. A hit never renews
        # the full verification deadline. A write never seeds this cache.
        listings={table:ipt(table,'-S') for table in ('nat','filter')}
        fingerprints=tuple(hashlib.sha256(body.encode()).digest() for body in listings.values())
        key=(fingerprints,port,json.dumps([rows,devs],sort_keys=True))
        now=time.monotonic()
        if previous is not None and previous[0]==key and 0<=now-previous[1]<FULL_CHECK_SECONDS:
            return previous
        changed=False
    parents={'PREROUTING':[]}
    zones={row['zone']:[] for row in rows}
    zones[HOOK]=[]
    data={'nat':inventory('nat',parents,listing=listings.pop('nat',None)),
          'filter':inventory('filter',zones,listing=listings.pop('filter',None))}
    order=parents['PREROUTING']
    require(not any(OLD_TAG in token for rule in order for token in rule),'Rules from a previous manager remain. Check DNS before continuing.')
    own=[i for i,r in enumerate(order) if len(r)>=4 and r[-2]=='-j' and r[-1].startswith('UCGF_LAN_')]
    # Build exactly the same actions for validation and application, per pass only.
    pairs={(r['dev'],p):actions(r,p,port,addr) for r,addr in zip(rows,parsed) for p in PROTOS}
    allowed={chain_id(redirect) for _,redirect in pairs.values()}
    require(all(order[i][-1] in allowed for i in own),'DNS rules from another selection remain. Check the sources before continuing.')
    permissions={name:rules('filter',name,lines) for name,lines in zones.items()}
    # Ignore comment text that merely mentions a native jump.
    native=[i for i,r in enumerate(order) if r[:2]==['-A','PREROUTING'] and
            r[-2:]==['-j','UBIOS_PREROUTING_JUMP'] and
            (len(r)==4 or (len(r)==8 and r[2:5]==['-m','comment','--comment']))]
    require(len(native)==1,'Cannot verify the order of native UniFi rules')
    require(not own or min(own)>native[0],'Native UniFi rules must take priority')
    for row in rows:
        dev=row['dev']
        require([d for d,v in devs if v==row['addr']]==[dev] and zone(dev,permissions[HOOK])==row['zone'],
                f'The LAN or its zone has changed · {dev}')
        for proto in PROTOS:
            chain=row['zone']
            pos=privilege(chain,proto,permissions.get(chain))
            allow,nat_rule=pairs[dev,proto]
            if apply:
                # An insertion or removal shifts the following rule numbers.
                # Re-read this zone for subsequent protocols and LANs.
                linked=bool(data['filter'].get(chain_id(allow),(0,0,0))[2])
                if pos: changed |= ensure(allow,pos,data['filter'])
                else: changed |= remove(allow,data['filter'])
                if linked!=bool(pos):permissions.pop(chain,None)
                changed |= ensure(nat_rule,state=data['nat'])
            elif verify:
                present = exists(allow,data['filter']) if pos else chain_id(allow) not in data['filter']
                require(exists(nat_rule,data['nat']) and present,'Incomplete rules')
            else:
                reserve(nat_rule,data['nat'])
                reserve(allow,data['filter'])
    if apply and not changed:
        return key,now

PROBE_NAME='dns-healthcheck.test'
OLD_PROBE='ucg-block.test'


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


def quiet_probe(raw):
    """Edit only the two ignore lists in AdGuard's own serialized configuration."""
    sections=('querylog','statistics')
    if raw.lstrip().startswith('{'):
        data=json.loads(raw)
        if 'user_rules' in data:
            data['user_rules']=['||'+PROBE_NAME+'^' if r=='||'+OLD_PROBE+'^' else r for r in data['user_rules']]
        for key in sections:
            section=data.setdefault(key,{})
            require(isinstance(section,dict),'Invalid AdGuard settings')
            names=section.setdefault('ignored',[])
            require(isinstance(names,list) and all(isinstance(s,str) for s in names),'Invalid ignore list')
            names[:]=[s for s in names if s!=OLD_PROBE]
            if PROBE_NAME not in names:names.append(PROBE_NAME)
            section['ignored_enabled']=True
        return json.dumps(data,ensure_ascii=False,allow_nan=False)
    # Keep large custom rule sets intact unless the legacy rule is present.
    if '||'+OLD_PROBE+'^' in raw and re.search(r'^user_rules:[ \t\r]*$',raw,re.MULTILINE):
        start,end=yaml_block(raw,'user_rules')
        legacy=r"""(?m)^(  - [ \t]*['"]?\|\|)ucg-block\.test(?=\^['"]?[ \t\r]*$)"""
        raw=raw[:start]+re.sub(legacy,r'\g<1>'+PROBE_NAME,raw[start:end])+raw[end:]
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


def migrate_probe(path):
    """Called with AdGuard stopped and a rollback snapshot already in place."""
    require(path.is_file() and not path.is_symlink(),'Invalid AdGuard configuration')
    raw=path.read_text()
    updated=quiet_probe(raw)
    if updated==raw:return
    temp=path.with_name('.probe-'+os.urandom(8).hex())
    try:
        with temp.open('x') as out:
            os.fchmod(out.fileno(),0o600)
            out.write(updated)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp,path)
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


def probe(host,port,tcp):
    # Marker DNS A used exclusively to check the local filter.
    xid=os.urandom(2)
    query=xid+b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0fdns-healthcheck\x04test\x00\x00\x01\x00\x01'
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
        s.settimeout(1.3)
        s.connect((host,port))
        if tcp:
            s.sendall(len(query).to_bytes(2,'big')+query)
            deadline=time.monotonic()+1.3
            size=int.from_bytes(read_dns_frame(s,2,deadline),'big')
            require(54<=size<=1024,'Invalid DNS response length')
            out=read_dns_frame(s,size,deadline)
        else:
            s.sendall(query)
            out=s.recv(1024)
        require(len(out)>=54 and out[:2]==xid and out[2]&0x82==0x80 and not out[3]&15 and out[4:8]==b'\0\1\0\1'
                and out[12:38]==query[12:] and out[38:44]==b'\xc0\x0c\0\1\0\1'
                and out[48:54]==b'\0\4\0\0\0\0','Could not confirm DNS blocking')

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

def rate_summary(text):
    """Read only two integers from canonical AdGuard output. Do not echo YAML."""
    names = ('ratelimit','ratelimit_subnet_len_ipv4')
    if text.lstrip().startswith('{'):
        try:
            section = json.loads(text).get('dns')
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
    quota,prefix = values
    if type(quota) is not int or type(prefix) is not int or not (0 <= quota < 2**32 and 0 <= prefix <= 32):
        return ''
    if quota == 0:
        return 'Warning · The AdGuard UDP query limit is disabled.'
    if prefix == 32:
        return f'AdGuard · {quota} UDP queries per second per IPv4 address.'
    return (f'Warning · AdGuard shares {quota} UDP queries per second across each /{prefix} IPv4 subnet.\n'
            '  One client can use the entire quota. Check the prefix under Settings → DNS.')


def show_rate():
    config = D/'agh/AdGuardHome.yaml'
    if config.is_symlink() or not config.is_file() or config.stat().st_size > 8*1024*1024:
        return
    line = rate_summary(config.read_text(encoding='utf-8'))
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
    wanted={str(ip.IPv4Network(s)) for s in networks}
    if not 1<=len(wanted)<=16:return {}
    found={}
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
            if net not in wanted:continue
            # Multiple pools for one subnet may advertise different options.
            found[net]=['',None] if net in found else [name,servers]
    except OSError:
        return {}
    return found


def config_binding():
    """Only reuse a snapshot for the same binary and saved listener settings."""
    h=hashlib.sha256()
    pins=(D/'current/SHA256SUMS').read_text().splitlines()
    pin=[line for line in pins if line.endswith('  AdGuardHome')]
    require(len(pin)==1,'Unknown AdGuard binary')
    h.update(pin[0].encode())
    for name in ('ports.conf','address','extra-lans','allowed-dns','panel.conf'):
        path=D/name
        require(not path.is_symlink(),'Unexpected configuration link')
        h.update(name.encode()+b'\0')
        h.update(path.read_bytes() if path.exists() else b'absent')
    return h.hexdigest()


def config_valid(path):
    result=sp.run([str(D/'current/AdGuardHome'),'--check-config','-c',str(path),'-w',str(D/'agh')],
                  stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=15)
    return result.returncode==0


def write_atomic(path,data,mode):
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
        os.replace(staging,path)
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
        if wanted>budget:
            print('Warning · Limited RAM for list reloads. Review large or overlapping filters.')
        elif actual and actual+32<=wanted:
            print('  Review the limit again after the next automatic check.')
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
    if current is not None and (running or actual is not None) and budget<current+32:return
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
            # Plain domain lists already have exactly the canonical form.
            if (block.endswith(b'\n') and not block.startswith(b'\n') and b'\n\n' not in block
                    and not any(ch in block for ch in b'!#[< \t\r\v\f')):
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


def repair_cache():
    """Recover an interrupted swap before normal service recovery."""
    if not (D/'filter-recovery/pending').exists():return
    active,root=cache_paths()
    record=json.loads((root/'pending').read_text())
    swapped(active,root/'next',record)
    try:
        service_action('stop')
        finish_cache(active,root,record,True)
    finally:service_action('start')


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
    write_private(root/'pending',json.dumps(record).encode())
    sync_dir(root)
    try:
        service_action('stop')
        unchanged()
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
        if (root/'pending').exists():
            try:repair_cache()
            except Exception:
                service_action('start')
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


def review_cache():
    """Run after a healthy check under the manager lock. Preserve native settings."""
    import shutil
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
    if shutil.disk_usage(root).free<2*CACHE_MAX+64*MIB:return
    last=root/'attempt'
    if last.exists() and now-last.stat().st_mtime<1800:return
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
        saved,peak=json.loads(state.read_text())
        if saved!=normal or actual==normal:
            state.unlink()
            return
        if actual!=peak or not normal<peak<=normal+64:return
        if time.time()-state.stat().st_mtime<5400:return
        if int((group/'memory.current').read_text())>(normal-64)*MIB:return
        if int((group/'memory.swap.current').read_text())>MIB:return
        target=normal
    else:
        if not near or actual!=normal:return
        _,target=memory_plan(total,available,anon,CACHE_MAX,0)
        target=min(target,normal+64)
        if target<normal+32:return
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
        if target<actual and int((group/'memory.current').read_text())>(normal-64)*MIB:return
        f.seek(0)
        value=str(target*MIB).encode()
        require(f.write(value)==len(value),'Incomplete limit write')
    require(memory_capacity()[-1]==target,'Limit not applied')
    if target==normal:state.unlink()


def main(action,*args):
    if action in ('cache-review','cache-repair'):
        try:
            if action=='cache-repair':repair_cache()
            else:review_cache()
        except (ValueError,OSError,RuntimeError,sp.SubprocessError,KeyError,TypeError,RecursionError):
            if (D/'filter-recovery/pending').exists():raise RuntimeError('Filter recovery incomplete')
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
    if action=='quiet-probe':
        migrate_probe(D/'agh/AdGuardHome.yaml')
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
    require(not FILE.is_symlink(),'Invalid DNS configuration')
    rows=json.loads(FILE.read_text())
    validate(rows)
    if action=='verify':
        check_policy(rows,port,verify=True)
    elif action=='clear':
        clean(rows,port)
    elif action=='watch':
        last=''
        previous=None
        while FILE.exists():
            try:
                healthy(rows,port)
                previous=check_policy(rows,port,apply=True,previous=previous)
                if last:print('Local DNS restored',flush=True)
                last=''
            except (OSError,ValueError,RuntimeError,sp.TimeoutExpired) as e:
                previous=None
                clean(rows,port)
                if str(e)!=last:print('Native DNS active ·',e,flush=True)
                last=str(e)
            time.sleep(3 if last else 15)
    else:
        raise ValueError('Unknown DNS action')

if __name__=='__main__':
    try: main(*sys.argv[1:])
    except (OSError,ValueError,RuntimeError,sp.TimeoutExpired) as err:
        sys.exit(f'DNS · {err}')
