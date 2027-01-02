#!/usr/bin/env python3
"""On-gateway menu. Uses the same checks as the SSH client."""
from __future__ import annotations
import argparse
import getpass
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess as sp
import sys
import tempfile
import warnings

import wizard as w
import ucg
from wizard import probe

D=Path('/data/ucg-fiber')
OFFLINE=D/'current'/'open'

def reopen_command():
    """Recommend the short command only if it resolves to our offline menu."""
    command=shutil.which('unifistore')
    if command:
        try:
            if Path(command).readlink()==OFFLINE:return 'unifistore'
        except OSError:
            pass
    return str(OFFLINE)

def select_admin(facts):
    """Select the gateway address, independent of the browser and DNS selection."""
    candidates=w.panel_access.available(facts)
    if not candidates:
        raise ValueError('No unique management LAN for the dashboard.')
    def priority(a):
        dev=facts.addresses[str(a)][0]
        return (dev!='br0',facts.zones[dev]!='UBIOS_LAN_LOCAL_USER',int(a.ip))
    return str(min(candidates,key=priority).ip)


def local_host(facts):
    if facts.existing and (D/'address').is_file():
        try:return str(ucg.lan((D/'address').read_text().strip()).ip)
        except (ValueError,OSError):pass  # A broken dashboard address must not lock out other apps.
    for k in facts.addresses:
        if len(facts.addresses[k])==1 and facts.zones.get(facts.addresses[k][0])=='UBIOS_LAN_LOCAL_USER':
            return str(ucg.lan(k).ip)
    if facts.addresses:return str(ucg.lan(next(iter(facts.addresses))).ip)
    raise ValueError('Could not identify a local IPv4 LAN on this gateway.')

def panel_details(new_password=None):
    def read(name):
        path=D/name
        if not path.is_file() or path.is_symlink():raise ValueError()
        return path.read_bytes()
    info=w.dashboard_info(read)
    if not info:return
    url,access=info
    import ssl
    w.heading('Dashboard access' if new_password else 'AdGuard Home','' if new_password else 'DASHBOARD')
    w.detail('Dashboard',url,'accent')
    w.detail('Allowed from',access,'plain')
    if new_password is not None:
        w.detail('Username','admin')
        w.detail('Password',new_password)
        w.note('Save this password now. It appears only once.',tone='gold')
    else:
        w.note('Sign in with your saved credentials.',tone='muted')
    try:
        der=ssl.PEM_cert_to_DER_cert((D/'tls/cert.pem').read_text(encoding='ascii'))
        if not der:raise ValueError()
    except (OSError,ValueError):
        w.note('Cannot read certificate. Open Status and diagnostics before signing in.',tone='gold')
    else:
        print()
        w.note('Certificate SHA-256 fingerprint',tone='muted')
        w.note(hashlib.sha256(der).hexdigest().upper())
        w.note('Compare it with the browser fingerprint before signing in.',tone='muted')

def confirmed_dns_scopes(facts,scopes):
    """Keep the displayed interfaces and zones fixed until the manager commits."""
    # A downloaded menu can be newer than the installed DNS manager.
    policy=D/'current/lan.py'
    if not facts or not policy.is_file():return scopes
    with policy.open('rb') as stream:
        if b'--confirmed-links=' not in stream.read(2048):return scopes
    return w.bind_dns_links(facts,scopes)


def resume_revision(checked):
    """Identify the newly active selection before checking external services."""
    path=D/'lan.json'
    if path.is_symlink() or not path.is_file() or path.stat().st_size>16384:
        raise ValueError('Check the active DNS settings before continuing.')
    raw=path.read_bytes()
    rows=json.loads(raw)
    w.validate_dns(rows)
    actual=[]
    if checked and checked[0].startswith('--confirmed-links='):
        actual.append('--confirmed-links='+','.join(r['dev']+':'+r['zone'] for r in rows))
    if 'target' in rows[0]:actual.append('--shared-listener')
    actual.extend(r['addr']+'='+r['src'] for r in rows)
    if actual!=checked:
        raise ValueError('DNS settings changed. Reopen AdGuard Home.')
    return hashlib.sha256(raw).hexdigest()


def apply_dns(scopes,before,run,*,resume=None):
    checked=confirmed_dns_scopes(before,scopes)
    manager=D/'current/manage'
    if resume is None and manager.is_file() and b'UCG_DNS_REVISION=' in manager.read_bytes():
        resume='none'
    if resume and checked==scopes:
        raise ValueError('Check the installed DNS manager before resuming.')
    ucg.execute([],'lan-preview',checked)
    active=ucg.execute([],'lan-on',['--resume-from='+resume,*checked] if resume else checked)
    if resume and resume!='none':active=resume_revision(checked)
    try:
        port=ucg.port((D/'ports.conf').read_text().split()[0])
        for tcp in (False,True):probe('127.0.0.1',port,tcp)
        for domain in ('example.org','unifi.ui.com'):w.check_domain('127.0.0.1',domain,port)
        after=run('doctor')
        w.ensure_link(before,after)
    except BaseException:
        w.note('Local DNS verification failed. Checking the selection before removing rules.',tone='error')
        if resume:ucg.execute([],'lan-finish',['cancel',resume,active])
        else:
            # Older managers cannot compare the selection under their lock.
            if (D/'lan-paused.json').exists() or (D/'lan-paused.json').is_symlink():
                raise ValueError('DNS settings changed. Reopen AdGuard Home.')
            if before and before.addresses and before.zones:checked=w.bind_dns_links(before,scopes)
            resume_revision(checked)
            ucg.execute([],'dns-off')
        print('AdGuard is still installed. Check the upstream DNS servers on the dashboard, then choose Enable DNS for configured networks.')
        raise
    if resume:ucg.execute([],'lan-finish',['keep',resume,active])
    w.note('Service and local rules passed all checks.',tone='green')
    print('Test port 53 from each selected LAN.')
    for entry in scopes:
        if '=' not in entry:continue
        gateway,origin=entry.split('=')
        print(f'  {origin} → {gateway.split("/")[0]}')
    w.note('DHCP stays unchanged. In single-device mode, all other clients keep native DNS.')
    return after

def reenable(facts,run):
    paused=D/'lan-paused.json'
    if paused.is_symlink():
        raise ValueError('Invalid saved DNS selection.')
    raw=None
    rows=[]
    if paused.exists():
        if not paused.is_file() or paused.stat().st_size>16384:
            raise ValueError('Invalid saved DNS selection.')
        raw=paused.read_bytes()
        rows=json.loads(raw)
        w.validate_dns(rows)
    scopes=initial_dns_scopes(facts,rows)
    if not scopes:
        w.resume_menu()
        return
    if any(r.get('native_macs') for r in rows):
        w.note('DNS exceptions resume only on reselected LANs. Others will be removed.',tone='gold')
    ucg.execute([],'lan-preview',scopes)
    w.domain_route_advice([])
    if getattr(facts,'wg_dns_saved',False) is True:
        w.note('Saved WireGuard servers will resume DNS filtering when ready.')
    if w.actions('Enable',safe_default=True):
        if (paused.is_symlink() or paused.exists()!=(raw is not None) or
                (raw is not None and (paused.stat().st_size!=len(raw) or paused.read_bytes()!=raw))):
            raise ValueError('The saved DNS selection changed. Reopen AdGuard Home.')
        manager=D/'current/manage'
        if raw and manager.is_file() and b'--resume-from=' in manager.read_bytes():
            after=apply_dns(scopes,facts,run,resume=hashlib.sha256(raw).hexdigest())
        else:
            after=apply_dns(scopes,facts,run)
        w.show_dhcp([],scopes)
        if getattr(after,'ipv6_dns',False) is True:w.ipv6_summary([])

def live_dns_entries(entries,facts,active=()):
    """Keep installed scope limits, even when a temporary LAN disappears."""
    # Older managers can omit both inventories. Their normal live preflight
    # is still mandatory. A partial inventory is not proof of availability.
    if facts is None or (not facts.addresses and not facts.zones):return entries
    available={str(net) for net in w.eligible_lans(facts)}
    # An edit must first verify the original selection to support rollback.
    for row in active:
        if (row['addr'] not in available or facts.addresses.get(row['addr'])!=[row['dev']] or
                facts.zones.get(row['dev'])!=row['zone']):
            w.note('Check the saved gateway address, interface and firewall zone in UniFi.',tone='gold')
            raise ValueError('A saved network changed or is unavailable. Restore it in UniFi before editing DNS.')
    live=[e for e in entries if e.partition('=')[0] in available]
    if not live:
        raise ValueError('No configured DNS networks are available. Refresh the menu and check UniFi.')
    return live


def pick_dns_entries(entries,initial,facts):
    labels=[]
    sources=[]
    for entry in entries:
        addr,_,src=entry.partition('=')
        sources.append(ip.IPv4Network(src))
        labels.append(w.dns_label(facts,addr,src))
    return w.dns_picker(labels,sources,ssh=[],initial=initial)


def configured_dns_entries(rows):
    """List installed sources without widening a previously restricted client."""
    endpoints=[ucg.lan((D/'address').read_text().strip())]
    if (D/'extra-lans').exists():
        endpoints.extend(ucg.lan(line) for line in (D/'extra-lans').read_text().split())
    ucg.validate_lans(endpoints)
    admitted=[a.network for a in endpoints]
    limits=D/'allowed-dns'
    if limits.is_symlink():raise ValueError('Invalid DNS source limits.')
    if limits.exists():
        admitted=[ip.IPv4Network(raw) for raw in limits.read_text().split()]
        if not admitted:raise ValueError('Empty DNS source limits.')
    saved={r['addr']:ip.IPv4Network(r['src']) for r in rows}
    if not saved.keys() <= {str(a) for a in endpoints}:
        raise ValueError('A saved DNS network is no longer configured.')
    scopes=[]
    omitted=False
    for net in endpoints:
        matches=[n for n in admitted if n.subnet_of(net.network)]
        if str(net) in saved:
            previous=saved[str(net)]
            if not any(previous.subnet_of(n) for n in matches):
                raise ValueError('A saved source is outside the configured DNS limits.')
            matches=[previous]
        if not matches and net==endpoints[0]:continue
        if len(matches)!=1:
            # A CLI installation may listen on more networks than it admits,
            # or allow several clients on an unused interface. Do not invent
            # a subnet for those entries or block a valid saved selection.
            if saved:
                omitted=True
                continue
            raise ValueError('Multiple exceptions or a missing network source. Check the scopes with lan-preview.')
        scopes.append(str(net)+'='+ucg.source(str(matches[0]),net))
    if not scopes:raise ValueError('No configured DNS sources')
    if omitted:w.note('Unused networks with no DNS source or several sources are hidden.',tone='muted')
    return endpoints[0],scopes


def initial_dns_scopes(facts=None,rows=()):
    """Review the saved selection before checking the firewall on those LANs."""
    primary,scopes=configured_dns_entries(rows)
    shared=bool(rows and 'target' in rows[0])
    if shared and rows[0]['addr']!=str(primary):
        raise ValueError('The shared DNS listener changed. Check the gateway address.')
    review=len(scopes)>1
    saved={r['addr']+'='+r['src'] for r in rows}
    changed={r['addr'] for r in rows if facts.addresses.get(r['addr'])!=[r['dev']]
             or facts.zones.get(r['dev'])!=r['zone']}
    scopes=[e for e in scopes if e.partition('=')[0] not in changed]
    if not scopes:raise ValueError('A saved network changed. Check the gateway interfaces and zones.')
    scopes=live_dns_entries(scopes,facts)
    if not saved.issubset(scopes):
        w.note('Some saved networks are unavailable or have changed. Check UniFi.',tone='gold')
    if review:
        w.heading('AdGuard Home','LOCAL DNS')
        w.note('Choose which devices or networks should use AdGuard.')
        chosen=pick_dns_entries(scopes,[i for i,e in enumerate(scopes) if e in saved],facts)
        if not chosen:return
        scopes=[scopes[i] for i in chosen]
        w.next_page()
    if shared and not scopes[0].startswith(str(primary)+'='):
        raise ValueError('This older shared listener requires the management network.')
    if shared or (not rows and scopes[0].startswith(str(primary)+'=')):
        scopes.insert(0,'--shared-listener')
    return scopes

def nearby_devices(row):
    """Offer numeric neighbor hints only. These are not trusted identities."""
    from gateway import lan
    try:
        data=sp.check_output(['ip','-j','neigh','show','dev',row['dev']],
                             timeout=3,stderr=sp.DEVNULL)
        neighbors=json.loads(data)
    except (OSError,sp.SubprocessError,ValueError):return {}
    found={}
    if not isinstance(neighbors,list):return found
    for item in neighbors:
        if not isinstance(item,dict) or item.get('dev',row['dev'])!=row['dev']:continue
        try:
            mac=lan.device_mac(item.get('lladdr'))
            address=ip.ip_address(str(item.get('dst')))
        except ValueError:continue
        if address.version!=4 or address not in ip.ip_network(row['src']):continue
        if address==ip.ip_interface(row['addr']).ip:continue
        found[mac]=str(address)
    return found


def dns_exceptions():
    from gateway import lan
    raw=lan._ag6_read(D/'lan.json')
    rows=lan._ag6_json(raw)
    lan.validate(rows)
    eligible=[r for r in rows if lan.device_lan(r)]
    if not eligible:
        w.note('Select a full local network first. Guest and single-device selections are not eligible.')
        return
    if len(eligible)>1:
        labels=[r['src']+' · '+r['dev'] for r in eligible]
        index=w.choice('DNS exceptions',labels+['Back'])-1
        if not 0<=index<len(labels):return w.resume_menu()
        w.next_page()
    else:index=0
    row=eligible[index]
    saved=row['native_macs'].split(',') if 'native_macs' in row else []
    w.heading('AdGuard Home','DNS EXCEPTIONS')
    w.detail('Network',row['src'])
    w.note('These devices use UniFi DNS without AdGuard filtering or rewrites.')
    labels=['Remove · '+mac for mac in saved]
    new=len(saved)<16
    if new:labels.insert(0,'Add a device')
    else:w.note('Limit reached. Remove an exception to add another device.')
    option=w.choice('DNS exceptions',labels+['Back'])-1
    if not 0<=option<len(labels):return w.resume_menu()
    adding=new and option==0
    nearby=nearby_devices(row)
    if adding:
        w.next_page()
        choices=sorted(set(nearby)-set(saved))[:32]
        if choices:
            options=[nearby[m]+' · '+m for m in choices]+['Enter MAC address','Back']
            pos=w.choice('Recent devices',options)-1
            if not 0<=pos<=len(choices):return w.resume_menu()
        else:pos=0
        if pos==len(choices):
            w.note('Use the MAC shown in UniFi for this network. Leave blank to cancel.')
            value=w.ask('MAC address')
            if not value:return w.resume_menu()
            mac=lan.device_mac(value.replace('-',':'))
        else:mac=choices[pos]
        if mac in saved:
            w.note('This device already uses UniFi DNS.')
            return
        saved.append(mac)
    else:mac=saved.pop(option-int(new))
    w.next_page()
    w.heading('Use UniFi DNS?' if adding else 'Restore AdGuard filtering?','DNS EXCEPTIONS')
    w.detail('Network',row['src'])
    w.detail('Device',mac)
    if mac in nearby:w.detail('Last known IP',nearby[mac])
    if adding:
        w.note('Verify the MAC. A rotating private address needs a new exception.',tone='gold')
        w.note('New IPv4 and IPv6 queries to this gateway skip filtering. Use a directly connected device.')
    w.note('DNS may briefly use UniFi on all selected LANs. DHCP and VPN routes stay unchanged.')
    if not w.actions('Apply' if adding else 'Remove',safe_default=True,danger=not adding):
        return w.resume_menu()
    arg='--native-device='+row['dev']+'='+','.join(sorted(saved))
    ucg.execute([],'edit-dns',(hashlib.sha256(raw).hexdigest(),arg))
    w.note('DNS exception added.' if adding else 'DNS exception removed.',tone='green')
    w.note('Reconnect the device and clear cached DNS answers. Check the actual VPN exit if using domain routes.')


def edit_dns(*,ipv6=False,facts=None):
    """Only offer networks already authorized by the AdGuard configuration."""
    raw=(D/'lan.json').read_bytes()
    rows=json.loads(raw)
    w.validate_dns(rows)
    primary,entries=configured_dns_entries(rows)
    current=[r['addr']+'='+r['src'] for r in rows]
    if not set(current)<=set(entries) or len({e.split('=')[0] for e in entries})!=len(entries):
        raise ValueError('Custom DNS sources detected. Check the original configuration.')
    w.heading('AdGuard Home','LOCAL DNS')
    entries=live_dns_entries(entries,facts,rows)
    w.note('Choose which local devices or networks use AdGuard on port 53.')
    if ipv6:w.note('Full networks include IPv6 where supported.',tone='muted')
    chosen=pick_dns_entries(entries,[entries.index(v) for v in current],facts)
    if chosen is None:
        w.resume_menu()
        return
    scopes=[entries[i] for i in chosen]
    w.next_page()
    w.heading('AdGuard Home','LOCAL DNS')
    if set(current)==set(scopes):
        w.note('No DNS changes.')
        w.show_dhcp([],scopes)
        if ipv6:w.ipv6_summary([])
        return
    if 'target' in rows[0]:
        if not scopes[0].startswith(str(primary)+'='):
            raise ValueError('This older shared listener requires the management network.')
        scopes.insert(0,'--shared-listener')
    w.detail('AdGuard',', '.join(entries[i].split('=')[1] for i in chosen))
    bypass=[v.split('=')[1] for i,v in enumerate(entries) if i not in chosen]
    if bypass:w.detail('UniFi DNS',', '.join(bypass))
    if any(r.get('native_macs') and r['src'] in bypass for r in rows):
        w.note('Deselecting a LAN removes its saved DNS exceptions.',tone='gold')
    w.note('Local DNS may briefly use UniFi. Dashboard access and DHCP stay unchanged.',tone='gold')
    if w.actions('Apply',safe_default=True):
        checked=confirmed_dns_scopes(facts,scopes)
        ucg.execute([],'edit-dns',(hashlib.sha256(raw).hexdigest(),*checked))
        w.note('Local DNS networks updated.',tone='green')
        w.show_dhcp([],scopes)
        if ipv6:w.ipv6_summary([])
    else:w.resume_menu()


# Optional, interactive-only session. Keep the entry point here so gateways
# upgrading through older managers need no new persistent menu templates.
TERMINAL_KEYS = ('doom', 'iddqd')
TERMINAL_READY = 86
TERMINAL_ENGINE = '9b35bff1e2dbd4b5b132c8503f8e7aeccf73ffd38c4d384dfad65d0da1873ddf'
TERMINAL_DATA = '7323bcc168c5a45ff10749b339960e98314740a734c30d4b9f3337001f9e703d'
TERMINAL_ARCHIVE = '3f9b264f3e3ce503b4fb7f6bdcb1f419d93c7b546f4df3e874dd878db9688f59'


def terminal_ready():
    for line in Path('/proc/meminfo').read_text().splitlines():
        if line.startswith('MemAvailable:'):
            return int(line.split()[1]) >= 384 * 1024
    return False


def terminal_verified(path, expected):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 32 << 20:
        return False
    checksum = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(131072), b''):
            checksum.update(chunk)
    return checksum.hexdigest() == expected


def terminal_fetch(url, dest, limit, pin):
    sp.run(['curl', '-q', '--proto', '=https', '--proto-redir', '=https', '-fsSL',
            '--max-filesize', str(limit), '--connect-timeout', '10', '--max-time', '120',
            '--retry', '1', '-o', str(dest), url], check=True, timeout=260)
    if dest.stat().st_size > limit or not terminal_verified(dest, pin):
        raise ValueError('Unverified download')


def terminal_files(folder, need_engine, need_data):
    import zipfile
    folder.mkdir(mode=0o700, exist_ok=True)
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError('Invalid cache')
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        stage = Path(temp)
        if need_engine:
            terminal_fetch('https://raw.githubusercontent.com/jcastro/unifi-app-store/v'
                           + ucg.VERSION + '/extras/terminal-arm64', stage/'engine',
                           2 << 20, TERMINAL_ENGINE)
        if need_data:
            terminal_fetch('https://github.com/freedoom/freedoom/releases/download/v0.13.0/'
                           'freedoom-0.13.0.zip', stage/'files.zip', 26 << 20, TERMINAL_ARCHIVE)
            with zipfile.ZipFile(stage/'files.zip') as archive:
                item = archive.getinfo('freedoom-0.13.0/freedoom1.wad')
                if item.file_size != 28795076:
                    raise ValueError('Unexpected data size')
                with archive.open(item) as src, (stage/'phase1.wad').open('xb') as dst:
                    shutil.copyfileobj(src, dst, 131072)
            if not terminal_verified(stage/'phase1.wad', TERMINAL_DATA):
                raise ValueError('Invalid data')
        for path, mode in (('engine', 0o755), ('phase1.wad', 0o644)):
            if (stage/path).is_file():
                (stage/path).chmod(mode)
                (stage/path).replace(folder/path)


def terminal_session():
    """Only the verified on-device launcher handles the explicit handoff."""
    import zipfile
    w.next_page()
    w.heading('Freedoom · Phase 1', 'SECRET LEVEL')
    try:
        if (os.geteuid() or os.uname().machine not in ('arm64', 'aarch64')
                or not sys.stdin.isatty() or not sys.stdout.isatty() or not shutil.which('systemd-run')):
            raise w.SetupBlocked('Use an interactive terminal on an ARM64 gateway with systemd.')
        if not terminal_ready():
            raise w.SetupBlocked('The gateway needs 384 MiB of available memory to play.')
        folder = D/'terminal'
        if folder.is_symlink():
            raise ValueError('Invalid cache')
        engine = not (terminal_verified(folder/'engine', TERMINAL_ENGINE) and os.access(folder/'engine', os.X_OK))
        data = not terminal_verified(folder/'phase1.wad', TERMINAL_DATA)
        if engine or data:
            if shutil.disk_usage(D).free < (160 << 20):
                raise w.SetupBlocked('Free at least 160 MiB of storage before playing.')
            size = '24 MiB' if data else '1 MiB'
            w.note(f'Download about {size} from GitHub. Verified files stay on the gateway (28 MiB).')
        w.note('Offline play · 64 MiB limit · 35% of one core · 15 minutes max')
        w.note('Press Q to return. Progress is temporary. Idle timeout is 2 minutes.')
        w.note('doom-cli · © id Software and contributors · GPLv2 · No warranty')
        w.note('Free to redistribute under extras/LICENSE. Data by Freedoom contributors.')
        if not w.actions('Download and play' if engine or data else 'Play', safe_default=engine or data):
            return
        if engine or data:
            w.note('Downloading and verifying…')
            terminal_files(folder, engine, data)
        if not terminal_ready():
            raise w.SetupBlocked('Available memory dropped below 384 MiB. Try again later.')
        raise SystemExit(TERMINAL_READY)
    except w.SetupBlocked as error:
        w.note(str(error), tone='gold')
    except (OSError, ValueError, IndexError, KeyError, zipfile.BadZipFile, sp.SubprocessError):
        w.note('Could not verify the session files. Check connectivity and free space.', tone='gold')
    w.actions('Back', None)


def maintenance(run,facts,host,installed):
    dns_setup=None
    manager=D/'current/manage'
    commands=manager.read_text() if manager.is_file() else ''
    facts.remove_one='remove-app) lock;' in commands and (D/'enabled').is_file()
    facts.dns_rules=any((D/name).is_file() for name in ('scope','lan.json'))
    facts.legacy_filter=(D/'tsdns.json').is_file()
    # A downloaded menu still calls the installed manager for DNS changes.
    facts.legacy_dns_pair=facts.legacy_filter and 'check_local_dns()' not in commands
    facts.edit_dns=('edit-dns) lock;' in commands and (D/'lan.json').is_file() and (D/'enabled').is_file())
    facts.device_menu=dns_exceptions if facts.edit_dns and '--native-device=' in commands and not facts.legacy_filter else None
    del commands
    if facts.edit_dns:
        ipv6=getattr(facts,'ipv6_dns',False) is True and not facts.legacy_filter
        dns_setup=lambda:edit_dns(ipv6=ipv6,facts=facts)
    if (w.REGISTRY.has(facts.apps,'adguard') and (D/'address').is_file() and (D/'current/lan.py').is_file()
            and not (D/'scope').exists() and not (D/'lan.json').exists()):
        dns_setup=lambda:reenable(facts,run)
    terminal=(TERMINAL_KEYS,terminal_session) if installed and not facts.saved_only else None
    result=w.maintenance([],run,facts,host,offline=installed,dns_setup=dns_setup,terminal=terminal)
    if result in ('exit','removed','purged') or w.addition_key(result,facts):return result
    return 'again'


def fresh_catalog():
    """Offer device-specific apps without a network request or an installation."""
    betas={}
    if (sys.platform=='linux' and os.uname().machine in ('arm64','aarch64')
            and not w.REGISTRY.local and shutil.which('ubnt-device-info')):
        try:
            model=sp.check_output(['ubnt-device-info','model'],text=True,stderr=sp.DEVNULL,timeout=3)
            model=re.sub('[^A-Z0-9]','',model.upper()).removeprefix('UNIFI')
            betas=w.beta_cards('arm64',model)
        except (OSError,ValueError,sp.SubprocessError):
            pass
    return w.catalog(betas=betas)


@ucg.interactive(brief=True)
def wizard(installed=False,add=False,new=None,*,restart_files=None):
    exists=D.exists() or D.is_symlink()
    if (installed or add) and not exists:raise ValueError('Saved installation missing.')
    if new is not None and (exists or new not in (*w.REGISTRY.keys,*w.BETA_MENUS)):
        raise ValueError('Cannot start a fresh setup. Reopen the catalog.')
    apps='both'
    beta=None
    if not exists:
        apps=new if new is not None else fresh_catalog()
        if apps is None:return
        if apps in w.BETA_MENUS:
            beta,apps=apps,w.STORE_ONLY
        else:
            w.REGISTRY.members(apps)
    facts=ucg.execute([],'doctor',(apps,),data=ucg.manager_source())
    w.show_platform(facts)
    if exists!=facts.existing:raise ValueError('Local state changed. Run diagnostics again.')
    if facts.existing:apps=facts.apps
    def run(*args):
        if args==('status',):return w.wizard_status([])
        if args==('panel-info',):return panel_details()
        if args[0]=='purge' and restart_files is not None:
            restart_files.update(verified_menu_files())
        return ucg.main(['--host',host,'--apps',apps,*args],connection=[])
    adding=facts.existing
    if beta:
        host=local_host(facts)
        return w.first_beta([],run,facts,beta,host)
    if adding:
        host=local_host(facts)
        if not add:
            result=maintenance(run,facts,host,installed)
            apps=w.addition_key(result,facts)
            if not apps:return result
        elif add is True:
            apps=w.choose_addition(facts)
            if apps is None:return
        else:
            apps=w.addition_key('add:'+add,facts)
        # Older updaters only staged templates known to the previous catalog.
        # A first addition from the matching release fills in any missing ones.
        required=set(w.BUNDLED_VERSIONS)
        if apps=='netbird':required.add(apps)
        if installed and not all((ucg.ROOT/'gateway'/name).is_file()
                                 for key in required for name in ucg.APP_TEMPLATES[key]):
            if apps=='netbird':
                w.heading('NetBird','SETUP')
                w.note('This gateway needs the NetBird setup files from the matching store release.')
                if not w.actions('Load setup'):
                    w.resume_menu()
                    return 'again'
            w.note('Downloading the matching setup files for this gateway upgrade.')
            try:
                return sp.run(['bash',str(ucg.ROOT/'install.sh'),'--add',apps],check=True)
            except sp.CalledProcessError:
                w.note('Setup stopped. Check internet access and the app status before retrying.',tone='gold')
                return 'again'
        w.note('Existing apps keep their settings and update schedule.')
    if w.REGISTRY.has(apps,'adguard'):
        host=select_admin(facts)
    else:
        host=local_host(facts)
    plan=w.configure(apps,facts,host,ssh=[])
    if plan is None:return 'again'
    opts,scopes=plan.options,plan.scopes
    run('plan',*opts)
    if not plan.summary(updates=not adding,ssh=[]):
        print('Canceled before installation.')
        return 'again'
    w.stage(1,'Check '+w.REGISTRY.labels[apps]+' compatibility' if apps in w.BUNDLED_VERSIONS else 'Download, verify and test in isolation')
    if w.REGISTRY.has(apps,'tailscale'):
        print('The netfilter=off message is expected. UniFi manages the firewall.',flush=True)
    if apps not in w.BUNDLED_VERSIONS:
        run('trial',*plan.local_options,*(['--repeat'] if adding else []))
    password=secrets.token_urlsafe(21) if w.REGISTRY.has(apps,'adguard') else None
    installed_here=False
    try:
        w.stage(2,'Install and verify services')
        if password:ucg.generated_password=password
        run('add' if adding else 'install',*opts)
        installed_here=True
        ucg.generated_password=None
        if not adding:w.wizard_status([],preparing=True)
        after=run('doctor')
        w.ensure_link(facts,after)
        w.stage(3,'Network settings')
        if scopes:
            w.heading('AdGuard Home','DNS CHECK')
            after=apply_dns(scopes,facts,run)
            if getattr(after,'wg_dns',False) is True:w.wireguard_menu([],installing=True)
        if w.REGISTRY.has(apps,'tailscale'):
            plan.link(run,facts)
            w.ensure_link(facts,run('doctor'))
            if not (plan.link_name and w.selector.reserved_rows):
                try:info=run('ts-info')
                except (OSError,ValueError,sp.SubprocessError):
                    print('Tailscale status unconfirmed. Open Status and diagnostics to check.')
                else:w.ts_summary(info)
        if password:
            w.next_page()
            w.heading('AdGuard Home','INSTALLED')
            if getattr(after,'external_controller',False) is True:
                if after.link[1]!='yes':
                    w.note('Internet HTTPS unconfirmed. Check the gateway connection.',tone='gold')
            elif 'unknown' in after.link[:2]:
                w.note('Cloud connection unconfirmed. Check https://unifi.ui.com/',tone='gold')
            if scopes:
                w.detail('DNS filtering',', '.join(scope.split('=')[-1] for scope in scopes))
                w.show_dhcp([],scopes)
                if after.ipv6_dns:w.ipv6_summary([])
            else:
                w.note('Local DNS only. Client DNS is unchanged.',tone='muted')
        elif 'netbird' in plan.steps:
            plan.steps['netbird'].finish([])
        elif 'stopliga' in plan.steps:
            plan.steps['stopliga'].finish([])
        elif 'movistar' in plan.steps:
            w.next_page()
            w.heading('Movistar Triple VLAN','CONFIGURED')
            plan.steps['movistar'].show()
        else:
            w.note('Installation complete on the gateway.',tone='green')
        return 'again'
    finally:
        ucg.generated_password=None
        if (D/'enabled').is_file():
            if password:panel_details(password if installed_here else None)
            print()
            w.note('Reopen with '+reopen_command(),tone='muted')

def installed_paths():
    # Rollback removes the release that launched this menu. Stay in the
    # persistent parent and follow the current link for the final diagnosis.
    os.chdir(D)
    ucg.GATEWAY=D/'current'

def verified_menu_files():
    """Keep the current catalog in memory only for a confirmed last-app removal."""
    release=ucg.ROOT.parent
    manifest=release/'SHA256SUMS'
    if not manifest.is_file() or manifest.is_symlink():
        raise ValueError('Missing menu checksums. Reopen the installer.')
    pins={name:digest for digest,name in (line.split('  ',1) for line in manifest.read_text().splitlines())}
    if 'ui/gateway/tailscale.service' in pins and 'ui/gateway/netbird.service' in pins:
        sources={name:'ui/'+name for name in ucg.menu_files()}
        for name in (*ucg.CORE_FILES,'open'):
            sources['gateway/'+name]=name
    else:
        # Legacy releases only carried a verified bootstrap script.
        sources={'install.sh':'ui/install.sh'}
    saved={}
    for dest,name in sources.items():
        path=release/name
        if name not in pins or path.resolve()!=path or not path.is_file():
            raise ValueError('Setup files changed. Reopen the installer.')
        body=path.read_bytes()
        if hashlib.sha256(body).hexdigest()!=pins[name]:
            raise ValueError('Unverified setup file. Reopen the installer.')
        saved[dest]=body
    return saved


def detached_catalog(files):
    """Offer the same catalog after removing the last app."""
    os.chdir(D.parent)
    while True:
        key=fresh_catalog()
        if key is None:return
        if D.exists() or D.is_symlink():
            raise ValueError('Installation changed. Reopen the catalog.')
        with tempfile.TemporaryDirectory() as tmp:
            for name,body in files.items():
                path=Path(tmp)/name
                path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
                path.write_bytes(body)
            if 'router.py' in files:
                cmd=[sys.executable,'-EsB',str(Path(tmp)/'router.py')]
            else:
                w.note('Downloading the matching installer from GitHub…')
                cmd=['bash',str(Path(tmp)/'install.sh')]
            result=sp.run([*cmd,'--new',key])
        if not result.returncode:return
        if result.returncode<0 or D.exists() or D.is_symlink():result.check_returncode()
        w.next_page()
        w.note('Setup stopped. Check internet access and try again, or press q to quit.',tone='gold')


@w.navigation()
def session(installed,add,new=None):
    restart_files={} if installed else None
    while True:
        release=(D/'current').resolve()
        result=w.menu_step(wizard,installed,add,new,restart_files=restart_files)
        add,new=False,None
        if not w.return_to_catalog(result):return
        if result=='purged':
            if D.exists() or D.is_symlink():
                raise ValueError('Installation still present. Reopen the catalog to check its status.')
            w.next_page()
            w.note('All apps and the manager were removed.',tone='green')
            if installed:return detached_catalog(restart_files)
            continue
        if installed and release!=(D/'current').resolve():
            return 'reload'
        w.next_page()


def main():
    from compat import restore_child_status
    restore_child_status()
    parser=argparse.ArgumentParser(description='UniFi App Store on the gateway')
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--installed',action='store_true')
    mode.add_argument('--add',nargs='?',const=True,default=False)
    mode.add_argument('--new',choices=(*w.REGISTRY.keys,*w.BETA_MENUS))
    args=parser.parse_args()
    if os.geteuid()!=0 or sys.platform!='linux' or not Path('/run/systemd/system').is_dir() or not Path('/data').is_dir():
        raise ValueError('Run this menu as an administrator on the UniFi gateway.')
    os.umask(0o077)
    if args.installed:installed_paths()
    warnings.simplefilter('error',getpass.GetPassWarning)
    for sig in (signal.SIGHUP,signal.SIGTERM):
        signal.signal(sig,lambda *args:(_ for _ in ()).throw(KeyboardInterrupt()))
    with w.selector.gateway_console(), w.screen():
        w.brand('ON THE GATEWAY',args.installed)
        with tempfile.TemporaryDirectory(prefix='.unifi-app-',dir='/data') as tmp:
            tempfile.tempdir=tmp
            ucg.CACHE=Path(tmp)/'downloads'
            result=session(args.installed,args.add,args.new)
    if result=='reload':
        os.execv('/bin/bash',['bash',str(OFFLINE)])

if __name__=='__main__':
    try:main()
    except (EOFError,KeyboardInterrupt):sys.exit('\nInterrupted. Reopen the menu to check status.')
    except sp.CalledProcessError:
        sys.exit('Operation interrupted. Check the last message. If installation started, check Status or Repair.')
    except (ValueError,OSError,RuntimeError,sp.SubprocessError,ucg.tarfile.TarError,getpass.GetPassWarning) as err:
        sys.exit(w.ink('Setup stopped · '+str(err),'error',stream=sys.stderr))
