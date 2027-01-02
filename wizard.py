#!/usr/bin/env python3
"""UniFi Gateway wizard for the admin computer."""
from __future__ import annotations
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
import hashlib
import io
from contextlib import redirect_stdout
import panel_access
import ipaddress as ip
import json
import os
import re
import secrets
import select
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import textwrap
import ucg

from compat import valid_choice
from compat import OS_VERSION, NETWORK_VERSION, NETWORK_APPS, BUNDLED_VERSIONS, VENDORS, REGISTRY, Registry, LocalService, SAMPLE_SERVICE, BUILTINS, beta_apps, STORE_ONLY
import selector


# The catalog and VPN menus do not need the DNS supervisor or the HTTP client.
# Import the relevant checks on first use, including on an offline gateway.
def dhcp_records(networks):
    from gateway import lan
    return lan.dhcp_records(networks)


def validate_dns(rows):
    from gateway import lan
    return lan.validate(rows)


def probe(host, port, tcp):
    from gateway import lan
    return lan.probe(host, port, tcp)

# Dark and light 256-colour palettes, then the terminal's own basic colours.
# Keep the default foreground for ordinary text and never change the TTY theme.
_STYLES = {
    'title': ('1', '1', '1'),
    'accent': ('1;38;5;111', '1;38;5;26', '1;36'),
    'muted': ('38;5;248', '38;5;240', ''),
    'rule': ('38;5;240', '38;5;250', '2'),
    'green': ('38;5;79', '38;5;29', '32'),
    'gold': ('38;5;221', '38;5;130', '33'),
    'error': ('1;38;5;210', '1;38;5;124', '1;31'),
    'danger': ('1;38;5;231;48;5;124', '1;38;5;231;48;5;124', '1;37;41'),
    'band': ('1;38;5;17;48;5;111', '1;38;5;231;48;5;26', '1;37;44'),
    'focus': ('1;38;5;231;48;5;237', '1;38;5;17;48;5;254', '1;37;44'),
    'picked': ('1;38;5;79;48;5;237', '1;38;5;22;48;5;254', '1;37;44'),
}


def ink(text, style='title', *, stream=None):
    term = selector.terminal_type()
    if ('NO_COLOR' in os.environ or (term in ('','dumb','unknown') and os.environ.get('FORCE_COLOR')!='1')
            or not (stream or sys.stdout).isatty() or style == 'plain' or not text):
        return text
    bg = os.environ.get('COLORFGBG','').split(';')[-1]
    light = bg in ('7', '15', '231', '255')
    extended = '256color' in term or os.environ.get('COLORTERM','').lower() in ('truecolor','24bit')
    code = _STYLES[style][int(light) if extended else 2]
    return '\033['+code+'m'+text+'\033[0m' if code else text


def width():
    return max(24, selector.content_width(selector.terminal_size().columns))


def _text(text, pad=2, tone='plain'):
    for row in textwrap.wrap(text, max(1,width()-pad),break_on_hyphens=False,break_long_words=False):
        yield ' '*pad+ink(row,tone)


def _pair(left, right, shade, space=False):
    if space and (not selector.frame or selector.viewport().lines >= 14):
        yield ''
    gap = width()-len(left)-len(right)
    if right and gap >= 2:
        yield ink(left,shade)+' '*gap+ink(right,'muted')
    else:
        yield from _text(left.lstrip(),len(left)-len(left.lstrip()),shade)
        if right:yield from _text(right)


def _detail(label, value, tone):
    prefix = '  '+label+' · '
    if len(prefix)+len(value)>width():
        yield from _text(label,tone='muted')
        yield from _text(value,tone=tone)
    else:
        yield ink(prefix,'muted')+ink(value,tone)


def block(render, *args):
    # Remember only presentation data on the current page. Never replay a
    # gateway action, password prompt, subprocess or previous menu on resize.
    view=selector.frame
    if view and view.stream is sys.stdout:
        view.blocks.append((render,args))
        view.draw(render,args)
    else:
        for line in render(*args):print(line)


def pair(left, right, shade='accent'):
    block(_pair,left,right,shade)


def heading(title, tag='', *, danger=False):
    block(_pair,'  '+title,tag,'error' if danger else 'accent',True)


def app_heading(profile, key, *, advanced=False, registry=REGISTRY):
    next_page()
    apps=registry.members(profile)
    position=apps.index(key)+1
    title=registry.labels[key]+(' · Advanced' if advanced else '')
    heading(title, 'App setup' if len(apps)==1 else f'App {position} of {len(apps)}')


def note(text, pad=2, tone='plain'):
    block(_text,text,pad,tone)


def detail(label, value, tone='title'):
    """Keep long URLs and credentials intact, including on narrow consoles."""
    block(_detail,label,value,tone)


class TerminalView:
    """One header and the current page of display-only text."""
    def __init__(self):
        self.stream=sys.stdout
        self.size=None
        self.banner=None
        self.platform=self.compact=''
        self.blocks=[]
        self.used=0
        self.pending=''

    def draw(self,render,args):
        for line in render(*args):
            print(line)
            length=len(re.sub(r'\x1b\[[0-9;]*m','',line))
            self.used+=1+max(0,length-1)//self.size.columns

    def wait_for_space(self,fd):
        while self.size.columns < 30 or self.size.lines < 10:
            print('\033[r\033[2J\033[H'+selector.fit('Resize to 30x10 · q Quit',max(1,self.size.columns-1)),
                  end='',flush=True)
            while selector.terminal_size()==self.size:
                if select.select([fd],[],[],.25)[0]:
                    if os.read(fd,1) in (b'q',b'Q',b'\x03',b'\x04',b''):raise KeyboardInterrupt
            self.size=selector.terminal_size()

    def refresh(self):
        size=selector.terminal_size()
        if self.size==size:return False
        self.size=size
        if size.columns<30 or size.lines<10:
            with selector.keyboard() as fd:
                if fd is not None:self.wait_for_space(fd)
        selector.reserved_rows=4 if self.size.lines>=18 and self.size.columns>=52 else 2
        print(f'\033[r\033[2J\033[{selector.reserved_rows+1};{self.size.lines}r\033[H',end='')
        if self.banner:
            self.header()
            self.used=0
            for render,args in self.blocks:self.draw(render,args)
        sys.stdout.flush()
        return True

    def header(self):
        version,right,initial=self.banner
        cols=width()
        label=self.platform or initial
        if len(label)>cols-9 and self.compact:label=self.compact
        if selector.reserved_rows==4:
            print()
            if cols<11+len(version)+len(right):right=''
            print(ink('  █   █','accent')+'  '+ink(version)+ink(right.rjust(cols-9-len(version)),'accent'))
            print(ink('  ▀▄▄▄▀','accent')+'  '+ink(selector.fit(label,cols-9),'muted')+'\033[K')
            print(ink('  '+'─'*(cols-2),'rule'))
        else:
            label=self.compact or label
            if len(label)>cols-2:label=label.replace('Network ','Net ')
            print(ink('  '+selector.fit(version,cols-2)))
            print(ink('  '+selector.fit(label,cols-2),'muted')+'\033[K')


@contextmanager
def screen():
    """Adapt the fixed header and scroll area to the current terminal."""
    if not selector.visual_terminal() or selector.reserved_rows:
        yield
        return
    try:
        selector.frame=TerminalView()
        selector.frame.refresh()
        yield
    finally:
        selector.frame=None
        selector.reserved_rows=0
        print('\0337\033[r\0338',end='',flush=True)


def next_page():
    if selector.frame:
        selector.frame.blocks.clear()
        selector.frame.used=0
        selector.frame.refresh()
    if selector.reserved_rows:
        print(f'\033[{selector.reserved_rows+1};1H\033[J',end='',flush=True)


def actions(primary, secondary='Cancel', *, safe_default=False, danger=False, review=None):
    """Choose one of two visible actions. Plain terminals use explicit numbers."""
    with selector.keyboard() as fd:
        if fd is None:
            if review:review(None)
            if secondary is None:
                input('  '+primary+' [Enter] > ')
                return True
            print()
            if danger:
                note('1  '+primary,tone='error')
                note('2  '+secondary,tone='accent')
            else:
                gap='      ' if len(primary)+len(secondary)+14<=width() else '  '
                note(f'1  {primary}{gap}2  {secondary}',tone='accent')
            return input('  Choose [2] > ').strip()=='1'
        print()
        active=1 if secondary and (safe_default or danger) else 0
        labels=(primary,secondary) if secondary else (primary,)
        previous=page=0
        while True:
            if review and not previous:
                review(page)
            if previous:
                print(f'\r\033[{previous}A\033[J',end='')
            buttons=[]
            for index,label in enumerate(labels):
                text=(' › ' if index==active else '   ')+label+'  '
                style='band' if index==active else 'muted'
                if danger and not index:style='danger' if not active else 'error'
                buttons.append(ink(text,style))
            if secondary is None or len(primary)+len(secondary)+14<=width():
                print('  '+'  '.join(buttons))
                previous=1
            else:
                print('  '+'\n  '.join(buttons))
                previous=2
            hint=action_hint(secondary)
            print(ink(selector.fit(hint,width()),'muted'),end='',flush=True)
            command=selector.read_command(fd,8)
            if command=='RESIZE':
                if review:active=1
                previous=0
                print()
            elif review and command in ('n','p'):
                page+=1 if command=='n' else -1
                previous=0
                active=1
            elif command in ('UP','DOWN','TAB') and secondary:
                active=1-active
            elif command in ('q','quit','ESC',''):
                if command=='ESC' and secondary=='Cancel':resume_menu()
                print()
                return not command and active==0


def action_hint(secondary):
    if not secondary:return '  Enter to return   Esc Back'
    back='Esc Cancel' if secondary=='Cancel' else 'Esc Back'
    full='  ← → Choose   Enter Select   '+back
    return full if width()>=len(full) else '  ←→ Enter OK  '+back


@dataclass
class MenuPosition:
    # IDs survive changes in the installed apps, menu order and permissions.
    focus: str = ''
    action: str = ''
    immediate: bool = False
    expected_updates: bool | None = None
    uninstall_choice: int = 0


_position = ContextVar('menu_position',default=None)


@contextmanager
def navigation():
    token=_position.set(MenuPosition())
    try:yield
    finally:_position.reset(token)


def resume_menu():
    position=_position.get()
    if position:position.immediate=True


class SetupBlocked(Exception):
    """Keep a setup prerequisite visible until the user chooses Back."""


def menu_step(run, *args, **kwargs):
    """Return immediately on Esc, but let users read a blocked setup message."""
    try:
        return run(*args, **kwargs)
    except selector.BackRequested:
        resume_menu()
        return 'again'
    except SetupBlocked as exc:
        note(str(exc),tone='gold')
        note('No settings changed.',tone='muted')
        return 'again'


def continue_menu():
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return False
    actions('Back',None)
    return True


def return_to_catalog(result):
    """The caller rechecks the installation before restoring the selected menu."""
    position=_position.get()
    if result in ('removed','purged'):
        if position:_position.set(MenuPosition())
        return True
    if result!='again':return False
    if position and position.immediate:
        position.immediate=False
        return True
    return continue_menu()


def brand(where, installed=False, *, preview=False):
    version = 'UniFi App Store · '+ucg.VERSION
    right = 'LOCAL MENU' if installed else where
    platform = ('UniFi OS '+OS_VERSION+'   /   Network '+NETWORK_VERSION if preview else 'Gateway compatibility check')
    if selector.frame:
        selector.frame.banner=(version,right,platform)
        selector.frame.header()
    elif width() >= 9 + max(len(platform),len(version)+len(right)+2):
        print()
        logo = ink('  █   █','accent')
        print(logo+'  '+ink(version)+' '*(width()-9-len(version)-len(right))+ink(right,'accent'))
        print(ink('  ▀▄▄▄▀','accent')+'  '+ink(platform,'muted'))
    else:
        pair('  '+version,right,'title')
        note(platform,tone='muted')
    if not selector.frame:print(ink('  '+'─'*(width()-2),'rule'))
    if preview:
        note('Local preview. No gateway connection or changes.',tone='muted')
    elif installed:
        note('Use the arrows to move and Enter to select.',tone='muted')
    else:
        note('Back up UniFi first. Console changes may affect your warranty.',tone='gold')


def show_platform(facts):
    if not getattr(facts,'os_version',''):return
    external=getattr(facts,'external_controller',False) is True
    title='Firmware' if external else 'UniFi OS'
    label=f'{title} {facts.os_version}  /  Network {facts.network_version}  ·  {facts.compatibility}'
    if selector.frame:
        selector.frame.platform=label
        selector.frame.compact=('External · Experimental' if external else
                                f'OS {facts.os_version} · Network {facts.network_version}')
        print('\0337\033[H',end='')
        selector.frame.header()
        print('\0338',end='',flush=True)
    else:
        note(label,tone='muted')


def _option(i, label, active=False, digits=1, *, danger=False):
    number = str(i).rjust(digits)
    code = ink(' '+number+' ','band' if active else 'accent')
    style = 'title' if active else 'plain'
    if danger:
        code=ink(' '+number+' ','danger' if active else 'error')
        style='error'
    prefix = '  '+code+' '
    rows = textwrap.wrap(label, width()-digits-5, break_on_hyphens=False, break_long_words=False)
    for n,row in enumerate(rows):
        yield (prefix if not n else ' '*(digits+5))+ink(row,style)


def option(i, label, active=False, digits=1, *, danger=False):
    for row in _option(i,label,active,digits,danger=danger):print(row)


def stage(number, label):
    next_page()
    badge = f' {number} of 3 '
    print()
    lines = textwrap.wrap('· '+label, width()-len(badge)-2, break_on_hyphens=False)
    for i,line in enumerate(lines):
        lead = ink(badge,'band') if i==0 else ' '*len(badge)
        print('  '+lead+ink(line,'title'),flush=True)


def beta_cards(arch,model):
    """Only installable apps have a catalog entry. Keep download asset names unchanged."""
    return {key:replace(app,name='Technitium DNS') if key=='technitium' else app
            for key,app in beta_apps(arch,model).items() if key in BETA_MENUS}


def visible_betas(facts):
    if facts.custom or facts.saved_only or REGISTRY.local or not facts.gateway_python:
        return {}
    cards=beta_cards(facts.arch,facts.model)
    if not facts.existing:
        return cards if facts.beta_catalog else {}
    return {key:app for key,app in cards.items()
            if getattr(facts,key+'_beta','') in ('available','installed')}


def catalog(registry=REGISTRY,*,betas=None):
    if not betas or registry.local:
        return selector.catalog(ink,registry.cards,registry=registry,single=True)
    return selector.catalog(ink,registry.cards+tuple(betas.values()),single=True,
                            states={key:'Beta' for key in betas})


def preview_catalog(large=False):
    """Preview a Fiber catalog without looking for a gateway or credentials."""
    from compat import APPLICATIONS, App
    brand('PREVIEW',preview=True)
    betas=beta_cards('arm64','UCGFIBER')
    apps=APPLICATIONS+tuple(betas.values())
    if large and len(apps)<20:
        note('Demo entries are examples. Try /vpn, n, p or / to show all.')
        apps+=tuple(App(f'demo{i}',f'Demo {i:02d}','Example','0.0',
                        'Sample app for exploring the catalog.')
                    for i in range(1,21-len(apps)))
    names=selector.catalog(ink,apps,preview=True,single=True,states={key:'Beta' for key in betas})
    if names:
        heading('Selected '+str(len(names))+' of '+str(len(apps)))
        for name in names:
            note('✓ '+name,tone='green')
    note('Preview complete. No changes were made.')


def ask(prompt, default=''):
    line=prompt+(f' [{default}]' if default else '')+' > '
    if len(line)+2 > width() and sys.stdout.isatty():
        lines=textwrap.wrap(line.rstrip(),width()-2,break_long_words=False,break_on_hyphens=False)
        for row in lines[:-1]:
            note(row,tone='title')
        line=lines[-1]+' '
    answer=input(ink('  '+line,'accent')).strip()
    return answer or default

def ask_valid(prompt, default, parse):
    """Keep earlier answers when a field is invalid. Ctrl+C and EOF still cancel."""
    while True:
        raw=ask(prompt,default)
        try:
            return parse(raw)
        except ValueError as exc:
            note(str(exc).rstrip('.')+'. Try again or press Ctrl+C to cancel.',tone='gold')

def node_name(default):
    def parse(name):
        if not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',name):
            raise ValueError('Use 1 to 63 lowercase letters, digits or hyphens. Start and end with a letter or digit.')
        return name
    return ask_valid('Tailscale device name',default,parse)

def choice(prompt, labels, default=1, *, sections=None, destructive=()):
    heading(prompt)
    selected = selector.menu_picker(labels, default, sections or {}, ink, destructive=destructive)
    if selected is not None:
        return selected
    for i,label in enumerate(labels,1):
        if sections and i in sections:
            print()
            if sections[i]:note(sections[i],tone='muted')
        option(i,label,i==default,len(str(len(labels))),danger=i in destructive)
    while True:
        reply=ask('Choose',str(default))
        if reply in [str(i) for i in range(1,len(labels)+1)]:
            return int(reply)
        note('Enter a number from the list.',tone='gold')

def endpoint(text):
    host,sep,port=text.partition(':')
    address=ip.IPv4Address(host)
    if not any(address in n and address not in (n.broadcast_address,n.network_address) for n in ucg.PRIVATE):
        raise ValueError('Use the private IPv4 address of your console')
    if not sep: port='22'
    if not re.fullmatch('[1-9][0-9]{0,4}',port) or int(port)>65535:
        raise ValueError('Enter the IP by itself or with a valid SSH port')
    return str(address),port

def suggest():
    try:
        if sys.platform=='darwin':
            text=sp.check_output(['route','-n','get','default'],text=True,stderr=sp.DEVNULL,timeout=3)
            return endpoint(re.search(r'gateway:\s*([0-9.]+)',text)[1])[0]
        text=sp.check_output(['ip','-4','route','show','default'],text=True,stderr=sp.DEVNULL,timeout=3)
        hosts=re.findall(r'^default via ([0-9.]+)',text,re.M)
        return endpoint(hosts[0])[0] if len(hosts)==1 else ''
    except (OSError,ValueError,TypeError,sp.SubprocessError):
        return ''

@contextmanager
def session(host,port):
    # Reuse one verified connection. No private keys, SSH or VPN credentials are stored.
    with tempfile.TemporaryDirectory(prefix='ug-',dir='/tmp') as tmp:
        dst='root@'+host
        common=['ssh','-p',port,'-o','ConnectTimeout=9','-o','StrictHostKeyChecking=ask',
                '-o','ForwardAgent=no','-o','ForwardX11=no','-o','ClearAllForwardings=yes',
                '-o','ServerAliveInterval=20','-o','ServerAliveCountMax=3','-S',tmp+'/s']
        sp.run([*common,'-M','-N','-f','-o','ControlPersist=120',dst],check=True)
        try:
            yield [*common,'-o','ControlMaster=no',dst]
        finally:
            sp.run([*common,'-O','exit',dst],stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=8)

def eligible_lans(facts):
    return panel_access.available(facts,include_guest=True)

def networks(facts,host):
    main=facts.resolve('auto',ip.IPv4Address(host))
    permitted=eligible_lans(facts)
    if main not in permitted:
        raise ValueError('The management IP does not identify a unique local UniFi LAN. Check the interfaces before installing AdGuard.')
    return [main,*sorted([a for a in permitted if a!=main],key=lambda a:int(a.ip))]

def selection(text,available):
    numbers=text.split(',')
    if len(numbers)>16 or any(not valid_choice(x.strip(),len(available)) for x in numbers):
        raise ValueError('Enter up to 16 network numbers separated by commas')
    selected=[available[int(x)-1] for x in numbers]
    if available[0] not in selected:
        raise ValueError('Include network 1 so the wizard can verify the dashboard and DNS.')
    ucg.validate_lans(selected)
    return [available[0]]+[x for x in selected if x!=available[0]]

def describe(facts,available):
    for n,a in enumerate(available,1):
        dev=facts.addresses[str(a)][0]
        zone=facts.zones[dev].split('_')[1]
        option(n,f'{a.network} · router {a.ip} · {dev} · {zone}',digits=len(str(len(available))))

def panel_pages(options,hints,*,review=False,spacer=False,pin_scope=False):
    """Keep option numbers global and avoid splitting wrapped network labels."""
    groups=[list(_text(text,tone=tone)) for text,tone in hints]
    fields=[list(_option(i,label,digits=digits)) for i,(label,digits) in enumerate(options,1)]
    height=selector.viewport().lines
    if not review and width()<len('  Dashboard access [keep] > 255.255.255.255'):
        height-=1  # A typed IPv4 address can wrap the prompt.
    if sum(map(len,groups+fields))+(3 if review else 1+spacer)<=height:
        return []
    # Keep the selected VPN scope in sight, even on a narrow console.
    scope=groups.pop(0) if review and pin_scope else []
    if review:
        # Keep the first line of the selection alongside the warnings.
        first,*more=groups.pop(0)
        groups.insert(0,[first])
        fields=[[line] for line in more]
    room=max(1,height-(3 if review else 2)-len(scope))
    pages=[[]]
    for group in groups+fields:
        for i in range(0,len(group),room):
            part=group[i:i+room]
            if len(pages[-1])+len(part)>room:pages.append([])
            pages[-1].extend(part)
    # Use free space above the saved access list for the first numbered options.
    count=sum(map(len,groups))
    if count<room:
        start=1 if review else 0
        pages[0]=pages[0][:start]+pages[0][count:]+pages[0][start:count]
    return [scope+page for page in pages] if scope else pages


def panel_device_prompt(codes, clients, default):
    """Render just the requested devices. Codes belong to the full sorted inventory."""
    anchor=0
    while True:
        next_page()
        # Leave space for instructions, paging and a prompt that may wrap.
        rows=max(1,selector.viewport().lines-4) if selector.reserved_rows else len(codes)
        total=(len(codes)+rows-1)//rows
        page=anchor//rows
        start=page*rows
        end=min(start+rows,len(codes))
        note('Codes E1,E2 · ? Networks',tone='accent')
        columns=width()
        for i in range(start+1,end+1):
            code=f'E{i}'
            addr=codes[code]
            dev=clients[ip.IPv4Address(addr)]
            prefix=f'  {code:>4}  '
            suffix='  '+dev if len(prefix)+17+len(dev)<=columns else ''
            print(ink(prefix,'accent')+f'{addr:<15}'+ink(suffix,'muted'))
        if total>1:
            note(f'{page+1}/{total}  n Next  p Prev',tone='accent')
        raw=ask('Dashboard access',default)
        if raw not in ('n','p'):
            next_page()
            return raw
        # A resize changes the number of pages, not the next device.
        anchor=(end if raw=='n' else start-1)%len(codes)


def panel_prompt(facts, primary, current='', peer='', *, review=note):
    available = panel_access.available(facts)
    if primary not in available:
        raise ValueError('Check the management LAN. It must be active and outside the guest zone.')
    available = [primary] + sorted((a for a in available if a != primary), key=lambda a:int(a.ip))
    heading('Web dashboard access', 'AdGuard Home')
    note('Dashboard access is independent of DNS filtering.',tone='muted')
    if not current:print()
    clients = {}
    for a in available:
        dev = facts.addresses[str(a)][0]
        for record in facts.neighbours:
            name, _, raw = record.partition(' ')
            if dev != name:
                continue
            try:
                addr = ip.IPv4Address(raw)
                ucg.source(raw, a)
            except ValueError:
                continue
            clients[addr] = dev
    codes = {f'E{i}':str(addr) for i,addr in enumerate(sorted(clients),1)}
    tunnels = panel_access.tunnel_networks(facts) if current else []
    digits=len(str(len(available)+len(tunnels)))
    options=[(f'{a.network} · {facts.addresses[str(a)][0]} · router {a.ip}',digits) for a in available]
    hints=[]
    if tunnels:
        for dev,a in tunnels:
            available.append(a)
            label,scope = (a.ip,'one IP') if a.network.prefixlen == 32 else (a.network,'subnet')
            options.append((f'{label} · {dev} · {panel_access.tunnel_name(dev)} · {scope}',digits))
        if any(a.network.prefixlen < 32 for _,a in tunnels):
            hints.append(('For one Teleport client, type its IP.','accent'))
        hints.append(('Pick VPN alone to keep saved LAN access.','muted'))
    elif current:
        hints.append(('No eligible WireGuard or Teleport clients.','muted'))
    hints.append(('Use commas for LANs. Only one VPN entry.' if tunnels else 'Enter network numbers or IPs separated by commas.','plain'))
    if current:
        hints.append(('all  Eligible LANs now, including allowed guests.','gold'))
        hints.append(('New VLANs are not added automatically.','gold'))
    if current and selector.reserved_rows and selector.viewport().lines<=10:
        hints.append((('? Devices · ' if codes else '')+'Reserve IPs in UniFi · Enter to keep','muted'))
    else:
        if codes and tunnels:
            hints.append(('?  Device codes (E1…) · Reserve IPs in UniFi.','accent'))
        else:
            if codes:hints.append(('?  Show detected devices and their codes E1, E2…','accent'))
            hints.append(('Access follows the device IP. Reserve it in UniFi.','muted'))
        if current:hints.append(('Press Enter to keep current access and go back.','muted'))
    if current:
        hints.append(('Saved HTTPS access · '+panel_access.describe(current),'green'))
    default = 'keep' if current else peer
    page=0
    redraw=True
    while True:
        if redraw:
            pages=panel_pages(options,hints,spacer=not current) if selector.reserved_rows else []
            if pages:
                next_page()
                page%=len(pages)
                print(*pages[page],sep='\n')
            else:
                for i,(label,digits) in enumerate(options,1):option(i,label,digits=digits)
                if not current:print()
                for text,tone in hints:note(text,tone=tone)
            redraw=False
        if pages:
            keys=f'{page+1}/{len(pages)}  n Next  p Previous'
            note(selector.fit(keys+f' · {len(options)} networks',width()-2),tone='accent')
        raw = ask('Dashboard access', default)
        if selector.reserved_rows and raw in ('n','p'):
            # The list may have fit before the terminal changed size.
            page=(page if pages else 0)+(1 if raw=='n' else -1)
            next_page()
            redraw=True
            continue
        if raw == '?' and codes:
            raw=panel_device_prompt(codes,clients,default)
            if raw=='?':
                redraw=True
                continue
        if current and raw in ('keep','\x1b'):
            return None
        try:
            if current and raw=='all':
                policy=panel_access.encode(facts,primary,'local')
                if pages:next_page()
                review('Dashboard access · '+panel_access.describe(policy),tone='gold')
                return 'local'
            values = ','.join(codes.get(item.strip().upper(),item.strip()) for item in raw.split(','))
            selected = panel_access.selection(values, available)
            if not current and not any(ip.IPv4Address(peer) in n for n in selected):
                raise ValueError(f'Include your device ({peer}) or its network to verify the initial installation')
            sources = ','.join(str(n) for n in selected)
            policy = (panel_access.edit_policy(facts,primary,current,sources) if current
                      else panel_access.encode(facts,primary,sources))
        except ValueError as exc:
            note(str(exc) + '. Try again or press Ctrl+C to cancel.',tone='gold')
            continue
        if pages:next_page()
        base,kind,extra = panel_access.split_policy(policy)
        remote = None
        if extra:
            remote = ip.IPv4Network(extra.rsplit('@',1)[-1])
            scope = f'Only {remote.network_address}' if remote.prefixlen == 32 else f'All IPs in {remote}'
            name = panel_access.tunnel_name(extra.partition('@')[0])
            review(name+' · '+scope,tone='gold')
            review('LAN access · '+panel_access.describe(base),tone='green')
            if kind == panel_access.WG_SUFFIX:
                tip = 'Use the same dashboard URL. Remove access before reassigning the IP.'
            else:
                tip = 'A Teleport IP can be reassigned.' if remote.prefixlen == 32 else 'For one client, type its Teleport IP.'
            review('UniFi must allow HTTPS to the gateway. '+tip,tone='gold')
        else:
            review('Selected access · ' + panel_access.describe(policy),tone='green')
        if any(n != remote and n.prefixlen < 32 for n in selected):
            review('Current and future devices on these networks can reach the sign-in page.',tone='gold')
        return sources


def read_panel_file(ssh,name):
    return sp.check_output(ucg.transport(ssh,['cat','/data/ucg-fiber/'+name]),stderr=sp.PIPE,timeout=10)


def panel_config(raw):
    if len(raw)>8192:raise ValueError()
    address,policy=raw.decode('ascii').split()
    # Only display client addresses, even if the saved policy is incomplete.
    for origin in panel_access.origins(policy).split(','):ip.IPv4Network(origin)
    return ucg.lan(address),policy


def panel_read_error(exc):
    if isinstance(exc,sp.CalledProcessError) and exc.returncode==255:raise exc
    note('Could not read dashboard settings. Open Status and diagnostics before retrying.',tone='gold')


def dashboard_info(read):
    try:
        primary,policy=panel_config(read('panel.conf'))
        dns,http,https=map(ucg.port,read('ports.conf').decode('ascii').split())
        if len({dns,http,https})!=3:raise ValueError()
    except (OSError,ValueError,sp.SubprocessError) as exc:
        return panel_read_error(exc)
    return f'https://{primary.ip}:{https}/',panel_access.describe(policy)


def change_panel(ssh,facts):
    messages=[]
    def review(text,tone='plain'):
        messages.append((text,tone))
    def show(page=None):
        if page is not None:
            next_page()
            pages=panel_pages([],messages,review=True,pin_scope=bool(kind))
            if pages:
                page%=len(pages)
                print(*pages[page],sep='\n')
                note(f'{page+1}/{len(pages)}  n Next  p Previous',tone='accent')
                return
        for text,tone in messages:note(text,tone=tone)
    try:
        raw=read_panel_file(ssh,'panel.conf')
        primary,old=panel_config(raw)
        sources=panel_prompt(facts,primary,current=old,review=review)
    except (OSError,ValueError,sp.SubprocessError) as exc:
        return panel_read_error(exc)
    if sources is None:
        return resume_menu()
    policy = panel_access.edit_policy(facts,primary,old,sources)
    _,kind,extra = panel_access.split_policy(policy)
    _,old_kind,old_extra = panel_access.split_policy(old)
    if not kind and set(policy.split(',')) == set(old.split(',')):
        show()
        note('The dashboard already allows these sources.')
        return
    short=selector.reserved_rows and selector.viewport().lines<=10
    review(('' if short else 'This replaces the current list. ')+'Omitted IPs will lose dashboard access.',tone='gold')
    if old_kind and old_kind != kind:
        name = panel_access.tunnel_name(old_extra.partition('@')[0])
        review(f'This also removes {name} dashboard access.',tone='gold')
    elif old_kind == kind == panel_access.WG_SUFFIX and old_extra != extra:
        review('This replaces the previous WireGuard client.',tone='gold')
    review('Dashboard restart only. DNS and users unchanged.' if short else
           'Only the HTTPS dashboard will restart. DNS and users stay unchanged.')
    # A review that fits now may need pages after a resize.
    if selector.reserved_rows:
        apply=actions('Apply',safe_default=True,review=show)
    else:
        show()
        apply=actions('Apply',safe_default=True)
    if not apply:
        note('Canceled without changes.')
        return
    try:
        ucg.execute(ssh,'panel-set',(hashlib.sha256(raw).hexdigest(),policy))
    except (OSError,sp.SubprocessError) as exc:
        if isinstance(exc,sp.CalledProcessError) and exc.returncode==255:raise
        return note('Dashboard change not confirmed. If an update was interrupted, choose Maintenance → Repair.',tone='error')
    note('Dashboard access updated.',tone='green')


def dhcp_name(entry):
    if (isinstance(entry,list) and len(entry)==2 and isinstance(entry[0],str)
            and re.fullmatch(r'[\w .-]{1,64}',entry[0])):
        return entry[0].strip()
    return ''


def dns_label(facts,addr,source):
    """Keep the network visible first, even on narrow terminals."""
    devices=facts.addresses.get(addr,[]) if facts else []
    zone=facts.zones.get(devices[0]) if len(devices)==1 else None
    return f"{source} · {devices[0]} · {zone.split('_')[1]}" if zone else source


def domain_routes(ssh):
    """Read only kernel set names on the local gateway. A match is a hint, not a scope."""
    if ssh!=[]:return False
    tool=shutil.which('ipset',path='/usr/sbin:/sbin:/usr/bin:/bin')
    if not tool:return False
    try:
        names=sp.check_output([tool,'list','-name'],stdin=sp.DEVNULL,stderr=sp.DEVNULL,timeout=2)
    except (OSError,sp.SubprocessError):
        return False
    return bool(re.search(rb'^UBIOS[46]trafficroute_dn_[0-9]+$',names,re.M))


def domain_route_advice(ssh):
    if domain_routes(ssh):
        note('UniFi domain routes may miss AdGuard replies. Keep affected LANs on UniFi DNS. For a single client, use DNS exceptions after setup.',tone='gold')


def dns_picker(labels,networks,*,ssh,initial=None):
    """A DHCP name can suggest a default, never grant or revoke access."""
    # Only inspect local hints when running on the gateway (Debug or SSH).
    # The legacy desktop client and preview must not make an extra connection.
    records=read_dhcp(ssh,[str(net) for net in networks if net.prefixlen!=32]) if ssh==[] else {}
    domain_route_advice(ssh)
    marked=set()
    labels=list(labels)
    for i,net in enumerate(networks):
        name=dhcp_name(records.get(str(net)))
        if re.fullmatch(r'device[ _.-]*guard(?:[ _.-]+quarantined?)?(?:[ _.-]+network)?',
                        name,re.ASCII|re.IGNORECASE):
            labels[i]+=' · Device Guard'
            marked.add(i)
        elif name:
            labels[i]+=' · '+name
    if marked and initial is None:
        note('Networks named Device Guard start unchecked. Review them before continuing.',tone='gold')
        return selector.network_picker(labels,ink,unchecked=marked)
    return selector.network_picker(labels,ink,initial=initial)


def adguard_settings(facts,host,*,profile=None,registry=REGISTRY,ssh=None):
    available=networks(facts,host)
    a=available[0]
    if profile is not None:
        eligible=panel_access.local_networks(facts)
        choices=[n for n in available if n in eligible]
        if a not in panel_access.available(facts):
            raise ValueError('No unique management LAN for the dashboard.')
        if a in choices and len(eligible)<=16:
            note('Choose local networks for DNS filtering.',tone='accent')
            labels=[dns_label(facts,str(net),str(net.network)) for net in choices]
            picked=dns_picker(labels,[net.network for net in choices],ssh=ssh)
            if picked is None:return None
            if picked!='advanced':
                chosen=[choices[i] for i in picked]
                opts=['--lan',str(a),'--panel-from','local']
                for net in chosen:
                    if net!=a:opts+=['--extra-lan',str(net)]
                    opts+=['--dns-from',str(net.network)]
                return opts,[f'{net}={net.network}' for net in chosen]
        else:
            note('This site needs a narrower dashboard policy. Choose advanced settings.',tone='gold')
        app_heading(profile,'adguard',advanced=True,registry=registry)
    peer=facts.peer
    if not peer and profile is not None:
        def admin_ip(value):
            peer=str(ip.IPv4Address(value))
            ucg.source(peer,a)
            return peer
        peer=ask_valid(f'Admin device IP on {a.network}','',admin_ip)
    if not peer:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.connect((host,53))
            peer=sock.getsockname()[0]
    try:
        src=ucg.source(peer,a)
    except ValueError as err:
        raise ValueError('Choose a device on the management network.') from err
    heading('Available networks','AdGuard Home')
    note('Choose which of these networks should use DNS filtering.')
    print()
    describe(facts,available)
    while True:
        answer=choice('Who should use AdGuard when querying the router IP?',
                      ['Test on this computer only','All of network 1','Choose multiple networks','Local service and dashboard only, leave port 53 unchanged'])
        if answer not in (2,3) or a.network.prefixlen>=16:break
        note('Management network larger than /16. Choose this computer only or the local service.',tone='gold')
    def selected(raw):
        nets=selection(raw,available)
        for net in nets:ucg.source(str(net.network),net)
        return nets
    chosen=ask_valid('Network numbers, including 1','1',selected) if answer==3 else [a]
    panel=panel_prompt(facts,a,peer=peer)
    return dns_settings(a,peer,src,answer,chosen,panel)


def dns_settings(a,peer,src,answer,chosen,panel):
    opts=['--lan',str(a),'--panel-from',peer if panel==src else panel]
    if answer==4:
        return opts+['--local-dns'],[]
    if answer==1: opts+=['--dns-from',peer]
    scopes=[]
    for net in chosen:
        if net!=a: opts+=['--extra-lan',str(net)]
        origin=src if answer==1 else ucg.source(str(net.network),net)
        scopes.append(f'{net}={origin}')
    return opts,scopes

def verify_https(ssh,host):
    import http.client
    import ssl
    cert=sp.check_output([*ssh,'cat /data/ucg-fiber/tls/cert.pem'],timeout=12,text=True)
    port=ucg.port(sp.check_output([*ssh,'cat /data/ucg-fiber/ports.conf'],timeout=12,text=True).split()[2])
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=cert)
    c=http.client.HTTPSConnection(host,port,timeout=6,context=context)
    try:
        c.request('GET','/control/status')
        if c.getresponse().status!=401:
            raise ValueError('Dashboard access check returned an unexpected response')
    except http.client.HTTPException as exc:
        raise ValueError('Could not verify the HTTPS dashboard response.') from exc
    finally:
        c.close()
    detail('Dashboard verified',f'https://{host}:{port}/ · user admin','green')
    note('Local certificate. Check the SHA-256 fingerprint on the gateway before signing in.')

def ensure_link(before,after):
    if not before.link or not after.link:
        raise RuntimeError('Could not compare gateway connectivity.')
    external=getattr(before,'external_controller',False) is True
    if external != (getattr(after,'external_controller',False) is True):
        raise RuntimeError('Gateway management changed. Verify the gateway and its controller.')
    if before.link[2:]!=after.link[2:] or any(a=='yes' and b!='yes' for a,b in zip(before.link[:2],after.link[:2])):
        if external:
            raise RuntimeError('Gateway connectivity, routes or DNS changed. Check the external controller.')
        raise RuntimeError('Gateway connectivity, routes or DNS changed. Check Site Manager before continuing.')
    if external:
        if after.link[1]=='yes':note('Internet HTTPS available. Check adoption on the external controller.',tone='muted')
        else:note('Internet HTTPS unconfirmed. Check the gateway connection.',tone='gold')
        return
    if 'unknown' in after.link[:2]:
        note('Cloud connection unconfirmed. Check Site Manager at https://unifi.ui.com/',tone='gold')
    else:
        note('TCP 8883 and HTTPS available. Check your session at https://unifi.ui.com/',tone='green')

def dns_name(data,offset,suffixes):
    """Expand only previously observed name boundaries. Never follow pointer chains."""
    labels=[]
    suffix=b'\0'
    error='Invalid upstream DNS name'
    while True:
        if offset>=len(data):raise ValueError(error)
        size=data[offset]
        if size==0:
            offset+=1
            break
        if size>=192:
            if offset+2>len(data):raise ValueError(error)
            ref=((size&63)<<8)|data[offset+1]
            if ref not in suffixes:raise ValueError(error)
            suffix=suffixes[ref]
            suffixes[offset]=suffix
            offset+=2
            break
        if size>63 or offset+1+size>=len(data) or len(labels)>=127:raise ValueError(error)
        labels.append(offset)
        offset+=size+1
    for start in reversed(labels):
        suffix=data[start:start+data[start]+1].lower()+suffix
        if len(suffix)>255:raise ValueError(error)
        suffixes[start]=suffix
    return suffix,offset


def check_domain(host,name,port=53):
    """Confirm a positive answer in addition to the deterministic local marker."""
    xid=os.urandom(2)
    labels=b''.join(bytes([len(part)])+part.encode('ascii') for part in name.split('.'))
    query=xid+b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'+labels+b'\x00\x00\x01\x00\x01'
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.connect((host,port))
        sock.sendall(query)
        data=sock.recv(4096)
    if (len(data)<len(query) or data[:2]!=xid or data[2]&0xfa!=0x80 or data[3]&0x4f or
        data[4:6]!=b'\0\1' or data[12:len(query)].lower()!=query[12:].lower()):
        raise ValueError(f'AdGuard could not resolve {name}')
    suffixes={}
    requested,_=dns_name(data,12,suffixes)
    offset=len(query)
    aliases={}
    usable=set()
    # Read the complete answer section before accepting a result. An A record
    # belonging to an unrelated owner is not evidence that the lookup worked.
    for _ in range(int.from_bytes(data[6:8],'big')):
        owner,offset=dns_name(data,offset,suffixes)
        if offset+10>len(data):raise ValueError('Incomplete upstream DNS record')
        kind=data[offset:offset+4]
        length=int.from_bytes(data[offset+8:offset+10],'big')
        offset+=10
        end=offset+length
        if end>len(data):raise ValueError('Incomplete upstream DNS data')
        if kind==b'\0\5\0\1':
            target,stop=dns_name(data,offset,suffixes)
            if stop!=end or aliases.setdefault(owner,target)!=target:
                raise ValueError('Inconsistent upstream DNS alias')
        elif kind==b'\0\1\0\1' and length==4:
            addr=ip.IPv4Address(data[offset:end])
            if not (addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local):
                usable.add(owner)
        offset=end
    for _ in range(len(aliases)+1):
        if requested not in aliases:
            if requested in usable:return
            break
        requested=aliases[requested]
    raise ValueError(f'No usable address for {name}. Check the filters and upstream DNS.')

def read_dhcp(ssh,networks):
    records={}
    if networks:
        try:
            if ssh==[]:
                records=dhcp_records(networks)
            elif ssh:
                # The wizard can run on a Mac. Inspect only the gateway's
                # generated files, even before the first app is installed.
                cmd=ucg.transport(ssh,['python3','-IB','-','dhcp-dns',*networks])
                data=sp.check_output(cmd,input=(ucg.GATEWAY/'lan.py').read_bytes(),
                                     stderr=sp.DEVNULL,timeout=8)
                if len(data)<=16384:records=json.loads(data)
        except (OSError,ValueError,sp.SubprocessError):
            records={}
    return records if isinstance(records,dict) else {}


def dhcp_advice(ssh,scopes):
    """Compare option 6 only for whole LANs the user actually selected."""
    targets=[]
    for scope in scopes:
        if scope=='--shared-listener':continue
        address,_,source=scope.partition('=')
        gateway=ucg.lan(address)
        origin=ip.IPv4Network(source)
        targets.append((str(gateway.ip),str(origin),origin==gateway.network))
    records=read_dhcp(ssh,[source for _,source,whole in targets if whole])
    result=[]
    for gateway,source,whole in targets:
        if not whole:
            result.append(('device',source.removesuffix('/32'),gateway,[]))
            continue
        entry=records.get(source)
        name,servers=dhcp_name(entry),None
        if isinstance(entry,list) and len(entry)==2:
            if isinstance(entry[1],list) and len(entry[1])<=8 and all(isinstance(s,str) for s in entry[1]):
                try:servers=[str(ip.IPv4Address(s)) for s in entry[1]]
                except ValueError:pass
        label=f'{name} ({source})' if name else source
        status='verify' if servers is None else 'ok' if servers==[gateway] else 'change'
        result.append((status,label,gateway,servers))
    return result


def show_dhcp(ssh,scopes,*,review=False,app='AdGuard Home'):
    """An advisory only. Never interrupt setup when DHCP cannot be inspected."""
    if not scopes or ssh is None:return
    rows=dhcp_advice(ssh,scopes)
    issues=[r for r in rows if r[0]!='ok']
    pbr=domain_routes(ssh)
    if pbr:
        note('Domain routes detected. Check VPN routing before changing DHCP. Keep affected LANs on UniFi DNS. For a single client, use DNS exceptions after setup.',tone='gold')
    if not issues:
        note('DHCP DNS · All selected networks already use their gateway only.',tone='green')
        return
    lines=[]
    width_limit=width()-2
    def add(text,tone='gold'):
        lines.extend((s,tone) for s in textwrap.wrap(text,width_limit,break_on_hyphens=False,break_long_words=False))
    for status,label,gateway,servers in issues:
        if status=='device':
            add(f'Test only · Set DNS on {label} to {gateway}. Leave DHCP unchanged.')
        elif status=='verify':
            add(f'Verify · {label} · Check for {gateway} only.')
        else:
            old=', '.join(servers) or 'no servers'
            if pbr:add(f'Review · {label} · Current DNS {old}. Filtered gateway {gateway}.')
            else:add(f'Change · {label} · {old} → {gateway} only.')
    if any(row[0]=='verify' for row in issues):
        add('DHCP settings unconfirmed. Verify DNS on the server for that network.','muted')
    if not pbr and any(row[0]=='change' for row in issues):
        add('After testing · UniFi Network → Settings → Networks → select network → DNS Server.','plain')
    if review and len(lines)>4:
        note(f'DHCP DNS · Check {len(issues)} of {len(rows)} selections after installation.',tone='gold')
        return
    # Leave space for the one-time password. Long reports get their own
    # pages before the dashboard details on an interactive gateway.
    height=selector.viewport()[1]
    if not review and ssh==[] and selector.reserved_rows and len(lines)>max(1,height-21):
        size=max(1,height-8)
        for start in range(0,len(lines),size):
            next_page()
            heading(app,'DHCP DNS')
            note('Read-only check. Test DNS before changing any network.',tone='muted')
            for line,tone in lines[start:start+size]:note(line,tone=tone)
            if selector.menu_picker(['Continue'],1,{},ink) is None:break
        next_page()
        note('DHCP check complete. No DHCP settings changed.',tone='muted')
        return
    detail('DHCP DNS','Read-only check' if review else 'No DHCP settings changed','gold')
    for line,tone in lines:note(line,tone=tone)


def bind_dns_links(facts,scopes):
    """Match the interfaces and zones reviewed on screen, also over SSH."""
    links=[]
    for entry in scopes:
        if entry=='--shared-listener':continue
        devices=facts.addresses.get(entry.partition('=')[0],[])
        if len(devices)!=1 or not facts.zones.get(devices[0]):
            raise ValueError('Check the selected interfaces and zones in UniFi.')
        links.append(devices[0]+':'+facts.zones[devices[0]])
    return ['--confirmed-links='+','.join(links),*scopes]


def enable_dns(ssh,host,scopes,before,doctor):
    # This path follows a new installation or addition of this package.
    checked=bind_dns_links(before,scopes)
    ucg.execute(ssh,'lan-preview',checked)
    active=ucg.execute(ssh,'lan-on',['--resume-from=none',*checked])
    try:
        selected=any(str(ucg.lan(s.split('=')[0]).ip)==host for s in scopes if '=' in s)
        if selected:
            for tcp in (False,True):probe(host,53,tcp)
        for name in ('example.org','unifi.ui.com'):check_domain(host,name)
        after=doctor()
        ensure_link(before,after)
    except BaseException:
        note('Cannot verify DNS from this computer. Checking the selection before removing rules.',tone='error')
        ucg.execute(ssh,'lan-finish',['cancel','none',active])
        raise
    ucg.execute(ssh,'lan-finish',['keep','none',active])
    if selected:note(f'DNS verified over UDP and TCP on {host}.',tone='green')
    else:note('Test filtering from each selected network. Management DNS is unchanged.')
    if len(scopes)>1:
        print('Test each additional network from a device connected to it.')
    show_dhcp(ssh,scopes)
    if getattr(after,'ipv6_dns',False):ipv6_summary(ssh)
    if getattr(after,'wg_dns',False) is True:wireguard_menu(ssh,installing=True)


def yn(prompt,default=False):
    return choice(prompt,['No','Yes'],default=2 if default else 1)==2

def share_selection(text,nets):
    if text.strip()=='0':return []
    raw=text.split(',')
    if len(raw)>16 or any(v.strip() not in {str(n+1) for n in range(len(nets))} for v in raw):
        raise ValueError('Enter 0 for none or up to 16 LAN numbers separated by commas.')
    result=[str(nets[int(v)-1].network) for v in raw]
    ucg.advertised(result)
    return result

def ts_summary(info, *, proposal=False, unconfirmed=False):
    def yes(v):return 'yes' if v else 'no'
    state={'Running':'connected','NeedsLogin':'not linked','Stopped':'paused',
           'NeedsMachineAuth':'awaiting approval','Starting':'connecting','NoState':'starting'}
    label='settings unconfirmed' if proposal else state.get(info['state'],'unknown')
    if unconfirmed and info['state']=='Running':label='connection unconfirmed'
    heading('Tailscale · '+label+' · '+(info['hostname'] or 'automatic name'))
    show_control(info,signing=proposal and info['state']=='NeedsLogin')
    detail('Allow incoming connections',yes(info['incoming']))
    detail('Share local networks',', '.join(n for n in info['subnets'] if n not in info.get('routed',{})) or 'none')
    for subnet,path in info.get('routed',{}).items():
        state=' · waiting for route' if subnet not in info['subnets'] else ''
        detail('Routed network',subnet+' via '+path.split('@')[0]+state)
    detail('Offer internet access',yes(info['exit_node']))
    if info['protected']:
        note('UniFi DNS, routes and rules stay unchanged. Tailscale SSH is off.',tone='muted')
    else:
        note('External settings detected. Check the node before making changes.',tone='gold')


def status_line(line):
    """Only colour recognised states. Never infer success from an unknown message."""
    tone='plain'
    if line.startswith(('Check failed (','Startup check prevented ')) or re.fullmatch(r'ucgf-\S+ failed / \S+',line):
        tone='error'
    elif ('unconfirmed' in line or line.startswith(('Warning · ', '· Check ', '· Last recovery failed', '· This alert predates ',
            '· HTTPS certificate expires ',
            '· Tailscale · NeedsLogin', '· Tailscale · Stopped')) or
            re.fullmatch(r'ucgf-\S+ inactive / \S+',line)):
        tone='gold'
    elif (line in ('· AdGuard Home · DNS blocking verified over UDP and TCP · private dashboard HTTP 401',
                   '· DNS rules verified on all selected networks', '· Tailscale · Running',
                   '· Updates every 24 hours · active','· App updates every 24 hours · active',
                   '· Manager updates every 24 hours · active') or
          re.fullmatch(r'ucgf-\S+ active / enabled',line)):
        tone='green'
    elif re.fullmatch(r'(?:udp|tcp) [0-9.]+(?:%[a-zA-Z0-9_.-]+)?:[0-9]+',line):
        tone='muted'
    print(ink(line,tone))

def reported_tailscale(lines):
    """The preferences report reads the node again after the initial service check."""
    unconfirmed=('Tailscale service connection unconfirmed.' in lines or
                 '· Cannot read public node preferences.' in lines)
    for line in lines:
        if not line.startswith('{'):continue
        try:return line,ucg.ts_info(line),unconfirmed
        except ValueError:continue
    return None,None,unconfirmed


def display_status(output, *, preparing=False):
    """Render a successful status check. Keep unknown lines and warnings visible."""
    lines=output.splitlines()
    record,info,unconfirmed=reported_tailscale(lines)
    for line in lines:
        if preparing and line=='ucgf-dns.service inactive / disabled':
            # The installer applies the DNS rules after this status check.
            continue
        if re.fullmatch(r'UCG_LINK=(yes|unknown) (yes|unknown) (?:[0-9a-f]{64}|unknown) (?:[0-9a-f]{64}|unknown)',line):
            tcp,web=line.partition('=')[2].split()[:2]
            prefix=('Internet' if '· UniFi Network · external controller' in lines else
                    'TCP 8883 · '+('detected' if tcp=='yes' else 'unconfirmed'))
            status_line(prefix+' · HTTPS · '+('OK' if web=='yes' else 'unconfirmed'))
            continue
        if preparing and re.fullmatch(r'(?:udp|tcp) [0-9.]+(?:%[a-zA-Z0-9_.-]+)?:[0-9]+',line):
            # Show individual socket bindings only in diagnostics.
            continue
        if line==record:
            if not (preparing and info['state']=='NeedsLogin' and info['protected']
                    and '· Tailscale · NeedsLogin' in lines
                    and not info['subnets'] and not info['exit_node'] and not info['incoming']):
                ts_summary(info,unconfirmed=unconfirmed)
            continue
        if line.startswith('· Tailscale · ') and (unconfirmed or (info and line!='· Tailscale · '+info['state'])):
            status_line('· Initial Tailscale state · '+line.removeprefix('· Tailscale · '))
            continue
        if line.startswith('[{'):
            try:
                networks=json.loads(line)
                validate_dns(networks)
                pairs=[]
                for row in networks:
                    addr=ucg.lan(row['addr'])
                    target=row.get('target',str(addr.ip))
                    route='' if target==str(addr.ip) else ' · AdGuard on '+target
                    pairs.append(f"  {ucg.source(row['src'],addr)} → {addr.ip}"+route)
            except ValueError:pass
            else:
                heading('DNS sources configured for port 53')
                print(*pairs,sep='\n')
                continue
        status_line(line)


def recovery_components(last):
    """Only repeat known service names from the last automatic check."""
    names={'startup timer':'startup timer','Tailscale':'Tailscale','AdGuard':'AdGuard','DNS':'DNS',
           'HTTPS':'HTTPS dashboard','ipv6':'IPv6','updates':'updates',
           'technitium':'Technitium','zerotier':'ZeroTier','stopliga':'StopLiga','netbird':'NetBird','movistar':'Movistar'}
    components=last.split()
    if components[:2]==['startup','timer']:components[:2]=['startup timer']
    if len(set(components))==len(components) and all(key in names for key in components):
        return ', '.join(names[key] for key in components)
    return ''


def earlier_alert(report,components):
    # Older managers cannot prove when an alert was saved.
    if components and '· This alert predates the last update or repair.' in report:
        return ('Before update or repair · '+components+
                '. Reopen Status in 5 min. If unchanged, see Details.')


def failed_services(lines):
    """Read final service failures, which can differ from the initial inventory."""
    failures={}
    for line in lines:
        if line.startswith('Check failed ('):
            for key in re.findall(r' · ucgf-([a-z0-9_-]+)\.service inactive(?= *·|\.| *$)',line):
                failures[key]='Service inactive'
        elif line.startswith('Startup check prevented '):
            hit=re.match(r'Startup check prevented ucgf-([a-z0-9_-]+)\.service from starting\.',line)
            if hit:failures[hit[1]]='Startup check failed'
        elif line.startswith('ERROR: '):
            reason,_,path=line.partition(' · ')
            if reason in ('ERROR: Missing local file','ERROR: Local file changed','ERROR: Missing or invalid checksum'):
                key={'netbird':'netbird','local/netbird.py':'netbird','local/netbird.py netbird':'netbird',
                     'local/movistar.py':'movistar','local/stopliga.py':'stopliga'}.get(path)
                if key:failures['app-'+key]='Check app files'
    return failures


def status_summary(output, *, failed=False):
    """Summarize only explicit evidence in the installed manager's report."""
    lines=output.splitlines()
    report=set(lines)
    rows=[]
    def add(name,state,tone='plain'):
        rows.append((name,state,tone))
    def after(prefix):
        return next((line[len(prefix):] for line in lines if line.startswith(prefix)),'')

    services={}
    for line in lines:
        hit=re.fullmatch(r'ucgf-(\S+)\.service (\S+) / (\S+)',line)
        if hit:services[hit[1]]=(hit[2],hit[3])
    # show() prints the installed versions and unit inventory before check().
    # When a check stops early, neither is evidence of unrelated app failures.
    versions='' if failed else after('UniFi Gateway ')
    listed={} if failed else services
    aborted=failed_services(lines) if failed else {}
    if failed:
        if 'ERROR: HTTPS certificate expired' in report:
            aborted['adguard']='HTTPS dashboard certificate expired'
        elif report.intersection(('ERROR: HTTPS dashboard failed to start','HTTPS dashboard failed to start')):
            aborted['adguard']='HTTPS dashboard failed to start'
        for key,reason in aborted.items():
            app=key.removeprefix('app-')
            label={'adguard':'AdGuard','movistar':'Movistar'}.get(app,REGISTRY.labels.get(app))
            if label:add(label,reason,'error')
        add('Checks','Incomplete. Open Details.','error')
    if any(' · AdGuard DNS blocking failed over ' in line for line in lines):
        add('AdGuard','Check DNS protection and dns-healthcheck.test','error')
    elif any(' · AdGuard dashboard HTTP ' in line for line in lines):
        add('AdGuard','Check dashboard access','error')
    elif 'adguard' not in aborted and ('adguard' in listed or 'AdGuard Home v' in versions or after('· AdGuard Home · ')):
        dns=services.get('dns')
        rules=('· DNS rules verified on all selected networks' in report or
               '· DNS redirection verified for TCP and UDP' in report)
        ready='· AdGuard Home · DNS blocking verified over UDP and TCP · private dashboard HTTP 401' in report
        if not ready or services.get('adguard',('active',))[0]!='active':
            add('AdGuard','Check DNS and dashboard','error')
        elif rules and dns==('active','enabled'):
            if '· IPv6 DNS · Check the route back to LAN clients.' in report:
                add('AdGuard','IPv4 active · Check IPv6 routes','gold')
            elif '· IPv6 filtering unconfirmed. Check AdGuard Home → IPv6 DNS.' in report:
                add('AdGuard','IPv4 active · Check IPv6 DNS','gold')
            elif '· IPv6 DNS filtering verified over UDP and TCP' in report:
                add('AdGuard','Filtering DNS · IPv4 + IPv6','green')
            else:
                add('AdGuard','Filtering DNS','green')
        elif not rules and dns==('inactive','disabled') and not after('[{') and not after('· Selective DNS '):
            add('AdGuard','On · LAN filtering off','gold')
        else:add('AdGuard','LAN filtering unconfirmed','gold')
    node=after('· Tailscale · ')
    ts_error=failed and any(line.startswith('Check failed (') and ' · Tailscale ' in line for line in lines)
    if ts_error and 'tailscale' not in aborted:
        add('Tailscale','Check connection','gold')
    elif 'tailscale' not in aborted and (node or 'tailscale' in listed or 'Tailscale ' in versions):
        _,info,unconfirmed=reported_tailscale(lines)
        if node and info:node=info['state']
        states={'Running':'Connected','NeedsLogin':'Not linked','NeedsMachineAuth':'Awaiting approval',
                'Stopped':'Paused','Starting':'Connecting'}
        if services.get('tailscale',('active',))[0]!='active':node=''
        if node=='Running' and unconfirmed:add('Tailscale','Connection unconfirmed','gold')
        else:add('Tailscale',states.get(node,'Check connection'),'green' if node=='Running' else 'gold')
        if node and info and not info['protected']:add('Tailscale','Review external settings','gold')
    policy=after('StopLiga · ')
    if '· Check StopLiga settings' in report:add('StopLiga','Check settings','gold')
    elif policy or 'Local stopliga ' in versions or 'app-stopliga' in listed:
        known=re.fullmatch(r'(No active blocks|No matching destinations) · policy off · [0-9:]{8}',policy)
        active=re.fullmatch(r'(\d+ destinations?) · VPN policy active · [0-9:]{8}',policy)
        if services.get('app-stopliga',('active',))[0]!='active':
            add('StopLiga','Service stopped','error')
        elif known:add('StopLiga',known[1],'green')
        elif active:add('StopLiga','VPN · '+active[1],'green')
        elif policy in ('Not configured','Waiting for first check'):add('StopLiga',policy,'muted')
        else:add('StopLiga','Check VPN policy','gold')
    nb=after('NetBird · ')
    if '· Check NetBird settings' in report:add('NetBird','Check settings','gold')
    elif nb or 'NetBird ' in versions or 'app-netbird' in listed:
        if services.get('app-netbird',('active',))[0]!='active':add('NetBird','Check service','error')
        elif nb in ('Paused','Not linked'):add('NetBird',nb,'muted')
        elif nb=='Connected':add('NetBird',nb,'green')
        else:add('NetBird',nb or 'Check connection','gold')
    mode=after('· Movistar · ')
    if '· Check Movistar settings and network status.' in report:
        add('Movistar','Check TV and phone','gold')
    elif mode or 'Local movistar ' in versions:
        add('Movistar',{'active':'Active','empty':'Not configured','saved':'Saved · inactive'}.get(mode,
            'Check TV and phone'),{'active':'green','empty':'muted'}.get(mode,'gold'))
    if '· Updates every 24 hours · active' in report:add('Updates','Every 24 hours','green')
    elif '· Automatic updates off · store and all apps' in report:add('Updates','Manual','muted')
    elif after('· Updates every 24 hours · '):add('Updates','Check schedule','gold')
    last=after('· Check recovery · ')
    components=recovery_components(last)
    if after('· Check offline recovery'):
        add('Recovery','Service or timer unconfirmed · Run Repair','gold')
    elif prior:=earlier_alert(report,components):
        add('Recovery',prior,'gold')
    elif components:
        add('Recovery','Last check · Review '+components,'gold')
    elif after('· Last recovery failed'):
        add('Recovery','Last check failed · See Details','gold')
    elif last:
        add('Recovery','Check services · See Details','gold')
    elif '· Offline recovery · enabled' in report:add('Recovery','Automatic','green')
    link=after('UCG_LINK=')
    if '· UniFi Network · external controller' in report:
        add('UniFi','External controller')
        if re.fullmatch(r'(?:yes|unknown) yes (?:[0-9a-f]{64}|unknown) (?:[0-9a-f]{64}|unknown)',link):
            add('Internet','HTTPS available','green')
        else:add('Internet','HTTPS unconfirmed','gold')
    elif re.fullmatch(r'yes yes (?:[0-9a-f]{64}|unknown) (?:[0-9a-f]{64}|unknown)',link):
        add('UniFi','Cloud checks passed','green')
    elif link or versions:add('UniFi','Check Site Manager','gold')
    warnings=[line for line in lines if line.startswith(('Warning · ','· HTTPS certificate expires ',
              '· Check the AdGuard','· Cannot read','· Low resources')) or
              (line.startswith('Last ') and line.endswith(('· check manager update','· check update')))]
    for service,state in services.items():
        if state==('active','enabled') or (service=='dns' and state==('inactive','disabled')):continue
        warnings.append(service+' service · '+state[0]+' / '+state[1])
    if warnings:
        message=warnings[0].removeprefix('Warning · ').removeprefix('· ')
        if message.startswith('Last check · ') and ' · Could not verify ' in message:
            message=message.removesuffix(' · check update')
        add('Review',message+(' (+'+str(len(warnings)-1)+')' if len(warnings)>1 else ''),'gold')
    if not rows:add('Checks','No summary. Open Details.','gold')
    return sorted(rows,key=lambda row:row[2] not in ('error','gold'))


def status_browser(output, *, failed=False, ssh=None):
    """Browse the same snapshot at any size. No repeated service checks."""
    if not output.strip():
        heading('Status and diagnostics')
        return note('No diagnostic data received. Try again shortly.',tone='gold')
    summary=status_summary(output,failed=failed)
    if (not failed and 'ucgf-dns.service active / enabled' in output.splitlines()
            and any(label=='AdGuard' for label,_,_ in summary) and domain_routes(ssh)):
        summary.append(('Domain routes','Keep affected LANs on UniFi DNS','gold'))
    details=False
    page=focus=0
    with selector.keyboard() as fd:
        if fd is None:
            heading('Status and diagnostics')
            for name,state,tone in summary:detail(name,state,tone)
            if actions('Details','Back',safe_default=True):display_status(output)
            else:resume_menu()
            return
        # Both views show a single snapshot. Only keep rows for the current
        # size, since short consoles also change the spacing between headings.
        geometry=None
        rendered={}
        while True:
            next_page()
            cols,height=selector.viewport()
            limit=selector.content_width(cols)
            if geometry!=(cols,height):
                geometry=cols,height
                rendered.clear()
            if details in rendered:
                rows=rendered[details]
            elif details:
                with redirect_stdout(io.StringIO()) as capture:display_status(output)
                rows=[ink('  '+part,'plain') for line in capture.getvalue().splitlines()
                      for part in textwrap.wrap(line,limit-2,break_on_hyphens=False) or ['']]
            else:
                rows=[]
                for name,state,tone in summary:
                    prefix='  '+name.ljust(10)+'  '
                    for part in textwrap.wrap(state,limit-len(prefix),break_on_hyphens=False):
                        rows.append(ink(prefix,'title')+ink(part,tone))
                        prefix=' '*len(prefix)
            rendered[details]=rows
            size=max(1,height-5)
            pages=max(1,(len(rows)+size-1)//size)
            page=min(page,pages-1)
            label='Details' if details else 'Status'
            if pages>1:label+=f' · {page+1}/{pages}'
            print(ink('  '+label,'accent'))
            print()
            for row in rows[page*size:(page+1)*size]:print(row)
            choices=['Back']
            if pages>1:choices.append('Next' if page+1<pages else 'First')
            if not details:choices.append('Details')
            focus=min(focus,len(choices)-1)
            print()
            gap=' ' if limit>=34 else ''
            print('  '+' '.join(ink(('› ' if i==focus else '  ')+title+gap,'band' if i==focus else 'muted')
                                  for i,title in enumerate(choices)))
            hint=action_hint('Back' if len(choices)>1 else None)
            print(ink(hint,'muted'),end='',flush=True)
            command=selector.read_command(fd,8)
            if command=='RESIZE':continue
            if command in ('UP','DOWN','TAB'):
                focus=(focus+(-1 if command=='UP' else 1))%len(choices)
                continue
            if command not in ('q','quit','ESC',''):continue
            selected='Back' if command else choices[focus]
            if selected=='Next':page+=1
            elif selected=='First':page=0
            elif selected=='Details':details,page,focus=True,0,0
            elif details:details,page,focus=False,0,0
            else:
                resume_menu()
                return


def repair_notice(output):
    """Repair verifies live services separately from the scheduled recovery check."""
    lines=output.splitlines()
    if not output.strip():
        return 'No status data after Repair. Open Status and diagnostics to verify services.'
    if any(line.startswith('· Check offline recovery') for line in lines):
        return 'Automatic recovery is still unconfirmed. Check ucgf-recovery.service and ucgf-recovery.timer.'
    if ('· Offline recovery · enabled' in lines and
            any(line.startswith(('· Last recovery failed','· Check recovery · ')) for line in lines)):
        prefix='· Check recovery · '
        last=next((line[len(prefix):] for line in lines if line.startswith(prefix)),'')
        components=recovery_components(last)
        if prior:=earlier_alert(lines,components):return prior
        alert='Last recovery alert · '+components+'. It' if components else 'The last automatic check'
        return alert+' may predate Repair. Reopen Status and diagnostics after the next five-minute check.'


def wizard_status(ssh, *, preparing=False):
    print(ink('  Checking installed services…','accent'),flush=True)
    position=_position.get()
    if not preparing and position and (position.focus==':status' or position.action=='status'):
        try:
            ucg.execute(ssh,'status',status_view=lambda output:status_browser(output,ssh=ssh),capture_errors=True)
        except sp.CalledProcessError as exc:
            if exc.returncode==255:raise
            status_browser((exc.output or b'').decode(errors='replace'),failed=True)
        except (OSError,sp.TimeoutExpired):
            status_browser('',failed=True)
        return
    def render(output):
        if preparing or not selector.reserved_rows:
            return display_status(output,preparing=preparing)
        with redirect_stdout(io.StringIO()) as capture:
            display_status(output)
        next_page()
        used=0
        for line in capture.getvalue().splitlines():
            cols,lines=selector.viewport()
            count=1+(max(1,len(line))-1)//max(1,cols)
            if used and used+count>lines-5:
                if not actions('Continue','Stop'):break
                next_page()
                used=0
            print(line)
            used+=count
    def show(output):
        render(output)
        if not preparing and position and position.action=='repair':
            return repair_notice(output)
    return ucg.execute(ssh,'status',status_view=show)


MACHINES='https://login.tailscale.com/admin/machines'


def headscale(info):
    from gateway.ts_options import OFFICIAL
    address=info.get('control_url',OFFICIAL)
    return '' if address==OFFICIAL else address


def show_control(info, *, signing=False):
    server=headscale(info)
    detail('Control server','Headscale · '+server if server else 'Tailscale')
    if signing and server:
        detail('Sign in','Pre-authentication key' if info.get('use_key') else 'Private link')


def control_options(info, *, custom=False):
    """Keep only the endpoint and method in the plan. Ask for the key at sign-in."""
    from gateway.ts_options import OFFICIAL,control_server
    server=headscale(info)
    next_page()
    if not custom:
        choice_id=choice('Tailscale · Control server',['Tailscale · Official','Headscale · Self-hosted','Back'],
                         default=2 if server else 1)
        if choice_id==3:return None
        if choice_id==1:return {}
    next_page()
    heading('Tailscale · Headscale')
    note('Only connect to a server you trust. The gateway must trust its HTTPS certificate.')
    note('Example · https://headscale.example.com',tone='muted')
    while True:
        raw=ask('Server URL',server)
        if raw in ('','\x1b'):return None
        try:
            target=control_server(raw)
            if target==OFFICIAL:raise ValueError('Choose Tailscale for the official service.')
            break
        except ValueError as exc:
            note(str(exc),tone='gold')
    if info['state']=='Running' and target==server:return None
    note('If you choose a key, use a one-time key from that server. Enter it only when prompted.',tone='muted')
    method=choice('Sign in with',['Private link','Pre-authentication key','Back'],
                  default=2 if info.get('use_key') else 1)
    if method==3:return None
    return dict(control_url=target,use_key=method==2)


def routed_options(facts,info):
    available=facts.routed_choices() if facts.routed_choices else {}
    # Never silently move a saved network to a different next hop.
    # An existing direct selection must never silently become a routed one.
    return {**{n:p for n,p in available.items() if n not in info['subnets']},**info.get('routed',{})}

def routed_selection(settings,paths):
    selected={n:paths[n] for n in settings['subnets'] if n in paths}
    settings.pop('routed',None)
    if selected:settings['routed']=selected
    return settings

def sharing_options(facts, info, *, installing=False):
    """Edit a proposal locally. No node or account changes before confirmation."""
    if facts.sharing_view:facts=facts.sharing_view()
    paths=routed_options(facts,info)
    routes = set(info['subnets']) | set(info.get('routed',{}))
    labels = {}
    for addr in eligible_lans(facts):
        net = str(addr.network)
        if addr.network.prefixlen < 16:
            continue
        dev = facts.addresses[str(addr)][0]
        zone = facts.zones[dev].split('_')[1]
        kind = {'GUEST':'Guest','LAN':'LAN'}.get(zone,'Local')
        labels.setdefault(net, []).append(f'{net}  ·  {kind}  ·  router {addr.ip}')
    nets = {k:v[0] for k,v in labels.items() if len(v)==1}
    for net,via in sorted(paths.items()):
        nets[net]=f"{net}  via {via.split('@')[0]}"
    for net in sorted(routes):
        nets.setdefault(net,net+'  ·  saved, check LAN')
    name = info['hostname'] or 'unifi-gateway'
    internet = info['exit_node']
    incoming = info['incoming'] and not (routes or internet)
    control={k:info[k] for k in ('control_url','use_key') if k in info}
    link = True
    focus = 0
    warning = ''
    while True:
        required = bool(routes or internet)
        rows = []
        if info['state']=='NeedsLogin' and installing:
            rows.append(('link',link,'Link my account','Sign in after installation. Turn off to sign in later.'))
        if link:
            for net,label in nets.items():
                if net in paths:
                    help_text=('Waiting for the original route. Uncheck to forget it.'
                               if net in info.get('routed',{}) and net not in info['subnets']
                               else 'Behind another router. Sharing pauses if this route disappears and resumes when it returns.')
                else:help_text='Access devices on this LAN from outside home. Only share networks you trust.'
                rows.append((net,net in routes,'Share '+label,help_text))
            rows.extend([
                ('exit',internet,'Exit node','Let authorized devices browse the internet through this router.'),
                ('incoming',required or incoming,'Incoming connections'+(' · required' if required else ''),
                 'Let authorized Tailscale devices reach this router. Sharing a LAN or exit node needs this.'),
                ('name',None,'Device name · '+name,'Press Space to rename this router in Tailscale.')])
            if info['state']=='NeedsLogin':
                provider='Headscale' if headscale(control) else 'Tailscale'
                rows.append(('server',None,'Control server · '+provider,
                             headscale(control) or 'Keep Tailscale or select your own Headscale server.'))
        rows.append(('continue',None,'Continue','Review the selected options before applying changes.'))
        cols,height = selector.viewport()
        limit = selector.content_width(cols)
        short=height<17 or limit<56
        count = max(1,height-(8 if short else 12))
        start = max(0,min(focus-count//2,len(rows)-count))
        next_page()
        pair('  Tailscale','OPTIONS','accent')
        if installing and not short:
            note('Review your choices before the router downloads and installs Tailscale.')
        if not nets and link and height>=12:
            note('No eligible private LANs detected.',tone='gold')
        if len(rows)>count and not short:
            note(f'Option {focus+1} of {len(rows)}',tone='muted')
        if not short:print()
        for index,(_,value,label,_) in enumerate(rows[start:start+count],start):
            mark = '   ' if value is None else '[x]' if value else '[ ]'
            line = ('  › ' if index==focus else '    ')+mark+' '+label
            print(ink(selector.fit(line,limit),'band' if index==focus else 'green' if value else 'plain'))
        if height>10:print()
        action,_,_,help_text = rows[focus]
        note(warning or help_text,tone='gold' if warning else 'plain')
        note('↑↓  Space  Tab  Esc Back' if short else
             '↑ ↓ Move   Space Change   Tab Go to Continue   Enter Select   Esc Back',tone='muted')
        print(ink('  Options > ','accent'),end='',flush=True)
        with selector.keyboard() as fd:
            if fd is None:raise ValueError('Terminal changed. Reopen setup.')
            key=selector.read_command(fd,8)
        if key=='RESIZE':continue
        warning=''
        if key in ('UP','DOWN'):
            focus=(focus+(1 if key=='DOWN' else -1))%len(rows)
        elif key=='TAB':
            focus=0 if action=='continue' else len(rows)-1
        elif key in ('','SPACE') and action!='continue':
            if action=='link':link=not link
            elif action=='exit':internet=not internet
            elif action=='incoming':
                if required:warning='Turn off LAN sharing and exit node first.'
                else:incoming=not incoming
            elif action=='name':
                next_page()
                heading('Tailscale · Device name')
                name=node_name(name)
            elif action=='server':
                picked=control_options(dict(state=info['state'],**control))
                if picked is not None:control=picked
            else:routes.symmetric_difference_update([action])
        elif key in ('q','quit','ESC'):
            if key=='ESC':resume_menu()
            next_page()
            return None
        elif not key:
            if not link:return {}
            try:
                if len(routes)>16:raise ValueError('Select up to 16 networks.')
                ucg.advertised(sorted(routes))
            except ValueError as exc:
                warning=str(exc)
                continue
            next_page()
            selected=dict(info,hostname=name,subnets=sorted(routes),exit_node=internet,incoming=required or incoming)
            for key in ('control_url','use_key'):selected.pop(key,None)
            return routed_selection(dict(selected,**control),paths)
        else:
            warning='Select Continue with Enter to review your settings.'


def approval_help(info):
    if headscale(info):
        note('Ask your Headscale admin to check the node with headscale nodes list.',tone='accent')
    else:note(MACHINES,tone='accent')


def approval_check(run, wanted):
    """Compare local preferences with the control plane view. Do not infer access."""
    while True:
        next_page()
        heading('Tailscale · Connection check')
        try:
            result=run('ts-check')
        except (ValueError,OSError,sp.SubprocessError):
            note('Could not verify the node. Open Status and diagnostics or update the manager.',tone='gold')
            approval_help(wanted)
            return
        actual=result['settings']
        if headscale(actual)!=headscale(wanted):
            note('The control server changed. Check the node before continuing.',tone='gold')
            return
        if headscale(actual):show_control(actual)
        online=actual['state']=='Running' and result['online']
        detail('Account', 'connected' if online else actual['state']+' · connection unconfirmed')
        detail('Device',actual['hostname'] or 'automatic')
        pending=not online
        if actual['state']=='NeedsMachineAuth':
            note('Ask an administrator to approve this device.',tone='gold')
        if not actual['protected']:
            note('External settings detected. Check DNS, routes and SSH before continuing.',tone='gold')
            pending=True
        expected=set(wanted['subnets'])|set(wanted.get('routed',{}))
        saved=set(actual['subnets'])|set(actual.get('routed',{}))
        if (any(actual[k]!=wanted[k] for k in ('hostname','incoming','exit_node')) or saved!=expected
                or actual.get('routed')!=wanted.get('routed')):
            note('Saved options differ. Check Tailscale → Configure account, subnets and exit node.',tone='gold')
            pending=True
        detail('Incoming connections','on' if actual['incoming'] else 'off')
        missing=[]
        for net in sorted(expected|saved):
            if net not in actual['subnets']:
                state='waiting for original route' if net in actual.get('routed',{}) else 'not advertised'
                pending=True
            elif online and net in result['primary']:
                state='active · primary'
            else:
                state='advertised · approval or standby unconfirmed'
                missing.append(net)
            detail(net,state)
        exit_pending=actual['exit_node'] and not (online and result['exit_ready'])
        detail('Exit node','off' if not actual['exit_node'] else
               'advertised · approval unconfirmed' if exit_pending else 'available')
        if missing or exit_pending:
            pending=True
            if headscale(actual):
                note('Ask your Headscale admin to review and approve only the intended routes.',tone='gold')
                detail('Review','headscale nodes list-routes')
                detail('Approve','headscale nodes approve-routes')
            else:
                note('Machines → '+actual['hostname']+' → … → Edit route settings',tone='gold')
                if missing:note('Enable the listed subnets. If already enabled, another router may be primary.')
                if exit_pending:note('Enable “Use as exit node”.')
                note('Save your changes. You may need a Tailscale administrator.')
        if pending and not (headscale(actual) and (missing or exit_pending)):approval_help(actual)
        if not pending:note('Connected. The gateway reports the requested settings.',tone='green')
        if actual['exit_node'] and not exit_pending:
            note('On your phone or computer choose Exit Node → '+actual['hostname']+'.')
        if actual['subnets'] or actual['exit_node']:
            note('Test from another device off Wi-Fi. Access rules and internet connectivity are separate checks.',tone='muted')
        if not pending:return
        if not actions('Check again','Finish'):return


def ts_proposal(facts,host,info,new):
    if selector.reserved_rows:
        wanted=sharing_options(facts,info)
        if not wanted or (not new and wanted==info):return
        return confirm_sharing(wanted,info,new)
    name=node_name('unifi-gateway' if new else info['hostname'])
    note('Incoming connections let devices authorized by your Tailscale policy initiate connections.')
    note('Subnet routing and exit nodes require incoming connections. No WAN ports are opened.')
    incoming=yn('Allow incoming Tailscale connections?',info['incoming'])
    selected=[]
    exit_node=False
    paths={}
    previous=set(info['subnets'])|set(info.get('routed',{}))
    if incoming:
        if yn('Share networks with Tailscale?',bool(previous)):
            sharing=facts.sharing_view() if facts.sharing_view else facts
            paths=routed_options(sharing,info)
            # Subnet sharing does not require the AdGuard management LAN.
            nets=sorted((a for a in eligible_lans(sharing)
                         if a.network.prefixlen>=16 and str(a.network) not in paths),
                        key=lambda a:(str(a.ip)!=str(host),int(a.ip)))
            describe(sharing,nets)
            for net,via in sorted(paths.items()):
                nets.append(ip.IPv4Interface(net))
                print(f"  {len(nets)}  {net} via {via.split('@')[0]}")
            current=[str(i+1) for i,a in enumerate(nets) if str(a.network) in previous]
            default=','.join(current) or '0'
            if len(current)!=len(previous):
                note('Some saved networks are unavailable. Choose a new selection or press Ctrl+C to cancel.',tone='gold')
                default=''
            elif not nets:
                note('No eligible private LANs detected.',tone='gold')
            selected=ask_valid('Network numbers separated by commas or 0 for none',default,
                               lambda raw:share_selection(raw,nets))
        exit_node=yn('Offer the gateway as an exit node?',info['exit_node'])
    wanted=dict(info,hostname=name,subnets=selected,exit_node=exit_node,incoming=incoming)
    return confirm_sharing(routed_selection(wanted,paths),info,new)


def confirm_sharing(wanted,info,new):
    selected,exit_node=wanted['subnets'],wanted['exit_node']
    heading('Proposed settings')
    if new and not headscale(wanted):print('The node will connect once you approve the Tailscale link.')
    ts_summary(wanted,proposal=True)
    if not new and wanted==info:
        print('These settings already match.')
        return
    if info['subnets'] or info.get('routed') or info['exit_node']:
        note('This replaces all current advertisements and withdraws any routes you omit.',tone='gold')
    if selected or exit_node:
        note('Check permissions, overlapping networks and Site Magic. Auto-approval can activate routes immediately.',tone='gold')
    if exit_node:
        note('Other authorized devices can use the public IP of this gateway for internet access.',tone='gold')
    if not actions('Advertise' if selected or exit_node else 'Apply',safe_default=True):
        print('Canceled. Previous settings kept.')
        return
    return wanted


def apply_ts_proposal(run,facts,wanted,new):
    name=wanted['hostname']
    incoming=wanted['incoming']
    exit_node=wanted['exit_node']
    selected=wanted['subnets']
    if new:
        try:
            if headscale(wanted):
                if not ts_login(run,name,wanted):return
            else:ts_login(run,name)
        except sp.CalledProcessError:
            if not selector.reserved_rows:raise
            note('Sign-in did not finish. The app is installed. Retry in Tailscale → Configure account, subnets and exit node.',tone='gold')
            return
        if selector.reserved_rows and not headscale(wanted):
            note('Approve the link before checking the connection.')
            if not actions('Check connection','Finish'):return
            while True:
                status=run('ts-info')
                if headscale(status):
                    note('Control server changed. No sharing options applied.',tone='gold')
                    return
                if status['state']=='Running':
                    if status.get('control_url'):wanted=dict(wanted,control_url=status['control_url'])
                    break
                next_page()
                note('Connection pending. Check device approval for '+name+'.',tone='gold')
                approval_help(wanted)
                note('Sharing options have not been applied.')
                if not actions('Check again','Finish'):return
    options=['--hostname',name]
    if wanted.get('control_url'):options.extend(['--expect-server',wanted['control_url']])
    if incoming:options.append('--allow-incoming')
    if exit_node:options.append('--exit-node')
    for subnet in selected:options+=['--subnet',subnet]
    for subnet,path in wanted.get('routed',{}).items():options+=['--via',subnet+'='+path]
    if not (new and headscale(wanted) and not (incoming or selected or exit_node)):
        run('ts-options',*options)
    if selector.reserved_rows:
        approval_check(run,wanted)
        return
    if selected or exit_node:
        if headscale(wanted):approval_help(wanted)
        else:print('Check approvals at https://login.tailscale.com/admin/machines and test from outside your LAN.')


def ts_advanced(run,facts,host,info,new):
    wanted=ts_proposal(facts,host,info,new)
    if wanted is not None:
        apply_ts_proposal(run,facts,wanted,new)


def ts_login(run,name,wanted=None, *, previous=None):
    next_page()
    heading('Tailscale · Sign in')
    target=headscale(wanted or {})
    options=['--hostname',name]
    if target:
        detail('Headscale',target)
        options.extend(['--login-server',target])
        if wanted.get('use_key'):
            note('Paste a one-time pre-authentication key issued by this Headscale server.')
            options.append('--preauth-key')
        else:
            note('Open the private link below. Follow your Headscale server’s instructions to register this device.')
    else:
        if previous:options.extend(['--login-server','tailscale'])
        note('Open the private link below and sign in. This screen waits for Tailscale.')
        note('If your account requires device approval, ask an admin to approve '+name+' in Machines.')
        note(MACHINES,tone='accent')
    if previous:options.extend(['--switch-from',previous])
    try:
        run('login',*options)
    except ValueError as exc:
        if not (target or previous):raise
        note(str(exc),tone='gold')
        return False
    except sp.CalledProcessError as exc:
        if not previous or exc.returncode==255:raise
        note('Server change not confirmed. Check the message above and the active profile.',tone='gold')
        return False
    return True


def change_control(run,info):
    if not info['protected']:
        raise ValueError('Check external Tailscale settings before switching servers.')
    choice=control_options(info)
    if choice is None or headscale(info)==headscale(choice):
        note('Control server unchanged.')
        return
    before=info['control_url']
    wanted=dict(initial_node(),hostname=info['hostname'] or 'unifi-gateway',**choice)
    next_page()
    heading('Tailscale · Change control server')
    detail('Current',headscale(info) or 'Tailscale')
    show_control(wanted,signing=True)
    note('Use a local connection. This disconnects the current profile during sign-in.',tone='gold')
    note('The new profile starts with incoming connections, subnet sharing and exit node off.')
    if not actions('Switch server',safe_default=True):return
    if ts_login(run,wanted['hostname'],wanted,previous=before):approval_check(run,wanted)

def initial_node():
    return dict(state='NeedsLogin',hostname='unifi-gateway',incoming=False,subnets=[],exit_node=False,protected=True)


def vendor_updates(apps,registry=None):
    return bool(VENDORS.intersection((registry or REGISTRY).members(apps)))


@dataclass
class AdGuardStep:
    options: list[str]
    scopes: list[str]

    @classmethod
    def collect(cls,apps,facts,host,registry,*,ssh=None,sample=None):
        if not facts.gateway_python:
            raise ValueError('The dashboard requires Python 3.9 or later on the gateway')
        settings=adguard_settings(facts,host,profile=apps,registry=registry,ssh=ssh)
        return cls(*settings) if settings is not None else None

    def show(self):
        origins=[s.split('=')[1].removesuffix('/32') for s in self.scopes]
        panel=self.options[self.options.index('--panel-from')+1]
        detail('Filter DNS',', '.join(origins) or 'Off on port 53. UniFi keeps answering.')
        if panel=='local':
            detail('Dashboard access','All eligible LANs allowed by UniFi')
            note('Includes guest and IoT if permitted, even when unchecked for DNS.',tone='gold')
        else:detail('Dashboard access',', '.join(n.removesuffix('/32') for n in panel.split(',')))
        if self.scopes:
            full=any(str(ip.IPv4Interface(address).network)==source
                     for address,source in (scope.split('=',1) for scope in self.scopes))
            if full:
                note('Filter port 53 on the router. Full LANs include IPv6 automatically where supported.',tone='muted')
                note('Router advertisements and DHCPv6 stay unchanged.',tone='muted')
            else:
                note('IPv4 only · Single devices and partial LANs keep their existing IPv6 DNS.',tone='muted')
        note('Save the admin password when setup finishes. It appears only once.',tone='gold')


@dataclass
class TailscaleStep:
    link_name: str = ''
    advanced: dict | None = None

    @classmethod
    def collect(cls,apps,facts,host,registry):
        initial=initial_node()
        if selector.reserved_rows and facts.gateway_python:
            proposal=sharing_options(facts,initial,installing=True)
            if proposal is None:return None
            if not proposal:return cls()
            return cls(proposal['hostname'],proposal)
        note('Press Enter and approve the link for '+initial['hostname']+' when setup finishes.',tone='muted')
        labels=['Leave unlinked','Link after setup · no shared networks']
        if facts.gateway_python:
            labels.extend(['Advanced options · name, networks and exit node','Headscale · Self-hosted control server'])
        mode=choice('Connect your account?',labels,default=2)
        if mode==1:return cls()
        if mode==2:return cls(initial['hostname'])
        if mode==4:
            custom=control_options(initial,custom=True)
            if not custom:return None
            initial.update(custom)
        app_heading(apps,'tailscale',advanced=True,registry=registry)
        proposal=ts_proposal(facts,host,initial,True)
        if proposal is not None:return cls(proposal['hostname'],proposal)

    def show(self):
        if not self.link_name:
            note('Install without linking an account.')
            return
        detail('Link after setup',self.link_name)
        if self.advanced:
            show_control(self.advanced,signing=True)
            detail('Incoming connections','yes' if self.advanced['incoming'] else 'no')
            paths=self.advanced.get('routed',{})
            detail('Networks',', '.join(n+(' via '+paths[n].split('@')[0] if n in paths else '')
                                        for n in self.advanced['subnets']) or 'none')
            detail('Exit node' if selector.reserved_rows else 'Internet access','yes' if self.advanced['exit_node'] else 'no')
            if self.advanced['subnets'] or self.advanced['exit_node']:
                note('Sharing enables incoming connections. Auto-approved routes can go live at sign-in.',tone='gold')
                if self.advanced['exit_node']:
                    note('Authorized devices can use your public IP for internet access.',tone='gold')
        else:
            note('No incoming connections, shared networks or exit node.',tone='muted')

    def link(self,run,facts):
        if self.advanced:
            apply_ts_proposal(run,facts,self.advanced,True)
        else:
            ts_login(run,self.link_name)


@dataclass
class LocalStep:
    service: LocalService
    answers: dict

    @classmethod
    def collect(cls,service,apps,facts,registry):
        if not facts.gateway_python:
            raise ValueError('This app requires Python 3.9 or later on the gateway.')
        answers=service.settings({})
        note(service.card.description,tone='muted')
        for advanced in (False,True):
            questions=[q for q in service.questions if q.advanced==advanced]
            if not questions:continue
            if advanced:
                if choice('Settings',['Use recommended settings','Advanced options'])==1:break
                app_heading(apps,service.card.key,advanced=True,registry=registry)
            for q in questions:
                ids,labels=zip(*q.choices)
                answers[q.key]=ids[choice(q.title,labels,ids.index(q.default)+1)-1]
        return cls(service,service.settings(answers))

    def show(self):
        for q in self.service.questions:
            detail(q.title,dict(q.choices)[self.answers[q.key]])
        note('Offline local service. Updated with the manager.',tone='muted')


# Network integrations have their own dialogs. Local services share the form above.
def movistar_inventory(ssh):
    if ssh is None:
        raise ValueError('Check the gateway connection before choosing a WAN.')
    source = (ucg.ROOT/'gateway/movistar.py').read_bytes()
    result = sp.check_output(ucg.transport(ssh, ['python3','-IB','-','inspect']), input=source, timeout=30)
    return json.loads(result)


@dataclass
class MovistarStep:
    answers: dict

    @classmethod
    def collect(cls, apps, facts, host, registry, *, ssh, sample, previous=None):
        from gateway import movistar as ms
        note('Spain · Experimental · Original project by Heriberto (@ghosthvj)', tone='muted')
        if not facts.gateway_python:
            raise SetupBlocked('Movistar requires Python 3.9 or later on the gateway.')
        try:
            state = sample if sample is not None else movistar_inventory(ssh)
        except (OSError, sp.CalledProcessError, sp.TimeoutExpired, json.JSONDecodeError) as exc:
            if isinstance(exc, sp.CalledProcessError) and exc.returncode == 255:
                raise
            raise SetupBlocked('Could not check the Internet port. Try again.') from exc
        if (not isinstance(state,dict) or not isinstance(state.get('parents'),list)
                or not isinstance(state.get('defaults'),list) or not isinstance(state.get('lans'),dict)):
            raise SetupBlocked('Could not read the network settings. Try again.')
        parents = state['parents']
        if not parents:
            raise SetupBlocked('Unsupported connection. This app needs Movistar Internet on VLAN 6.')
        if not state['defaults']:
            raise SetupBlocked('No default IPv4 route. Check Internet in UniFi.')
        lans = {dev:addr for dev,addr in state['lans'].items()
                if facts.addresses.get(addr)==[dev] and 'GUEST' not in (facts.zones.get(dev) or '')}
        if not lans:
            raise SetupBlocked('No eligible LAN. Check for an active, non-guest network in UniFi.')
        note('Keep Internet on VLAN 6. The selected services stay on until you clear or remove them.')
        previous = previous or {}
        initial = 3 if 'tv' in previous and 'voice' in previous else 2 if 'voice' in previous else 1
        mode = choice('Which services do you use?', ['TV only', 'Phone only', 'TV and phone', 'Back'],initial)
        if mode == 4:return None
        if len(parents)>1:
            initial = parents.index(previous['parent'])+1 if previous.get('parent') in parents else len(parents)+1
            port = choice('Which port carries Movistar Internet?', parents+['Back'],initial)
            if port>len(parents):return None
            parent = parents[port-1]
        else:
            parent = parents[0]
        values = {'parent':parent}
        labels = [str(ip.IPv4Interface(addr).network)+'  ·  '+name for name,addr in lans.items()]
        for key,title in [('tv','TV · VLAN 2'), ('voice','Phone · VLAN 3')]:
            if (mode == 1 and key == 'voice') or (mode == 2 and key == 'tv'):continue
            app_heading(apps, 'movistar', registry=registry)
            detail('Internet port',parent+' · VLAN 6 unchanged')
            heading(title)
            fields = {}
            saved = previous.get(key,{})
            if key == 'tv':
                note('Use the IPTV settings from your Movistar router. Never enter your Internet address.')
                address = ask_valid('IPTV address / prefix', saved.get('address',''), lambda s:str(ms.private_host(s)))
                fields['address'] = address
                fields['gateway'] = ask_valid('IPTV gateway', saved.get('gateway',''), lambda s,ip_tv=address:ms.pair(ip_tv,s)[1])
                note('Select only networks with a TV decoder.',tone='accent')
            else:
                note('Voice uses DHCP on VLAN 3. Keep your SIP login on the phone or adapter.')
                note('Select only networks with a phone or adapter.',tone='accent')
            initial = [i for i,(name,addr) in enumerate(lans.items()) if saved.get('lans',{}).get(name)==addr]
            if not saved and len(labels)==1:initial=[0]
            picks = selector.network_picker(labels, ink, initial=initial)
            if picks is None:return None
            fields['lans'] = dict(list(lans.items())[i] for i in picks)
            values[key] = fields
        try:
            settings = ms.validate(values)
            # A running configuration owns interfaces seen as conflicts. The
            # manager repeats the full check after stopping only this app.
            if not previous or facts.movistar_mode != 'active':
                ms.check(settings, state)
        except ValueError as exc:
            raise SetupBlocked(str(exc).rstrip('.')+'.') from exc
        return cls(settings)

    def show(self):
        detail('Original project','Heriberto (@ghosthvj) · unifi_triple_vlan')
        detail('Internet',self.answers['parent']+' · VLAN 6 unchanged')
        for key,title in [('tv','TV · VLAN 2'), ('voice','Phone · VLAN 3')]:
            if key not in self.answers:continue
            data = self.answers[key]
            detail(title,', '.join(data['lans']))
            if key == 'tv':
                detail('IPTV',data['address']+' via '+data['gateway'])
                note('Decoder DNS · 172.26.23.3. Set on the decoder only if needed.',tone='muted')
            else:
                detail('Voice','DHCP · SIP 10.31.255.134 UDP 5070 · telefonica.net')
        note('Remove configuration to stop these services and erase their settings.',tone='muted')


def stopliga_key(*, external=False):
    import getpass
    import warnings
    from gateway.stopliga import key_value
    note('Create a local key in UniFi Network → Settings → Integrations.')
    if external:
        note('Use a dedicated key with policy access. It is saved on the gateway and sent to the verified controller.',tone='muted')
    else:
        note('Use a dedicated key with permission to manage policies. It stays on this gateway.',tone='muted')
    note('Press Enter with no key to go back.',tone='muted')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        try:
            raw=getpass.getpass('  Local API key (hidden) > ').strip()
            return None if raw in ('','\x1b') else key_value(raw)
        except getpass.GetPassWarning:
            raise AppMenuError('Use a private terminal with hidden input for the API key.') from None
        except ValueError:
            raise AppMenuError('Enter a valid local UniFi API key.') from None


class AppMenuError(ValueError):
    """A message safe to display when an app command could not finish."""


def app_command_error(stderr, fallback):
    reason = (stderr or b'').decode(errors='replace').strip()
    if reason in ('ERROR: Another operation is in progress','ERROR: Another WireGuard DNS change is in progress'):
        return AppMenuError('The store is busy. Try again in a few seconds.')
    if reason == 'DNS · WireGuard servers changed. Reopen WireGuard DNS.':
        return AppMenuError('WireGuard servers changed. Reopen WireGuard DNS and review the selection.')
    if reason == 'ERROR: Interrupted DNS change. Run Repair first.':
        return AppMenuError('Interrupted DNS change. Run Repair first.')
    return AppMenuError(fallback)


def stopliga_call(ssh, action, request=None):
    """The source is bundled with the installer. Only stdin carries credentials."""
    if action in ('inspect','devices','preview','certificate','sites'):
        source = (ucg.ROOT/'gateway/stopliga.py').read_text()
        cmd = ['python3','-IB','-c',source,action]
    else:
        cmd = [ucg.REMOTE, 'stopliga-'+action]
    result = sp.run(ucg.transport(ssh,cmd),input=json.dumps(request or {}).encode(),
                    capture_output=True,timeout=125)
    if result.returncode==255:result.check_returncode()
    if result.returncode:
        reason = result.stderr.decode(errors='replace').strip()
        if action not in ('info','status') and reason.startswith('StopLiga · ') and reason.isprintable() and len(reason)<200:
            raise AppMenuError(reason)
        fallback = ('Could not read StopLiga status. Open Status and diagnostics.'
                    if action in ('info','status') else 'Could not complete StopLiga setup. Check Network and the key.')
        raise app_command_error(result.stderr, fallback)
    try:
        if action in ('inspect','info','options','devices','preview','certificate','sites'):
            data=json.loads(result.stdout)
            if not isinstance(data,dict):raise ValueError()
            if action=='info':
                from gateway.stopliga import validate,identifier
                if not re.fullmatch('[a-f0-9]{64}',data['revision']):raise ValueError()
                if data['settings'] is not None:data['settings']=validate(data['settings'])
                if data['route'] is not None:identifier(data['route'])
            if action in ('inspect','options','certificate') and not re.fullmatch('[a-f0-9]{64}',data['pin']):
                raise ValueError()
            if action=='sites':
                from gateway.stopliga import identifier,label
                sites=data['sites']
                if not isinstance(sites,list) or not 1<=len(sites)<=512:raise ValueError()
                for site in sites:
                    identifier(site['site'])
                    identifier(site['site_id'])
                    site['name']=label(site['name'],site['site'])
            return data
        line=result.stdout.decode().strip()
        if action=='status' and (not line.startswith('StopLiga · ') or not line.isprintable()):raise ValueError()
        return line
    except (ValueError,TypeError,KeyError,RecursionError):
        raise AppMenuError('Could not read the StopLiga response. Open Status and diagnostics.') from None


def stopliga_external(ssh, previous=None):
    """Verify the controller before prompting for a key. Never reuse a saved key here."""
    from gateway.stopliga import controller_url,target,client_mac
    if previous:
        url=controller_url(previous['controller'])
    else:
        note('Enter the private HTTPS address of your UniFi console or OS Server, including its port.')
        note('Example · https://192.168.10.2:11443   Enter to go back.',tone='muted')
        url=ask_valid('Controller URL','',lambda raw: '' if raw in ('','\x1b') else controller_url(raw))
        if not url:return None
    cert=stopliga_call(ssh,'certificate',{'controller':url})
    if cert.get('controller')!=url:
        raise AppMenuError('Controller address changed. Start setup again.')
    pin=cert['pin']

    def review(page):
        next_page()
        cols=width()-2
        lines=[url[i:i+cols] for i in range(0,len(url),cols)]
        hint='Compare SHA-256 with the controller certificate before trusting it.'
        lines.append(hint if cols>=len(hint) else 'Check server SHA-256')
        lines.extend(pin[i:i+cols] for i in range(0,len(pin),cols))
        rows=2 if width()>=len('Trust')+len('Cancel')+14 else 3
        if page is not None and len(lines)+rows>selector.viewport().lines:
            raise AppMenuError('Enlarge the terminal to check the full certificate fingerprint.')
        for line in lines:note(line,tone='title')

    if not actions('Trust',safe_default=True,review=review):return None
    next_page()
    detail('Controller',url)
    key=stopliga_key(external=True)
    if key is None:return None
    request=dict(controller=url,pin=pin,key=key)
    if previous:
        request.update(site=previous['site'],site_id=previous['site_id'],gateway=previous['gateway'],reconnect=True)
    else:
        sites=stopliga_call(ssh,'sites',request)['sites']
        index=1
        if len(sites)>1:
            labels=[s['name']+' · '+s['site'] for s in sites]
            index=choice('Which site manages this gateway?',labels+['Back'])
            if index>len(sites):return None
        selected=sites[index-1]
        request=dict(request,site=selected['site'],site_id=selected['site_id'])
    detail('Site',request['site'])
    note('Checking the adopted gateway in UniFi Network…')
    data=stopliga_call(ssh,'inspect',request)
    if (any(data.get(k)!=request[k] for k in ('controller','site','site_id','pin')) or
            not client_mac(data.get('gateway')) or (previous and target(previous)!=target(data))):
        raise AppMenuError('Controller, site or gateway changed. Current settings kept.')
    return data,key


def stopliga_target(settings):
    if 'controller' in settings:
        detail('Controller',settings['controller'])
        detail('Site',settings['site'])


@dataclass
class StopLigaStep:
    answers: dict
    vpn_name: str
    count: int
    key: str = field(default='',repr=False)

    def show(self):
        stopliga_target(self.answers)
        detail('VPN client',self.vpn_name)
        detail('Devices',', '.join(self.answers['clients']) or 'All clients')
        detail('ISP',self.answers['isp'] or 'All providers')
        detail('Check interval','5 minutes')
        detail('UniFi policy','StopLiga · '+('Reuse approved policy' if self.answers['existing'] else 'Create on first block'))
        if self.count:
            noun='IP' if self.count==1 else 'IPs'
            note(f'{self.count} affected {noun} now. Other destinations keep their usual route.')
        else:
            note('No matching IPs now. The policy stays off until a block is detected.')
        note('If the VPN is down, UniFi can use the normal connection.',tone='muted')

    @classmethod
    def collect(cls, apps, facts, host, registry, *, ssh, sample, previous=None):
        from gateway.stopliga import validate,target
        note('StopLiga by Jonatan Castro (@jcastro) · Independent gateway edition',tone='muted')
        note('Send only the affected IPs from Hayahora through a UniFi VPN client.')
        if not facts.gateway_python:
            raise ValueError('StopLiga requires Python 3.9 or later on the gateway.')
        old = previous or {}
        key = ''
        external=getattr(facts,'external_controller',False) is True
        if previous and ('controller' in old)!=external:
            raise AppMenuError('StopLiga settings do not match this gateway management mode.')
        if sample is not None:
            data = sample['stopliga']
        elif previous:
            data = stopliga_call(ssh,'options')
        elif external:
            result=stopliga_external(ssh)
            if not result:return None
            data,key=result
        else:
            key = stopliga_key()
            if key is None:return None
            note('Checking UniFi and your VPN clients…')
            data = stopliga_call(ssh,'inspect',{'key':key})
        if ('controller' in data)!=external or (previous and target(old)!=target(data)):
            raise AppMenuError('Controller or gateway changed. Check the saved settings.')
        existing = old.get('existing') if previous else data['existing']
        if existing and not previous:
            heading('Existing StopLiga policy')
            note('Stop the previous sync first. Never run two managers for this policy.',tone='gold')
            note('The store will manage this disabled policy and restore it when removed.')
            detail('Policy ID',existing['id'])
            if not actions('Reuse this policy',safe_default=True):
                return None
        vpns = {k:v['name'] for k,v in data['vpns'].items() if v['available']}
        if not vpns:
            raise AppMenuError('Connect a VPN client in UniFi Network and try again.')
        names=list(vpns)
        if len(vpns)==1:
            vpn=names[0]
            detail('VPN client',vpns[vpn])
        else:
            labels=[name if list(vpns.values()).count(name)==1 else name+' · '+k[-6:] for k,name in vpns.items()]
            selected=choice('Which VPN should StopLiga use?', labels+['Back'],
                            names.index(old['vpn'])+1 if old.get('vpn') in names else 1)
            if selected>len(names):return None
            vpn=names[selected-1]
        isp,clients=old.get('isp',''),old.get('clients',[])
        pick=choice('Who should use this policy?',[
            'Keep current devices and ISP' if previous else 'All clients · all providers',
            'Choose devices or ISP','Back'])
        if pick==3:return None
        preview=data if sample is not None else stopliga_call(ssh,'preview')
        counts=preview['providers']
        isp=next((k for k in counts if k.casefold()==isp.casefold()),isp)
        if pick==2:
            providers=['',*sorted(counts,key=str.casefold)]
            num=choice('Internet provider',['All providers',*providers[1:],'Back'],providers.index(isp)+1 if isp in providers else 1)
            if num>len(providers):return None
            isp=providers[num-1]
            mode=choice('Devices',['All clients','Select devices','Back'],2 if clients else 1)
            if mode==3:return None
            if mode==1:
                clients=[]
            else:
                devices=(data['devices'] if sample is not None else stopliga_call(ssh,'devices',
                         {'key':key,'site':data['site'],'pin':data['pin'],**target(data)} if key else {}))
                for mac in clients:devices.setdefault(mac,'Previously selected')
                keys=sorted(devices,key=lambda m:(devices[m].casefold(),m))
                if not keys:
                    raise AppMenuError('No clients found. Connect a device and try again.')
                selected=selector.network_picker([devices[m]+' · '+m for m in keys],ink,
                       initial=[keys.index(m) for m in clients],noun='device',limit=64)
                if selected is None:return None
                clients=[keys[i] for i in selected]
        values=validate(dict(vpn=vpn,site=data['site'],pin=data['pin'],existing=existing,
                             isp=isp,clients=clients,**target(data)))
        if isp and isp not in counts:
            raise AppMenuError('Selected provider unavailable. Choose a provider from the current list.')
        return cls(values,vpns[vpn],counts[isp] if isp else preview['count'],key)

    def apply(self,ssh,revision):
        request={'revision':revision,'new':self.answers,'key':self.key}
        try:
            note(stopliga_call(ssh,'edit',request))
        finally:
            self.key=''

    def finish(self,ssh):
        next_page()
        heading('StopLiga','INSTALLED')
        try:
            saved=stopliga_call(ssh,'info')
            if saved['settings']:
                raise ValueError('Settings already exist. Review StopLiga before making changes.')
            self.apply(ssh,saved['revision'])
        except (ValueError, OSError, sp.SubprocessError) as exc:
            note(str(exc) if isinstance(exc,ValueError) else 'Connection interrupted.',tone='gold')
            note('Open StopLiga to check or finish setup. Other apps were not changed.',tone='gold')


def stopliga_menu(act,ssh,facts,host):
    heading('StopLiga','UNIFI POLICY')
    if act=='stopliga-sync':
        if actions('Sync now'):
            note(stopliga_call(ssh,'sync'))
        return
    saved=stopliga_call(ssh,'info')
    old=saved['settings']
    if act=='stopliga-info':
        note(stopliga_call(ssh,'status'))
        if old:
            stopliga_target(old)
            detail('VPN client ID',old['vpn'])
            detail('Devices',', '.join(old['clients']) or 'All clients')
            detail('ISP',old['isp'] or 'All providers')
            detail('Policy ID',saved['route'] or 'Waiting for first block')
            note('Open the policy table in UniFi Network and search for StopLiga.')
        return
    if act=='stopliga-clear':
        note('Restore the original policy if imported, or delete the one created by this app.')
        note('Remove the saved key and settings. The app stays installed.',tone='gold')
        if actions('Remove configuration',danger=True):
            stopliga_call(ssh,'clear',{'revision':saved['revision']})
            note('Configuration removed.',tone='green')
        return
    if act=='stopliga-key':
        if not old:
            note('Settings changed. Reopen StopLiga to configure it.',tone='gold')
            return
        if ('controller' in old)!=(getattr(facts,'external_controller',False) is True):
            raise AppMenuError('StopLiga settings do not match this gateway management mode.')
        if 'controller' in old:
            result=stopliga_external(ssh,old)
            if not result:return resume_menu()
            data,key=result
        else:
            key=stopliga_key()
            if key is None:return resume_menu()
            data=stopliga_call(ssh,'inspect',{'key':key,'reconnect':True})
        if data['site']!=old['site']:
            raise AppMenuError('Different site. Current settings kept.')
        if 'controller' not in old and old['pin']!=data['pin']:
            note('The local certificate changed. Check its fingerprint before reconnecting.',tone='gold')
            detail('SHA-256',data['pin'])
        if actions('Reconnect',safe_default=True):
            note(stopliga_call(ssh,'edit',{'revision':saved['revision'],'key':key,'reconnect':True,'new':dict(old,pin=data['pin'])}))
        return
    plan=StopLigaStep.collect('stopliga',facts,host,REGISTRY,ssh=ssh,sample=None,previous=old)
    if not plan or plan.answers==old:
        note('No changes made.')
        return
    next_page()
    heading('Review StopLiga changes','APPLY')
    plan.show()
    if actions('Apply'):
        plan.apply(ssh,saved['revision'])



def netbird_call(ssh, action, request=None):
    """Use stdin for the setup key, including when managing a gateway over SSH."""
    result=sp.run(ucg.transport(ssh,[ucg.REMOTE,'netbird-'+action]),
                  input=json.dumps(request or {}).encode(),capture_output=True,timeout=130)
    if result.returncode==255:result.check_returncode()
    if result.returncode:
        reason=result.stderr.decode(errors='replace').strip()
        if action!='info' and reason.startswith('NetBird · ') and reason.isprintable() and len(reason)<200:
            raise AppMenuError(reason)
        raise app_command_error(result.stderr,'Check NetBird in Status and diagnostics before retrying.')
    try:
        from gateway.netbird import management_url
        data=json.loads(result.stdout)
        states={'ready':('Connected','Check sign-in or approval','Reconnecting','Unavailable'),
                'paused':('Paused',),'linking':('Setup interrupted',),'unlinked':('Not linked',)}
        if data['status'] not in states[data['state']] or type(data['routing']) is not bool:raise ValueError()
        if data['state']=='unlinked':
            if data['server']!='' or data['revision']!='' or data['routing']:raise ValueError()
        elif not re.fullmatch('[a-f0-9]{32}',data['revision']) or management_url(data['server'])!=data['server']:
            raise ValueError()
        count=data.get('peers')
        if count is not None and (type(count) is not int or count<0):raise ValueError()
        return data
    except (ValueError,TypeError,KeyError,RecursionError):
        pass
    raise AppMenuError('Could not read the NetBird response. Check its status.')


def netbird_key():
    import getpass
    import warnings
    from gateway.netbird import setup_key
    note('Create a one-off setup key in your NetBird dashboard → Setup Keys.')
    note('Press Enter without a key to link later.',tone='muted')
    with warnings.catch_warnings():
        warnings.simplefilter('error',getpass.GetPassWarning)
        try:
            raw=getpass.getpass('  NetBird setup key (hidden) > ').strip()
        except getpass.GetPassWarning:
            raise AppMenuError('Use a private terminal with hidden input for the setup key.') from None
    return None if raw in ('','\x1b') else setup_key(raw)


def netbird_details(data):
    from gateway.netbird import CLOUD
    status=data['status']
    detail('Connection',status,'green' if status=='Connected' else 'title')
    if not data['server']:return
    detail('Server','NetBird Cloud' if data['server']==CLOUD else data['server'])
    detail('Role','Routing peer' if data['routing'] else 'Client only')
    if data['state']=='linking':
        note('Clear the interrupted setup before linking again.',tone='gold')
        return
    if status=='Connected':
        count=data.get('peers')
        detail('Connected peers','Unavailable' if count is None else str(count))
        detail('Local SOCKS5','127.0.0.1:11080 · TCP')
    if data['routing']:
        note('In your dashboard, assign resources or an exit node and review access policies.')
    if data['server']==CLOUD:note('https://app.netbird.io/',tone='accent')


@dataclass
class NetBirdStep:
    server: str = ''
    routing: bool = False
    answers: dict = field(default_factory=dict,init=False)

    @classmethod
    def collect(cls,apps,facts,host,registry,*,ssh=None,sample=None,installed=False):
        from gateway.netbird import CLOUD, management_url
        if facts.arch!='arm64':
            raise SetupBlocked('NetBird requires an ARM64 gateway.')
        note('UniFi keeps its DNS, routes and firewall. No access to gateway services.')
        labels=['NetBird Cloud','Self-hosted server']
        if not installed:labels.append('Link later')
        selected=choice('Connect to',labels+['Back'])
        if selected not in (1,2):return cls() if selected==3 and not installed else None
        server=CLOUD
        if selected==2:
            note('Use the management server address with a trusted certificate.')
            server=ask_valid('HTTPS URL','',management_url)
        next_page()
        heading('NetBird','ROLE')
        note('Client only gives local software a TCP proxy on 127.0.0.1:11080.')
        note('A routing peer can share networks or Internet access under your dashboard policies.',tone='gold')
        role=choice('Use this gateway as',['Client only','Routing peer','Back'])
        return cls(server,role==2) if role in (1,2) else None

    def show(self):
        from gateway.netbird import CLOUD
        if not self.server:
            detail('Connection','Link later · no running client')
            return
        detail('Server','NetBird Cloud' if self.server==CLOUD else self.server)
        detail('Role','Routing peer' if self.routing else 'Client only')
        if self.routing:note('Existing group policies may allow access immediately.',tone='gold')
        note('You will need a one-off setup key.',tone='muted')

    def finish(self,ssh):
        next_page()
        heading('NetBird','CONNECTION')
        if self.server:
            try:
                key=netbird_key()
                if key:
                    note('Connecting to NetBird…')
                    result=netbird_call(ssh,'link',dict(revision='',server=self.server,routing=self.routing,key=key))
                    netbird_details(result)
                    return
            except (ValueError,sp.TimeoutExpired,EOFError) as exc:
                note(str(exc) if isinstance(exc,ValueError) else 'Link not confirmed.',tone='gold')
                note('Open NetBird to check the connection or try again.')
                return
        note('NetBird installed. Choose Link in its menu when ready.')


def netbird_menu(act,ssh,facts,host):
    heading('NetBird','CONNECTION')
    saved=netbird_call(ssh,'info')
    if act=='netbird-info':
        return netbird_details(saved)
    if act=='netbird-link':
        if saved['state']!='unlinked':raise AppMenuError('NetBird has changed. Check its connection.')
        step=NetBirdStep.collect('netbird',facts,host,REGISTRY,installed=True)
        if step:
            next_page()
            heading('NetBird','REVIEW')
            step.show()
            if actions('Connect',safe_default=step.routing):return step.finish(ssh)
        return resume_menu()
    action=act.removeprefix('netbird-')
    labels={'pause':'Pause','resume':'Resume','role':'Switch role','clear':'Clear local peer'}
    if action not in labels:raise AppMenuError('Open NetBird again.')
    netbird_details(saved)
    if action=='role':
        if saved['routing']:
            note('Switch to Client only. Devices using this gateway may lose access.',tone='gold')
        else:
            note('Switch to Routing peer. Dashboard policies may immediately allow access to local networks or the Internet.',tone='gold')
    elif action=='clear':
        note('This deletes the local identity. Remove the old peer in your dashboard too.',tone='gold')
    elif action=='pause':
        note('Devices using this peer may lose access.',tone='gold')
    if not actions(labels[action],safe_default=action!='resume',danger=action=='clear'):
        return resume_menu()
    current=netbird_call(ssh,action,{'revision':saved['revision']})
    next_page()
    heading('NetBird','CONNECTION')
    netbird_details(current)


STEPS={'adguard':AdGuardStep,'tailscale':TailscaleStep,'movistar':MovistarStep,'stopliga':StopLigaStep,'netbird':NetBirdStep}


@dataclass
class Setup:
    """One result per selected application. Setup can read controller settings but cannot apply changes before confirmation."""
    apps: str
    registry: Registry
    steps: dict = field(default_factory=dict)

    @property
    def local_options(self):
        settings={k:step.answers for k,step in self.steps.items() if k in self.registry.local or k in NETWORK_APPS}
        return ['--app-settings',json.dumps(settings,separators=(',',':'))] if settings else []

    @property
    def options(self):
        return (self.steps['adguard'].options if 'adguard' in self.steps else []) + self.local_options

    @property
    def scopes(self):
        return self.steps['adguard'].scopes if 'adguard' in self.steps else []

    @property
    def link_name(self):
        return self.steps['tailscale'].link_name if 'tailscale' in self.steps else ''

    @property
    def advanced(self):
        return self.steps['tailscale'].advanced if 'tailscale' in self.steps else None

    def summary(self, *, updates=True, preview=False, ssh=None):
        next_page()
        heading('Review your selection', 'PREVIEW' if preview else 'BEFORE INSTALLATION')
        for key,step in self.steps.items():
            note(self.registry.labels[key],tone='title')
            step.show()
            if key=='adguard' and not preview:show_dhcp(ssh,step.scopes,review=True)
        print()
        note('WAN, gateway DNS and DHCP stay unchanged.')
        if 'tailscale' in self.steps and not preview:
            note('Install downloads, verifies and installs Tailscale.'+
                 (' Then enter your Headscale key.' if self.advanced and self.advanced.get('use_key') else
                  ' Then open the private sign-in link.' if self.link_name else ''))
        if 'movistar' in self.steps:
            note('Install applies the selected VLANs, routes and firewall rules, including after a reboot.',tone='gold')
        if 'stopliga' in self.steps:
            note('Install starts policy sync.',tone='gold')
        if updates and not self.registry.local:
            note('Automatic updates · On for the store and stable apps · Every 24 hours',tone='muted')
        if preview:note('Preview only. Nothing will be downloaded or installed.',tone='gold')
        policy=self.steps.get('stopliga')
        if policy and 'controller' in policy.answers and selector.viewport().lines<24:
            detail('Site',policy.answers['site'])
            detail('VPN',policy.vpn_name)
        return actions('Install')

    def link(self, run, facts):
        if not self.link_name:return
        app_heading(self.apps,'tailscale',registry=self.registry)
        self.steps['tailscale'].link(run,facts)


def configure(apps,facts,host,*,registry=REGISTRY,first_heading=False,ssh=None,sample=None):
    """The router, the SSH client and the local preview share the same sequence."""
    plan=Setup(apps,registry)
    for position,key in enumerate(registry.members(apps)):
        if position or not first_heading:app_heading(apps,key,registry=registry)
        if key in registry.local:
            step=LocalStep.collect(registry.local[key],apps,facts,registry)
        elif key in NETWORK_APPS or key=='adguard':
            try:step=STEPS[key].collect(apps,facts,host,registry,ssh=ssh,sample=sample)
            except AppMenuError as exc:raise SetupBlocked(str(exc)) from None
        else:
            step=STEPS[key].collect(apps,facts,host,registry)
        if step is None:
            resume_menu()
            note('Installation canceled. No changes were made.')
            return None
        plan.steps[key]=step
    return plan


def preview_setup(three=False):
    brand('PREVIEW',preview=True)
    registry=Registry((SAMPLE_SERVICE,),builtins=BUILTINS[:2]) if three else REGISTRY
    apps=catalog(registry)
    if apps is None:
        note('Preview complete. No changes were made.')
        return
    demo=ucg.Facts('arm64',{'10.73.0.1/24':['br0'],'10.73.10.1/24':['br10']},set(),False,
                   apps=apps,peer='10.73.0.2',
                   zones={'br0':'UBIOS_LAN_LOCAL_USER','br10':'UBIOS_CUSTOM1_LOCAL_USER'},
                   neighbours=('br0 10.73.0.2','br0 10.73.0.3','br10 10.73.10.7'))
    note('Sample networks and devices. Press Enter to accept the option in brackets.',tone='muted')
    sample=dict(parents=['eth4'],defaults=['ppp0'],lans={names[0]:addr for addr,names in demo.addresses.items()},
                vlans=[['eth4',6]], links=['br0','br10','eth4'], addresses={'br0':['10.73.0.1/24'],'br10':['10.73.10.1/24']},
                tools=['improxy','iptables','iptables-save','udhcpc'], sip=True, proxy_busy=False, forwarding=True,
                tables=[],priorities=[],conflicts=[],routes=['10.73.0.0/24','10.73.10.0/24'])
    sample['stopliga']={'pin':'a'*64, 'site':'default', 'existing':None, 'count':0,
        'providers':{'DIGI':0,'Masmovil':0,'Movistar':0,'Orange':0,'Vodafone':0},
        'vpns':{'vpn1':{'name':'Home VPN','available':True}},
        'devices':{'02:00:00:00:00:01':'Laptop','02:00:00:00:00:02':'TV'}}
    plan=configure(apps,demo,'10.73.0.1',registry=registry,sample=sample)
    if plan and plan.summary(preview=True):
        note('The gateway would apply these settings now.' if apps in BUNDLED_VERSIONS else 'On the gateway, downloads and checks would start now.')
        if plan.link_name:note('You would enter your Headscale key.' if plan.advanced and plan.advanced.get('use_key')
                               else 'Tailscale would ask you to approve a private link.')
    note('Preview complete. No changes were made.')


def tailscale(run,facts,host,existing=False):
    initial=initial_node()
    if existing and not facts.ts_options:
        print('Update the gateway installer and check Python 3 before configuring Tailscale.')
        return
    info=run('ts-info') if existing else initial
    if existing and (not selector.reserved_rows or info['state']=='Stopped'):ts_summary(info)
    if info['state']=='NeedsLogin':
        if selector.reserved_rows and facts.gateway_python:
            if headscale(info):initial['control_url']=headscale(info)
            return ts_advanced(run,facts,host,initial,True)
        choices=['Leave unlinked','Link now without advertising routes or allowing incoming connections']
        if facts.gateway_python:choices.extend(['Link and choose advanced options','Headscale · Self-hosted control server'])
        else:print('Advanced options require Python 3.9 or later on the gateway.')
        mode=choice('Tailscale',choices)
        if mode==2:ts_login(run,node_name('unifi-gateway'))
        elif mode==3:ts_advanced(run,facts,host,initial,True)
        elif mode==4:
            custom=control_options(info,custom=True)
            if custom:ts_advanced(run,facts,host,dict(initial,**custom),True)
        return
    if info['state']=='Stopped':
        if info['protected'] and yn('Resume Tailscale with these settings?'):
            if info['exit_node'] or info['subnets'] or info.get('routed'):
                if not actions('Advertise',safe_default=True):return
            run('ts-resume')
        return
    if info['state']!='Running':
        if selector.reserved_rows:return approval_check(run,info)
        approval_help(info)
        return
    if selector.reserved_rows:
        next_page()
        heading('Tailscale · '+info['hostname'])
    options=['Keep current settings','Change name, incoming connections, subnets or exit node',
             'Withdraw all routes and block incoming connections','Pause without unlinking this node',
             'Check account and route approvals']
    if 'control_url' in info:
        options.append('Control server · '+('Headscale' if headscale(info) else 'Tailscale'))
    mode=choice('Node settings',options,destructive=(3,))
    if mode==6:return change_control(run,info)
    if mode==5:return approval_check(run,info)
    if mode==4:
        if actions('Pause',safe_default=True):run('ts-pause')
    elif mode==3:
        if actions('Remove',danger=True):run('routes')
    elif mode==2:
        if not info['protected']:raise ValueError('External node preferences require manual review.')
        ts_advanced(run,facts,host,info,False)


def available_apps(facts, registry=None):
    """Offer one compatible addition, independent of the installed profile."""
    registry = registry or REGISTRY
    if facts.saved_only or facts.custom or not facts.gateway_python or not facts.can_add:
        return []
    installed = registry.members(facts.apps)
    choices = []
    for key in registry.keys:
        if key in installed:
            continue
        try:
            registry.encode((*installed,key))
            registry.encode((key,))
        except ValueError:
            continue
        choices.append(key)
    return choices


def choose_addition(facts):
    apps = available_apps(facts)
    if not apps:
        raise ValueError('No additional apps are available.')
    if len(apps) == 1:
        return apps[0]
    index = choice('Install one more app',[REGISTRY.labels[k] for k in apps]+['Back'])
    return apps[index-1] if index <= len(apps) else None


IPV6_REASONS={
    'partial':'Single device or partial network',
    'missing':'No usable router IPv6 address',
    'ambiguous':'Multiple possible IPv6 addresses',
    'unsupported':'Unsupported IPv6 address or prefix',
    'policy':'Check the network and firewall policy',
    'dns':'UniFi IPv6 DNS unavailable',
    'stale':'Network changed. Review the selection',
    'unavailable':'Could not verify the IPv6 path',
    'conflict':'Another IPv6 DNS rule is active',
}


def ipv6_info(ssh):
    """Treat the gateway report as input. Never print an untrusted label or command."""
    raw=sp.check_output(ucg.transport(ssh,[ucg.REMOTE,'ipv6-info']),stderr=sp.PIPE,timeout=45)
    if len(raw)>32768:raise ValueError()
    token,verified,body=raw.decode('ascii').split('\n',2)
    if not re.fullmatch('[a-f0-9]{64}',token) or verified not in ('yes','no','off'):raise ValueError()
    report=json.loads(body)
    rows=report['networks']
    if type(report['orphaned']) is not bool or not isinstance(rows,list) or len(rows)>32:raise ValueError()
    for row in rows:
        if (type(row['enabled']) is not bool or type(row.get('waiting',False)) is not bool
                or type(row.get('check_route',False)) is not bool
                or not isinstance(row['reason'],str)
                or row['reason'] not in (*IPV6_REASONS,'ready')
                or not re.fullmatch('[A-Za-z0-9_.-]{1,15}',row['dev'])):raise ValueError()
        if type(row.get('marked_dns',False)) is not bool:raise ValueError()
        if 'busy_port' in row and (type(row['busy_port']) is not int or
                                   not 1024<=row['busy_port']<=65535):raise ValueError()
        if 'nat_chain' in row and (not isinstance(row['nat_chain'],str) or
                                   not re.fullmatch('UBIOS_[A-Z0-9_]{1,22}',row['nat_chain'])):
            raise ValueError()
        if row['network']!='' and str(ip.IPv4Network(row['network']))!=row['network']:raise ValueError()
        if row['address']!='':
            v6=ip.IPv6Interface(row['address'])
            if str(v6)!=row['address'] or '%' in row['address'] or v6.network.prefixlen!=64:raise ValueError()
        elif not row.get('waiting') and (row['reason']=='ready' or row['enabled']):raise ValueError()
    return token,verified,rows


def ipv6_lines(rows,verified,*,compact=0):
    short={'partial':'Partial LAN','missing':'No IPv6 address','ambiguous':'Multiple IPs',
           'unsupported':'Unsupported IP','policy':'Check LAN policy','dns':'No UniFi IPv6 DNS',
           'stale':'LAN changed','unavailable':'Check unavailable','conflict':'DNS rule conflict'}
    for row in rows:
        label=row['network'] or row['dev']
        reason=row['reason']
        waiting=row.get('waiting',False)
        if waiting:
            status='Waiting' if reason=='ready' else short[reason] if compact else 'Waiting · '+short[reason]
            tone='gold'
        elif row.get('check_route'):
            status,tone='Check IPv6 routes','gold'
        elif reason!='ready':
            status=IPV6_REASONS[reason]
            tone='gold' if row['enabled'] else 'muted'
        else:
            status='Active' if row['enabled'] and verified=='yes' else 'Check required' if row['enabled'] else 'Available'
            tone='green' if status=='Active' else 'gold'
        if reason=='conflict':
            if row.get('busy_port'):
                status=f"Port {row['busy_port']} in use"
            elif row.get('nat_chain'):
                status='NAT conflict · '+row['nat_chain']
        marked=reason=='ready' and row.get('marked_dns') and not waiting
        line=label+' · '+status
        if reason=='ready' and not waiting:line+=' · '+str(ip.IPv6Interface(row['address']).ip)
        if marked:line+=' · UniFi keeps marked DNS'
        if compact and len(line)>compact:
            if reason=='conflict' and row.get('nat_chain'):
                status='NAT '+row['nat_chain'].removeprefix('UBIOS_')
                if len(status)>compact-6:status='NAT conflict'
            elif marked and not row.get('check_route'):
                status='Marked DNS → UniFi'
            elif not waiting and not row.get('busy_port'):status=short.get(reason,status)
            room=compact-len(status)-3
            if len(label)>room:label=selector.fit(row['dev'],room)
            line=label+' · '+status
        yield line,tone


def ipv6_summary(ssh):
    """Keep the one-time dashboard password on screen, even for a long LAN list."""
    try:_,verified,rows=ipv6_info(ssh)
    except (OSError,ValueError,TypeError,KeyError,sp.SubprocessError,RecursionError):
        return note('IPv6 status unavailable. Check AdGuard Home → IPv6 DNS.',tone='gold')
    waiting=sum(row.get('waiting',False) for row in rows)
    if waiting:
        noun='network' if waiting==1 else 'networks'
        warning='Check UniFi IPv6 DNS. ' if any(row.get('waiting') and row['reason']=='dns' for row in rows) else ''
        return note(f'IPv6 DNS · {waiting} {noun} waiting. {warning}Selection saved. The router checks again automatically.',tone='gold')
    active=[row for row in rows if row['enabled'] and row['reason']=='ready']
    if verified=='yes' and active and len(active)==sum(row['enabled'] for row in rows):
        if any(row.get('check_route') for row in active):
            return note('IPv6 DNS · Check the route back to LAN clients. Test DNS from a device on each selected network.',tone='gold')
        detail('IPv6 DNS',f'Active on {len(active)} of {len(rows)} networks on this router.','green')
        if len(active)<=min(3,max(1,selector.viewport()[1]-20)):
            for row in active:
                detail(row['network'] or row['dev'],str(ip.IPv6Interface(row['address']).ip),'accent')
        else:
            note('Find each router address in AdGuard Home → IPv6 DNS.',tone='muted')
        if any(row.get('marked_dns') for row in active):
            note('UniFi keeps marked DNS. Test filtering from a client on each uplink.',tone='gold')
        else:
            note('Clients using another IPv6 DNS server bypass AdGuard for those queries.',tone='muted')
    elif verified=='no' or any(row['enabled'] or row['reason']=='ready' for row in rows):
        note('IPv6 filtering unconfirmed. Open AdGuard Home → IPv6 DNS.',tone='gold')
    elif rows and all(row['reason']=='partial' for row in rows):
        note('IPv4 only · Single devices and partial LANs keep their existing IPv6 DNS.',tone='muted')
    else:
        note('IPv4 only · No eligible IPv6 network. See IPv6 DNS for details.',tone='muted')


def ipv6_menu(ssh):
    """Browse one inventory snapshot. Redrawing must never repeat an operation."""
    try:
        if selector.frame:
            pair('  AdGuard Home','IPv6 DNS')
            print(ink('  Checking IPv6 networks…','muted'),flush=True)
        token,verified,rows=ipv6_info(ssh)
        waiting=any(row.get('waiting',False) for row in rows)
        ready=any(row['reason']=='ready' and not row.get('waiting') for row in rows)
        change=not waiting and (any((row['reason']=='ready')!=row['enabled'] for row in rows) or verified=='no')
        if waiting:state='Waiting for IPv6'
        elif verified=='no' or any(row['enabled'] and row['reason']!='ready' for row in rows):state='IPv6 unconfirmed'
        elif any(row.get('check_route') for row in rows):state='Check IPv6 routes'
        elif not ready:state='IPv4 only'
        elif change:state='IPv6 available'
        else:state='Active on router'
        start,selected=0,None
        with selector.keyboard() as fd:
            while True:
                next_page()
                cols,height=selector.viewport()
                limit=max(26,selector.content_width(cols)-2)
                compact=limit<52 or height<14
                if waiting:
                    hints=(['Networks saved.','Rechecked automatically.'] if compact else
                           ['Your selected networks are saved. The router checks them again automatically.',
                            'Test locally checks a private copy of AdGuard. Your network stays unchanged.'])
                elif compact:
                    hints=['AdGuard may restart.' if change else 'Private test. No changes.']
                    if change:hints.insert(0,'Apply eligible LANs.' if ready else 'Refresh IPv6 rules.')
                    elif ready:hints.insert(0,'Check DNS on each client.')
                else:
                    hints=['Clients must use the listed router address for IPv6 DNS. Check router advertisements and DHCPv6.'
                           if ready else 'Only complete, supported LANs can use IPv6. Link-local addresses stay with UniFi.',
                           ('Apply eligible LANs.' if ready else 'Refresh IPv6 rules.')+
                           ' AdGuard may restart briefly. DHCP stays unchanged.' if change else
                           'Test a private copy of AdGuard over IPv4 and IPv6. Your network stays unchanged.']
                footer=[part for hint in hints for part in textwrap.wrap(hint,limit,break_on_hyphens=False)]
                # Reserve the title, summary and two button rows. Keep a LAN together.
                reserved=5 if waiting and fd is None else 4
                budget=max(1,height-reserved-len(footer))
                lines=[]
                end=start
                for text,tone in ipv6_lines(rows[start:],verified,compact=limit if compact else 0):
                    parts=textwrap.wrap(text,limit,break_on_hyphens=False)
                    if lines and len(lines)+len(parts)>budget:break
                    lines.extend((part,tone) for part in parts)
                    end+=1
                more=end<len(rows)
                action='Continue' if more else 'Apply' if change else 'Test locally'
                pair('  AdGuard Home','IPv6 DNS')
                counter=''
                if more or start:counter=f' · {end}/{len(rows)}' if compact else f' · {start+1}–{end}/{len(rows)}'
                summary=state if waiting or ready or change else state+' · No eligible IPv6 network.'
                if len(summary+counter)>limit:summary=state
                note(summary+counter,tone='gold' if waiting or change else 'muted')
                for text,tone in lines:note(text,tone=tone)
                if len(lines)+len(footer)+reserved<height:print()
                for text in footer:note(text,tone='gold' if change else 'muted')
                if fd is None:
                    if not (actions('Continue','Back') if more else actions(action,'Back',safe_default=True)):
                        return resume_menu()
                else:
                    # Reset focus to Back on every action screen, including after a resize.
                    if selected is None:selected=more
                    print('  '+'  '.join(ink(('› ' if focus else '  ')+label,'band' if focus else 'muted')
                                          for label,focus in ((action,selected),('Back',not selected))))
                    print(ink(selector.fit(action_hint('Back'),limit+2),'muted'),end='',flush=True)
                    key=selector.read_command(fd,8)
                    if key=='RESIZE':
                        selected=None
                        continue
                    if key in ('UP','DOWN','TAB'):
                        selected=not selected
                        continue
                    if key in ('q','quit','ESC') or (not key and not selected):return resume_menu()
                    if key:continue
                if not more:break
                start,selected=end,None
        if selector.frame:
            next_page()
            pair('  AdGuard Home','IPv6 DNS')
            print(ink('  Applying changes…' if change else '  Running private test…','muted'),flush=True)
        if change:
            ucg.execute(ssh,'ipv6-apply',(token,))
            return ipv6_summary(ssh)
        sp.check_output(ucg.transport(ssh,[ucg.REMOTE,'ipv6-test']),stderr=sp.PIPE,timeout=60)
        if selector.viewport()[1]<14:
            note('Private test passed.',tone='green')
            note('IPv4 + IPv6 · UDP + TCP')
            note('Check DNS on each client.',tone='muted')
        else:
            note('Private test passed · IPv4 and IPv6 blocking over UDP and TCP.',tone='green')
            note('This checks the app only. Test port 53 from a client on each selected network.',tone='muted')
    except (OSError,ValueError,TypeError,KeyError,sp.SubprocessError,RecursionError) as exc:
        if isinstance(exc,sp.CalledProcessError) and exc.returncode==255:raise
        return note('Could not verify IPv6. Check Status and diagnostics before retrying.',tone='gold')


WG_SELECTION_LIMIT=8


def wireguard_info(ssh):
    """Validate the manager's read-only snapshot before presenting any changes."""
    raw=sp.check_output(ucg.transport(ssh,[ucg.REMOTE,'wg-dns-info']),stderr=sp.PIPE,timeout=30)
    if len(raw)>32768:raise ValueError()
    report=json.loads(raw)
    token,rows,enabled=report['revision'],report['servers'],report['enabled']
    if (not re.fullmatch('[a-f0-9]{64}',token) or type(enabled) is not bool
            or not isinstance(rows,list) or len(rows)>64):
        raise ValueError()
    seen=set()
    for row in rows:
        key=row['id']
        addr=ucg.lan(row['addr'])
        if (not re.fullmatch('[a-f0-9]{64}',key) or key in seen
                or not re.fullmatch(r'wgsrv[0-9]{1,10}',row['dev'])
                or str(addr)!=row['addr'] or addr.network.prefixlen<16
                or any(type(row[k]) is not bool for k in ('selected','available','active'))
                or row['active'] and not (enabled and row['selected'] and row['available'])
                or not isinstance(row['reason'],str) or len(row['reason'])>256 or not row['reason'].isprintable()):
            raise ValueError()
        seen.add(key)
    if sum(r['selected'] for r in rows)>WG_SELECTION_LIMIT:raise ValueError()
    return token,rows,enabled


def wireguard_menu(ssh,*,installing=False):
    """One explicit server at a time. Never infer consent from the LAN selection."""
    try:
        if selector.frame and not installing:
            pair('  AdGuard Home','WireGuard DNS')
            print(ink('  Checking WireGuard servers…','muted'),flush=True)
        token,rows,enabled=wireguard_info(ssh)
        choices=rows
        selected=[r['id'] for r in rows if r['selected']]
        full=len(selected)>=WG_SELECTION_LIMIT
        if installing:
            if full:return
            choices=[r for r in rows if r['available'] and not r['selected']]
            if not enabled or not choices:return
        next_page()
        if not choices:
            heading('AdGuard Home','WireGuard DNS')
            if not enabled:return note('Enable DNS for configured networks first.',tone='gold')
            return note('No eligible WireGuard server. Create a VPN server in UniFi Network, then reopen this menu.')
        def state(r):
            if r['active']:return 'On'
            if r['selected']:return 'Waiting' if enabled else 'Paused'
            return 'Off' if enabled and r['available'] and not full else 'Unavailable'
        if len(choices)>1:
            labels=[f"{r['dev']} · {state(r)} · {r['addr']}" for r in choices]
            i=choice('WireGuard DNS · Optional' if installing else 'WireGuard DNS',
                     labels+['Back'],default=len(labels)+1 if installing else 1)
            if i>len(labels):
                if not installing:resume_menu()
                return
            row=choices[i-1]
        else:row=choices[0]
        addr=ucg.lan(row['addr'])
        adding=not row['selected']
        if adding and (full or not (enabled and row['available'])):
            next_page()
            heading('WireGuard DNS',row['dev'])
            if full:return note('All eight slots are in use. Disable DNS for another VPN server first.',tone='gold')
            if not enabled:return note('Enable DNS for configured networks first.',tone='gold')
            return note(row['reason'] or 'Check the VPN server and DNS policy in UniFi.',tone='gold')
        def review(page):
            next_page()
            compact=selector.viewport()[1]<13 or width()<46
            if compact:
                note('WireGuard DNS · '+state(row),tone='accent')
                note(row['dev'])
                note(str(addr.network) if adding else 'DNS '+str(addr.ip))
                note(selector.fit(row['reason'],width()-2) if row['reason'] else 'All clients · DNS only')
                note('AdGuard may restart.',tone='gold')
                return
            heading('AdGuard Home','WireGuard DNS')
            detail('VPN server',row['dev']+' · '+str(addr.network))
            detail('Filtering',state(row))
            if row['reason']:note(row['reason'],tone='gold')
            if adding:
                note('Filter DNS for clients that use the VPN server address.')
            else:
                note('Remove this server from AdGuard DNS filtering.')
            detail('Client DNS',str(addr.ip),'accent')
            note('VPN profiles and dashboard access stay unchanged.',tone='muted')
            note('AdGuard may restart briefly.',tone='gold')
        if not actions('Enable' if adding else 'Disable','Skip' if installing else 'Cancel',
                       safe_default=True,review=review):
            if not installing:resume_menu()
            return
        # Keep even disconnected servers. Changing a single ID must not drop
        # another saved selection when its tunnel is absent from the kernel.
        if adding:selected.append(row['id'])
        else:selected.remove(row['id'])
        next_page()
        heading('AdGuard Home','WireGuard DNS')
        print(ink('  Applying changes…','muted'),flush=True)
        ucg.execute(ssh,'wg-dns-set',(token,*selected))
        _,updated,_=wireguard_info(ssh)
        if {r['id'] for r in updated if r['selected']}!=set(selected):raise ValueError()
        next_page()
        if not adding:
            note('DNS filtering removed for this VPN server.',tone='green')
        else:
            saved=next(r for r in updated if r['id']==row['id'])
            if saved['addr']!=row['addr'] or saved['dev']!=row['dev']:raise ValueError()
            if saved['active']:
                note('WireGuard DNS active.',tone='green')
                if selector.viewport()[1]<13 or width()<46:
                    note('Set client DNS to')
                    note(str(addr.ip),tone='accent')
                    note('Route it via WireGuard.')
                    note('Reconnect and test.')
                else:
                    detail('Client DNS',str(addr.ip),'accent')
                    note('Set this as the only DNS in each client profile and route it through the tunnel.')
                    note('Reconnect and check the VPN address in the AdGuard query log.',tone='muted')
            else:
                note('Server saved. Filtering is not active yet.',tone='gold')
                if saved['reason']:note(saved['reason'])
    except (OSError,ValueError,TypeError,KeyError,sp.SubprocessError,RecursionError) as exc:
        if isinstance(exc,sp.CalledProcessError) and exc.returncode==255:raise
        message='Could not verify WireGuard DNS. Reopen AdGuard Home → WireGuard DNS.'
        if isinstance(exc,sp.CalledProcessError):message=str(app_command_error(exc.stderr,message))
        note(message,tone='gold')
    if installing:actions('Continue',None)


def adguard_actions(facts,can_activate):
    items=[]
    if facts.panel_access or facts.panel_read_only:
        items.append(('Dashboard URL and sign-in','dashboard',''))
    if facts.panel_access:
        items.append(('Change dashboard access','panel-access',''))
    if not facts.custom:
        if getattr(facts,'edit_dns',False):
            items.append(('Change DNS networks','edit-dns',''))
            if callable(getattr(facts,'device_menu',None)):
                items.append(('DNS exceptions','dns-exceptions',''))
        elif can_activate:
            items.append(('Enable DNS for configured networks','activate',''))
        if getattr(facts,'wg_dns',False) is True and not facts.legacy_filter:
            items.append(('WireGuard DNS','wg-dns',''))
        if getattr(facts,'ipv6_dns',False) and not facts.legacy_filter:
            items.append(('IPv6 DNS','ipv6',''))
        if getattr(facts,'dns_rules',True) and (not can_activate or getattr(facts,'edit_dns',False)):
            items.append(('Remove DNS rules from port 53','dns-off','REMOVE'))
    return items


def tailscale_actions(facts,can_activate):
    items=[]
    if facts.ts_options:items.append(('View status and advertised routes','ts-info',''))
    items.append(('Configure account, subnets and exit node','ts',''))
    return items


# Like STEPS, only dedicated network integrations need custom actions.
# Local services get their own settings page directly from the registry.
def movistar_actions(facts,can_activate):
    mode=facts.movistar_mode
    if mode=='legacy':
        return [('How to upgrade from the preview','movistar-upgrade','')]
    if mode=='empty':
        return [('Configure TV or phone','movistar-edit','')]
    if mode=='invalid':
        return [('Remove configuration','movistar-clear','')]
    return [('View configuration','movistar-info',''),
            ('Change services or LANs' if mode=='active' else 'Review and apply saved settings','movistar-edit',''),
            ('Check network setup' if mode=='active' else 'Check compatibility','movistar-check',''),
            ('Remove configuration','movistar-clear','')]


def stopliga_actions(facts,can_activate):
    if facts.stopliga_mode=='empty':
        return [('Configure StopLiga','stopliga-edit','')]
    return [('View policy and status','stopliga-info',''),
            ('Sync now','stopliga-sync',''),
            ('Change VPN, devices or ISP','stopliga-edit',''),
            ('Reconnect API key','stopliga-key',''),
            ('Remove configuration','stopliga-clear','')]


def netbird_actions(facts,can_activate):
    mode=facts.netbird_mode
    if mode=='unlinked':return [('Link NetBird','netbird-link','')]
    result=[('View connection','netbird-info','')]
    if mode=='ready':
        result.extend([('Pause NetBird','netbird-pause',''),('Change role','netbird-role','')])
    elif mode=='paused':
        result.append(('Resume NetBird','netbird-resume',''))
    if mode in ('ready','paused','linking'):result.append(('Clear local peer','netbird-clear',''))
    return result


APP_ACTIONS={'adguard':adguard_actions,'tailscale':tailscale_actions,'movistar':movistar_actions,
             'stopliga':stopliga_actions,'netbird':netbird_actions}


def installed_betas(facts):
    return any(getattr(facts,key+'_beta','')=='installed' for key in BETA_MENUS)


def app_actions(key,facts,can_activate):
    installed=REGISTRY.members(facts.apps)
    if key not in installed:
        raise ValueError('App is no longer installed.')
    if facts.saved_only:
        items=[('Restore saved apps and settings','repair','REPAIR')]
        if not facts.custom:items.append(('Delete all saved apps and data','purge','DELETE'))
        return items
    if key in REGISTRY.local:
        items=[('View settings','local-info',key)]
    else:
        items=APP_ACTIONS[key](facts,can_activate)
    if not items:
        items.append(('Status and diagnostics','status',''))
    if not facts.custom:
        if facts.app_update and key in VENDORS and not facts.legacy_filter:
            items.append(('Check for updates','app-update',key))
        if len(installed)==1 and not installed_betas(facts):
            items.append(('Delete '+REGISTRY.labels[key]+' and the manager','purge','DELETE'))
        elif getattr(facts,'remove_one',False):
            items.append(('Delete '+REGISTRY.labels[key]+' and its data','remove-app',key))
    return items


def store_actions(facts,offline):
    if facts.saved_only:
        tools={}
        if facts.apps==STORE_ONLY:
            tools[':maintenance']=('Maintenance',[('Restore the store','repair','REPAIR'),
                                                  ('Delete the store and all saved data','purge','DELETE')])
        tools[':exit']=('Exit',None)
        return tools
    tools={}
    maintenance=[]
    if not facts.custom and not facts.update_pending:
        shared=facts.unified_updates and not REGISTRY.local
        if shared:
            tools[':automatic']=('Automatic updates · '+('On' if facts.automatic else 'Off'),None)
        updates=[]
        if not offline:
            updates.append(('Update and keep selected apps and data','update','UPDATE'))
        elif facts.manager_updates and not REGISTRY.local and (shared or
                not NETWORK_APPS.intersection(REGISTRY.members(facts.apps))):
            updates.append(('Check for store updates','manager',''))
        # Older gateways can only check the vendor apps together. Keep that
        # fallback until they support the individual controls on each app.
        if facts.updates and vendor_updates(facts.apps) and not (facts.app_update or facts.legacy_filter):
            updates.append(('Check for app updates','apps',''))
        if shared:
            maintenance.extend(updates)
        elif updates:
            tools[':updates']=('Updates',updates)
    maintenance.append(('Repair after a reboot or update','repair','REPAIR'))
    if not facts.custom:
        if not facts.update_pending:
            maintenance.append(('Roll back to the previous version','rollback','ROLLBACK'))
        maintenance.append(('Uninstall…','removal',''))
    tools[':status']=('Status and diagnostics',None)
    tools[':maintenance']=('Maintenance · Repair needed' if facts.update_pending else 'Maintenance',maintenance)
    tools[':exit']=('Exit',None)
    return tools


def maintenance_choice(facts,offline,can_activate,*,terminal=None):
    """Choose one app or one shared store action. Rendering is read-only."""
    installed=REGISTRY.members(facts.apps)
    available=available_apps(facts)
    present='Saved data' if facts.saved_only else 'Installed'
    states={key:(present if key in installed else 'Available' if key in available else 'Unavailable')
            for key in REGISTRY.keys}
    tools=store_actions(facts,offline)
    betas=visible_betas(facts)
    cards=REGISTRY.cards+tuple(betas.values())
    for key in betas:
        states[key]='Beta · Installed' if getattr(facts,key+'_beta')=='installed' else 'Beta'
    position=_position.get() or MenuPosition()
    focus,action=position.focus,position.action
    uninstall=position.uninstall_choice
    position.uninstall_choice=0
    expected=position.expected_updates
    position.expected_updates=None
    position.focus=position.action=''
    nested=bool(action and (focus in installed or (focus in tools and tools[focus][1])))
    while True:
        if not nested:
            next_page()
            if expected is not None:
                if ':automatic' in tools and facts.manager_auto==facts.app_auto==expected:
                    note('Updates turned '+('on.' if expected else 'off.'),tone='green')
                else:
                    note('Update setting not confirmed. Check the schedule before retrying.',tone='gold')
                expected=None
            focus=selector.catalog(ink,cards,registry=REGISTRY,single=True,states=states,
                                   tools={key:title for key,(title,_) in tools.items()},initial=focus,
                                   extra_commands=terminal[0] if terminal and offline and not facts.saved_only else ())
            if focus==':terminal-extra' and terminal and offline and not facts.saved_only:
                terminal[1]()
                focus=''
                continue
            if focus is None:return ('Exit','exit','')
        nested=False
        position.focus,position.action=focus,''
        if focus in betas:
            return (betas[focus].name,'beta-'+focus,focus)
        if focus in available:
            return ('Install '+REGISTRY.labels[focus],'add',focus)
        if focus in tools:
            title,items=tools[focus]
            if items is None:return (title,focus[1:],'')
        else:
            title=REGISTRY.labels[focus]
            items=app_actions(focus,facts,can_activate)
        next_page()
        if facts.saved_only:
            heading('Saved data','SERVICES REMOVED')
            note('Restore or delete the entire saved installation. This affects all listed apps.',tone='gold')
            title=REGISTRY.label(facts.apps)
        if focus==':updates' and not REGISTRY.local:
            note('Update the store first to use one schedule for all apps.',tone='muted')
        if focus=='netbird':
            note({'ready':'Linked','paused':'Paused','unlinked':'Not linked',
                  'linking':'Interrupted setup · clear the local peer to retry'}.get(
                      facts.netbird_mode,'Check the saved profile in Status and diagnostics.'))
        if focus=='stopliga':
            detail('Original project','Jonatan Castro (@jcastro)')
            note({'empty':'Not configured','invalid':'Check saved StopLiga settings in Status and diagnostics.'}.get(
                facts.stopliga_mode,'UniFi policy · Checked every 5 minutes'))
        if focus=='movistar':
            detail('Original project','Heriberto (@ghosthvj)')
            note({'empty':'Not configured','saved':'Saved settings are inactive until you apply them.',
                  'invalid':'Settings could not be read. Remove configuration to start over.',
                  'legacy':'The previous manager must be updated before applying settings.'}.get(
                      facts.movistar_mode,'Configured · starts automatically after a reboot.'))
        sections={}
        groups={'netbird-clear':'Removal','netbird-info':'Connection','netbird-link':'Connection','stopliga-clear':'Removal','movistar-clear':'Removal','dashboard':'Dashboard','panel-access':'Dashboard','edit-dns':'DNS filtering','dns-exceptions':'DNS filtering',
                'wg-dns':'DNS filtering','ipv6':'DNS filtering','activate':'DNS filtering','dns-off':'DNS filtering','ts-info':'Connection',
                'ts':'Connection','app-update':'Updates','remove-app':'Removal',
                'purge':'Removal','uninstall':'Removal'}
        for i,(_,code,_) in enumerate(items,1):
            group=groups.get(code)
            if group and group not in sections.values():sections[i]=group
        labels=[item[0] for item in items]+['Back']
        if sections:sections[len(labels)]=''
        default=next((i for i,item in enumerate(items,1) if item[1]==action),len(labels) if action else 1)
        destructive={i for i,(_,code,_) in enumerate(items,1)
                     if code in ('purge','uninstall','removal','remove-app','dns-off','movistar-clear','stopliga-clear','netbird-clear')}
        if uninstall and action=='removal' and default<=len(items):
            # Canceling a confirmation returns to the list of removal options.
            index=default
        else:
            uninstall=0
            index=choice(title,labels,default=default,sections=sections,destructive=destructive)
        action=''
        if index>len(items):continue
        item=items[index-1]
        position.action=item[1]
        if position.action!='removal':return item
        next_page()
        options=[('Uninstall and keep data','uninstall','UNINSTALL'),
                 ('Delete all installed apps and their data','purge','DELETE')]
        selected=choice('Uninstall',[row[0] for row in options]+['Back'],default=uninstall or 3,destructive=(1,2))
        uninstall=0
        if selected<=len(options):
            position.uninstall_choice=selected
            return options[selected-1]
        action,nested='removal',True


def addition_key(result,facts):
    """Revalidate the selected ID after crossing the offline installer boundary."""
    if not isinstance(result,str) or not result.startswith('add:'):
        return None
    key=result[4:]
    if key not in available_apps(facts):
        raise ValueError('This app is no longer available. Open the catalog again.')
    return key


def local_dns_action(act,run,facts,dns_setup):
    if getattr(facts,'legacy_dns_pair',False):
        note('Update the installed manager before changing local DNS.',tone='gold')
        note('Choose Updates → Update and keep selected apps and data. Then reopen AdGuard Home.')
        return
    try:
        if act=='dns-exceptions':return facts.device_menu()
        if act in ('activate','edit-dns'):
            return dns_setup()
        heading('Restore UniFi DNS for local devices?',danger=True)
        note('Check that UniFi can resolve DNS before continuing.',tone='gold')
        if getattr(facts,'wg_dns_saved',False) is True:
            note('WireGuard DNS will also pause. Saved servers are kept.')
        if not actions('Remove',danger=True):return
        run('dns-off')
        ensure_link(facts,run('doctor'))
        note('Local devices using the gateway now use UniFi DNS.',tone='green')
        note('AdGuard Home and the dashboard remain available.')
    except sp.CalledProcessError as exc:
        if exc.returncode==255:raise
        note('Could not verify local DNS. Open Status and diagnostics.',tone='error')
    except (ValueError,RuntimeError,OSError) as exc:
        note(str(exc),tone='error')


ZT_STATES={
    'connecting':'Connecting to ZeroTier',
    'approval':'Waiting for approval',
    'private-only':'Public network blocked',
    'address':'Assign a private IPv4 subnet that differs from your LAN',
    'ready':'Private IPv4 ready',
    'paused':'Paused',
    'stopped':'Stopped · check your network, then resume',
    'changed':'Address changed · stop sharing and review the service',
    'denied':'Access refused',
}


def zerotier_call(ssh,*args):
    cmd=ucg.transport(ssh,[ucg.REMOTE,'beta-zerotier',*args])
    out=sp.check_output(cmd,text=True,timeout=600 if args[0]=='install' else 105)
    if len(out)>4096:raise ValueError('Unexpected ZeroTier response.')
    result=json.loads(out)
    if not isinstance(result,dict):raise ValueError('Invalid beta status.')
    if args[0]=='check':
        if result and not (re.fullmatch(r'0\.1\.[0-9]{1,4}-beta\.[1-9][0-9]{0,3}',result['version'])
                           and re.fullmatch('[a-f0-9]{64}',result['digest'])):
            raise ValueError('Unexpected beta version.')
        return result
    if result.get('installed') is False and args[0] in ('info','remove','discard'):return result
    if (args[0]=='info' and result.get('installed') is True and result.get('damaged') is True
            and re.fullmatch('[a-f0-9]{16}',result['instance'])):return result
    if (result.get('installed') is not True or result.get('state') not in ZT_STATES or
            not re.fullmatch('[a-f0-9]{16}',result['revision']) or
            not re.fullmatch('[a-f0-9]{10}',result['node']) or
            not re.fullmatch('[a-f0-9]{16}',result['network']) or
            not re.fullmatch(r'0\.1\.[0-9]{1,4}-beta\.[1-9][0-9]{0,3}',result['version'])):
        raise ValueError('Invalid beta settings.')
    if result['state']=='ready':result['ip']=str(ip.IPv4Address(result['ip']))
    access=result['access']
    if access is not None:
        if not re.fullmatch('[a-f0-9]{10}',access['peer']):raise ValueError('Invalid peer.')
        access['target'],access['port']=endpoint(access['target']+':'+access['port'])
    return result


def zerotier_field(label,check,warning):
    while True:
        value=ask(label).lower()
        if value in ('q','back','\x1b',''):raise selector.BackRequested
        if check(value):return value
        note(warning,tone='gold')


def zerotier_access(ssh,status):
    next_page()
    heading('ZeroTier','SHARE ONE SERVICE')
    note('Allow one remote member to reach one private LAN device. Leave any field blank to cancel.')
    peer=zerotier_field('Remote member ID',lambda s:re.fullmatch('[0-9a-f]{10}',s) and int(s,16)
                         and not s.startswith('ff') and s!=status['node'],
                         'Use the 10-digit node ID of the other member.')
    def private(value):
        try:return ':' not in value and endpoint(value)[0]==value
        except ValueError:return False
    target=zerotier_field('LAN device IPv4',private,'Enter a private LAN address.')
    port=zerotier_field('Service port',lambda s:re.fullmatch('[1-9][0-9]{0,4}',s) and int(s)<=65535,
                         'Enter a port from 1 to 65535.')
    next_page()
    heading('ZeroTier','REVIEW ACCESS')
    detail('Member',peer)
    detail('LAN service',target+':'+port+' · TCP and UDP')
    note('The device will see the gateway as the source. Use a trusted private network.',tone='gold')
    if not actions('Allow access',safe_default=True):return status
    note('Applying access inside ZeroTier…',tone='muted')
    return zerotier_call(ssh,'allow',status['revision'],peer,target,port)


def zerotier_menu(ssh):
    status=zerotier_call(ssh,'info')
    if not status['installed']:
        note('Checking for a reviewed beta…',tone='muted')
        info=zerotier_call(ssh,'check')
        if not info:
            note('No compatible ZeroTier beta is available right now.',tone='gold')
            return
        detail('Beta',info['version'])
        note('Use a private network at https://central.zerotier.com/. No API key needed.')
        note('Enter a network ID, or leave it blank to go back.',tone='muted')
        network=zerotier_field('Network ID',lambda s:re.fullmatch('[0-9a-f]{16}',s) and int(s,16)
                                and not s.startswith('ff'),'Use the 16-digit hexadecimal network ID.')
        next_page()
        heading('ZeroTier','INSTALL BETA')
        detail('Network',network)
        note('Download ZeroTier One and pasta. Start an isolated IPv4 member after installation and on reboot.')
        note('LAN access is off. UniFi keeps its DNS and routes.',tone='muted')
        if not actions('Install beta',safe_default=True):
            resume_menu()
            return
        note('Verifying both downloads and creating a private identity…',tone='muted')
        status=zerotier_call(ssh,'install',info['version'],info['digest'],network)
    while True:
        next_page()
        if status.get('damaged'):
            heading('ZeroTier','CHECK BETA FILES',danger=True)
            note('The saved beta could not be verified and may still be running.',tone='gold')
            note('Removing ZeroTier also deletes its identity. Other apps keep their settings.')
            if actions('Remove damaged beta',safe_default=True,danger=True):
                zerotier_call(ssh,'discard',status['instance'])
                note('ZeroTier removed. Remove the old member and its managed route in Central.',tone='green')
            else:resume_menu()
            return
        state=status['state']
        link=status['access']
        revision=status['revision']
        heading('ZeroTier','BETA · '+status['version'])
        detail('Status',ZT_STATES[state],tone='green' if state=='ready' else 'gold')
        detail('Network',status['network'])
        detail('Member ID',status['node'])
        if state=='ready':detail('ZeroTier IP',status['ip'])
        if state in ('connecting','approval'):
            note('Authorize this member in your private network at https://central.zerotier.com/. Then refresh.')
        if link:
            detail('Saved service',link['peer']+' → '+link['target']+':'+link['port']+' · TCP and UDP')
            if state=='ready':
                note('Add this managed route in ZeroTier Central. Remove it when you stop sharing.')
                detail('Destination',link['target']+'/32')
                detail('Via',status['ip'])
            elif state=='changed':note('Access blocked. Remove the old route in Central before sharing again.',tone='gold')
            else:note('Sharing waits for an approved private IPv4 address.',tone='muted')
        else:detail('LAN sharing','Off')
        items=[('Refresh status','info')]
        if link:items.append(('Stop sharing this service','clear'))
        elif state=='ready':items.append(('Share a LAN service','allow'))
        items.append(('Resume','resume') if state in ('paused','stopped') else ('Pause','pause'))
        items.extend([('Remove ZeroTier','remove'),('Back','back')])
        selected=choice('ZeroTier settings',[name for name,_ in items],
                        destructive={i for i,(_,a) in enumerate(items,1) if a in ('remove','clear')})
        label,op=items[selected-1]
        if op=='back':
            resume_menu()
            return
        if op=='info':
            status=zerotier_call(ssh,'info')
            if not status['installed']:
                note('ZeroTier has been removed. Reopen it from Apps.')
                return
        elif op=='allow':
            try:status=zerotier_access(ssh,status)
            except selector.BackRequested:continue
        else:
            next_page()
            heading('ZeroTier',label.upper(),danger=op in ('clear','remove'))
            if op=='remove':
                note('Delete this beta, its identity and settings. Remove the member and any managed route in Central too.')
            elif op=='clear':note('Access stops here. Remove the managed route in Central too.')
            elif op=='pause':note('Stop this member and keep its identity and saved settings.')
            else:note('Reconnect with the saved identity and any service access shown above.')
            if not actions({'clear':'Stop sharing','remove':'Remove'}.get(op,label),
                           safe_default=True,danger=op in ('clear','remove')):continue
            status=zerotier_call(ssh,op,revision)
            if op=='remove':
                note('ZeroTier removed. Remove the old member and its managed route in Central.',tone='green')
                return


def technitium_call(ssh,op,*args):
    cmd=ucg.transport(ssh,[ucg.REMOTE,'beta-technitium',op,*args])
    raw=sp.check_output(cmd,text=True,timeout=1400 if op=='install' else 180)
    if len(raw)>8192:raise ValueError('Unexpected Technitium response.')
    row=json.loads(raw)
    if not isinstance(row,dict):raise ValueError('Invalid beta status.')
    if op=='info' and row.get('installed') is False and type(row.get('occupied')) is bool:return row
    if op in ('remove','discard') and row=={'installed':False}:return row
    if (op=='info' and row.get('installed') is True and row.get('damaged') is True
            and re.fullmatch('[a-f0-9]{16}',row['instance'])):return row
    if op=='check' and not row:return row
    if not re.fullmatch(r'0\.1\.[0-9]{1,4}-beta\.[1-9][0-9]{0,3}',row['version']):
        raise ValueError('Unexpected Technitium beta version.')
    if op=='check':
        if not re.fullmatch('[a-f0-9]{64}',row['digest']):raise ValueError('Invalid package digest.')
        return row
    if (row.get('installed') is not True or row['state'] not in ('filtering','paused','offline','degraded')
            or not re.fullmatch('[a-f0-9]{16}',row['revision'])
            or not re.fullmatch('[a-f0-9]{64}',row['certificate'])
            or row['ipv4State'] not in ('filtering','fallback','unknown')
            or row['ipv6State'] not in ('filtering','fallback','unknown','partial','off')
            or not isinstance(row['networks'],list) or not 1<=len(row['networks'])<=16
            or not isinstance(row['ipv6'],list) or len(row['ipv6'])>len(row['networks'])
            or (op=='install' and not re.fullmatch(r'[a-zA-Z0-9_-]{28}',row['password']))):
        raise ValueError('Invalid Technitium settings.')
    memory=row.get('memory')
    if memory is not None and (not isinstance(memory,dict) or set(memory)!={'used','limit'}
            or any(type(v) is not int or not 0<=v<=4096 for v in memory.values())
            or not 0<memory['limit']<=384):
        raise ValueError('Invalid Technitium memory reading.')
    nets=[ucg.lan(a) for a in row['networks']]
    ucg.validate_lans(nets)
    row['networks']=[str(a) for a in nets]
    if any(not isinstance(a,str) or '%' in a or str(ip.IPv6Interface(a))!=a
           or ip.IPv6Interface(a).network.prefixlen!=64 for a in row['ipv6']):
        raise ValueError('Invalid Technitium IPv6 network.')
    return row


def technitium_menu(ssh,facts,host):
    status=technitium_call(ssh,'info')
    if not status['installed']:
        if status['occupied']:
            note('AdGuard is managing DNS on port 53. Only one filter can control that port.',tone='gold')
            note('To switch, open AdGuard Home → Remove DNS rules from port 53. Its settings are kept.')
            note('Leave AdGuard active if you want to keep using it. Nothing changed.',tone='muted')
            return
        eligible=[a for a in panel_access.available(facts)
                  if re.fullmatch(r'br(?:0|[1-9][0-9]{0,3})',facts.addresses[str(a)][0])]
        primary=facts.resolve('auto',ip.IPv4Address(host))
        if primary not in eligible:
            note('Open the store from a directly connected, private UniFi LAN.',tone='gold')
            return
        note('Checking for a reviewed beta…',tone='muted')
        info=technitium_call(ssh,'check')
        if not info:
            note('No compatible Technitium beta is available right now.',tone='gold')
            return
        choices=[primary,*[a for a in eligible if a!=primary]]
        labels=[f'{a.network}  ·  {facts.addresses[str(a)][0]}' for a in choices]
        labels[0]+='  ·  Dashboard'
        while True:
            next_page()
            heading('Technitium DNS','NETWORKS')
            note('Choose LANs to filter. Keep the dashboard LAN selected. Guest networks are excluded.')
            picks=selector.network_picker(labels,ink,initial=[0])
            if picks is None:return resume_menu()
            if 0 in picks:break
            note('Include network 1 to keep the dashboard accessible.',tone='gold')
            actions('Back',None)
        chosen=[choices[i] for i in sorted(picks)]
        scopes=[f'{a}={a.network}' for a in chosen]
        next_page()
        heading('Technitium DNS','BETA · '+info['version'])
        detail('Filter',', '.join(str(a.network) for a in chosen))
        detail('HTTPS dashboard',f'https://{primary.ip}:15443/')
        note('Download Technitium, its private .NET runtime and the network helper. Start with the StevenBlack hosts list.')
        note('Only the first LAN can access the dashboard. Filtering covers IPv4 and eligible IPv6 LANs.')
        note('UniFi keeps port 53. A failed check returns DNS to UniFi. DHCP stays unchanged.',tone='muted')
        show_dhcp(ssh,scopes,review=True,app='Technitium DNS')
        if not actions('Install beta',safe_default=True):
            return resume_menu()
        note('Verifying downloads and testing both DNS transports…',tone='muted')
        status=technitium_call(ssh,'install',info['version'],info['digest'],*map(str,chosen))
        next_page()
        heading('Technitium DNS','SAVE YOUR LOGIN')
        detail('Dashboard',f'https://{primary.ip}:15443/')
        detail('Username','admin')
        detail('Password',status.pop('password'))
        note('Save this password now. It appears only once.',tone='gold')
        note('Check the self-signed certificate before signing in.',tone='muted')
        detail('SHA-256',status['certificate'])
        if not actions('Continue',None):return resume_menu()
    while True:
        next_page()
        if status.get('damaged'):
            heading('Technitium DNS','CHECK BETA FILES',danger=True)
            note('The local beta could not be verified and may still be running.',tone='gold')
            note('Removing Technitium also deletes its DNS settings. Other apps keep their settings.')
            if actions('Remove damaged beta',safe_default=True,danger=True):
                technitium_call(ssh,'discard',status['instance'])
                note('Technitium removed.',tone='green')
            else:resume_menu()
            return
        state=status['state']
        heading('Technitium DNS','BETA · '+status['version'])
        detail('Status',{'filtering':'Filtering','paused':'Paused','offline':'Check service',
                         'degraded':'Check DNS'}[state],tone='green' if state=='filtering' else 'gold')
        if state in ('filtering','degraded'):
            detail('Dashboard',f"https://{ucg.lan(status['networks'][0]).ip}:15443/")
            detail('IPv4 DNS',status['ipv4State'].title())
            detail('IPv6 DNS',status['ipv6State'].title() if status['ipv6'] else 'UniFi')
        if state=='degraded':
            note('UniFi handles networks on fallback. Verify the saved addresses and Any Address blocking.',tone='gold')
        if state=='paused':note('DNS rules removed. Your Technitium data is saved.',tone='muted')
        items=[('Refresh status','info'),('Networks and dashboard','details')]
        if state in ('paused','offline','degraded'):items.append(('Resume and check DNS','resume'))
        if state!='paused':items.append(('Pause and restore UniFi DNS','pause'))
        items.extend([('Remove Technitium','remove'),('Back','back')])
        pick=choice('Technitium settings',[label for label,_ in items],destructive={len(items)-1})
        label,op=items[pick-1]
        if op=='back':return resume_menu()
        if op=='details':
            next_page()
            heading('Technitium DNS','SAVED NETWORKS')
            nets=[ucg.lan(v) for v in status['networks']]
            for net in nets:detail(str(net.network),str(net.ip))
            for value in status['ipv6']:
                net=ip.IPv6Interface(value)
                detail(str(net.network),str(net.ip))
            detail('Dashboard',f'https://{nets[0].ip}:15443/')
            detail('Certificate SHA-256',status['certificate'])
            if status.get('memory'):
                memory=status['memory']
                detail('Server memory',f"{memory['used']} MiB used · {memory['limit']} MiB limit")
                note('Large lists can exceed this limit. Check DNS after adding lists.',tone='muted')
            show_dhcp(ssh,[f'{a}={a.network}' for a in nets],app='Technitium DNS')
            actions('Back',None)
            continue
        if op=='info':
            status=technitium_call(ssh,'info')
        else:
            next_page()
            heading('Technitium DNS',label,danger=op=='remove')
            if op=='remove':note('Delete the resolver, private runtime, lists, account and settings.',tone='gold')
            elif op=='pause':note('Withdraw the redirects before stopping the resolver. Settings are kept.')
            else:note('Test the saved LANs and re-enable filtering after the DNS checks pass.')
            if not actions(op.title(),safe_default=True,danger=op=='remove'):continue
            status=technitium_call(ssh,op,status['revision'])
        if not status.get('installed'):
            note('Technitium removed.',tone='green')
            return


BETA_MENUS={
    'technitium':lambda ssh,facts,host:technitium_menu(ssh,facts,host),
    'zerotier':lambda ssh,facts,host:zerotier_menu(ssh),
}


def beta_menu(ssh,facts,action,key,host=None):
    app=visible_betas(facts).get(key)
    if not app or not facts.existing or action!='beta-'+key:
        raise ValueError('Reopen the catalog and select an available app.')
    heading(app.name,'BETA')
    if not facts.beta_catalog:
        note('Update the store first, then reopen '+app.name+' from Apps.',tone='gold')
        return
    try:
        return BETA_MENUS[key](ssh,facts,host)
    except selector.BackRequested:
        resume_menu()
    except (ValueError,TypeError,KeyError,OSError,sp.SubprocessError) as exc:
        if isinstance(exc,sp.CalledProcessError) and exc.returncode==255:raise
        note('Check the last message. Reopen '+app.name+' to check the saved state.',tone='gold')


def first_beta(ssh,run,facts,key,host):
    """Set up the store without choosing an unrelated app or installing a beta silently."""
    app=visible_betas(facts).get(key)
    if facts.existing or not app:
        raise SetupBlocked('This beta requires a supported UCG Fiber with systemd 247 or later.')
    next_page()
    heading(app.name,'BETA')
    note('Install the store first. You can then review and confirm '+app.name+' separately.')
    note('The store checks for stable updates daily. Beta apps stay manual.',tone='muted')
    if not actions('Install store',safe_default=True):
        resume_menu()
        return 'again'
    run('install')
    after=run('doctor')
    if not after.existing or after.apps!=STORE_ONLY or key not in visible_betas(after):
        note('Reopen the store and check the installation before continuing.',tone='gold')
        return 'again'
    ensure_link(facts,after)
    if _position.get():_position.get().focus=key
    next_page()
    beta_menu(ssh,after,'beta-'+key,key,host)
    return 'again'


def maintenance(ssh,run,facts,host,offline=False,dns_setup=None,*,terminal=None):
    label,act,word=maintenance_choice(facts,offline,bool(dns_setup),terminal=terminal)
    if act=='exit':return 'exit'
    if act=='add':return 'add:'+word
    next_page()
    if act.startswith('beta-'):return beta_menu(ssh,facts,act,word,host)
    if act.startswith('netbird-'):
        try:
            return netbird_menu(act,ssh,facts,host)
        except (ValueError,sp.TimeoutExpired) as exc:
            return note(str(exc) if isinstance(exc,ValueError) else 'Check NetBird before trying again.',tone='gold')
        except OSError:
            return note('Could not read NetBird. Open Status and diagnostics.',tone='gold')
    if act.startswith('stopliga-'):
        try:
            return stopliga_menu(act,ssh,facts,host)
        except AppMenuError as exc:
            return note(str(exc),tone='gold')
        except sp.TimeoutExpired:
            return note('StopLiga took too long. Check its status before trying again.',tone='gold')
        except (ValueError,TypeError,KeyError,AttributeError,OSError,RecursionError):
            return note('Could not verify StopLiga settings. Reopen StopLiga.',tone='gold')
    if act=='movistar-upgrade':
        note('Use the latest installer. Choose Updates → Update and keep selected apps and data.')
        note('Your saved plan stays off until you apply it in the Movistar menu.')
        return
    if act in ('movistar-info','movistar-check','movistar-clear','movistar-edit'):
        from gateway.movistar import validate
        heading('Movistar Triple VLAN','EXPERIMENTAL')
        def cmd(action):
            return ucg.transport(ssh,[ucg.REMOTE, action])
        if act=='movistar-check':
            if sp.run(cmd(act),timeout=60).returncode:
                note('Check the last Movistar message before retrying.',tone='gold')
            return
        try:
            saved=json.loads(sp.check_output(cmd('movistar-info'),stderr=sp.PIPE,timeout=30))
            if saved['mode'] not in ('active','saved','empty','invalid') or not isinstance(saved['revision'],str) or not saved['revision']:
                raise ValueError()
            old=validate(saved['settings']) if saved['settings'] is not None else None
            if bool(old)!=(saved['mode'] in ('active','saved')):raise ValueError()
            if saved['mode']=='invalid' and act!='movistar-clear':raise ValueError()
        except sp.CalledProcessError as exc:
            if exc.returncode==255:raise
            message=app_command_error(exc.stderr,'Could not read Movistar settings. Open Status and diagnostics.')
            return note(str(message),tone='gold')
        except sp.TimeoutExpired:
            return note('Reading Movistar settings took too long. Try again shortly.',tone='gold')
        except (ValueError,KeyError,TypeError,OSError,RecursionError):
            return note('Could not read Movistar settings. Open Status and diagnostics.',tone='gold')
        if act=='movistar-clear':
            heading('Remove Movistar configuration?',danger=True)
            note('Stop TV and phone. Remove their VLANs, routes, firewall rules and saved settings.')
            note('Movistar stays installed. Internet and other apps keep their settings.',tone='gold')
            if actions('Remove configuration',danger=True):
                request=json.dumps({'revision':saved['revision']}).encode()
                if sp.run(cmd(act),input=request,timeout=240).returncode:
                    note('Removal incomplete. Check Movistar status before retrying.',tone='error')
                else:note('Configuration removed. You can set up Movistar again.',tone='green')
            return
        if act=='movistar-info':
            if old:MovistarStep(old).show()
            else:note('No saved configuration.')
            return
        plan=MovistarStep.collect('movistar',facts,host,REGISTRY,ssh=ssh,sample=None,previous=old)
        if plan is None or (saved['mode']=='active' and old==plan.answers):
            note('No changes made.')
            return
        next_page()
        heading('Review Movistar changes','APPLY')
        plan.show()
        note('Apply now and start automatically after reboot. Existing TV or phone sessions may disconnect.',tone='gold')
        if actions('Apply'):
            request=json.dumps({'revision':saved['revision'],'new':plan.answers}).encode()
            if sp.run(cmd(act),input=request,timeout=560).returncode:
                note('Could not apply settings. Check the last message and Movistar status.',tone='error')
            else:note('Movistar settings applied.',tone='green')
        return
    if act=='ipv6':return ipv6_menu(ssh)
    if act=='dashboard':
        if ssh==[]:return run('panel-info')
        info=dashboard_info(lambda name:read_panel_file(ssh,name))
        if not info:return
        url,access=info
        heading('AdGuard Home','DASHBOARD')
        detail('Dashboard',url,'accent')
        detail('Access',access)
        note('Sign in with your saved credentials.')
        return
    if act=='ts-info':
        try:settings=run('ts-info')
        except (ValueError,TypeError,KeyError,OSError,sp.SubprocessError,RecursionError) as exc:
            if isinstance(exc,sp.CalledProcessError) and exc.returncode==255:raise
            return note('Could not read Tailscale status. Open Status and diagnostics.',tone='gold')
        ts_summary(settings)
        approval_help(settings)
        return
    if act=='local-info':
        service=REGISTRY.local[word]
        data=sp.check_output(ucg.transport(ssh,['cat','/data/ucg-fiber/apps/'+word+'.json']),timeout=10)
        heading(service.card.name,'SETTINGS')
        LocalStep(service,service.settings(json.loads(data))).show()
        return
    if act=='panel-access':return change_panel(ssh,facts)
    if act=='wg-dns':return wireguard_menu(ssh)
    if act in ('activate','edit-dns','dns-exceptions','dns-off'):
        return local_dns_action(act,run,facts,dns_setup)
    if act=='automatic':
        if not facts.unified_updates or REGISTRY.local:
            raise ValueError('Update the store first.')
        enable=not facts.automatic
        heading('Automatic updates','OFF' if enable else 'ON')
        note('Update the store and stable apps every 24 hours. Beta apps stay manual.')
        if facts.app_auto!=facts.manager_auto:
            note('The old settings differ. Updates are off until you enable them.',tone='gold')
        if enable:note('Updates may restart services briefly.',tone='muted')
        if actions('Enable' if enable else 'Disable',safe_default=True):
            try:
                ucg.execute(ssh,'updates-on' if enable else 'updates-off')
            except sp.CalledProcessError as exc:
                if exc.returncode==255:raise
                note('Could not confirm the change. Check the current setting before retrying.',tone='error')
                return
            position=_position.get()
            if position:position.expected_updates=enable
        resume_menu()
        return
    if act in ('manager','app-update'):
        store=act=='manager'
        if not store and (word not in VENDORS or word not in REGISTRY.members(facts.apps)):
            raise ValueError('Reopen the catalog and select an installed app.')
        name='UniFi App Store' if store else REGISTRY.labels[word]
        heading(name,'UPDATES')
        print(ink('  Checking for updates…','muted'),flush=True)
        try:
            with redirect_stdout(io.StringIO()) as result:
                release=ucg.execute(ssh,'manager-check') if store else ucg.execute(ssh,'updates-check',(word,))
        except (sp.CalledProcessError,sp.TimeoutExpired,ValueError,OSError) as exc:
            if isinstance(exc,sp.CalledProcessError) and exc.returncode==255:raise
            note('Could not check for updates. Check your connection and try again.',tone='error')
            return
        if selector.frame:
            next_page()
            heading(name,'UPDATES')
        for line in result.getvalue().splitlines():
            if line.startswith(('Installed','Stable manager update available')):
                note(line,tone='muted')
            elif line=='No newer stable version.':note('No updates available for the store.',tone='green')
            else:note(line,tone='gold')
        if not release:
            if not store:
                if release is False:note('No updates available for '+name+'.',tone='green')
                else:note('Update status unknown. Try again.',tone='gold')
            return
        if store:
            note('Update the store to '+release+'? Settings are kept. Services may restart briefly.')
        else:
            note('An update is available. Only '+name+' will restart.',tone='gold')
        if not actions('Update'):
            resume_menu()
            return
        if store:
            ucg.execute(ssh,'manager-apply',(release,))
        else:
            ucg.execute(ssh,'updates-apply',(word,))
            ensure_link(facts,run('doctor'))
        return
    if act=='apps':
        selected=choice(label,
            ['Check for updates without installing','Install stable updates now','Back'])
        if selected==3:return
        if selected==2:
            note('Services may pause briefly.',tone='gold')
            if not actions('Update'):return
        run(('updates-check','updates-apply')[selected-1])
        if selected==2:
            run('status')
            ensure_link(facts,run('doctor'))
        return
    if act=='ts':
        tailscale(run,facts,host,True)
        ensure_link(facts,run('doctor'))
        return
    if act in ('update','repair','rollback'):
        note('Services may restart. Use a local console and wait for the operation to finish.',tone='gold')
    if act=='remove-app':
        key=word
        installed=REGISTRY.members(facts.apps)
        if key not in installed or (len(installed)<2 and not installed_betas(facts)):
            raise ValueError('App selection changed. Open the catalog again.')
        note('Deletes its active data and disables rollback. Separate backups are kept.',tone='gold')
        if key=='netbird':
            note('Delete the corresponding peer in your NetBird dashboard after removal.')
        if key=='stopliga':
            note('The store will restore an imported policy or delete its own StopLiga policy.')
        if key in ('adguard','tailscale') and facts.legacy_filter:
            note('Shared Tailscale DNS will stop. Check native DNS and remote access first.',tone='gold')
        heading('Remove '+REGISTRY.labels[key]+'?',danger=True)
        if actions('Delete',danger=True):
            ucg.execute(ssh,'remove-app',(key,facts.apps))
            return 'removed'
        resume_menu()
        return
    if act=='purge':
        note('This permanently deletes the manager, all listed apps, settings and local keys.',tone='gold')
        if facts.technitium_beta=='installed':
            note('Technitium beta and its DNS settings will also be deleted. Back up the DNS server first.')
        if facts.zerotier_beta=='installed':
            note('ZeroTier beta and its local identity will also be deleted. Remove the member in Central.')
        if REGISTRY.has(facts.apps,'netbird'):
            note('Delete the corresponding peer in your NetBird dashboard after removal.')
        if REGISTRY.has(facts.apps,'stopliga'):
            note('The store will restore an imported policy or delete its own StopLiga policy.',tone='gold')
        else:
            note('Back up your data and check native DNS first. UniFi settings stay in place.',tone='gold')
        heading('Remove '+REGISTRY.label(facts.apps)+'?',danger=True)
        if actions('Delete',danger=True):
            run('purge','--confirm','DELETE')
            return 'purged'
        resume_menu()
        return
    if act=='rollback':
        if facts.unified_updates and facts.automatic:
            note('Rollback turns off automatic updates until you enable them again.',tone='gold')
        if REGISTRY.has(facts.apps,'adguard'):
            note('Rollback may replace newer AdGuard settings with a saved copy.',tone='gold')
    if act=='uninstall':
        note('All managed services will stop. Their settings and keys stay on the gateway.',tone='gold')
    if act in ('uninstall','rollback') and REGISTRY.has(facts.apps,'adguard'):
        note('Check that UniFi can resolve DNS before continuing.',tone='gold')
    if act=='update' and facts.legacy_filter:
        # Only an explicit upgrade can retire an old opt-in redirect.
        heading('Remove the old gateway DNS redirect and update?')
        note('Remote clients using this gateway may switch to unfiltered UniFi DNS.',tone='gold')
        note('Your Tailscale account DNS settings and local AdGuard networks stay unchanged.')
        note('Removal is permanent even if the later update fails.')
        if not actions('Remove and update',danger=True):return
    elif word:
        heading(label+'?',danger=act=='uninstall')
        if not actions('Roll back' if act=='rollback' else word.title(),safe_default=act!='update',danger=act=='uninstall'):
            resume_menu()
            return
    if act=='repair':
        checking=False
        try:
            run('repair')
            checking=True
            notice=run('status')
        except (OSError,sp.SubprocessError) as exc:
            if isinstance(exc,sp.CalledProcessError) and exc.returncode==255:raise
            if checking:
                return note('Could not verify services after Repair. Open Status and diagnostics.',tone='error')
            if facts.saved_only:
                return note('Restore not confirmed. Reopen the menu to check the saved installation.',tone='error')
            return note('Repair not confirmed. Open Status and diagnostics before retrying.',tone='error')
        try:
            after=run('doctor')
        except (ValueError,OSError,sp.SubprocessError) as exc:
            if isinstance(exc,sp.CalledProcessError) and exc.returncode==255:raise
            after=None
        if after and facts.link and after.link:
            ensure_link(facts,after)
        else:
            message='Could not verify gateway connectivity after Repair. Check Site Manager before continuing.'
            note(message,tone='error')
            # Keep both warnings visible, including the three lines for Back.
            if notice and selector.reserved_rows and len([*_text(message),*_text(notice)])+3>selector.viewport().lines:
                if not actions('Continue','Back'):return resume_menu()
                next_page()
        if notice:note(notice,tone='gold')
        return
    if act=='update' and facts.legacy_filter:
        try:
            run('update','--retire-legacy-filter')
        except (ValueError,RuntimeError,sp.CalledProcessError) as exc:
            if isinstance(exc,sp.CalledProcessError) and exc.returncode==255:raise
            note('Update incomplete. Check the last message and open Status and diagnostics.',tone='error')
            return
    else:
        run(act)
    if act not in ('status','uninstall'):
        run('status')
        ensure_link(facts,run('doctor'))

@ucg.interactive(brief=True)
def wizard(host,port,apps,ssh):
    def run(*args):
        if args==('status',):return wizard_status(ssh)
        return ucg.main(['--host',host,'--ssh-port',port,'--apps',apps or 'adguard',*args],connection=ssh)
    facts=run('doctor')
    show_platform(facts)
    adding=facts.existing
    if adding:
        apps=facts.apps
        result=maintenance(ssh,run,facts,host)
        if result in ('purged','removed'):return result
        apps=addition_key(result,facts)
        if not apps:return 'exit' if result=='exit' else 'again'
        note('Existing apps keep their settings and update schedule.')
    elif apps is None:
        apps=catalog(betas=visible_betas(facts))
        if apps is None:return
        if apps in BETA_MENUS:
            key,apps=apps,STORE_ONLY
            return first_beta(ssh,run,facts,key,host)
        facts=run('doctor')
        if facts.existing:raise ValueError('Installation changed. Reopen the menu.')
    plan=configure(apps,facts,host,ssh=ssh)
    if plan is None:return 'again'
    opts,scopes=plan.options,plan.scopes
    run('plan',*opts)
    if not plan.summary(updates=facts.gateway_python and not adding,ssh=ssh):
        print('Canceled before installation.')
        return 'again'
    stage(1,'Check '+REGISTRY.labels[apps]+' compatibility' if apps in BUNDLED_VERSIONS else 'Download, verify and test in isolation')
    if apps not in BUNDLED_VERSIONS:
        run('trial',*plan.local_options,*(['--repeat'] if adding else []))
    stage(2,'Install and verify services')
    password=secrets.token_urlsafe(21) if REGISTRY.has(apps,'adguard') else None
    try:
        ucg.generated_password=password
        run('add' if adding else 'install',*opts)
    finally:
        ucg.generated_password=None
    if password:
        heading('New AdGuard Home account · admin')
        detail('Password',password)
        note('Save this password now. It appears only once.',tone='gold')
    if not adding:wizard_status(ssh,preparing=True)
    ensure_link(facts,run('doctor'))
    stage(3,'Network settings')
    if REGISTRY.has(apps,'adguard'):
        heading('AdGuard Home','DASHBOARD CHECK')
        verify_https(ssh,host)
        if scopes:enable_dns(ssh,host,scopes,facts,lambda:run('doctor'))
    if REGISTRY.has(apps,'tailscale'):
        plan.link(run,facts)
        ensure_link(facts,run('doctor'))
    if 'movistar' in plan.steps:plan.steps['movistar'].show()
    if 'netbird' in plan.steps:plan.steps['netbird'].finish(ssh)
    if 'stopliga' in plan.steps:plan.steps['stopliga'].finish(ssh)
    note('Installation verified.',tone='green')
    return 'again'

@navigation()
def main(argv=None):
    from compat import restore_child_status
    restore_child_status()
    args = sys.argv[1:] if argv is None else argv
    if args:
        if args in (['--demo-wizard'],['--demo-wizard','3']):
            return menu_step(preview_setup,len(args)>1)
        if args in (['--demo-menu'],['--demo-menu','adguard'],['--demo-menu','tailscale'],['--demo-menu','movistar'],['--demo-menu','stopliga'],['--demo-menu','netbird']):
            brand('PREVIEW',preview=True)
            profile=args[1] if len(args)>1 else 'both'
            demo=ucg.Facts('arm64',{},set(),True,apps=profile,updates=True,ts_options=True,panel_access=True,can_add=True,
                           model='UCGFIBER',beta_catalog=True,technitium_beta='available',zerotier_beta='installed')
            demo.unified_updates=demo.manager_updates=True
            demo.manager_auto=demo.app_auto=True
            demo.remove_one=demo.app_update=True
            demo.edit_dns=REGISTRY.has(profile,'adguard')
            label,_,_=maintenance_choice(demo,offline=True,can_activate=False)
            detail('Option',label)
            note('Preview complete. No changes were made.')
            return
        if args == ['--demo-panel']:
            brand('PREVIEW',preview=True)
            note('Sample networks and devices. Try ? followed by 1,E3.')
            demo = ucg.Facts('arm64', {'10.73.0.1/24':['br0'], '10.73.10.1/24':['br10']}, set(), True,
                zones={'br0':'UBIOS_LAN_LOCAL_USER', 'br10':'UBIOS_CUSTOM1_LOCAL_USER'},
                neighbours=('br0 10.73.0.2','br0 10.73.0.3','br10 10.73.10.7'))
            panel_prompt(demo,ucg.lan('10.73.0.1/24'),current='10.73.0.2/32')
            note('Preview complete. No changes were made.')
            return
        if args in (['--demo'],['--demo','20']):
            return preview_catalog(len(args)>1)
        if args in (['--help'],['-h']):
            print('Usage · setup.sh [--demo [20] | --demo-wizard [3] | --demo-panel | --demo-menu [adguard|tailscale|movistar|stopliga|netbird]]')
            print('Use --demo-wizard to try the full setup without installing anything.')
            print('Use --demo-menu to choose a maintenance action without running it.')
            print('Use --demo-panel to try dashboard access settings with sample devices and networks.')
            print('Run without options to start setup. --demo previews the selector without contacting the router.')
            print('Use --demo 20 to try a catalog of 20 apps.')
            return
        raise ValueError('Unknown option. Use --demo or --demo 20 to try the selector without installing.')
    os.umask(0o077)
    brand('FROM YOUR COMPUTER')
    print('Back up UniFi and keep local access and an alternative DNS resolver. Console SSH is required.')
    for tool in ('ssh','curl'):
        if not shutil.which(tool): raise ValueError('Missing '+tool)
    host,port=endpoint(ask('Gateway IP (optional SSH port, e.g. 192.168.1.1:2222)',suggest()))
    note('Select an installed app to manage its settings.')
    with session(host,port) as ssh:
        while True:
            result=menu_step(wizard,host,port,None,ssh)
            if not return_to_catalog(result):return
            next_page()
            if result=='purged':note('All apps and the manager were removed.',tone='green')

if __name__=='__main__':
    try:
        with screen():main()
    except (KeyboardInterrupt,EOFError):
        sys.exit('\nOperation interrupted. If you already confirmed, run the wizard again to check status.')
    except sp.CalledProcessError as e:
        if e.returncode==255:sys.exit('SSH connection failed. Check the IP, port, host fingerprint and console access.')
        sys.exit('Setup stopped. Check the last message. If installation started, reopen the wizard and choose Status or Repair.')
    except (OSError,ValueError,RuntimeError,sp.SubprocessError,ucg.tarfile.TarError) as e:
        sys.exit(ink(f'Setup stopped · {e}','error',stream=sys.stderr))
