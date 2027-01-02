#!/usr/bin/env python3
"""Update apps to stable versions independently of UniFi OS and the installer."""
from __future__ import annotations
import json
import os
from pathlib import Path
import sys
import time

D=Path('/data/ucg-fiber')
MANAGER_LOG='last-manager-update.json'

# The idle watcher only needs the two local schedules. Keep this read-only
# path independent of the packaging, compatibility and download modules.
def remaining(now,entry):
    if not isinstance(entry,dict):return 0
    when=entry.get('time')
    if type(when) is not int or when<0 or when>now or type(entry.get('ok')) is not bool:return 0
    return max(0,when+(86400 if entry['ok'] else 3600)-int(now))

def due(now,entry):
    return remaining(now,entry)==0

def last(name='last-update.json'):
    path=D/name
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size>8192:return {}
        data=json.loads(path.read_text())
        if (isinstance(data,dict) and type(data.get('time')) is int and
            0<=data['time']<253402300800 and type(data.get('ok')) is bool):return data
    except (ValueError,OSError,RecursionError):pass
    return {}

def automatic():
    # Keep both markers for older watchers and rollback. Mixed preferences fail closed.
    return all(not p.is_symlink() and p.is_file() for p in (D/'autoupdate',D/'manager-auto'))

def schedule():
    """One preference, independent retries for the store and vendor downloads."""
    if not automatic():return 900
    jobs={'manager':MANAGER_LOG}
    components=D/'current/components'
    try:
        if not components.is_symlink() and components.is_file() and components.stat().st_size<=4096:
            ids=components.read_text(encoding='ascii').strip().split('+')
            if {'adguard','tailscale','netbird','both'}.intersection(ids):
                jobs['apps']='last-update.json'
    except (OSError, UnicodeError):
        # A concurrent switch or damaged profile must not kill the idle watcher.
        pass
    now=time.time()
    delays={job:remaining(now,last(name)) for job,name in jobs.items()}
    ready=[job for job,delay in delays.items() if not delay]
    if ready:
        return ready[0] if len(ready)==1 else 'both'
    return min([900,*delays.values()])

def next_delay():
    plan=schedule()
    if isinstance(plan,int):return plan
    # A full filesystem can prevent saving the retry time. Avoid fetching
    # the same releases every minute while there are no blocks or inodes.
    try:
        fs=os.statvfs(D)
        if fs.f_bavail==0 or (fs.f_files and fs.f_favail==0):return 900
    except OSError:
        return 900
    return 60


if __name__=='__main__' and sys.argv[1:] in (['schedule'],['delay']):
    try:
        print(schedule() if sys.argv[1]=='schedule' else next_delay())
    except (OSError,ValueError,RecursionError):
        sys.exit('Cannot read the update schedule.')
    sys.exit(0)


import errno
import hashlib
import re
import shutil
import stat
import subprocess as sp
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass

C=D/'current'
RETIRED_FILES={'tsdns.py','tsdns.service'}
sys.path.insert(0,str(Path(__file__).resolve().parent/'ui'))
from compat import PLATFORMS,check_binary,REGISTRY,APP_TEMPLATES,NETWORK_APPS,STORE_ONLY,netbird_asset,sha256_file as sha
AGH_API='https://api.github.com/repos/AdguardTeam/AdGuardHome/releases/latest'
TS_BASE='https://pkgs.tailscale.com/stable/'
VERSION=r'(?:0|[1-9]\d{0,3})\.(?:0|[1-9]\d{0,3})\.(?:0|[1-9]\d{0,3})'
NAMES={'netbird':('netbird',),'adguard':('AdGuardHome',),'tailscale':('tailscale','tailscaled')}
VENDOR_FILES=frozenset(name for binaries in NAMES.values() for name in binaries)
KEYS={'netbird':'NetBird ','adguard':'AdGuard Home v','tailscale':'Tailscale '}
MANIFEST_LIMIT=256*1024

def require(ok,why):
    if not ok:raise ValueError(why)

def version(text):
    require(isinstance(text,str) and re.fullmatch(VERSION,text,re.ASCII),'Unstable or unrecognized version')
    return tuple(map(int,text.split('.')))

def versions(body, *, store_only=False):
    items=body.strip().split(' · ')
    if store_only:
        require(len(items)==2 and re.fullmatch('UniFi Gateway '+VERSION,items[0],re.ASCII)
                and items[1] in PLATFORMS,'Invalid store-only version record')
        return {}
    parsed={}
    # Older installers used a different gateway label. Keep that header
    # compatible, but never silently drop an unknown app from a migration.
    require(len(items)>=3 and items[0] and items[1] in PLATFORMS,'Incomplete gateway version record')
    for part in items[2:]:
        if part.startswith('Local '):
            match=re.fullmatch(r'Local ([a-z][a-z0-9_-]{0,40}) (.+)',part)
            require(match and 'local:'+match[1] not in parsed,'Unrecognized or duplicate local service')
            version(match[2])
            parsed['local:'+match[1]]=match[2]
            continue
        for app,key in KEYS.items():
            if part.startswith(key):
                require(app not in parsed,'Duplicate version')
                value=part[len(key):]
                version(value)
                parsed[app]=value
                break
        else:
            raise ValueError('Unrecognized app version record')
    require(parsed,'Missing app versions')
    return parsed

def available(old,candidate):
    a,b=version(old),version(candidate)
    require(a[0]==b[0],'Major version changes require manual review')
    return b>a

def validate_pin(text):
    require(isinstance(text,str) and re.fullmatch('[a-f0-9]{64}',text),'Missing valid official SHA-256 checksum')
    return text

def get(url,path=None,maximum=2*1024*1024):
    args=['curl','-q','-fsSL','--proto','=https','--proto-redir','=https','--noproxy','*',
          '--connect-timeout','10','--max-time','180' if path else '30','--retry','1',
          '--max-filesize',str(maximum),'--user-agent','UniFi-App-Store/1']
    if path:args+=['-o',str(path)]
    data=sp.check_output([*args,url],timeout=390 if path else 85,stderr=sp.DEVNULL)
    require(0<(path.stat().st_size if path else len(data))<=maximum,'Unexpected download size')
    return data

@dataclass(frozen=True)
class Artifact:
    app:str
    release:str
    url:str
    pin:str
    members:dict

def metadata(app,arch):
    if app in ('adguard','netbird'):
        nb = app == 'netbird'
        endpoint = 'https://api.github.com/repos/netbirdio/netbird/releases/latest' if nb else AGH_API
        info=json.loads(get(endpoint))
        tag=info['tag_name']
        require(tag.startswith('v') and info.get('prerelease') is False and info.get('draft') is False,
                'No stable '+REGISTRY.labels[app]+' release available')
        ver=tag[1:]
        version(ver)
        if nb:
            filename,url=netbird_asset(arch,ver)
            members={'netbird':'netbird'}
        else:
            filename=f'AdGuardHome_linux_{PLATFORMS[arch].agh_arch}.tar.gz'
            url=f'https://github.com/AdguardTeam/AdGuardHome/releases/download/{tag}/{filename}'
            members={'AdGuardHome':'AdGuardHome/AdGuardHome'}
        asset,=[x for x in info['assets'] if x['name']==filename]
        require(asset.get('browser_download_url')==url and asset.get('state')=='uploaded',
                'File differs from the official '+REGISTRY.labels[app]+' release')
        digest=asset.get('digest') or ''
        require(digest.startswith('sha256:'),'Missing checksum published by GitHub')
        return Artifact(app,ver,url,validate_pin(digest[7:]),members)
    require(app=='tailscale','Unknown app')
    info=json.loads(get(TS_BASE+'?mode=json'))
    ver=info['TarballsVersion']
    version(ver)
    require(int(ver.split('.')[1])%2==0,'Development builds of Tailscale are unsupported')
    prefix=f'tailscale_{ver}_{arch}'
    require(info['Tarballs'][arch]==prefix+'.tgz','Unexpected Tailscale archive')
    url=TS_BASE+prefix+'.tgz'
    digest=get(url+'.sha256',maximum=1024).decode('ascii').strip()
    return Artifact(app,ver,url,validate_pin(digest),{m:prefix+'/'+m for m in NAMES[app]})

def unpack(artifact,arch,archive,out):
    require(sha(archive)==artifact.pin,'Download checksum mismatch')
    # Consume each executable while the reader is already at its header.
    # getmembers() first would inflate the archive again on the next seek.
    wanted={name:key for key,name in artifact.members.items()}
    require(len(wanted)==len(artifact.members),'Duplicate executable path')
    created=[]
    pins={}
    try:
        with tarfile.open(archive,mode='r:gz') as package:
            for index,entry in enumerate(package,1):
                require(index<512,'Too many archive entries')
                key=wanted.get(entry.name.removeprefix('./'))
                if key is None:continue
                dest=out/key
                require(dest not in created and entry.isreg() and 52<=entry.size<=128*1024**2,
                        'Unrecognized entry in the official package')
                with package.extractfile(entry) as member:
                    header=member.read(64)
                    check_binary(header,arch,key)
                    with dest.open('xb') as f:
                        created.append(dest)
                        f.write(header)
                        digest=hashlib.sha256(header)
                        while block:=member.read(64*1024):
                            digest.update(block)
                            f.write(block)
                        pins[key]=digest.hexdigest()
                require(dest.stat().st_size==entry.size,'Incomplete executable')
        require(len(created)==len(wanted),'Missing executable in the official package')
        for path in created:path.chmod(0o755 if path.name=='netbird' else 0o700)
        return pins
    except BaseException:
        for path in created:path.unlink(missing_ok=True)
        raise

def parse_manifest(body):
    """Share the exact same path and duplicate checks for installed and downloaded files."""
    items={}
    for line in body.splitlines():
        digest,sep,name=line.partition('  ')
        require(sep and re.fullmatch(r'[A-Za-z0-9_./-]+',name) and name not in items and
                name!='SHA256SUMS' and not {'','.','..'}.intersection(name.split('/')),
                'Invalid file reference')
        items[name]=validate_pin(digest)
    return items

def verified_entries(base):
    """Build a digest map for one comparison. Always hash both trees on each call."""
    root=base.resolve()
    manifest=base/'SHA256SUMS'
    require(not manifest.is_symlink() and manifest.is_file() and manifest.stat().st_size<=MANIFEST_LIMIT,
            'Invalid local manifest')
    items=parse_manifest(manifest.read_text('ascii'))
    require(all(x in items for x in ('manage','versions','architecture')),'Incomplete manifest')
    for name,digest in items.items():
        f=base/name
        require(f.resolve()==root/name and not f.is_symlink() and f.is_file() and
                sha(f)==digest,'Local file modified. Update canceled')
    return items

def inventory(base):
    return list(verified_entries(base))

def write_manifest(base,pins):
    body=''.join(f'{digest}  {name}\n' for name,digest in pins.items())
    tmp=base/'.SHA256SUMS.new'
    with tmp.open('x') as out:out.write(body)
    tmp.replace(base/'SHA256SUMS')

def refresh_manifest(base,names):
    pins={}
    for name in names:
        require(name not in pins,'Duplicate file reference')
        pins[name]=sha(base/name)
    write_manifest(base,pins)

def seal_stage(target,pins):
    """Verify the staged bytes against the original pins, including hard links.

    Never learn the expected hashes by rereading the destination. A modified
    copy or a write through a link must fail before the live release changes.
    """
    write_manifest(target,pins)
    require(verified_entries(target)==pins,'Staged manifest changed')

def write_profile(target,pins,components,versions_line):
    for name,value in (('components',components),('versions',versions_line)):
        body=(value+'\n').encode()
        (target/name).write_bytes(body)
        pins[name]=hashlib.sha256(body).hexdigest()
    seal_stage(target,pins)

def stage_app_file(installed, name, target, *, live_panel=True):
    """Stage an unchanged, verified file. Only immutable executables can share storage."""
    src=installed/name
    dst=target/name
    dst.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    require(not src.is_symlink() and src.is_file() and not dst.is_symlink() and not dst.exists(),
            'Invalid staging file')
    if name=='ucg-helper' and live_panel:
        # wait_ready() checks /proc/<pid>/exe against this exact file.
        # Both release directories are under /data. Never replace a live
        # helper with a copy or write to the linked executable in place.
        os.link(src,dst,follow_symlinks=False)
        return
    if name in VENDOR_FILES:
        try:
            os.link(src,dst,follow_symlinks=False)
            return
        except OSError as exc:
            if exc.errno not in (errno.EXDEV,errno.EPERM,errno.EOPNOTSUPP,errno.EMLINK,errno.ENOSYS):
                raise
    shutil.copy2(src,dst)

def adapter_roots():
    return (D/'beta-technitium',D/'beta-zerotier')


def store_only(base):
    profile=base/'components'
    return profile.is_file() and not profile.is_symlink() and profile.read_text().strip()==STORE_ONLY


def without_app(installed, app, target):
    """Stage a verified release for the remaining apps, without copying user data."""
    files=verified_entries(installed)
    members=REGISTRY.members((installed/'components').read_text().strip())
    require(app in members and (len(members)>1 or any(path.is_dir() and not path.is_symlink()
            for path in adapter_roots())), 'Installed apps changed. Reopen the menu.')
    keep=REGISTRY.encode([k for k in members if k!=app]) if len(members)>1 else STORE_ONLY
    omitted={'adguard':{'AdGuardHome','ucg-helper','adguard.service','dns.service','panel.service','panel.socket','lan.py'},
             'tailscale':{'tailscale','tailscaled','tailscale.service','ts_options.py'}}.get(
                 app,{f'local/{app}.py',f'local/{app}.service'})
    if app=='netbird':omitted.add('netbird')
    require(omitted.issubset(files),'Incomplete app installation')
    omitted.update(RETIRED_FILES)
    retained={name:digest for name,digest in files.items() if name not in omitted}
    require(target.is_dir() and not target.is_symlink() and not any(target.iterdir()),'Invalid staging directory')
    old=(installed/'versions').read_text().strip()
    prefix=KEYS.get(app,'Local '+app+' ')
    new=' · '.join(v for v in old.split(' · ') if not v.startswith(prefix))
    expected={k if k in NAMES else 'local:'+k for k in members if k!=app}
    require(set(versions(new,store_only=keep==STORE_ONLY))==expected and old!=new,'Version mismatch')
    for name in retained:
        if name in ('versions','components'):continue
        stage_app_file(installed,name,target)
    write_profile(target,retained,keep,new)


def extend(installed, incoming, target):
    """Build a combined release without replacing a running app or its data."""
    before, extra = verified_entries(installed), verified_entries(incoming)
    def read(base,name):
        return (base/name).read_text().strip()
    current, addition = read(installed,'components'), read(incoming,'components')
    require(read(incoming,'existing-apps') == current, 'Apps changed. Reopen the menu.')
    old, new = REGISTRY.members(current), REGISTRY.members(addition)
    require(len(new) == 1 and addition not in old, 'Choose one app that is not installed.')
    combined = REGISTRY.encode((*old,*new))
    first = read(installed,'versions').split(' · ')
    second = read(incoming,'versions').split(' · ')
    require(first[:2] == second[:2] and read(installed,'architecture') == read(incoming,'architecture'),
            'Update the manager first, then reopen the menu to add an app.')
    def check_parts(base, members, names):
        keys = set(versions(read(base,'versions'),store_only=not members))
        require(keys == {k if k in NAMES else 'local:'+k for k in members}, 'App versions do not match selection')
        for k in members:
            required=set(NAMES.get(k,()))
            if k in NETWORK_APPS or k not in NAMES:
                required.update((f'local/{k}.py',f'local/{k}.service'))
            require(required.issubset(names),
                    'Missing app files')
        require({'components','open','ui/install.sh','updates.py'}.issubset(names),'Update the manager before adding an app.')
    check_parts(installed,old,before)
    check_parts(incoming,new,extra)
    names = before | extra
    require(not RETIRED_FILES.intersection(names),'Update the manager before adding an app.')
    require(target.is_dir() and not target.is_symlink() and not any(target.iterdir()),'Invalid staging directory')
    for name in names:
        if name in ('versions','components'):continue
        if name in before and name in extra:
            require(before[name]==extra[name],'Manager files differ. Update the manager first.')
        if name in before:
            stage_app_file(installed,name,target)
        else:
            (target/name).parent.mkdir(exist_ok=True,parents=True)
            shutil.copy2(incoming/name,target/name)
    write_profile(target,names,combined,' · '.join(first + second[2:]))
    return combined


def vendor_scope(installed, target):
    """Allow a narrow restart only for a verified, binary-only vendor upgrade."""
    before, after = verified_entries(installed), verified_entries(target)
    require(before.keys() == after.keys() and {'components', 'updates.py'} <= before.keys(),
            'Unexpected files in app update')
    previous = (installed/'versions').read_text()
    actual = (target/'versions').read_text()
    old, new = versions(previous), versions(actual)
    require(old.keys() == new.keys(), 'Unexpected app selection')
    members = REGISTRY.members((installed/'components').read_text().strip())
    changed = [key for key in old if old[key] != new[key]]
    require(changed and all(key in NAMES and key in members for key in changed),
            'Expected an update for installed vendor apps only')
    allowed = {'versions'}
    for key in changed:
        require(available(old[key], new[key]), 'Expected a newer stable app version')
        require(set(NAMES[key]) <= before.keys(), 'Incomplete vendor update')
        allowed.update(NAMES[key])
        previous = previous.replace(KEYS[key]+old[key], KEYS[key]+new[key])
    require(actual == previous and all(before[name] == after[name] for name in before.keys()-allowed),
            'App update would replace unrelated files')
    return REGISTRY.encode(changed)


def probe_unchanged(running,target):
    # Only the staged manager can decide this, after both manifests pass.
    # An offline package comparison must never inspect the gateway's settings.
    if running!=C or target.resolve()!=Path(__file__).resolve().parent:
        return False
    result=sp.check_output([sys.executable,'-IBS',str(target/'lan.py'),'probe-plan'],timeout=20)
    require(result in (b'keep\n',b'migrate\n'),'Unrecognized DNS migration plan')
    return result==b'keep\n'


def restart_scope(installed, target, *, separate_dns=False, resuming=False):
    """Compare verified runtime files, including network apps. Unknown changes use a full restart."""
    # On reverse verification the target already owns the active link. Keep
    # the before/after order of the release comparison and the live data root.
    running = target if resuming else installed
    prior, incoming = verified_entries(installed), verified_entries(target)
    old, new = prior.keys(), incoming.keys()
    required = {'architecture','components','manage','versions','updates.service','on-boot','open','updates.py'}
    templates = {'ui/gateway/'+name for group in APP_TEMPLATES.values() for name in group}
    if not required <= old or old-new or (new-old)-templates or new & RETIRED_FILES:
        return '@all'
    before, after = ((root/'versions').read_text() for root in (installed,target))
    prefix = r'^UniFi Gateway (\d+\.\d+\.\d+) · '
    a,b = (re.match(prefix,v) for v in (before,after))
    if not a or not b:
        return '@all'
    previous, candidate = version(a[1]), version(b[1])
    if candidate < previous or previous[:2] not in ((1,4),(1,5),(1,6),(1,7),(1,8)):
        return '@all'
    if previous[:2] != candidate[:2] and (previous[:2],candidate[:2]) not in (((1,6),(1,7)),((1,7),(1,8))):
        return '@all'

    management = {'open','abrir','manage','updates.py','ts_options.py','versions','ui/gateway/manage',
                  'ui/install.sh','ui/ucg.py','ui/wizard.py','ui/selector.py','ui/router.py',
                  'ui/profile_import.py','ui/compat.py'}
    changes = {name for name in old-management-templates if prior[name] != incoming[name]}
    if changes & {'architecture','components','on-boot','updates.service'}:
        return '@all'
    try:
        apps = REGISTRY.members((installed/'components').read_text().strip())
    except ValueError:
        return '@all'
    v1, v2 = versions(before,store_only=not apps), versions(after,store_only=not apps)
    expected = {key if key in NAMES else 'local:'+key for key in apps}
    if v1.keys() != expected or v2.keys() != expected or not set(apps) <= APP_TEMPLATES.keys():
        return '@all'
    # This file ships in every menu but is only launched by the AdGuard
    # dashboard unit. Older releases may not have a separate panel module.
    panel = 'ui/panel_access.py'
    if 'adguard' not in apps:
        changes.discard(panel)
    # The optional route watcher keeps ts_options.py loaded between checks.
    # BindsTo ties its lifecycle to tailscaled. Reload only an opted-in node
    # when that program changes, even if the vendor binaries are identical.
    if (running==C and 'tailscale' in apps and prior.get('ts_options.py') != incoming.get('ts_options.py')
            and os.path.lexists(D/'ts/routed.json')):
        changes.add('ts_options.py')
    restart = []
    for app in apps:
        if app in NAMES:
            prefix = 'local/' if app in NETWORK_APPS else ''
            runtime = set(NAMES[app]) | {prefix + name for name in APP_TEMPLATES[app]}
            if app == 'adguard':
                runtime.add('ucg-helper')
                if panel in old:
                    runtime.add(panel)
            key = app
        else:
            runtime = {'local/'+name for name in APP_TEMPLATES[app]}
            key = 'local:'+app
        if not runtime <= old:
            return '@all'
        affected = changes & runtime
        # Both refresh hooks run on upgrade and rollback on recent layouts.
        # A migration, changed unit, or proxy binary still requires a full restart.
        helpers = affected in ({'lan.py'}, {panel}) or (
            affected == {'lan.py', panel} and min(previous, candidate) >= (1,8,12))
        if separate_dns and app == 'adguard' and helpers and v1[key]==v2[key]:
            if affected == {'lan.py'} and previous >= (1,7,3) and candidate[:2] == (1,7):
                affected.clear()
            elif previous[:2] == candidate[:2] == (1,8) and probe_unchanged(running,target):
                affected.clear()
        if v1[key] != v2[key] or affected:
            restart.append(app)
        changes -= runtime
    if changes or len(restart) == len(apps):
        return '@all'
    return REGISTRY.encode(restart) if restart else '@none'


def menu_only(installed, target):
    return restart_scope(installed, target) == '@none'

def drop_retired_files(target):
    """Old updaters stage every filename from the previous manifest, including two obsolete files."""
    if not any((target/name).exists() or (target/name).is_symlink() for name in RETIRED_FILES):
        return
    names=verified_entries(target)
    require(RETIRED_FILES.issubset(names) and all(
            (target/name).read_bytes()==b'# Retired in 1.4.26. Compatibility marker only.\n'
            for name in RETIRED_FILES),'Unexpected legacy files in update')
    for name in RETIRED_FILES:(target/name).unlink()
    seal_stage(target,{k:v for k,v in names.items() if k not in RETIRED_FILES})


def retain_newer(installed,target):
    """Keep later vendor binaries when updating the installer from a pinned ZIP."""
    a=(installed/'versions').read_text()
    b=(target/'versions').read_text()
    declared=r'^UniFi Gateway (\d+\.\d+\.\d+) · '
    source,destination=(re.match(declared,v) for v in (a,b))
    if source and destination:
        require(version(destination[1])>=version(source[1]),
                'This installer is older than the installed version. Use the recovery menu to roll back')
    old=versions(a,store_only=store_only(installed))
    new=versions(b,store_only=store_only(target))
    require(old.keys()==new.keys(),'Package apps do not match')
    drop_retired_files(target)
    keep=[app for app in new if version(old[app])>version(new[app])]
    require(all(app in KEYS for app in keep),'Update cannot downgrade a local service')
    if not keep:return
    names=verified_entries(target)
    prior=verified_entries(installed)
    for app in keep:
        for name in NAMES[app]:
            require(name in prior and name in names,'Missing verified binary')
            # Never write through an existing link, even when re-staging a package.
            with tempfile.TemporaryDirectory(dir=target) as folder:
                replacement=Path(folder)/name
                shutil.copy2(installed/name,replacement)
                replacement.replace(target/name)
                names[name]=prior[name]
        b=b.replace(KEYS[app]+new[app],KEYS[app]+old[app])
    (target/'versions').write_bytes(b.encode())
    names['versions']=hashlib.sha256(b.encode()).hexdigest()
    seal_stage(target,names)
    print('Newer installed versions were kept.')

class PendingUpdates(ValueError):
    """Some vendor checks or downloads still need a retry."""

def stage(current,changes,arch,target,*,pending=None):
    pins=verified_entries(current)
    excluded={name for artifact in changes for name in artifact.members}
    require(excluded.issubset(pins),'This app is not part of this installation')
    prepared=False
    body=(current/'versions').read_text()
    old=versions(body)
    for artifact in changes:
        key=KEYS[artifact.app]
        require(available(old[artifact.app],artifact.release),'Update is not newer')
        path=target/'incoming.tar.gz'
        try:
            get(artifact.url,path,96*1024**2)
        except (sp.CalledProcessError,sp.TimeoutExpired) as exc:
            # Only isolate transport failures in a batch. Storage, integrity
            # and configuration checks must still stop the entire operation.
            if pending is None or (isinstance(exc,sp.CalledProcessError) and
                                   exc.returncode not in (6,7,18,22,28,52,56)):
                raise
            path.unlink(missing_ok=True)
            if prepared:
                for name in artifact.members:stage_app_file(current,name,target)
            excluded.difference_update(artifact.members)
            pending.append(artifact.app)
            continue
        # Wait for the first download before copying the installation. Include
        # any apps that already failed, and keep later failures individually.
        if not prepared:
            for name in pins:
                if name in excluded or name=='versions':continue
                stage_app_file(current,name,target,live_panel=False)
            prepared=True
        pins.update(unpack(artifact,arch,path,target))
        path.unlink()
        body=body.replace(key+old[artifact.app],key+artifact.release)
        binary=NAMES[artifact.app][0]
        out=sp.check_output([str(target/binary),'--version' if binary=='AdGuardHome' else 'version'],
                            stderr=sp.STDOUT,timeout=12,text=True)
        require(re.search(r'(?<![0-9.])'+re.escape(artifact.release)+r'(?![0-9.-])',out),
                'The binary does not match the published version')
    if not prepared:return
    (target/'versions').write_bytes(body.encode())
    pins['versions']=hashlib.sha256(body.encode()).hexdigest()
    seal_stage(target,pins)
    if 'AdGuardHome' in excluded:
        with tempfile.TemporaryDirectory(dir=target) as test:
            yaml=Path(test)/'AdGuardHome.yaml'
            shutil.copy2(D/'agh/AdGuardHome.yaml',yaml)
            sp.run([str(target/'AdGuardHome'),'--check-config','-c',str(yaml),'-w',test],
                   check=True,stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=45)

def record(ok,message,name='last-update.json'):
    now=int(time.time())
    status={'time':now,'ok':ok,'summary':message}
    fd,path=tempfile.mkstemp(dir=D,prefix='.'+name+'.')
    tmp=Path(path)
    try:
        with os.fdopen(fd,'w') as out:
            json.dump(status,out)
        tmp.replace(D/name)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise

def save_status(ok,message,name='last-update.json'):
    # A failed receipt cannot undo a confirmed update or hide its real error.
    try:
        record(ok,message,name)
    except OSError:
        print('Update status could not be saved. Check free space and write access.',file=sys.stderr)

REPOSITORY='jcastro/unifi-app-store'
RELEASES='https://api.github.com/repos/'+REPOSITORY+'/releases?per_page=100'


def release_rows(body):
    """Keep only a window of decoded text even when release notes contain emoji."""
    import io
    if isinstance(body,bytes):
        source=io.TextIOWrapper(io.BytesIO(body),encoding='utf-8',newline='')
    else:
        source=io.StringIO(body)
    with source:
        yield from read_releases(source)


def read_releases(source):
    """Read one JSON array. Reject incomplete entries, extra commas and trailers."""
    decoder=json.JSONDecoder()
    whitespace=re.compile(r'[ \t\r\n]*').match
    error='Invalid GitHub release list'
    text=''
    pos=0
    def more():
        nonlocal text,pos
        # Grow geometrically for a single long entry, not for the whole page.
        chunk=source.read(max(32768,len(text)-pos))
        if not chunk:return False
        text=text[pos:]+chunk
        pos=0
        return True
    def token():
        nonlocal pos
        while True:
            pos=whitespace(text,pos).end()
            if pos<len(text):return text[pos]
            if not more():return ''
    require(token()=='[',error)
    pos+=1
    if token()!=']':
        while True:
            try:
                row,end=decoder.raw_decode(text,pos)
            except json.JSONDecodeError:
                if more():continue
                raise ValueError(error) from None
            # A number can look complete at the end of a read.
            if type(row) in (float,int) and (end==len(text) or text[end] in '.eE') and more():
                continue
            pos=end
            delimiter=token()
            require(delimiter in (',',']'),error)
            yield row
            if delimiter==']':break
            pos+=1
            require(token() not in ('',']'),error)
    pos+=1
    require(not token(),error)


def release_info():
    """Select published numeric tags. Never execute a branch or a URL from metadata."""
    best=None
    seen=set()
    count=0
    for count,row in enumerate(release_rows(get(RELEASES)),1):
        require(count<=100,'Unexpected GitHub release count')
        # A partial response must not make an older release look current for 24 hours.
        require(isinstance(row,dict) and type(row.get('draft')) is bool and
                type(row.get('prerelease')) is bool and isinstance(row.get('tag_name'),str)
                and row['tag_name'].strip(),'Incomplete GitHub release')
        tag=row['tag_name']
        if row['draft'] or row['prerelease'] or not re.fullmatch('v'+VERSION,tag):continue
        number=version(tag[1:])
        require(number not in seen,'Duplicate GitHub release')
        seen.add(number)
        if best is None or number>best[0]:best=(number,row)
    if best is None:
        require(count<100,'No matching release in the first 100 results. Review GitHub.')
        return None
    return best[1]


def download_manager(row,folder):
    tag=row['tag_name']
    require(row.get('prerelease') is False and row.get('draft') is False and
            re.fullmatch('v'+VERSION,tag),'Expected a stable GitHub release')
    name='UniFi-App-Store-'+tag[1:]+'.zip'
    return download_release(row,folder,name)


def download_release(row,folder,name,maximum=32*1024**2):
    # Callers derive both the tag and filename from a strict version pattern.
    tag=row['tag_name']
    base='https://github.com/'+REPOSITORY+'/releases/download/'+tag+'/'
    target=folder/name
    for filename,limit in ((name+'.sha256',1024),(name,maximum)):
        matches=[a for a in row['assets'] if isinstance(a,dict) and a.get('name')==filename]
        require(len(matches)==1,'Missing or duplicate release asset')
        asset=matches[0]
        require(asset.get('state')=='uploaded' and asset.get('browser_download_url')==base+filename
                and type(asset.get('size')) is int and 0<asset['size']<=limit,'Unexpected GitHub asset')
        path=folder/filename
        get(base+filename,path,limit)
        require(path.stat().st_size==asset['size'],'GitHub asset size mismatch')
        digest=sha(path)
        require(asset.get('digest')=='sha256:'+digest,'GitHub asset digest mismatch')
        if path!=target:
            parts=path.read_text('ascii').split()
            require(len(parts)==2 and parts[1]==name,'Incorrect release checksum file')
            expected=validate_pin(parts[0])
        else:
            # Compare both independently published values to the same bytes.
            require(digest==expected,'Release ZIP checksum mismatch')
    return target


def beta_info(app):
    """Discover only a reviewed app's temporary package series. Never follow URLs from metadata."""
    pattern=re.compile(re.escape(app.key+'-v'+app.version)+r'\.(0|[1-9][0-9]{0,3})-beta\.([1-9][0-9]{0,3})')
    best=None
    seen=set()
    for count,row in enumerate(release_rows(get(RELEASES)),1):
        require(count<=100,'Unexpected GitHub release count')
        if not isinstance(row,dict) or row.get('draft') is not False or row.get('prerelease') is not True:continue
        tag=row.get('tag_name')
        match=pattern.fullmatch(tag) if isinstance(tag,str) else None
        if not match:continue
        require(tag not in seen,'Duplicate beta release')
        seen.add(tag)
        rank=tuple(map(int,match.groups()))
        if not best or rank>best[0]:best=(rank,row)
    if not best:return None
    row=best[1]
    number=row['tag_name'].removeprefix(app.key+'-v')
    product='App-Store' if app.key=='store' else app.name
    name='UniFi-'+product+'-'+number+'.zip'
    assets=[a for a in row['assets'] if isinstance(a,dict) and a.get('name')==name]
    require(len(assets)==1 and assets[0].get('state')=='uploaded','Missing or duplicate beta package')
    digest=assets[0].get('digest')
    require(isinstance(digest,str) and digest.startswith('sha256:'),'Missing beta digest')
    return number,validate_pin(digest[7:]),name,row


def update_ready():
    return ((D/'enabled').is_file() and not (D/'enabled').is_symlink()
            and not os.path.lexists(D/'pending') and not os.path.lexists(D/'site-dns'))


def adapter_marker():
    """Snapshot the compatibility file required by the two pinned adapters."""
    require(update_ready(), 'Repair the store before managing this app.')
    try:
        info=(D/'beta-releases').lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==os.geteuid()
            and not info.st_mode & 0o022, 'Invalid adapter state.')
    return info.st_dev,info.st_ino,info.st_ctime_ns


def release_adapter_marker(marker):
    if marker and not any(os.path.lexists(root) for root in adapter_roots()) and marker==adapter_marker():
        (D/'beta-releases').unlink()


def run_adapter(package,action,args,marker):
    """Called under the store lock, only after the package has been verified."""
    cmd=[sys.executable,'-ISB',package,action,*args]
    if action in ('suspend','discard'):
        # Emergency stops must also work during uninstall and recovery.
        sp.run(cmd,check=True)
        if action=='discard':
            release_adapter_marker(marker)
        return
    require(marker==adapter_marker(), 'Store changed. Reopen this app.')
    flag=D/'beta-releases'
    created=None
    if marker is None:
        # Legacy opt-out suspended every installed app. Never bring a sibling
        # back online just because a different app has been selected.
        require(action in ('install','resume','info','remove','pause'), 'Check the paused app first.')
        for root in adapter_roots():
            if os.path.lexists(root):
                beta_owner(root,root.name)
                paused=root/'suspended'
                require(paused.is_file() and not paused.is_symlink(), 'Check the saved pause state.')
        with flag.open('xb') as stream:
            os.fchmod(stream.fileno(),0o600)
            created=os.fstat(stream.fileno())
    try:
        sp.run(cmd,check=True)
        if action in ('install','resume'):
            created=None
        elif action=='remove':
            release_adapter_marker(marker)
    finally:
        # Reading a legacy paused app or failing setup cannot enable recovery.
        if created is not None and os.path.lexists(flag) and os.path.samestat(created,flag.lstat()):
            flag.unlink()


# Installable betas are privileged adapters, unlike the sandboxed store
# preview. Only this reviewed archive may run. A release tag alone never grants
# access. Keep previous pins for offline removal when a new adapter is added.
ZEROTIER_BETAS = {
    '0.1.0-beta.3': 'c156af21e2c8a1dde1f60179f643696c1adba4f1a12f101c66211122f979ceb8',
}


def beta_owner(root, label):
    """Keep the stop path independent of the beta archive and mutable settings."""
    token = root / 'instance'
    require(root.is_dir() and not root.is_symlink() and not root.stat().st_uid
            and stat.S_IMODE(root.stat().st_mode) == 0o700 and not token.is_symlink()
            and token.is_file() and not token.stat().st_uid and token.stat().st_nlink == 1
            and not (token.stat().st_mode & 0o077) and token.stat().st_size == 16,
            f'Cannot confirm ownership of the {label} installation.')
    instance = token.read_text()
    require(re.fullmatch('[0-9a-f]{16}', instance), f'Invalid {label} service identifier.')
    return instance


TECHNITIUM_BETAS = {
    '0.1.0-beta.1': '8869b5e6dc23ee0aa0a9d8a0ac78fe290581e3172a5a8ca92e6249b7c8e84d7b',
    '0.1.0-beta.2': '0e209a42ac4f94037973de0d321d60cf6cdbaa4be593996d663a3881b91cb5ce',
    '0.1.0-beta.3': 'b7e06169727fa31ae9dec86840093e145aeac8c29848c267b047614213994d3a',
    '0.1.0-beta.4': '6a3819c0e858205aba4632ebcfe5bebdab69c4705c156b3fc7cb13c33a8fc7d7',
    '0.1.0-beta.5': '53b5a3952561525ebf6e66e683c5af729c16d238bf8ea6f7ef2781102edf84cf',
    '0.1.0-beta.6': '1d4d4571009b9f8bb375efd8eb0ec135fbcf3baacc779f31513bc4f6e999eb66',
    '0.1.0-beta.7': '7e2b7b917ad730c704797c5004c6d2f1ae01f68105571917e309aae7707bac97',
    '0.1.0-beta.8': '84661c5300dd7e49f1d45fde413ec36d60a47bd337ce7f226377590aba1de5d0',
    '0.1.0-beta.9': '4817028a09020950eb9fa43bd0b155ba5bea2dbfcb954527d3c0a6cf5d3021c5',
    '0.1.0-beta.10': '400d3d1a8519c65d99aa71c765b241e3578fc986b8153460caaa097f08ed89ad',
    '0.1.0-beta.11': '742fdc2d5d3357d00cbac592c2b66fd93065cf9d42996ac0ddbd77d0395add7a',
    '0.1.0-beta.12': '593a669a872ae0ab297525079e9b3a5da43137fec281a3b4e51dd7cce897bd18',
    '0.1.0-beta.13': '4895f8230bbc0d03cd1fa9225312bec4c1b2f2bf1f06ea143be7c1aea64ccd86',
    '0.1.0-beta.14': '9b61b36704ec42cde8a7f49aa7c05356fcd7db7dc0dfcaad0cb8e5d01c066d3c',
    '0.1.0-beta.15': '13360824e732b9276cd5f6604fcaaa61ef026d81fa93222e37b121e6fc25c58b',
    '0.1.0-beta.16': '164451336b0caf420ae73da531f37124630631c365d9b9a440ad3dba18bd7328',
    '0.1.0-beta.17': '3d5cb5cd1808cef89988541b3cb88ccd3e6f6ef25c2e4d8e37606035d3d8e68f',
    '0.1.0-beta.18': '2b56a262378c5802c34aff523582f7437fce667d41f585392c9ec53387111787',
}


def technitium_beta(arch, model, action, *args):
    from compat import beta_apps
    app = beta_apps(arch, model).get('technitium')
    root = D / 'beta-technitium'
    suspend = action == 'suspend' and not args
    require(suspend or (app and not REGISTRY.local), 'This app requires a supported UCG Fiber.')
    marker=None if suspend else adapter_marker()
    require((action in ('check','info','recover','suspend') and not args)
            or (action in ('pause','resume','remove','discard') and len(args)==1
                and re.fullmatch('[a-f0-9]{16}',args[0]))
            or (action=='install' and 3<=len(args)<=18 and len(set(args[2:]))==len(args)-2
                and all(re.fullmatch(r'[0-9.]{7,15}/[0-9]{2}',a) for a in args[2:])),
            'Unknown Technitium operation or network selection.')
    if not os.path.lexists(root):
        occupied = any(os.path.lexists(D / k) for k in ('lan.json','scope','lan6.json','tsdns.json',
                                                       'dns-previous','dns-accepted','ipv6-pending'))
        if action == 'info':
            print(json.dumps(dict(installed=False,occupied=occupied)))
            return
        require(action in ('check','install'), 'Choose Install in the Technitium beta menu.')
        require(not occupied, 'AdGuard is managing port 53. Leave it active or pause its DNS rules first.')
        info = beta_info(app)
        if action == 'check' and not info:
            print('{}')
            return
        require(info and TECHNITIUM_BETAS.get(info[0]) == info[1],
                'No reviewed build matches this store. Check for a store update.')
        version, digest, name, release = info
        if action == 'check':
            print(json.dumps(dict(version=version, digest=digest)))
            return
        require(args[:2] == (version,digest), 'The beta changed. Check again before installing.')
        with tempfile.TemporaryDirectory(prefix='.uas-td.',dir=D) as tmp:
            package = download_release(release,Path(tmp),name,maximum=256*1024)
            require(not os.path.lexists(root) and sha(package)==digest,'Beta changed during download.')
            run_adapter(package,'install',args[2:],marker)
        return
    require(action not in ('check','install'), 'Technitium is already installed.')
    instance = beta_owner(root,'Technitium')

    def reviewed_digest(path):
        if path.is_symlink() or not path.is_file():
            return None
        info = path.stat()
        if info.st_uid or info.st_mode & 0o022 or info.st_nlink!=1 or info.st_size>256*1024:
            return None
        checksum = sha(path)
        return checksum if checksum in TECHNITIUM_BETAS.values() else None

    # If the application copy is damaged, a second pinned copy remains
    # available offline to stop the service and withdraw the exact DNS rules.
    archive = root / 'adapter.zip'
    rescue = root / 'recovery.zip'
    # Revalidate on every command, but never reread either ZIP just to
    # compare its hash. Both pins must identify the same reviewed build.
    active_digest = reviewed_digest(archive)
    if action in ('suspend','discard','remove','pause'):
        if action=='discard':
            require(args==(instance,), 'Reopen Technitium before deleting its data.')
        if not active_digest:
            archive = rescue
            if not reviewed_digest(archive):
                # If both on-disk files were damaged while running, the verified
                # supervisor has its own protected copy until the next reboot.
                volatile = Path('/run')/('uas-td-safety-'+instance)
                archive = volatile/'adapter.zip'
                require(not volatile.is_symlink() and volatile.is_dir() and not volatile.stat().st_uid
                        and stat.S_IMODE(volatile.stat().st_mode)==0o700 and reviewed_digest(archive),
                        'Check the Technitium recovery copy.')
                # Stopping the service removes its runtime directory. Preserve
                # one verified copy so a paused beta can still be removed.
                with tempfile.TemporaryDirectory(dir=root) as temp:
                    saved = Path(temp)/'recovery.zip'
                    with saved.open('xb') as out:
                        os.fchmod(out.fileno(),0o600)
                        out.write(archive.read_bytes())
                        out.flush()
                        os.fsync(out.fileno())
                    require(reviewed_digest(saved), 'Could not verify the Technitium recovery archive.')
                    os.replace(saved,rescue)
                archive = rescue
    else:
        matching = active_digest is not None and reviewed_digest(rescue)==active_digest
        if action=='info' and not matching:
            print(json.dumps(dict(installed=True,damaged=True,instance=instance)))
            return
        require(matching, 'Check the Technitium beta files.')
    run_adapter(archive,action,args,marker)


def zerotier_suspend(root, instance):
    """Stop only this installation's transient unit. Never execute a damaged ZIP."""
    name = 'uas-zt-' + instance
    unit = name + '.service'

    def active():
        out = sp.check_output(['systemctl', 'show', unit, '-p',
                              'LoadState,ActiveState,Transient,Description,RuntimeDirectory'],
                              text=True, timeout=12)
        row = dict(s.split('=', 1) for s in out.splitlines() if '=' in s)
        if row.get('LoadState') == 'not-found':
            return False
        require(row.get('Transient') == 'yes' and row.get('RuntimeDirectory') == name
                and row.get('Description') == 'UniFi App Store ZeroTier beta ' + instance,
                'Another service owns this unit. Check ZeroTier before continuing.')
        return row.get('ActiveState') != 'inactive'

    with tempfile.NamedTemporaryFile(dir=root, delete=False) as out:
        out.write(os.urandom(8).hex().encode())
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, root / 'suspended')
    if active():
        sp.run(['systemctl', 'stop', unit], check=True, timeout=18)
    require(not active(), 'ZeroTier is still running.')


def zerotier_beta(arch, model, action, *args):
    from compat import beta_apps
    app = beta_apps(arch, model).get('zerotier')
    root = D / 'beta-zerotier'
    archive = root / 'adapter.zip'
    # Stopping the exact owned adapter must work even when a flag was lost.
    suspend = action == 'suspend' and not args
    require(suspend or (app and not REGISTRY.local), 'This app requires a supported UCG Fiber.')
    marker=None if suspend else adapter_marker()
    require(action in ('check','install','info','pause','resume','remove','allow','clear','recover','suspend','discard')
            and (action != 'suspend' or suspend), 'Unknown ZeroTier action.')
    if not os.path.lexists(root):
        if action == 'info' and not args:
            print('{"installed":false}')
            return
        require((action == 'check' and not args) or
                (action == 'install' and len(args) == 3 and re.fullmatch('[a-f0-9]{16}', args[2])),
                'Choose Install in the ZeroTier beta menu.')
        info = beta_info(app)
        if action == 'check' and not info:
            print('{}')
            return
        require(info and ZEROTIER_BETAS.get(info[0]) == info[1],
                'No reviewed build matches this store. Check for a store update.')
        version, digest, name, release = info
        if action == 'check':
            print(json.dumps(dict(version=version, digest=digest)))
            return
        require(args[:2] == (version, digest), 'The beta changed. Check again before installing.')
        with tempfile.TemporaryDirectory(prefix='.uas-zt.', dir=D) as tmp:
            package = download_release(release, Path(tmp), name, maximum=256*1024)
            require(not os.path.lexists(root) and sha(package)==digest,'Beta changed during download.')
            run_adapter(package,'install',args[2:],marker)
        return
    require(action not in ('check','install'), 'ZeroTier is already installed.')
    instance = beta_owner(root,'ZeroTier')
    if suspend or action == 'discard':
        require(suspend or args == (instance,), 'Reopen the ZeroTier menu before removing the beta.')
        zerotier_suspend(root, instance)
        if not suspend:
            shutil.rmtree(root)
            release_adapter_marker(marker)
            print('{"installed":false}')
        return
    valid = (not archive.is_symlink() and archive.is_file() and not archive.stat().st_uid
             and not (archive.stat().st_mode & 0o022) and archive.stat().st_nlink == 1
             and archive.stat().st_size <= 256*1024 and sha(archive) in ZEROTIER_BETAS.values())
    if not valid and action == 'info' and not args:
        print(json.dumps(dict(installed=True, damaged=True, instance=instance)))
        return
    require(valid, 'Cannot verify the local ZeroTier beta.')
    run_adapter(archive,action,args,marker)


def beta(action,arch,model,key,*expected):
    from compat import beta_apps
    app=beta_apps(arch,model).get(key)
    require(update_ready() and app and key=='store' and key not in REGISTRY.keys and not REGISTRY.local,
            'No compatible beta channel')
    require((action=='beta-check' and not expected) or (action=='beta-run' and len(expected)==2),
            'Check the beta version first')
    info=beta_info(app)
    if action=='beta-check':
        print(' '.join(info[:2]) if info else 'none')
        return
    require(info and expected==info[:2],'Beta changed or withdrawn. Check again before running.')
    require(sys.stdin.isatty() and sys.stdout.isatty(),'A beta needs an interactive terminal')
    _,_,name,row=info
    require(key=='store','No sandbox for this beta')
    store_preview_ready()
    with tempfile.TemporaryDirectory(prefix='.uas-store.',dir='/run') as tmp:
        bundle=download_release(row,Path(tmp),name,maximum=2*1024**2)
        # download_release checks the confirmed digest and the companion checksum.
        require(update_ready(),'Store disabled or busy during download')
        # Only the read-only mount can traverse the private parent directory.
        bundle.chmod(0o644)
        store_preview_ready()
        store_sandbox(bundle)


STORE_UNIT='uas-store-preview'


def store_preview_ready():
    require(not os.path.lexists(Path('/run')/STORE_UNIT),'A store preview is already running.')
    ram=next((int(s.split()[1]) for s in Path('/proc/meminfo').read_text().splitlines()
              if s.startswith('MemAvailable:')),0)
    require(ram>=160*1024 and shutil.disk_usage("/run").free>=8*1024**2,
            'Allow 160 MiB of available memory and 8 MiB of free space in /run.')


def store_sandbox(bundle):
    # The full test wizard is delivered in one zipapp. Never import its
    # modules here or give it the gateway's data, network or service bus.
    preview_session(bundle,STORE_UNIT,[
        'PrivateNetwork=yes','SystemCallFilter=~@network-io','SystemCallErrorNumber=EPERM','CPUQuota=50%',
        'MemoryMax=64M','RuntimeMaxSec=900s','InaccessiblePaths=/data -/run/ucg-fiber -/run/ucgf-stopliga -/var/lib/netbird -/etc/netbird',
    ])


def preview_session(bundle,unit,profile):
    # A beta has no control over the command, permissions or time limit.
    restrictions = [
        *profile,
        "DynamicUser=yes",
        "RuntimeDirectory=" + unit,
        "RuntimeDirectoryMode=0700",
        "WorkingDirectory=/run/" + unit,
        "UMask=0077",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "ProtectKernelModules=yes",
        "ProtectKernelTunables=yes",
        "ProtectControlGroups=yes",
        "ProtectProc=invisible",
        "RestrictNamespaces=yes",
        "RestrictSUIDSGID=yes",
        "TasksMax=48",
        "TimeoutStopSec=8s",
        "LimitCORE=0",
        "KillMode=control-group",
        "BindReadOnlyPaths=" + str(bundle) + ":/tmp/uas-test.zip",
    ]
    args = ["systemd-run", "--unit=" + unit, "--quiet", "--collect", "--wait", "--pty"]
    for entry in restrictions:
        args += ["-p", entry]
    args += ["/usr/bin/python3", "-IBu", "/tmp/uas-test.zip", "--session"]
    require(sp.run(args,check=False).returncode==0, "Session ended or reached its time limit.")


def stage_helper(release,member,dest,arch,pin):
    """Validate the header and digest while streaming into private staging."""
    digest=hashlib.sha256()
    with release.open(member) as src:
        header=src.read(64)
        check_binary(header,arch,'ucg-helper')
        output=dest.open('xb')
        try:
            with output as out:
                digest.update(header)
                out.write(header)
                for block in iter(lambda:src.read(128*1024),b''):
                    digest.update(block)
                    out.write(block)
                require(digest.hexdigest()==pin,'Modified release file')
        except BaseException:
            dest.unlink(missing_ok=True)
            raise


def bundled_versions(catalog):
    """Read only the data declaration from the verified release, never execute it."""
    def unique(pairs):
        require(len(dict(pairs))==len(pairs),'Duplicate bundled app')
        return dict(pairs)
    lines=[line for line in catalog.decode().splitlines() if line.startswith('BUNDLED_VERSIONS = ')]
    require(len(lines)==1,'Missing or ambiguous bundled app versions')
    data=json.loads(lines[0].partition(' = ')[2],object_pairs_hook=unique)
    require(isinstance(data,dict),'Invalid bundled app versions')
    for key,value in data.items():
        require(re.fullmatch(r'[a-z][a-z0-9_-]{0,40}',key),'Invalid bundled app name')
        version(value)
    return data


def stage_manager(current,archive,number,target):
    """Use only the installed component set. Keep vendor executables byte-for-byte."""
    version(number)
    installed_pins=verified_entries(current)
    files=[name for name in installed_pins if name not in RETIRED_FILES]
    required={'versions','components','architecture','manage','updates.py','ui/install.sh','ui/ucg.py','ui/router.py','open'}
    require(required.issubset(files),'Incomplete installed manager')
    arch=(current/'architecture').read_text().strip()
    require(arch in PLATFORMS,'Unknown gateway architecture')
    apps=REGISTRY.members((current/'components').read_text().strip())
    before=(current/'versions').read_text().strip().split(' · ')
    local=set(apps) & NETWORK_APPS
    bundled=local - NAMES.keys()
    vendors=set(apps) & NAMES.keys()
    expected=vendors | {'local:'+key for key in bundled}
    installed=versions(' · '.join(before),store_only=not apps)
    require(bundled | vendors == set(apps) and not REGISTRY.local,
            'Use a reviewed installer for custom apps')
    require(installed.keys()==expected and len(before)==len(apps)+2 and before[1]==arch,
            'App versions do not match selection')
    local_files={'local/'+name:'gateway/'+name for key in local for name in APP_TEMPLATES[key]}
    require(local_files.keys()=={p for p in files if p.startswith('local/')},
            'Bundled app files do not match selection')
    require(not any(target.iterdir()),'Manager staging directory is not empty')
    vendor={name for app in vendors for name in NAMES[app]}
    require(vendor==VENDOR_FILES.intersection(files),'Installed vendor binaries do not match selection')
    prefix='UniFi-App-Store-'+number+'/'
    with zipfile.ZipFile(archive) as release:
        members=release.infolist()
        require(len(members)<=512 and len(set(release.namelist()))==len(members) and
                sum(item.file_size for item in members)<=64*1024**2,'Invalid manager archive')
        manifest=release.getinfo(prefix+'SHA256SUMS')
        require(manifest.file_size<=MANIFEST_LIMIT,'Oversized archive manifest')
        pins=parse_manifest(release.read(manifest).decode('ascii'))
        require(set(release.namelist())=={prefix+p for p in (*pins,'SHA256SUMS')},'Unexpected archive contents')

        def read(name):
            member=release.getinfo(prefix+name)
            # Only text files go through this path. Large executables stream separately.
            require(member.file_size<=2*1024**2,'Oversized manager file')
            body=release.read(member)
            require(hashlib.sha256(body).hexdigest()==pins[name],'Modified release file')
            return body

        require(f'VERSION = "{number}"' in read('ucg.py').decode().splitlines() and
                'version='+number in read('install.sh').decode().splitlines(),'Manager version mismatch')
        # The candidate manager checks the actual gateway before deployment.
        catalog=read('compat.py')
        if bundled:
            new=bundled_versions(catalog)
            for key in bundled:
                current_version=installed['local:'+key]
                require(key in new and (new[key]==current_version or available(current_version,new[key])),
                        'Missing or older bundled app')
                prefix_line='Local '+key+' '
                before[before.index(prefix_line+current_version)]=prefix_line+new[key]
        # A previous installation may predate the embedded setup templates.
        for group in APP_TEMPLATES.values():
            for template in group:
                member='gateway/'+template
                if member in pins and 'ui/'+member not in files:
                    files.append('ui/'+member)
        expected_pins={}
        for name in files:
            dest=target/name
            if name in vendor or name in ('architecture','components'):
                stage_app_file(current,name,target)
                expected_pins[name]=installed_pins[name]
                continue
            dest.parent.mkdir(parents=True,exist_ok=True)
            if name=='versions':
                body=(' · '.join(['UniFi Gateway '+number,*before[1:]])+'\n').encode()
                expected_pins[name]=hashlib.sha256(body).hexdigest()
            elif name=='ucg-helper':
                member='helper/ucg-'+arch
                stage_helper(release,prefix+member,dest,arch,pins[member])
                expected_pins[name]=pins[member]
                dest.chmod(stat.S_IMODE((current/name).stat().st_mode))
                continue
            else:
                if name in local_files:member=local_files[name]
                elif name.startswith('ui/'):member=name[3:]
                else:member='gateway/'+('open' if name=='abrir' else name)
                body=read(member)
                expected_pins[name]=pins[member]
            dest.write_bytes(body)
            mode=stat.S_IMODE((current/name).stat().st_mode) if (current/name).exists() else 0o600
            dest.chmod(mode)
    seal_stage(target,expected_pins)


def manager(action,expected=None):
    daily=action=='manager-daily'
    applied=False
    if daily and (not automatic() or not due(time.time(),last(MANAGER_LOG))):return
    require(action in ('manager-check','manager-apply','manager-daily'),'Unknown manager action')
    require(update_ready(),'Review the current installation before updating')
    old=os.readlink(C)
    require(re.fullmatch(r'rel\.[A-Za-z0-9]+',old) and not (D/old).is_symlink(),'Invalid current release')
    here=D/old
    inventory(here)
    current=(here/'versions').read_text().split(' · ')[0].removeprefix('UniFi Gateway ')
    version(current)
    channel='stable version'
    row=release_info()
    print('Installed manager · '+current,flush=True)
    if expected is not None:
        require(action=='manager-apply' and row is not None and row['tag_name']=='v'+expected,
                'The published version changed. Check again before installing.')
    if row is None:
        message='No '+channel+' published yet.'
    else:
        number=row['tag_name'][1:]
        if version(number)<=version(current):
            message='No newer '+channel+'.'
        elif version(number)[0]!=version(current)[0]:
            message='Manager '+number+' requires manual review.'
        elif action=='manager-check':
            message='Stable manager update available · '+number
        else:
            require(shutil.disk_usage(D).free>560*1024**2,'Not enough space for a recovery copy')
            print('Verifying '+channel+' · '+number,flush=True)
            with tempfile.TemporaryDirectory(prefix='.ucgf-manager.',dir=D.parent) as tmp:
                folder=Path(tmp)
                archive=download_manager(row,folder)
                target=folder/'payload'
                target.mkdir()
                stage_manager(here,archive,number,target)
                require(update_ready() and os.readlink(C)==old,'Installation changed during download')
                if daily:require(automatic(),'Automatic manager updates disabled')
                sp.run(['./manage','update',old],cwd=target,check=True)
            require((C/'versions').read_text().startswith('UniFi Gateway '+number+' · '),'Manager update not confirmed')
            message='Manager updated to '+number
            applied=True
    print(message,flush=True)
    if daily or applied:save_status(True,message,MANAGER_LOG)


def check(action, selected=None):
    require(action in ('check','apply','daily'),'Unknown action')
    require(selected is None or (selected in NAMES and action != 'daily'), 'Unknown update target')
    if action=='daily' and (not automatic() or not due(time.time(),last())):return
    require(update_ready(),'Pending operation or unmigrated local integration')
    old=os.readlink(C)
    require(re.fullmatch(r'rel\.[A-Za-z0-9]+',old) and not (D/old).is_symlink(),'Incorrect active version')
    here=D/old
    arch=(here/'architecture').read_text().strip()
    installed=versions((here/'versions').read_text(),store_only=store_only(here))
    require(arch in PLATFORMS,'Unsupported architecture')
    inventory(here)
    if not installed and selected is None:
        print('No stable apps to update. The store checks separately.')
        return
    if selected:
        require(selected in installed and selected in REGISTRY.members((here/'components').read_text().strip()),
                'App is not installed')
        installed={selected:installed[selected]}
    changes=[]
    errors=[]
    for app,prev in installed.items():
        if app.startswith('local:'):
            print(f'{app[6:]} · {prev} · updated with the manager',flush=True)
            continue
        try:
            art=metadata(app,arch)
            update=available(prev,art.release)
        except (ValueError,TypeError,KeyError,OSError,sp.SubprocessError,AttributeError,IndexError):
            if selected:raise
            errors.append(app)
            print(f'{app} · could not check this release', flush=True)
            continue
        print(f'{app} · local {prev} · stable {art.release} · '+('update available' if update else 'up to date'),flush=True)
        if update:changes.append(art)
    if action=='check':
        require(not errors,'Check updates for '+', '.join(errors))
        return
    if changes:
        require(shutil.disk_usage(D).free>560*1024**2,'Not enough space for a recovery copy')
        with tempfile.TemporaryDirectory(prefix='.ucgf-update.',dir=D.parent) as tmp:
            stage(here,changes,arch,Path(tmp),pending=None if selected else errors)
            changes=[item for item in changes if item.app not in errors]
            if changes:
                require(update_ready() and os.readlink(C)==old,'The installation changed during download')
                if action=='daily':require(automatic(),'Daily updates disabled')
                scope=REGISTRY.encode([item.app for item in changes])
                sp.run(['./manage','update',old,'',scope],cwd=tmp,check=True)
                active=versions((C/'versions').read_text())
                require(all(active.get(x.app)==x.release for x in changes),'App update not confirmed')
    if errors:
        done=', '.join(REGISTRY.labels[x.app]+' '+x.release for x in changes)
        pending=', '.join(REGISTRY.labels[app] for app in errors)
        # A later single-app retry does not replace this batch's receipt.
        raise PendingUpdates(('Updated '+done+' · ' if done else '')+'Could not verify '+pending)
    if not selected:
        save_status(True,','.join(f'{x.app} {x.release}' for x in changes) or 'up to date')

def pending_scope():
    """Recompute the original plan against the new live tree after a switch."""
    marker = D/'pending/previous'
    require(not marker.parent.is_symlink() and not marker.is_symlink() and
            marker.is_file() and marker.stat().st_size <= 256, 'Invalid pending release')
    old = marker.read_text().strip()
    require(re.fullmatch(r'rel\.[A-Za-z0-9]+', old) and not (D/old).is_symlink()
            and not (D/old).samefile(C), 'Invalid pending release')
    return restart_scope(D/old, C, separate_dns=True, resuming=True)


def main():
    try:
        if sys.argv[1]=='retain':retain_newer(C,Path.cwd())
        elif sys.argv[1]=='without':without_app(C,sys.argv[2],Path(sys.argv[3]))
        elif sys.argv[1]=='extend':extend(C,Path.cwd(),Path(sys.argv[2]))
        elif sys.argv[1]=='vendor-scope':
            print(vendor_scope(C,Path.cwd()))
        elif sys.argv[1]=='pending-scope':
            print(pending_scope())
        elif sys.argv[1]=='restart-scope':
            print(restart_scope(C,Path.cwd(),separate_dns=True))
        elif sys.argv[1]=='menu-only':
            print('yes' if menu_only(C,Path.cwd()) else 'no')
        elif sys.argv[1]=='manager-status':
            entry=last(MANAGER_LOG)
            if entry:
                print('Last manager check ·',time.strftime('%Y-%m-%d %H:%M:%S',time.localtime(entry['time'])),
                      '·',entry.get('summary','no details'))
        elif sys.argv[1]=='beta-technitium':
            technitium_beta(*sys.argv[2:])
        elif sys.argv[1]=='beta-zerotier':
            zerotier_beta(*sys.argv[2:])
        elif sys.argv[1] in ('beta-check','beta-run'):
            beta(*sys.argv[1:])
        elif sys.argv[1].startswith('manager-'):
            manager(*sys.argv[1:])
        elif sys.argv[1]=='status':
            entry=last()
            if entry:
                print('Last check ·',time.strftime('%Y-%m-%d %H:%M:%S',time.localtime(entry['time'])),
                      '·',entry.get('summary','no details'))
        else:check(*sys.argv[1:])
    except PendingUpdates as err:
        save_status(False,str(err)+' · check update')
        sys.exit(str(err))
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError,RecursionError,sp.SubprocessError,tarfile.TarError,zipfile.BadZipFile) as err:
        if sys.argv[1] in ('beta-zerotier','beta-technitium') and isinstance(err,sp.CalledProcessError):
            sys.exit(1)
        if sys.argv[1] in ('beta-check','beta-run','beta-zerotier','beta-technitium'):
            if isinstance(err,ValueError) and not isinstance(err,json.JSONDecodeError):
                sys.exit('Beta stopped · '+str(err))
            sys.exit('Beta stopped. Check connectivity, available memory and service status.')
        if sys.argv[1]=='manager-daily' and D.is_dir():save_status(False,'check manager update',MANAGER_LOG)
        if len(sys.argv)==2 and sys.argv[1] in ('apply','daily') and D.is_dir():save_status(False,'check update')
        if isinstance(err,ValueError) and not isinstance(err,json.JSONDecodeError):
            sys.exit('Update stopped · '+str(err))
        sys.exit('Update stopped. Check connectivity, free space and service status.')

if __name__=='__main__':
    from compat import restore_child_status
    restore_child_status()
    os.umask(0o077)
    main()
