#!/usr/bin/env python3
"""Update apps to stable versions independently of UniFi OS and the installer."""
from __future__ import annotations
import json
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

def schedule():
    """Choose due jobs without starting a gateway check for a sleeping channel."""
    flags=[('apps','autoupdate','last-update.json')]
    components=D/'current/components'
    if not components.is_file() or not {'movistar','stopliga'}.intersection(components.read_text().strip().split('+')):
        flags.append(('manager','manager-auto',MANAGER_LOG))
    now=time.time()
    delays={job:remaining(now,last(name)) for job,flag,name in flags if (D/flag).is_file()}
    ready=[job for job,delay in delays.items() if not delay]
    if ready:
        return ready[0] if len(ready)==1 else 'both'
    return min([900,*delays.values()])

def next_delay():
    plan=schedule()
    # A lock or temporary failure may leave a due job pending.
    return plan if isinstance(plan,int) else 60


if __name__=='__main__' and sys.argv[1:] in (['schedule'],['delay']):
    try:
        print(schedule() if sys.argv[1]=='schedule' else next_delay())
    except (OSError,ValueError,RecursionError):
        sys.exit('Cannot read the update schedule.')
    sys.exit(0)


import errno
import hashlib
import os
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
from compat import PLATFORMS,check_binary,REGISTRY,APP_TEMPLATES,sha256_file as sha
AGH_API='https://api.github.com/repos/AdguardTeam/AdGuardHome/releases/latest'
TS_BASE='https://pkgs.tailscale.com/stable/'
VERSION=r'(?:0|[1-9]\d{0,3})\.(?:0|[1-9]\d{0,3})\.(?:0|[1-9]\d{0,3})'
NAMES={'adguard':('AdGuardHome',),'tailscale':('tailscale','tailscaled')}
VENDOR_FILES=frozenset(name for binaries in NAMES.values() for name in binaries)
KEYS={'adguard':'AdGuard Home v','tailscale':'Tailscale '}
MANIFEST_LIMIT=256*1024

def require(ok,why):
    if not ok:raise ValueError(why)

def version(text):
    require(isinstance(text,str) and re.fullmatch(VERSION,text,re.ASCII),'Unstable or unrecognized version')
    return tuple(map(int,text.split('.')))

def versions(body):
    items=body.strip().split(' · ')
    parsed={}
    for part in items:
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
    if app=='adguard':
        info=json.loads(get(AGH_API))
        tag=info['tag_name']
        require(tag.startswith('v') and info.get('prerelease') is False and info.get('draft') is False,
                'No stable AdGuard Home release available')
        ver=tag[1:]
        version(ver)
        filename=f'AdGuardHome_linux_{PLATFORMS[arch].agh_arch}.tar.gz'
        asset,=[x for x in info['assets'] if x['name']==filename]
        url=f'https://github.com/AdguardTeam/AdGuardHome/releases/download/{tag}/{filename}'
        require(asset.get('browser_download_url')==url and asset.get('state')=='uploaded',
                'File differs from the official AdGuard Home release')
        digest=asset.get('digest') or ''
        require(digest.startswith('sha256:'),'Missing checksum published by GitHub')
        return Artifact(app,ver,url,validate_pin(digest[7:]),{'AdGuardHome':'AdGuardHome/AdGuardHome'})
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
                        shutil.copyfileobj(member,f,128*1024)
                require(dest.stat().st_size==entry.size,'Incomplete executable')
        require(len(created)==len(wanted),'Missing executable in the official package')
        for path in created:path.chmod(0o700)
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

def refresh_manifest(base,names):
    body=''.join(f'{sha(base/k)}  {k}\n' for k in names)
    tmp=base/'.SHA256SUMS.new'
    with tmp.open('x') as out:out.write(body)
    tmp.replace(base/'SHA256SUMS')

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

def without_app(installed, app, target):
    """Stage a verified release for the remaining apps, without copying user data."""
    files=inventory(installed)
    members=REGISTRY.members((installed/'components').read_text().strip())
    require(len(members)>1 and app in members, 'Installed apps changed. Reopen the menu.')
    keep=REGISTRY.encode([k for k in members if k!=app])
    omitted={'adguard':{'AdGuardHome','ucg-helper','adguard.service','dns.service','panel.service','panel.socket','lan.py'},
             'tailscale':{'tailscale','tailscaled','tailscale.service','ts_options.py'}}.get(
                 app,{f'local/{app}.py',f'local/{app}.service'})
    require(omitted.issubset(files),'Incomplete app installation')
    omitted.update(RETIRED_FILES)
    retained=[name for name in files if name not in omitted]
    require(target.is_dir() and not target.is_symlink() and not any(target.iterdir()),'Invalid staging directory')
    old=(installed/'versions').read_text().strip()
    prefix=KEYS.get(app,'Local '+app+' ')
    new=' · '.join(v for v in old.split(' · ') if not v.startswith(prefix))
    expected={k if k in NAMES else 'local:'+k for k in members if k!=app}
    require(set(versions(new))==expected and old!=new,'Version mismatch')
    for name in retained:
        if name in ('versions','components'):continue
        stage_app_file(installed,name,target)
    (target/'components').write_text(keep+'\n')
    (target/'versions').write_text(new+'\n')
    refresh_manifest(target,retained)
    inventory(target)


def extend(installed, incoming, target):
    """Build a combined release without replacing a running app or its data."""
    before, extra = inventory(installed), inventory(incoming)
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
        keys = set(versions(read(base,'versions')))
        require(keys == {k if k in NAMES else 'local:'+k for k in members}, 'App versions do not match selection')
        for k in members:
            require(set(NAMES.get(k,(f'local/{k}.py',f'local/{k}.service'))).issubset(names),
                    'Missing app files')
        require({'components','open','ui/install.sh','updates.py'}.issubset(names),'Update the manager before adding an app.')
    check_parts(installed,old,before)
    check_parts(incoming,new,extra)
    names = before + [k for k in extra if k not in before]
    require(not RETIRED_FILES.intersection(names),'Update the manager before adding an app.')
    require(target.is_dir() and not target.is_symlink() and not any(target.iterdir()),'Invalid staging directory')
    for name in names:
        if name in ('versions','components'):continue
        if name in before and name in extra:
            require(sha(installed/name)==sha(incoming/name),'Manager files differ. Update the manager first.')
        if name in before:
            stage_app_file(installed,name,target)
        else:
            (target/name).parent.mkdir(exist_ok=True,parents=True)
            shutil.copy2(incoming/name,target/name)
    (target/'components').write_text(combined+'\n')
    (target/'versions').write_text(' · '.join(first + second[2:])+'\n')
    refresh_manifest(target,names)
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


def restart_scope(installed, target, *, separate_dns=False):
    """Compare verified runtime files, including network apps. Unknown changes use a full restart."""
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
    if candidate < previous or previous[:2] not in ((1,4),(1,5),(1,6),(1,7)):
        return '@all'
    if previous[:2] != candidate[:2] and (previous[:2],candidate[:2]) != ((1,6),(1,7)):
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
    v1, v2 = versions(before), versions(after)
    expected = {key if key in NAMES else 'local:'+key for key in apps}
    if v1.keys() != expected or v2.keys() != expected or not set(apps) <= APP_TEMPLATES.keys():
        return '@all'
    # This file ships in every menu but is only launched by the AdGuard
    # dashboard unit. Older releases may not have a separate panel module.
    panel = 'ui/panel_access.py'
    if 'adguard' not in apps:
        changes.discard(panel)
    restart = []
    for app in apps:
        if app in NAMES:
            runtime = set(NAMES[app]) | set(APP_TEMPLATES[app])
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
        # The manager can restart the LAN watcher independently on the current
        # DNS layout. Older installations still need the probe migration and
        # service rendering. Keep menu-only queries conservative.
        if (separate_dns and app == 'adguard' and previous >= (1,7,3) and
                candidate[:2] == (1,7) and affected == {'lan.py'}):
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
    names=inventory(target)
    require(RETIRED_FILES.issubset(names) and all(
            (target/name).read_bytes()==b'# Retired in 1.4.26. Compatibility marker only.\n'
            for name in RETIRED_FILES),'Unexpected legacy files in update')
    for name in RETIRED_FILES:(target/name).unlink()
    refresh_manifest(target,[name for name in names if name not in RETIRED_FILES])


def retain_newer(installed,target):
    """Keep later vendor binaries when updating the installer from a pinned ZIP."""
    a=(installed/'versions').read_text()
    b=(target/'versions').read_text()
    declared=r'^UniFi Gateway (\d+\.\d+\.\d+) · '
    source,destination=(re.match(declared,v) for v in (a,b))
    if source and destination:
        require(version(destination[1])>=version(source[1]),
                'This installer is older than the installed version. Use the recovery menu to roll back')
    old=versions(a)
    new=versions(b)
    require(old.keys()==new.keys(),'Package apps do not match')
    drop_retired_files(target)
    keep=[app for app in new if version(old[app])>version(new[app])]
    require(all(app in KEYS for app in keep),'Update cannot downgrade a local service')
    if not keep:return
    names=inventory(target)
    prior=inventory(installed)
    for app in keep:
        for name in NAMES[app]:
            require(name in prior and name in names,'Missing verified binary')
            # Never write through an existing link, even when re-staging a package.
            with tempfile.TemporaryDirectory(dir=target) as folder:
                replacement=Path(folder)/name
                shutil.copy2(installed/name,replacement)
                replacement.replace(target/name)
        b=b.replace(KEYS[app]+new[app],KEYS[app]+old[app])
    (target/'versions').write_text(b)
    refresh_manifest(target,names)
    print('Newer installed versions were kept.')

def stage(current,changes,arch,target):
    names=inventory(current)
    excluded={name for artifact in changes for name in artifact.members}
    require(excluded.issubset(names),'This app is not part of this installation')
    for name in names:
        if name in excluded:continue
        stage_app_file(current,name,target,live_panel=False)
    body=(target/'versions').read_text()
    old=versions(body)
    for artifact in changes:
        key=KEYS[artifact.app]
        require(available(old[artifact.app],artifact.release),'Update is not newer')
        path=target/'incoming.tar.gz'
        get(artifact.url,path,96*1024**2)
        unpack(artifact,arch,path,target)
        path.unlink()
        body=body.replace(key+old[artifact.app],key+artifact.release)
        binary='AdGuardHome' if artifact.app=='adguard' else 'tailscale'
        out=sp.check_output([str(target/binary),'--version' if binary=='AdGuardHome' else 'version'],
                            stderr=sp.STDOUT,timeout=12,text=True)
        require(re.search(r'(?<![0-9.])'+re.escape(artifact.release)+r'(?![0-9.-])',out),
                'The binary does not match the published version')
    (target/'versions').write_text(body)
    refresh_manifest(target,names)
    if 'AdGuardHome' in excluded:
        with tempfile.TemporaryDirectory(dir=target) as test:
            yaml=Path(test)/'AdGuardHome.yaml'
            shutil.copy2(D/'agh/AdGuardHome.yaml',yaml)
            sp.run([str(target/'AdGuardHome'),'--check-config','-c',str(yaml),'-w',test],
                   check=True,stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=45)

def record(ok,message,name='last-update.json'):
    now=int(time.time())
    status={'time':now,'ok':ok,'summary':message}
    tmp=D/('.'+name+'.tmp')
    tmp.write_text(json.dumps(status))
    tmp.replace(D/name)

REPOSITORY='jcastro/unifi-app-store'
RELEASES='https://api.github.com/repos/'+REPOSITORY+'/releases?per_page=100'


def release_info(preview=False):
    """Select published numeric tags. Never execute a branch or a URL from metadata."""
    rows=json.loads(get(RELEASES))
    require(isinstance(rows,list),'Invalid GitHub release list')
    candidates={}
    for row in rows:
        if not isinstance(row,dict) or row.get('draft') is not False or row.get('prerelease') is not preview:
            continue
        tag=row.get('tag_name','')
        if not isinstance(tag,str) or not re.fullmatch('v'+VERSION,tag):continue
        candidates[version(tag[1:])]=row
    if not candidates:
        require(len(rows)<100,'No matching release in the first 100 results. Review GitHub.')
        return None
    return candidates[max(candidates)]


def download_manager(row,folder):
    tag=row['tag_name']
    require(re.fullmatch('v'+VERSION,tag),'Unexpected GitHub tag')
    name='UniFi-App-Store-'+tag[1:]+'.zip'
    base='https://github.com/'+REPOSITORY+'/releases/download/'+tag+'/'
    target=folder/name
    for filename,limit in ((name+'.sha256',1024),(name,32*1024**2)):
        matches=[a for a in row['assets'] if a.get('name')==filename]
        require(len(matches)==1,'Missing or duplicate release asset')
        asset=matches[0]
        require(asset.get('state')=='uploaded' and asset.get('browser_download_url')==base+filename
                and 0<asset['size']<=limit,'Unexpected GitHub asset')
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
            require(digest==expected,'Manager ZIP checksum mismatch')
    return target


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


def stage_manager(current,archive,number,target):
    """Use only the installed component set. Keep vendor executables byte-for-byte."""
    version(number)
    files=[name for name in inventory(current) if name not in RETIRED_FILES]
    required={'versions','components','architecture','manage','updates.py','ui/install.sh','ui/ucg.py','ui/router.py','open'}
    require(required.issubset(files),'Incomplete installed manager')
    arch=(current/'architecture').read_text().strip()
    require(arch in PLATFORMS,'Unknown gateway architecture')
    apps=REGISTRY.members((current/'components').read_text().strip())
    before=(current/'versions').read_text().strip().split(' · ')
    require(set(apps)<=NAMES.keys() and set(versions(' · '.join(before)))==set(apps),
            'Use a reviewed installer for custom apps')
    require(not any(target.iterdir()),'Manager staging directory is not empty')
    vendor={name for app in apps for name in NAMES[app]}
    require(vendor.issubset(files),'Missing installed vendor binaries')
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
        read('compat.py')
        # A previous installation may predate the embedded setup templates.
        for group in APP_TEMPLATES.values():
            for template in group:
                member='gateway/'+template
                if member in pins and 'ui/'+member not in files:
                    files.append('ui/'+member)
        for name in files:
            dest=target/name
            if name in vendor or name in ('architecture','components'):
                stage_app_file(current,name,target)
                continue
            dest.parent.mkdir(parents=True,exist_ok=True)
            if name=='versions':
                body=(' · '.join(['UniFi Gateway '+number,*before[1:]])+'\n').encode()
            elif name=='ucg-helper':
                member='helper/ucg-'+arch
                stage_helper(release,prefix+member,dest,arch,pins[member])
                dest.chmod(stat.S_IMODE((current/name).stat().st_mode))
                continue
            elif name.startswith('ui/'):
                body=read(name[3:])
            else:
                body=read('gateway/'+('open' if name=='abrir' else name))
            dest.write_bytes(body)
            mode=stat.S_IMODE((current/name).stat().st_mode) if (current/name).exists() else 0o600
            dest.chmod(mode)
    refresh_manifest(target,files)
    inventory(target)


def manager(action,expected=None):
    daily=action=='manager-daily'
    if daily and (not (D/'manager-auto').is_file() or not due(time.time(),last(MANAGER_LOG))):return
    require(action in ('manager-check','manager-apply','manager-preview','manager-daily'),'Unknown manager action')
    require((D/'enabled').is_file() and not (D/'pending').exists() and not (D/'site-dns').exists(),
            'Review the current installation before updating')
    old=os.readlink(C)
    require(re.fullmatch(r'rel\.[A-Za-z0-9]+',old) and not (D/old).is_symlink(),'Invalid current release')
    here=D/old
    inventory(here)
    current=(here/'versions').read_text().split(' · ')[0].removeprefix('UniFi Gateway ')
    version(current)
    preview=action=='manager-preview'
    channel='pre-release' if preview else 'stable version'
    row=release_info(preview)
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
                require(os.readlink(C)==old and (D/'enabled').is_file(),'Installation changed during download')
                if daily:require((D/'manager-auto').is_file(),'Automatic manager updates disabled')
                sp.run(['./manage','update',old],cwd=target,check=True)
            require((C/'versions').read_text().startswith('UniFi Gateway '+number+' · '),'Manager update not confirmed')
            message='Manager updated to '+number
    print(message,flush=True)
    if daily:record(True,message,MANAGER_LOG)


def check(action, selected=None):
    require(action in ('check','apply','daily'),'Unknown action')
    require(selected is None or (selected in NAMES and action != 'daily'), 'Unknown update target')
    if action=='daily' and (not (D/'autoupdate').is_file() or not due(time.time(),last())):return
    require((D/'enabled').is_file() and not (D/'pending').exists() and not (D/'site-dns').exists(),
            'Pending operation or unmigrated local integration')
    old=os.readlink(C)
    require(re.fullmatch(r'rel\.[A-Za-z0-9]+',old) and not (D/old).is_symlink(),'Incorrect active version')
    here=D/old
    arch=(here/'architecture').read_text().strip()
    installed=versions((here/'versions').read_text())
    require(arch in PLATFORMS,'Unsupported architecture')
    inventory(here)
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
            stage(here,changes,arch,Path(tmp))
            require(os.readlink(C)==old,'The installation changed during download')
            if action=='daily':require((D/'autoupdate').is_file(),'Daily updates disabled')
            scope=REGISTRY.encode([item.app for item in changes])
            sp.run(['./manage','update',old,'',scope],cwd=tmp,check=True)
    require(not errors,'Check updates for '+', '.join(errors))
    if not selected:
        record(True,','.join(f'{x.app} {x.release}' for x in changes) or 'up to date')

if __name__=='__main__':
    os.umask(0o077)
    try:
        if sys.argv[1]=='retain':retain_newer(C,Path.cwd())
        elif sys.argv[1]=='without':without_app(C,sys.argv[2],Path(sys.argv[3]))
        elif sys.argv[1]=='extend':extend(C,Path.cwd(),Path(sys.argv[2]))
        elif sys.argv[1]=='vendor-scope':
            print(vendor_scope(C,Path.cwd()))
        elif sys.argv[1]=='restart-scope':
            print(restart_scope(C,Path.cwd(),separate_dns=True))
        elif sys.argv[1]=='menu-only':
            print('yes' if menu_only(C,Path.cwd()) else 'no')
        elif sys.argv[1]=='manager-status':
            entry=last(MANAGER_LOG)
            if entry:
                print('Last manager check ·',time.strftime('%Y-%m-%d %H:%M:%S',time.localtime(entry['time'])),
                      '·',entry.get('summary','no details'))
        elif sys.argv[1].startswith('manager-'):
            manager(*sys.argv[1:])
        elif sys.argv[1]=='status':
            entry=last()
            if entry:
                print('Last check ·',time.strftime('%Y-%m-%d %H:%M:%S',time.localtime(entry['time'])),
                      '·',entry.get('summary','no details'))
        else:check(*sys.argv[1:])
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError,sp.SubprocessError,tarfile.TarError,zipfile.BadZipFile) as err:
        if sys.argv[1]=='manager-daily' and D.is_dir():record(False,'check manager update',MANAGER_LOG)
        if len(sys.argv)==2 and sys.argv[1] in ('apply','daily') and D.is_dir():record(False,'check update')
        if isinstance(err,ValueError) and not isinstance(err,json.JSONDecodeError):
            sys.exit('Update stopped · '+str(err))
        sys.exit('Update stopped. Check connectivity, free space and service status.')
