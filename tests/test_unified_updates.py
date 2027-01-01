"""One public update setting, independent deadlines and exact installed app scope."""
import contextlib
import hashlib
import io
import itertools
import json
from pathlib import Path
import subprocess as sp
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import compat
from gateway import updates as up
import wizard

ROOT = Path(__file__).resolve().parents[1]
NETWORK = compat.NETWORK_APPS


def profiles():
    for count in range(1, len(compat.BUILTINS)+1):
        for keys in itertools.combinations(compat.REGISTRY.keys, count):
            yield compat.REGISTRY.encode(keys), keys


class StoreUpdates(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.base = self.root/'current'
        self.base.mkdir()
        for attr,path in [('D',self.root),('C',self.base)]:
            p = patch.object(up,attr,path)
            p.start()
            self.addCleanup(p.stop)
        for flag in ('autoupdate','manager-auto'):
            (self.root/flag).touch()

    def archive(self, versions=None, corrupt=None):
        self.target = self.root/'UniFi-App-Store-1.7.10.zip'
        data = compat.BUNDLED_VERSIONS if versions is None else versions
        source = {
            'ucg.py': b'VERSION = "1.7.10"', 'install.sh': b'version=1.7.10',
            'compat.py': ('BUNDLED_VERSIONS = '+json.dumps(data)+'\nraise SystemExit(90)').encode(),
            'router.py': b'menu', 'gateway/open': b'open', 'gateway/manage': b'manage',
            'gateway/updates.py': b'updates', 'helper/ucg-arm64': (ROOT/'helper/ucg-arm64').read_bytes()[:64],
        }
        for group in compat.APP_TEMPLATES.values():
            for filename in group:
                source['gateway/'+filename] = ('updated '+filename).encode()
        with zipfile.ZipFile(self.target,'w') as archive:
            root = self.target.stem+'/'
            manifest = ''
            for name, body in source.items():
                manifest += hashlib.sha256(body).hexdigest()+'  '+name+'\n'
                archive.writestr(root+name,body if name!=corrupt else b'corrupt')
            archive.writestr(root+'SHA256SUMS',manifest)

    def installation(self, scope, keys):
        folder = self.root/('old-'+scope)
        files = {'components':scope,'architecture':'arm64','manage':'old','updates.py':'old',
                 'open':'old','ui/router.py':'old','ui/ucg.py':'old','ui/install.sh':'old',
                 'ui/compat.py':'old'}
        parts = ['UniFi Gateway 1.7.9','arm64']
        for key in keys:
            if key in compat.BUNDLED_VERSIONS:
                parts.append('Local '+key+' 0.1.0')
            else:
                parts.append(up.KEYS[key]+'1.0.0')
                for file in up.NAMES[key]:
                    files[file] = 'original binary'
                if key=='adguard':
                    files['ucg-helper'] = 'old'
            for name in compat.APP_TEMPLATES[key]:
                files[('local/' if key in NETWORK else '')+name] = 'old'
        files['versions'] = ' · '.join(parts)+'\n'
        for name, body in files.items():
            f = folder/name
            f.parent.mkdir(parents=True,exist_ok=True)
            f.write_text(body)
        up.refresh_manifest(folder,files)
        return folder

    def test_two_digit_patch_updates_use_numeric_order(self):
        self.assertTrue(up.available('1.7.9','1.7.10'))
        self.assertFalse(up.available('1.7.10','1.7.9'))
        self.assertFalse(up.available('1.7.10','1.7.10'))

    def test_hash_original_and_staged_vendor_once_each(self):
        self.archive()
        installed=self.installation('tailscale',('tailscale',))
        with patch.object(up,'sha',wraps=up.sha) as digest:
            up.stage_manager(installed,self.target,'1.7.10',self.base)
        paths=[c.args[0] for c in digest.call_args_list]
        for root in (installed,self.base):
            for name in up.NAMES['tailscale']:
                self.assertEqual(paths.count(root/name),1)

    def test_changed_staged_binary_cannot_become_its_own_reference(self):
        self.archive()
        installed=self.installation('both',('adguard','tailscale'))
        stage_file=up.stage_app_file
        def intercept(source,name,target,**kwargs):
            stage_file(source,name,target,**kwargs)
            if name=='tailscale':
                (target/name).unlink()
                (target/name).write_bytes(b'changed during staging')
        with patch.object(up,'stage_app_file',side_effect=intercept):
            for op in ('upgrade','remove'):
                dest=self.root/op
                dest.mkdir()
                with self.subTest(op=op),self.assertRaisesRegex(ValueError,'Local file modified'):
                    if op=='upgrade':up.stage_manager(installed,self.target,'1.7.10',dest)
                    else:up.without_app(installed,'adguard',dest)
                self.assertEqual((installed/'tailscale').read_bytes(),b'original binary')
                up.inventory(installed)

    def test_generated_manifest_rejects_duplicate_entries(self):
        installed=self.installation('tailscale',('tailscale',))
        with self.assertRaises(ValueError):
            up.refresh_manifest(installed,['versions','versions'])
        up.inventory(installed)

    def test_vendor_update_checks_extracted_and_retained_files(self):
        installed=self.installation('tailscale',('tailscale',))
        archive=self.root/'vendor.tgz'
        binary=b'\x7fELF\x02\x01'+b'\0'*12+b'\xb7\0'+b'x'*131117
        with tarfile.open(archive,'w:gz') as package:
            for name in up.NAMES['tailscale']:
                entry=tarfile.TarInfo(name)
                entry.size=len(binary)
                package.addfile(entry,io.BytesIO(binary))
        artifact=up.Artifact('tailscale','1.2.0','',up.sha(archive),
                             {k:k for k in up.NAMES['tailscale']})
        def download(url,path,limit):path.write_bytes(archive.read_bytes())
        for change in (None,'tailscaled','manage'):
            dest=self.root/('new-'+str(change))
            dest.mkdir()
            def version(*args,**kw):
                if change:(dest/change).write_bytes(b'changed')
                return '1.2.0'
            with self.subTest(change=change),patch.object(up,'get',download),patch.object(up.sp,'check_output',version):
                if change:
                    with self.assertRaisesRegex(ValueError,'Local file modified'):
                        up.stage(installed,[artifact],'arm64',dest)
                else:
                    up.stage(installed,[artifact],'arm64',dest)
                    self.assertEqual(up.verified_entries(dest)['tailscale'],hashlib.sha256(binary).hexdigest())
                up.inventory(installed)

    def vendor_pair(self):
        old=self.installation('both',('adguard','tailscale')).rename(self.root/'rel.old')
        self.base.rmdir()
        self.base.symlink_to(old.name)
        (self.root/'enabled').touch()
        config=self.root/'agh/AdGuardHome.yaml'
        config.parent.mkdir()
        config.write_bytes(b'local settings')
        archives={}
        for app in ('adguard','tailscale'):
            body=io.BytesIO()
            with tarfile.open(fileobj=body,mode='w:gz') as package:
                for name in up.NAMES[app]:
                    binary=b'\x7fELF\x02\x01'+b'\0'*12+b'\xb7\0'+b'x'*64
                    entry=tarfile.TarInfo(name)
                    entry.size=len(binary)
                    package.addfile(entry,io.BytesIO(binary))
            archives[app]=body.getvalue()
        self.downloads=[]
        self.scopes=[]
        self.clock=1000
        self.failures={}
        def metadata(app,arch):
            if self.failures.get(app)=='metadata':raise OSError()
            return up.Artifact(app,'1.2.0',app,hashlib.sha256(archives[app]).hexdigest(),
                               {k:k for k in up.NAMES[app]})
        def get(app,path,limit):
            self.downloads.append(app)
            self.assertFalse(path.exists())
            error=self.failures.get(app)
            path.write_bytes(b'partial' if error else archives[app])
            if isinstance(error,int):raise sp.CalledProcessError(error,['curl'])
        def launch(args,**kw):
            if args[1]=='--check-config':
                self.assertEqual(Path(args[3]).read_bytes(),config.read_bytes())
                Path(args[3]).write_bytes(b'temporary check')
                if self.failures.get('config'):raise sp.CalledProcessError(1,args)
                return
            stage=Path(kw['cwd'])
            self.assertFalse((stage/'incoming.tar.gz').exists())
            self.assertEqual(args[-1],up.vendor_scope(self.base,stage))
            if self.failures.get('activation')=='failed':raise sp.CalledProcessError(1,args)
            if self.failures.get('activation')=='unchanged':return
            self.scopes.append(args[-1])
            new=stage.rename(self.root/('rel.new'+str(len(self.scopes))))
            self.base.unlink()
            self.base.symlink_to(new.name)
        def run(*args):
            with patch.object(up.sys,'argv',['updates.py',*args]),patch.object(up,'get',get), \
                    patch.object(up,'metadata',metadata),patch.object(up.sp,'run',launch), \
                    patch.object(up.sp,'check_output',return_value='1.2.0'), \
                    patch.object(up.time,'time',return_value=self.clock),contextlib.redirect_stdout(io.StringIO()):
                try:up.main()
                finally:
                    self.assertEqual(config.read_bytes(),b'local settings')
                    up.inventory(self.base)
        return run

    def test_daily_timeout_keeps_other_update_and_retries_only_pending_download(self):
        run=self.vendor_pair()
        self.failures['adguard']=28
        with self.assertRaisesRegex(SystemExit,'Updated Tailscale 1.2.0.*Could not verify AdGuard Home'):run('daily')
        self.assertEqual(self.scopes,['tailscale'])
        self.assertFalse(up.last()['ok'])
        self.assertIn('Updated Tailscale 1.2.0',up.last()['summary'])
        self.assertTrue(up.last()['summary'].endswith('· check update'))
        self.assertTrue(up.automatic())
        self.failures.clear()
        self.clock+=3599
        run('daily')
        self.assertEqual(self.downloads,['adguard','tailscale'])
        self.clock+=1
        run('daily')
        self.assertEqual(self.downloads,['adguard','tailscale','adguard'])
        self.assertEqual(self.scopes,['tailscale','adguard'])
        self.assertTrue(up.last()['ok'])
        self.assertEqual(up.remaining(self.clock,up.last()),86400)

    def test_manual_interruption_after_verified_app_preserves_opt_out(self):
        run=self.vendor_pair()
        for flag in ('autoupdate','manager-auto'):(self.root/flag).unlink()
        self.failures['tailscale']=18
        with self.assertRaisesRegex(SystemExit,'Updated AdGuard Home 1.2.0.*Could not verify Tailscale'):run('apply')
        self.assertEqual(self.scopes,['adguard'])
        self.assertFalse(up.automatic())
        self.failures.clear()
        run('apply')
        self.assertEqual(self.scopes,['adguard','tailscale'])
        self.assertEqual(self.downloads,['adguard','tailscale','tailscale'])
        self.assertFalse(up.automatic())

    def test_failed_downloads_do_not_prepare_or_hash_an_unused_copy(self):
        run=self.vendor_pair()
        self.failures={'adguard':28,'tailscale':22}
        with patch.object(up,'stage_app_file',wraps=up.stage_app_file) as copy, \
                patch.object(up,'seal_stage',wraps=up.seal_stage) as seal:
            with self.assertRaisesRegex(SystemExit,'Could not verify AdGuard Home, Tailscale'):run('daily')
            self.assertEqual(self.downloads,['adguard','tailscale'])
            self.assertEqual(self.scopes,[])
            self.assertEqual(up.remaining(self.clock,up.last()),3600)
            copy.assert_not_called()
            seal.assert_not_called()

    def test_download_errors_never_mask_integrity_storage_or_total_failure(self):
        run=self.vendor_pair()
        for errors in ({'tailscale':'bad checksum'},{'tailscale':23},{'adguard':28,'tailscale':22},
                       {'tailscale':28,'config':True},{'adguard':28,'activation':'failed'},
                       {'adguard':28,'activation':'unchanged'}):
            self.failures=errors
            with self.subTest(errors=errors),self.assertRaises(SystemExit):run('apply')
            self.assertEqual(self.scopes,[])
            self.assertFalse(up.last()['ok'])
            self.assertNotIn('Updated',up.last()['summary'])
            self.assertEqual(self.base.resolve(),self.root/'rel.old')

    def test_release_lookup_failure_records_partial_result(self):
        run=self.vendor_pair()
        self.failures['tailscale']='metadata'
        with self.assertRaisesRegex(SystemExit,'Updated AdGuard Home 1.2.0.*Could not verify Tailscale'):run('daily')
        self.assertEqual(self.scopes,['adguard'])
        self.assertIn('Tailscale',up.last()['summary'])
        self.assertFalse(up.last()['ok'])

    def test_incomplete_release_list_cannot_confirm_or_install_an_older_result(self):
        release=dict(tag_name='v1.7.10',draft=False,prerelease=False)
        newer=dict(release,tag_name='v1.7.11')
        for row in (None,{},dict(tag_name='v1.7.11',draft=False),dict(newer,draft=0),
                    dict(newer,prerelease=None),dict(newer,tag_name=''),dict(newer,tag_name=11)):
            with self.subTest(row=row),patch.object(up,'get',return_value=json.dumps([release,row])):
                with self.assertRaisesRegex(ValueError,'Incomplete GitHub release'):up.release_info()

    def test_incomplete_manager_check_retries_in_an_hour_without_deferring_app_checks(self):
        old=self.installation('tailscale',('tailscale',)).rename(self.root/'rel.old')
        self.base.rmdir()
        self.base.symlink_to(old.name)
        (self.root/'enabled').touch()
        current=dict(tag_name='v1.7.9',draft=False,prerelease=False)
        partial=dict(tag_name='v1.7.10',draft=False)
        with patch.object(up.sys,'argv',['updates.py','manager-daily']), \
                patch.object(up.time,'time',return_value=1000) as clock, \
                patch.object(up,'get',return_value=json.dumps([current,partial])) as fetch, \
                patch.object(up.sp,'run') as activate,contextlib.redirect_stdout(io.StringIO()):
            up.record(True,'up to date')
            apps=up.last()
            with self.assertRaisesRegex(SystemExit,'Incomplete GitHub release'):up.main()
            self.assertFalse(up.last(up.MANAGER_LOG)['ok'])
            clock.return_value+=3599
            self.assertEqual(up.schedule(),1)
            up.main()
            fetch.assert_called_once_with(up.RELEASES)
            clock.return_value+=1
            self.assertEqual(up.schedule(),'manager')
            fetch.return_value=json.dumps([current])
            up.main()
            self.assertEqual(fetch.call_count,2)
            self.assertEqual(up.remaining(clock.return_value,up.last(up.MANAGER_LOG)),86400)
            self.assertEqual(up.last(),apps)
            activate.assert_not_called()

    def test_release_updates_all_and_only_installed_apps(self):
        self.archive()
        self.assertEqual(up.bundled_versions((ROOT/'compat.py').read_bytes()),compat.BUNDLED_VERSIONS)
        for scope, keys in profiles():
            with self.subTest(scope=scope):
                installed = self.installation(scope,keys)
                target = self.root/scope
                target.mkdir()
                up.stage_manager(installed,self.target,'1.7.10',target)
                files = up.inventory(target)
                self.assertEqual((target/'components').read_text(),scope)
                self.assertEqual({x for x in files if x.startswith('local/')},
                                 {'local/'+f for k in keys if k in NETWORK for f in compat.APP_TEMPLATES[k]})
                self.assertFalse(any(x.startswith(('init','apps/')) for x in files))
                versions = up.versions((target/'versions').read_text())
                for key in keys:
                    if key in compat.BUNDLED_VERSIONS:
                        self.assertEqual(versions['local:'+key],compat.BUNDLED_VERSIONS[key])
                    if key in NETWORK:
                        for file in compat.APP_TEMPLATES[key]:
                            self.assertEqual((target/'local'/file).read_bytes(),(target/'ui/gateway'/file).read_bytes())
                    if key in up.NAMES:
                        self.assertEqual(versions[key],'1.0.0')
                        for file in up.NAMES[key]:
                            self.assertEqual((target/file).read_text(),'original binary')
                up.inventory(installed)

    def test_reject_incomplete_downgraded_or_major_bundled_versions_and_bad_bytes(self):
        installed = self.installation('stopliga',('stopliga',))
        for i, (data,corrupt) in enumerate([({},None),({'stopliga':'0.0.1'},None),
                ({'stopliga':'1.0.0'},None),({'stopliga':'invalid'},None),
                (None,'gateway/stopliga.service'),(None,'gateway/stopliga.py')]):
            self.archive(data,corrupt)
            dest = self.root/str(i)
            dest.mkdir()
            with self.subTest(data=data,corrupt=corrupt), self.assertRaises(ValueError):
                up.stage_manager(installed,self.target,'1.7.10',dest)
            up.inventory(installed)
        for body in (b'',b'{}',b'BUNDLED_VERSIONS = {"a":"1.0.0","a":"1.1.0"}',
                     b'BUNDLED_VERSIONS = {}\nBUNDLED_VERSIONS = {}'):
            with self.assertRaises(ValueError):up.bundled_versions(body)

    def test_interrupted_store_hides_updates_and_rollback_independently_of_apps(self):
        manager=(ROOT/'gateway/manage').read_text()
        script=manager[manager.index('doctor() {'):manager.index('panel_networks() {')]+r"""
D=$1 C=$1/current APPS=$2 ARCH=arm64 MODEL_ID=UCGFIBER UOS=6.0.19 NETWORK=11.1.61
marked(){ :; }
load_apps(){ :; }
preflight(){ :; }
menu_features(){ echo 'manager unified'; }
app_modes(){ :; }
connectivity(){ :; }
log(){ echo "· $*"; }
busy(){ :; }
panel_networks(){ :; }
has_ag(){ [[ $APPS != tailscale ]]; }
ip(){ :; }
doctor
"""
        (self.base/'ui').mkdir()
        (self.base/'ui/panel_access.py').touch()
        (self.base/'updates.py').touch()
        (self.root/'enabled').touch()
        marker=self.root/'pending'
        for state in ('clear','pending','broken-link','restored','interrupted-setup'):
            if state=='pending':marker.mkdir()
            if state=='broken-link':
                marker.rmdir()
                marker.symlink_to('missing')
            if state=='restored':marker.unlink()
            if state=='interrupted-setup':
                (self.root/'enabled').unlink()
                marker.mkdir()
            pending=state not in ('clear','restored')
            for apps,panel in (('both',True),('adguard',False),('tailscale',False)):
                (self.root/'panel.conf').write_text('configured' if panel else '')
                report=sp.check_output(['bash','-ec',script,'test',str(self.root),apps],
                                       text=True,env={'PATH':'/usr/bin:/bin'})
                facts=compat.Facts.parse(report)
                self.assertEqual(facts.update_pending,pending)
                self.assertEqual('Use status, update or repair.' in report,not pending)
                self.assertEqual(facts.panel_read_only,panel and pending)
                legacy=compat.Facts.parse(report.replace('UCG_UPDATE_PENDING=1\n',''))
                self.assertFalse(legacy.update_pending)
                self.assertIn('rollback',[a[1] for a in wizard.store_actions(legacy,True)[':maintenance'][1]])
                for offline in (False,True):
                    with self.subTest(state=state,apps=apps,offline=offline):
                        tools=wizard.store_actions(facts,offline)
                        actions={code for _,items in tools.values() for _,code,_ in items or []}
                        self.assertIn(':status',tools)
                        self.assertIn('repair',actions)
                        self.assertEqual('Repair needed' in tools[':maintenance'][0],pending)
                        self.assertEqual('rollback' in actions,not pending)
                        self.assertEqual('apps' in actions,not pending)
                        self.assertEqual('update' in actions,not pending and not offline)

    def test_every_profile_has_one_switch_and_exact_24_hour_deadline(self):
        for scope,keys in profiles():
            with self.subTest(scope=scope), patch.object(up.time,'time',return_value=2000) as clock:
                (self.base/'components').write_text(scope)
                up.record(True,'ok')
                up.record(True,'ok',up.MANAGER_LOG)
                clock.return_value+=86399
                self.assertEqual(up.schedule(),1)
                clock.return_value+=1
                self.assertEqual(up.schedule(),'both' if set(keys)&up.NAMES.keys() else 'manager')
                facts=compat.Facts('arm64',{},set(),True,apps=scope,manager_updates=True,
                                   unified_updates=True,updates=True,manager_auto=True,app_auto=True)
                tools=wizard.store_actions(facts,True)
                self.assertEqual(tools[':automatic'],('Automatic updates · On',None))
                self.assertNotIn(':updates',tools)
                self.assertIn('manager',[action for _,action,_ in tools[':maintenance'][1]])
                facts.unified_updates=False
                self.assertNotIn(':automatic',wizard.store_actions(facts,False))

    def test_disabled_or_mixed_flags_do_not_contact_providers(self):
        (self.base/'components').write_text('adguard+movistar+stopliga+tailscale')
        for flags in [('manager-auto',),('autoupdate',),('manager-auto','autoupdate')]:
            for flag in flags:(self.root/flag).unlink()
            with self.subTest(flags=flags),patch.object(up,'get') as fetch:
                self.assertEqual(up.schedule(),900)
                up.manager('manager-daily')
                up.check('daily')
                fetch.assert_not_called()
            for flag in flags:(self.root/flag).touch()

    def test_actual_switch_and_aliases_control_one_service_and_fail_closed(self):
        # Only the temporary directory and a simulated service manager are used here.
        source=(ROOT/'gateway/manage').read_text().replace('D=/data/ucg-fiber\n','D=$2\n')
        source=source.replace('exec 8>/run/ucg-fiber.updates.lock','exec 8>"$D/update.lock"')
        entry='\ncase "${1:-}" in\n    trial|exercise|'
        stub=r"""
UNITS=$D
lock(){ :; }
check_units(){ :; }
platform(){ :; }
verify_release(){ :; }
place(){ cp "$1" "$2"; }
flock(){ [[ $mode != busy ]]; }
mode=$3
systemctl(){
    echo "$*" >>"$D/events"
    [[ $1 != restart || $mode != fail ]]
}
"""
        self.assertIn(entry,source)
        source=source.replace(entry,stub+entry,1)
        (self.base/'components').write_text('movistar+stopliga')
        (self.root/'enabled').touch()
        for f in (self.root/'owner',self.base/'updates.service',self.root/'ucgf-updates.service'):f.write_text('# ucg-fiber-tools v1\n')
        for action,mode,expected in [('updates-off','ok',False),('updates-on','fail',False),
                ('manager-on','ok',True),('updates-off','busy',True),
                ('manager-off','ok',False),('updates-on','ok',True)]:
            result=sp.run(['bash','-s','--',action,str(self.root),mode],input=source,
                          capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode==0,mode=='ok',result.stdout+result.stderr)
            for flag in ('manager-auto','autoupdate'):
                self.assertEqual((self.root/flag).exists(),expected)
        events=(self.root/'events').read_text()
        self.assertEqual(events.count('restart ucgf-updates.service'),3)
        self.assertEqual(events.count('disable --now ucgf-updates.service'),3)
