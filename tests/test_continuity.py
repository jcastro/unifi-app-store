"""Compatible upgrades, route selection and expiry without an account."""
import contextlib
import errno
from itertools import combinations
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from gateway import ts_options as ts, updates as up
from test_options import prefs

class SafeRelease(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.old=Path(tmp.name)/'installed'
        self.new=Path(tmp.name)/'target'
        self.names=['architecture','components','manage','versions','updates.service','on-boot','open',
            'tailscale','tailscaled','tailscale.service','ts_options.py','AdGuardHome','ucg-helper',
            'adguard.service','dns.service','panel.socket','panel.service','lan.py','updates.py','ui/router.py','ui/install.sh']
        for d,tag in [(self.old,'1.4.0'),(self.new,'1.4.1')]:
            (d/'ui').mkdir(parents=True)
            for name in self.names:(d/name).write_text(name)
            (d/'components').write_text('both\n')
            (d/'versions').write_text('UniFi Gateway '+tag+' · arm64 · AdGuard Home v1.0.3 · Tailscale 1.106.6')
            up.refresh_manifest(d,self.names)
    def replace(self,name,value):
        (self.new/name).write_text(value)
        up.refresh_manifest(self.new,self.names)

    def test_only_immutable_files_can_share_storage(self):
        stage=self.old.parent/'stage'
        stage.mkdir()
        for name in self.names:
            up.stage_app_file(self.old,name,stage)
            self.assertEqual((self.old/name).samefile(stage/name),
                             name in ('ucg-helper','AdGuardHome','tailscale','tailscaled'),name)
        with self.assertRaises(ValueError):
            up.stage_app_file(self.old,'tailscale',stage)
        (self.old/'tailscale').unlink()
        self.assertEqual((stage/'tailscale').read_text(),'tailscale')

    def test_link_fallback_and_unexpected_storage_errors(self):
        stage=self.old.parent/'stage'
        with patch.object(up.os,'link',side_effect=OSError(errno.EXDEV,'cross-device')):
            up.stage_app_file(self.old,'tailscaled',stage)
            self.assertFalse((self.old/'tailscaled').samefile(stage/'tailscaled'))
            with self.assertRaises(OSError):
                up.stage_app_file(self.old,'ucg-helper',stage)
        with patch.object(up.os,'link',side_effect=OSError(errno.EIO,'disk error')):
            with self.assertRaises(OSError):
                up.stage_app_file(self.old,'AdGuardHome',stage)
            self.assertFalse((stage/'AdGuardHome').exists())

    def test_retain_newer_does_not_overwrite_linked_executables(self):
        self.replace('versions',(self.new/'versions').read_text().replace('v1.0.3','v1.0.2'))
        self.replace('AdGuardHome','older binary')
        saved=self.new.parent/'backup'
        up.os.link(self.new/'AdGuardHome',saved)
        with contextlib.redirect_stdout(io.StringIO()):
            up.retain_newer(self.old,self.new)
        self.assertEqual(saved.read_text(),'older binary')
        self.assertEqual((self.new/'AdGuardHome').read_text(),'AdGuardHome')
        up.inventory(self.new)

    def test_only_ui_and_check_programs(self):
        for name in ('ui/router.py','ui/install.sh','manage','updates.py','ts_options.py','open'):
            self.replace(name,'checked change')
            self.assertTrue(up.menu_only(self.old,self.new),name)
    def test_menu_check_hashes_each_file_once_per_pass(self):
        with patch.object(up,"sha",wraps=up.sha) as digest:
            self.assertTrue(up.menu_only(self.old,self.new))
            self.assertCountEqual([c.args[0] for c in digest.call_args_list],
                                  [p/name for p in (self.old,self.new) for name in self.names])
        (self.new/"tailscale").write_text("new contents")
        with self.assertRaisesRegex(ValueError,"modified"):
            up.menu_only(self.old,self.new)

    def test_service_changes_need_restart(self):
        for name in ('tailscaled','tailscale','AdGuardHome','ucg-helper','components','architecture','lan.py',
                     'adguard.service','tailscale.service','updates.service','dns.service','panel.socket','panel.service','on-boot'):
            self.replace(name,'different')
            self.assertFalse(up.menu_only(self.old,self.new),name)
            self.replace(name,(self.old/name).read_text())
    def test_vendor_version_change(self):
        self.replace('versions',(self.new/'versions').read_text().replace('1.106.6','1.106.8'))
        self.assertFalse(up.menu_only(self.old,self.new))
    def test_catalog_upgrade_keeps_unchanged_vendor_services_running(self):
        for before, after, expected in (('1.6.1','1.7.0',True), ('1.7.0','1.7.1',True),
                                        ('1.7.1','1.7.2',True), ('1.7.2','1.7.3',True),
                                        ('1.5.4','1.7.0',False), ('1.7.0','1.8.0',False),
                                        ('1.7.0','1.6.1',False)):
            for root, number in ((self.old,before),(self.new,after)):
                (root/'components').write_text('both\n')
                (root/'versions').write_text(f'UniFi Gateway {number} · arm64 · AdGuard Home v1.0.3 · Tailscale 1.106.6\n')
                up.refresh_manifest(root,self.names)
            self.assertEqual(up.menu_only(self.old,self.new),expected,(before,after))
            self.replace('dns.service','new DNS unit')
            self.assertFalse(up.menu_only(self.old,self.new))
            self.replace('dns.service','dns.service')
    def test_missing_live_network_app_files_prevent_hot_switch(self):
        for root,number in ((self.old,'1.6.1'),(self.new,'1.7.0')):
            (root/'components').write_text('adguard+stopliga+tailscale\n')
            (root/'versions').write_text(f'UniFi Gateway {number} · arm64 · AdGuard Home v1.0.3 · Tailscale 1.106.6 · Local stopliga 0.1.1\n')
            up.refresh_manifest(root,self.names)
        self.assertFalse(up.menu_only(self.old,self.new))

    def network_installation(self):
        self.names.extend(['local/'+name for app in ('movistar','stopliga')
                           for name in up.APP_TEMPLATES[app]])
        for root,manager in ((self.old,'1.6.1'),(self.new,'1.7.0')):
            (root/'local').mkdir()
            for name in self.names:
                if name.startswith('local/'):(root/name).write_text(name)
            (root/'components').write_text('adguard+movistar+stopliga+tailscale\n')
            (root/'versions').write_text(
                f'UniFi Gateway {manager} · arm64 · AdGuard Home v1.0.3 · Tailscale 1.106.6'
                ' · Local movistar 0.2.1 · Local stopliga 0.1.1\n')
            up.refresh_manifest(root,self.names)

    def test_dashboard_code_belongs_only_to_adguard(self):
        self.network_installation()
        self.names.append('ui/panel_access.py')
        (self.old/'ui/panel_access.py').write_text('old dashboard')
        up.refresh_manifest(self.old,self.names)
        self.replace('ui/panel_access.py','new dashboard')
        self.assertEqual(up.restart_scope(self.old,self.new),'adguard')
        self.replace('local/movistar.py','new network app')
        self.replace('local/stopliga.py','new policy app')
        self.replace('ts_options.py','on-demand settings')
        self.assertEqual(up.restart_scope(self.old,self.new),'adguard+movistar+stopliga')

    def test_unused_dashboard_does_not_restart_tailscale(self):
        self.names=['architecture','components','manage','versions','updates.service','on-boot','open',
                    'tailscale','tailscaled','tailscale.service','ts_options.py','updates.py','ui/panel_access.py']
        for root in (self.old,self.new):
            (root/'components').write_text('tailscale')
            (root/'versions').write_text('UniFi Gateway 1.7.1 · arm64 · Tailscale 1.106.6')
            (root/'ui/panel_access.py').write_text(root.name)
            up.refresh_manifest(root,self.names)
        self.assertEqual(up.restart_scope(self.old,self.new),'@none')

    def test_hot_manager_update_with_active_network_apps(self):
        self.network_installation()
        self.replace('manage','updated manager')
        self.assertEqual(up.restart_scope(self.old,self.new),'@none')
        self.replace('versions',(self.new/'versions').read_text().replace('0.1.1\n','0.1.2\n'))
        self.assertEqual(up.restart_scope(self.old,self.new),'stopliga')
        self.replace('on-boot','new recovery script')
        self.assertEqual(up.restart_scope(self.old,self.new),'@all')

    def test_only_compatible_lan_code_can_reload_separately(self):
        self.network_installation()
        def revision(root,number):
            file=root/'versions'
            file.write_text('UniFi Gateway '+number+' · '+file.read_text().split(' · ',1)[1])
            up.refresh_manifest(root,self.names)
        def scope():
            return up.restart_scope(self.old,self.new,separate_dns=True)
        revision(self.old,'1.7.2')
        revision(self.new,'1.7.4')
        self.replace('lan.py','modified policy watcher')
        self.assertEqual(scope(),'adguard')
        revision(self.old,'1.7.3')
        self.assertEqual(scope(),'@none')
        self.assertFalse(up.menu_only(self.old,self.new))
        self.replace('local/stopliga.py','new policy app')
        self.assertEqual(scope(),'stopliga')
        for name in ('dns.service','adguard.service','AdGuardHome','ucg-helper','panel.service'):
            self.replace(name,'modified component')
            self.assertEqual(scope(),'adguard+stopliga')
            self.replace(name,(self.old/name).read_text())
        self.replace('versions',(self.new/'versions').read_text().replace('v1.0.3','v1.0.4'))
        self.assertEqual(scope(),'adguard+stopliga')

    def test_runtime_changes_are_scoped_for_every_combination(self):
        self.network_installation()
        runtime={'adguard':'lan.py','movistar':'local/movistar.service',
                 'stopliga':'local/stopliga.py','tailscale':'tailscaled'}
        for size in range(1,len(runtime)+1):
            for keys in combinations(runtime,size):
                with self.subTest(keys=keys):
                    for key,path in runtime.items():
                        (self.new/path).write_text(path+(' changed' if key in keys else ''))
                    up.refresh_manifest(self.new,self.names)
                    expected='@all' if size==len(runtime) else up.REGISTRY.encode(keys)
                    self.assertEqual(up.restart_scope(self.old,self.new),expected)

    def test_unrelated_or_unverified_runtime_cannot_use_partial_restart(self):
        self.network_installation()
        self.replace('ucg-helper','new dashboard')
        self.assertEqual(up.restart_scope(self.old,self.new),'adguard')
        (self.new/'local/stopliga.py').write_text('changed after packaging')
        with self.assertRaisesRegex(ValueError,'modified'):
            up.restart_scope(self.old,self.new)
        self.replace('components','adguard+movistar+tailscale\n')
        self.assertEqual(up.restart_scope(self.old,self.new),'@all')

    def test_passive_app_templates_only(self):
        extra=['ui/gateway/stopliga.py','ui/gateway/stopliga.service']
        (self.new/'ui/gateway').mkdir()
        for name in extra:(self.new/name).write_text('new template')
        up.refresh_manifest(self.new,self.names+extra)
        self.assertTrue(up.menu_only(self.old,self.new))
        (self.old/'ui/gateway').mkdir()
        for name in extra:(self.old/name).write_text('previous template')
        up.refresh_manifest(self.old,self.names+extra)
        self.assertTrue(up.menu_only(self.old,self.new))
        up.refresh_manifest(self.new,self.names)
        self.assertFalse(up.menu_only(self.old,self.new))
        (self.new/'local').mkdir()
        (self.new/'local/stopliga.py').write_text('live')
        up.refresh_manifest(self.new,self.names+extra+['local/stopliga.py'])
        self.assertFalse(up.menu_only(self.old,self.new))
    def test_prevent_manager_downgrade(self):
        self.assertFalse(up.menu_only(self.new,self.old))
        with self.assertRaisesRegex(ValueError,'older'):up.retain_newer(self.new,self.old)
    def test_reject_partial_manifest(self):
        up.refresh_manifest(self.new,[n for n in self.names if n!='tailscaled'])
        self.assertFalse(up.menu_only(self.old,self.new))
        up.refresh_manifest(self.old,[n for n in self.names if n!='tailscaled'])
        self.assertFalse(up.menu_only(self.old,self.new))
    def test_untracked_change(self):
        (self.old/'tailscaled').write_text('unexpected change')
        with self.assertRaisesRegex(ValueError,'modified'):up.menu_only(self.old,self.new)
    def test_manifest_paths_must_be_unique_and_canonical(self):
        body=(self.old/'SHA256SUMS').read_text()
        for alias in ('manage','./manage','ui/./router.py','ui//router.py','/other','ui/../manage',
                      'ui/','SHA256SUMS'):
            with self.subTest(alias=alias),self.assertRaisesRegex(ValueError,'file reference'):
                up.parse_manifest(body+'a'*64+'  '+alias+'\n')
    def test_manifest_and_directories_must_not_be_symlinks(self):
        for name in ('ui','SHA256SUMS'):
            original=self.old/name
            alias=self.old/(name+'.bak')
            original.rename(alias)
            original.symlink_to(alias.name)
            with self.assertRaises(ValueError):up.inventory(self.old)
            original.unlink()
            alias.rename(original)
        with patch.object(up,'MANIFEST_LIMIT',32),self.assertRaises(ValueError):
            up.inventory(self.old)
    def test_malformed_status(self):
        status=self.old/'last-update.json'
        with patch.object(up,'D',self.old):
            for bad in ('{','[]','{}','{"time":true}', '{"time":5,"ok":"yes"}','{"time":-1,"ok":true}'):
                status.write_text(bad)
                self.assertEqual(up.last(),{})
            entry={'time':100,'ok':True,'summary':'OK'}
            status.write_text(json.dumps(entry))
            self.assertEqual(up.last(),entry)
    def test_exact_deadlines(self):
        for span,ok in ((86400,True),(3600,False)):
            data={'time':50,'ok':ok}
            self.assertEqual(up.remaining(50.5,data),span)
            self.assertEqual(up.remaining(span+49.95,data),1)
            self.assertEqual(up.remaining(span+50,data),0)
            self.assertEqual(up.remaining(40,data),0)
        for obj in [True,None,[],{'time':False,'ok':True},{'time':0,'ok':'x'}]:
            self.assertTrue(up.due(45,obj))

class Routing(unittest.TestCase):
    def test_local_status_omits_peers_and_falls_back_on_older_clients(self):
        status={"BackendState":"Running","Self":{"Online":True,"ExitNodeOption":True}}
        for legacy in (False,True):
            responses=([ValueError("old client")] if legacy else [])+[json.dumps(status),json.dumps(prefs())]
            with patch.object(ts,"ts",side_effect=responses) as run:
                result=ts.check()
                self.assertTrue(result["online"] and result["exit_ready"])
                expected=[("status","--json","--peers=false")]
                if legacy:expected.append(("status","--json"))
                self.assertEqual([x.args for x in run.call_args_list],expected+[("debug","prefs")])

    def test_both_connector_formats(self):
        for k,v in [('AdvertiseConnector',True),('AppConnector',{'Advertise':True}),('AppConnector','unknown'),
                    ('AppConnector',{'Advertise':'false'}),('NetfilterMode',False)]:
            self.assertFalse(ts.public('Running',prefs(**{k:v}))['protected'])
        self.assertTrue(ts.public('Running',prefs(AppConnector={'Advertise':False}))['protected'])
    def test_report_active_and_fallback(self):
        status={'BackendState':'Running','Self':{'Online':True,'ExitNodeOption':True,
               'PrimaryRoutes':['10.24.0.0/23'],'KeyExpiry':'2099-01-01','ID':'DO_NOT_PRINT'},
               'Peer':{'NOT_IN_REPORT':{'Online':True}}}
        options=prefs(ShieldsUp=False,AdvertiseRoutes=['10.24.0.0/23','192.168.0.0/24','0.0.0.0/0','::/0'])
        with contextlib.redirect_stdout(io.StringIO()) as out,patch.object(ts,'ts',side_effect=[json.dumps(status),json.dumps(options)]),patch.object(ts,'run',return_value=''):
            ts.report()
        txt=out.getvalue()
        self.assertIn('10.24.0.0/23 · primary',txt)
        self.assertIn('192.168.0.0/24 · primary status unconfirmed',txt)
        self.assertIn('approved',txt)
        self.assertIn('No default IPv6 route',txt)
        self.assertIn('key expires',txt)
        for marker in ('EXCLUDED','NOT_IN_REPORT','DO_NOT_PRINT'):self.assertNotIn(marker,txt)
    def test_report_no_false_confirmation(self):
        status={'BackendState':'Running','Self':{}}
        options=prefs(ShieldsUp=False,AdvertiseRoutes=['0.0.0.0/0','::/0'],AutoUpdate={'Apply':True})
        with contextlib.redirect_stdout(io.StringIO()) as out,patch.object(ts,'ts',side_effect=[json.dumps(status),json.dumps(options)]),patch.object(ts,'run',return_value='default dev eth0'):
            ts.report()
        self.assertNotIn('approved',out.getvalue())
        self.assertNotIn('No default IPv6 route',out.getvalue())
        self.assertIn('pending',out.getvalue())
        self.assertIn('updater',out.getvalue())


class ManagerUpdates(unittest.TestCase):
    def setUp(self):
        import hashlib
        import zipfile
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.data=self.root/'data'
        self.old=self.data/'rel.old'
        (self.old/'ui').mkdir(parents=True)
        self.current=self.data/'current'
        self.current.symlink_to(self.old.name)
        (self.data/'enabled').touch()
        (self.data/'manager-auto').touch()
        for key,value in [('D',self.data),('C',self.current)]:
            p=patch.object(up,key,value)
            p.start()
            self.addCleanup(p.stop)
        files={'architecture':'arm64','components':'adguard','versions':'UniFi Gateway 1.4.14 · arm64 · AdGuard Home v1.2.3',
               'manage':'old','updates.py':'old','ui/ucg.py':'old','ui/router.py':'old','ui/install.sh':'old',
               'open':'old','AdGuardHome':'installed'}
        for name,body in files.items():(self.old/name).write_text(body)
        up.refresh_manifest(self.old,files)
        self.archive=self.root/'UniFi-App-Store-1.4.15.zip'
        source={'ucg.py':'VERSION = "1.4.15"','install.sh':'version=1.4.15',
                'compat.py':'OS_VERSION = "6.0.19"\nNETWORK_VERSION = "11.1.61"',
                'gateway/manage':'new','gateway/open':'new','gateway/updates.py':'new','router.py':'new'}
        with zipfile.ZipFile(self.archive,'w') as bundle:
            manifest=''
            for name,body in source.items():
                bundle.writestr(self.archive.stem+'/'+name,body)
                manifest+=hashlib.sha256(body.encode()).hexdigest()+'  '+name+'\n'
            bundle.writestr(self.archive.stem+'/SHA256SUMS',manifest)
        self.row=dict(tag_name='v1.4.15',draft=False,prerelease=False,assets=[])
        pin=self.root/(self.archive.name+'.sha256')
        pin.write_text(up.sha(self.archive)+'  '+self.archive.name+'\n')
        for path in (pin,self.archive):
            url='https://github.com/'+up.REPOSITORY+'/releases/download/v1.4.15/'+path.name
            self.row['assets'].append(dict(name=path.name,state='uploaded',digest='sha256:'+up.sha(path),
                                           browser_download_url=url,size=path.stat().st_size))
        self.rows=[self.row,dict(self.row,prerelease=True,tag_name='v1.4.19'),
                   dict(self.row,draft=True,tag_name='v1.6.1'),dict(self.row,tag_name='v1.4.9')]

    def fetch(self,url,path=None,maximum=None):
        if path is None:
            self.assertEqual(url,up.RELEASES)
            return json.dumps(self.rows)
        path.write_bytes((self.root/path.name).read_bytes())

    def test_only_stable_unless_explicit(self):
        with patch.object(up,'get',self.fetch):
            self.assertEqual(up.release_info()['tag_name'],'v1.4.15')
            self.assertEqual(up.release_info(True)['tag_name'],'v1.4.19')
            self.rows=self.rows[1:3]
            self.assertIsNone(up.release_info())
            with patch.object(up.sp,'run') as deploy:
                up.manager('manager-daily')
                deploy.assert_not_called()

    def test_each_asset_is_hashed_once_and_both_pins_must_match(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(up,'get',self.fetch), \
                patch.object(up,'sha',wraps=up.sha) as digest:
            target=up.download_manager(self.row,Path(tmp))
            self.assertEqual([c.args[0].name for c in digest.call_args_list],
                             [target.name+'.sha256',target.name])
            checksum=self.root/(target.name+'.sha256')
            checksum.write_text('a'*64+'  '+target.name+'\n')
            self.row['assets'][0]['digest']='sha256:'+up.sha(checksum)
            with self.assertRaisesRegex(ValueError,'checksum mismatch'):
                up.download_manager(self.row,Path(tmp))

    def test_oversized_archive_manifest_is_rejected_before_staging(self):
        import zipfile
        target=self.data/'next'
        target.mkdir()
        with zipfile.ZipFile(self.archive,'w',compression=zipfile.ZIP_DEFLATED) as bundle:
            bundle.writestr(self.archive.stem+'/SHA256SUMS',b'A'*(up.MANIFEST_LIMIT+1))
        with self.assertRaisesRegex(ValueError,'Oversized'):
            up.stage_manager(self.old,self.archive,'1.4.15',target)
        self.assertEqual(list(target.iterdir()),[])

    def test_staged_manager_keeps_app_and_rechecks_after_24_hours(self):
        def apply(args,cwd,check):
            self.assertEqual(args,['./manage','update','rel.old'])
            self.assertTrue(check)
            folder=Path(cwd)
            up.inventory(folder)
            self.assertEqual((folder/'AdGuardHome').read_text(),'installed')
            self.assertEqual((folder/'manage').read_text(),'new')
            self.assertIn('AdGuard Home v1.2.3',(folder/'versions').read_text())
            self.assertFalse((folder/'init.yaml').exists())
            folder.rename(self.data/'rel.new')
            self.current.unlink()
            self.current.symlink_to('rel.new')
        with patch.object(up,'get',side_effect=self.fetch) as get,patch.object(up.sp,'run',side_effect=apply) as run, \
             patch.object(up.time,'time',return_value=1000) as now,contextlib.redirect_stdout(io.StringIO()):
            up.manager('manager-check')
            run.assert_not_called()
            self.assertFalse(up.last(up.MANAGER_LOG))
            up.manager('manager-daily')
            self.assertTrue(up.last(up.MANAGER_LOG)['ok'])
            self.assertFalse(up.last())
            count=get.call_count
            now.return_value+=86399
            up.manager('manager-daily')
            self.assertEqual(get.call_count,count)
            now.return_value+=1
            up.manager('manager-daily')
            self.assertEqual(get.call_count,count+1)
            run.assert_called_once()

    def test_do_not_run_when_disabled_or_pending(self):
        with patch.object(up,'get') as get:
            (self.data/'manager-auto').unlink()
            (self.data/'autoupdate').touch()
            up.manager('manager-daily')
            (self.data/'pending').mkdir()
            with self.assertRaises(ValueError):up.manager('manager-apply')
            get.assert_not_called()

    def test_reject_modified_assets_and_external_locations(self):
        with patch.object(up,'get',self.fetch),patch.object(up.sp,'run') as run:
            for field,value in [('browser_download_url','https://example.invalid/installer.zip'),
                                ('digest','sha256:'+'0'*64),('size',10**9)]:
                with self.subTest(field=field),patch.dict(self.row['assets'][1],{field:value}),self.assertRaises(ValueError):
                    up.manager('manager-apply')
            run.assert_not_called()
            self.assertEqual(self.current.resolve(),self.old)

    def test_new_major_or_old_release_requires_no_installation(self):
        with patch.object(up,'get',self.fetch),patch.object(up.sp,'run') as run:
            for v in ('v2.0.0','v1.4.14','v1.4.13'):
                self.rows=[dict(self.row,tag_name=v)]
                up.manager('manager-apply')
            run.assert_not_called()

    def test_manager_menu(self):
        import wizard
        from test_options import facts
        site=facts()
        site.manager_updates=True
        for keys,expected in [(['1'],'manager-check'),(['2','1'],'manager-apply'),
                              (['3','1'],'manager-on'),(['4','1'],'manager-preview'),
                              (['2',''],None),(['4','UPDATE'],None),(['5'],None)]:
            with patch.object(wizard,'maintenance_choice',return_value=('Manager updates','manager','')), \
                 patch.object(wizard.ucg,'execute',return_value=None) as cmd, patch('builtins.input',side_effect=keys), \
                 contextlib.redirect_stdout(io.StringIO()):
                wizard.maintenance([],None,site,'10.24.0.1')
                if expected:cmd.assert_called_once_with([],expected)
                else:cmd.assert_not_called()

    def test_confirm_the_version_that_was_checked(self):
        import wizard
        from test_options import facts
        with patch.object(wizard,'maintenance_choice',return_value=('Manager updates','manager','')), \
             patch.object(wizard.ucg.sp,'check_output',return_value='Stable manager update available · 1.4.15\n'), \
             patch.object(wizard.ucg.sp,'run') as apply,patch('builtins.input',side_effect=['1','1']), \
             contextlib.redirect_stdout(io.StringIO()):
            wizard.maintenance([],None,facts(),'10.24.0.1')
            self.assertEqual(apply.call_args.args[0][-2:],['manager-apply','1.4.15'])
        with patch.object(up,'get',self.fetch),self.assertRaisesRegex(ValueError,'published version changed'):
            up.manager('manager-apply','1.4.16')

    def test_manager_can_switch_to_manual_without_changing_app_updates(self):
        import wizard
        from test_options import facts
        site=facts()
        site.manager_updates=site.manager_auto=site.app_auto=True
        for answer in ('1','2',''):
            with self.subTest(answer=answer), \
                 patch.object(wizard,'maintenance_choice',return_value=('Manager updates','manager','')), \
                 patch.object(wizard.ucg,'execute') as cmd, patch('builtins.input',side_effect=['3',answer]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                wizard.maintenance([],None,site,'10.24.0.1')
                self.assertIn('Switch to manual updates',output.getvalue())
                if answer=='1':cmd.assert_called_once_with([],'manager-off')
                else:cmd.assert_not_called()

    def test_automatic_schedule_is_independent(self):
        with patch.object(up.time,'time',return_value=1000):
            up.record(True,'no releases',up.MANAGER_LOG)
            self.assertEqual(up.next_delay(),900)
            (self.data/'autoupdate').touch()
            self.assertEqual(up.next_delay(),60)
            up.record(True,'no releases')
            self.assertEqual(up.next_delay(),900)
            up.record(False,'failed',up.MANAGER_LOG)
        with patch.object(up.time,'time',return_value=4598):
            self.assertEqual(up.next_delay(),2)
            (self.data/'manager-auto').unlink()
            self.assertEqual(up.next_delay(),900)

    def test_idle_watcher_dispatches_only_due_channels_and_respects_pauses(self):
        with patch.object(up.time,'time',return_value=1000) as clock:
            self.assertEqual(up.schedule(),'manager')
            (self.data/'autoupdate').touch()
            self.assertEqual(up.schedule(),'both')
            up.record(True,'no releases',up.MANAGER_LOG)
            self.assertEqual(up.schedule(),'apps')
            up.record(False,'retry')
            self.assertEqual(up.schedule(),900)
            clock.return_value=4599
            self.assertEqual(up.schedule(),1)
            clock.return_value=4600
            self.assertEqual(up.schedule(),'apps')
            up.record(True,'no releases')
            clock.return_value=87400
            self.assertEqual(up.schedule(),'manager')
            for selection in ('adguard+stopliga','movistar+tailscale','movistar+stopliga'):
                (self.current/'components').write_text(selection)
                self.assertEqual(up.schedule(),900)
            clock.return_value=91000
            self.assertEqual(up.schedule(),'apps')
            (self.data/'autoupdate').unlink()
            self.assertEqual(up.schedule(),900)

    def test_schedule_does_not_read_oversized_or_redirected_state(self):
        record=self.data/up.MANAGER_LOG
        record.write_text(json.dumps({'time':1,'ok':True,'summary':'a'*9000}))
        with patch.object(up.time,'time',return_value=1000):
            self.assertEqual(up.schedule(),'manager')
            record.unlink()
            up.record(True,'other channel')
            record.symlink_to(self.data/'last-update.json')
            self.assertEqual(up.schedule(),'manager')
            record.unlink()
            record.write_text('['*4000+']'*4000)
            self.assertEqual(up.schedule(),'manager')
