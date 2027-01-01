"""Contract tests for the catalog. No network, root account or service manager required."""
from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
from itertools import combinations
import json
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import compat
from compat import App, BUNDLES, LocalService, Question, Registry
from gateway import updates
import wizard as wizard
import selector
from tools import build_package as pack
import ucg

DEMO = compat.SAMPLE_SERVICE
THREE = Registry((DEMO,), builtins=compat.BUILTINS[:2])
PROFILE = 'adguard+summary+tailscale'


def service(i):
    return LocalService(App('local'+str(i), 'Local '+str(i), 'Example', '1.2.3', 'Test service.'))


def site(profile):
    return compat.Facts('arm64', {'10.73.0.1/24': ['br0']}, set(), False, apps=profile,
                        peer='10.73.0.2', zones={'br0':'UBIOS_LAN_LOCAL_USER'})


class CatalogContract(unittest.TestCase):
    def test_registered_apps_have_sources_questions_and_handlers(self):
        registry = compat.REGISTRY
        self.assertEqual(set(wizard.STEPS) | set(registry.local), set(registry.keys))
        self.assertFalse(set(wizard.STEPS) & set(registry.local))
        for key, app in registry.local.items():
            with self.subTest(key=key):
                self.assertTrue(app.source(pack.ROOT))
                self.assertEqual(app.settings({}), {q.key:q.default for q in app.questions})

    def test_one_extra_app_has_seven_selections_without_seven_installers(self):
        values = set()
        for n in range(1,4):
            for ids in combinations(THREE.keys,n):
                picker = selector.Selection(THREE.cards,BUNDLES,registry=THREE)
                picker.toggle(','.join(reversed(ids)))
                name = picker.confirm()
                values.add(name)
                self.assertEqual(THREE.members(name),ids)
        self.assertEqual(len(values),7)
        self.assertEqual(THREE.members('both'),('adguard','tailscale'))
        self.assertIn(PROFILE,values)

    def test_twenty_apps_need_no_combination_table(self):
        extras = tuple(service(i) for i in range(18))
        registry = Registry(extras, builtins=compat.BUILTINS[:2])
        ids = registry.keys
        self.assertEqual(len(ids),20)
        profile = registry.encode(ids)
        self.assertEqual(Registry(tuple(reversed(extras)), builtins=compat.BUILTINS[:2]).encode(ids),profile)
        with patch('builtins.input',side_effect=['','1']), redirect_stdout(StringIO()) as view:
            plan = wizard.configure(profile,site(profile),'10.73.0.1',registry=registry)
        self.assertEqual(tuple(plan.steps),ids)
        self.assertEqual(view.getvalue().count(' of 20'),20)
        self.assertEqual(len(json.loads(plan.local_options[1])),18)
        self.assertEqual(registry.members('both'),('adguard','tailscale'))

    def test_legacy_and_combined_diagnosis(self):
        template = ('UCG_ARCH=arm64\nUCG_OS=6.0.19\nUCG_NETWORK=11.1.61\n'
                    'UCG_EXISTS=1\nUCG_BUSY=53\nUCG_TSDNS=1\n')
        with patch.object(compat,'REGISTRY',THREE):
            for profile in ('both',PROFILE,'summary','summary+tailscale','adguard+summary'):
                facts = compat.Facts.parse(template+'UCG_APPS='+profile+'\n')
                self.assertFalse(facts.legacy_filter)
                self.assertEqual(facts.apps,profile)
            self.assertEqual(compat.Facts.parse(template).apps,'both')
            with self.assertRaises(ValueError):
                compat.Facts.parse(template+'UCG_APPS=unknown\n')

    def test_dependencies_and_conflicts_can_be_corrected_in_picker(self):
        app = replace(DEMO,requires=('adguard',),conflicts=('tailscale',))
        registry = Registry((app,))
        keys = [str(registry.keys.index('summary')+1),'2,1','1']
        with patch('builtins.input',side_effect=keys),redirect_stdout(StringIO()) as view:
            self.assertEqual(wizard.catalog(registry),'adguard')
        self.assertIn('requires AdGuard',view.getvalue())
        self.assertIn('Choose one app',view.getvalue())
        with self.assertRaisesRegex(ValueError,'conflicts with Tailscale'):
            registry.encode(('adguard','tailscale','summary'))
        for fields in (dict(requires=('missing',)),dict(conflicts=('summary',)),
                       dict(requires=('adguard',),conflicts=('adguard',))):
            with self.assertRaises(ValueError):Registry((replace(DEMO,**fields),))

    def test_reject_ambiguous_or_injected_profiles(self):
        for name in ('','unknown','both+summary','adguard+tailscale','tailscale+adguard',
                     'adguard+adguard','summary+','summary/../x','summary;true','summary\n'):
            with self.subTest(name=name),self.assertRaises(ValueError):THREE.members(name)
        for key in ('both','summary+other','a b','bad$','../x','a/b','a.b','n'):
            with self.assertRaises(ValueError):Registry((replace(DEMO,card=replace(DEMO.card,key=key)),))

    def test_questions_are_namespaced_and_validated(self):
        other = replace(service(2),questions=DEMO.questions)
        registry = Registry((DEMO,other))
        self.assertEqual(registry.settings('local2+summary',{'local2':{'interval':'60'}}),
                         {'summary':{'interval':'300'},'local2':{'interval':'60'}})
        for invalid in ([],None,{'local2':{}},{'adguard':{}},{'summary':[]},
                        {'summary':{'extra':'60'}},{'summary':{'interval':'60;echo'}},
                        {'summary':{'interval':True}},{'summary':{'interval':['60']}}):
            with self.assertRaises(ValueError):registry.settings('summary',invalid)
        for changes in (dict(key='a+b'),dict(title='x\n'),dict(choices=()),
                        dict(default='invalid'),dict(choices=(('300','x'),('300','y')))):
            with self.assertRaises(ValueError):replace(DEMO.questions[0],**changes)
        with self.assertRaises(ValueError):replace(DEMO,questions=DEMO.questions*2)

    def test_only_selected_service_is_configured(self):
        with patch('builtins.input',side_effect=['3','1','1']), \
                redirect_stdout(StringIO()) as view,patch.object(ucg,'main') as cli, \
                patch.object(ucg,'execute') as execute,patch.object(ucg,'fetch') as fetch:
            wizard.main(['--demo-wizard','3'])
        text = view.getvalue()
        markers = ['App setup','Summary interval','Review your selection']
        self.assertNotIn('Where should AdGuard filter',text)
        self.assertNotIn('Connect your account',text)
        positions = [text.index(m) for m in markers]
        self.assertEqual(positions,sorted(positions))
        self.assertIn('Every minute',text[positions[-1]:])
        self.assertNotIn('approve a private link',text)
        for item in (cli,execute,fetch):item.assert_not_called()

    def test_advanced_is_per_app_and_skipped_by_default(self):
        question = Question('mode','Report detail',(('low','Brief'),('high','Full')),'low',True)
        registry = Registry((replace(DEMO,questions=DEMO.questions+(question,)),))
        for keys,mode in ((['',''],'low'),(['','2','2'],'high')):
            with patch('builtins.input',side_effect=keys), redirect_stdout(StringIO()) as view:
                plan = wizard.configure('summary',site('summary'),'10.73.0.1',registry=registry)
            self.assertEqual('Report detail' in view.getvalue(),mode=='high')
            self.assertEqual(json.loads(plan.options[1])['summary']['mode'],mode)
            self.assertFalse(plan.link_name or plan.scopes)
            self.assertNotIn('Tailscale',view.getvalue())
            self.assertNotIn('AdGuard',view.getvalue())

    def test_local_only_menu_has_no_network_or_update_actions(self):
        state=site('summary')
        state.updates=state.panel_access=True
        with patch.object(wizard,'REGISTRY',THREE), patch('builtins.input',side_effect=['3','1']), \
                redirect_stdout(StringIO()) as view:
            wizard.maintenance_choice(state,offline=True,can_activate=True)
        self.assertIn('View settings',view.getvalue())
        for word in ('Tailscale settings','Change dashboard access','DNS','frequency'):
            self.assertNotIn(word,view.getvalue().split('  Number or name')[-1])

    def test_native_payloads_are_selected_by_membership(self):
        with patch.object(ucg,'REGISTRY',THREE):
            for profile in ('summary','adguard+summary','summary+tailscale',PROFILE):
                plain = {'summary':None,'adguard+summary':'adguard',
                         'summary+tailscale':'tailscale',PROFILE:'both'}[profile]
                self.assertEqual(ucg.selected_sources('arm64',profile),
                                 ucg.selected_sources('arm64',plain) if plain else {})


class ServiceContract(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        (self.root/'apps').mkdir()
        self.file=self.root/'apps/summary.py'
        self.example=pack.ROOT/'examples/summary.py'
        shutil.copyfile(self.example,self.file)

    def test_only_reviewed_source_no_link_or_implicit_discovery(self):
        self.file.unlink()
        (self.root/'apps/unknown.py').write_text('pass')
        with self.assertRaises(ValueError):DEMO.source(self.root)
        self.file.symlink_to(self.example)
        with self.assertRaises(ValueError):DEMO.source(self.root)
        self.file.unlink()
        self.file.write_text('broken =')
        with self.assertRaises(SyntaxError):DEMO.source(self.root)
        self.file.write_text('raise RuntimeError("no imports")')
        self.assertIn(b'RuntimeError',DEMO.source(self.root))

    def test_check_accepts_each_choice_and_refuses_invalid_configuration(self):
        for v in ('300','60','invalid'):
            settings=self.root/'options.json'
            settings.write_text(json.dumps({'interval':v}))
            result=sp.run([sys.executable,'-IB',self.example,'--check',settings],
                          capture_output=True,timeout=5)
            self.assertEqual(result.returncode==0,v!='invalid')

    def test_packaged_manager_accepts_only_registered_ids(self):
        with patch.object(ucg,'REGISTRY',THREE):
            script=ucg.manager_source().decode().split('DNS_PORT=1053',1)[0]
        script=script.replace('set -Eeuo pipefail','set -Eeo pipefail')
        script+='APPS=$1\nparse_apps\nselected_units\nprintf "%s\\n" "${ACTIVE[@]}"\n'
        for profile in ('both','adguard','tailscale',PROFILE,'summary','adguard+summary',
                        'summary+tailscale','unknown','../a','summary+summary','summary;id',
                        'both+summary','tailscale+adguard','adguard+tailscale','a++b'):
            r=sp.run(['bash','-c',script,'test',profile],cwd=self.root,capture_output=True,text=True)
            try:ids=THREE.members(profile)
            except ValueError:
                self.assertNotEqual(r.returncode,0,profile)
                continue
            self.assertEqual(r.returncode,0,r.stderr)
            expected={'ucgf-'+('app-' if k in THREE.local else '')+k+'.service' for k in ids}
            self.assertEqual(set(r.stdout.splitlines()),expected)

    def test_no_external_downloads_and_no_settings_overwrite(self):
        archive=self.root/'payload.tar.gz'
        with patch.object(ucg,'REGISTRY',THREE),patch.object(ucg,'CACHE',self.root/'cache'), \
                patch.object(LocalService,'source',return_value=self.file.read_bytes()), \
                patch.object(ucg.sp,'run') as download:
            for update in (False,True):
                ucg.package(archive,apps='summary',settings={'summary':{'interval':'60'}},update=update)
                with tarfile.open(archive) as tar:
                    names=tar.getnames()
                    def read(name):return tar.extractfile(name).read().decode()
                    self.assertIn('LOCAL_KEYS=(summary)',read('manage'))
                    self.assertEqual(read('ui/apps/summary.py'),self.file.read_text())
                    self.assertIn('ui/gateway/local.service',names)
                    self.assertEqual('init-summary.json' in names,not update)
                    if not update:
                        self.assertEqual(json.loads(read('init-summary.json')),{'interval':'60'})
                    for path in ('AdGuardHome','tailscale','tailscaled','tsdns.py','panel.service','ucg-helper'):
                        self.assertNotIn(path,names)
                    unit=read('local/summary.service')
                    for guard in ('PrivateNetwork=yes','DynamicUser=yes','NoNewPrivileges=yes',
                                  'CapabilityBoundingSet=\n','ProtectSystem=strict','MemoryMax=64M',
                                  'SystemCallFilter=~@network-io','SystemCallErrorNumber=EPERM',
                                  'CPUQuota=10%','/apps/summary.json','--check','ExecStartPost=/bin/sleep 1'):
                        self.assertIn(guard,unit)
                    self.assertNotIn('@APP@',unit)
                    self.assertIn('  local/summary.py\n',read('SHA256SUMS'))
                    self.assertIn('  local/summary.service\n',read('SHA256SUMS'))
                    self.assertEqual(updates.versions(read('versions')),{'local:summary':'1.0.0'})
            download.assert_not_called()

    def test_update_cannot_drop_or_downgrade_local_app(self):
        target=self.root/'target'
        target.mkdir()
        fmt='UniFi Gateway 1.4.10 · arm64 · Tailscale 1.106.6'
        (self.root/'versions').write_text(fmt+' · Local summary 1.0.0')
        for suffix in ('',' · Local summary 0.9.9',' · Local other 1.0.0'):
            (target/'versions').write_text(fmt+suffix)
            with self.assertRaises(ValueError):updates.retain_newer(self.root,target)
        for suffix in (' · Local summary invalid',' · Local x 1.2.3 · Local x 1.2.3'):
            with self.assertRaises(ValueError):updates.versions(fmt+suffix)


class Storefront(unittest.TestCase):
    def test_one_menu_per_registered_app(self):
        state=site(PROFILE)
        state.panel_access=state.remove_one=state.edit_dns=state.ts_options=True
        with patch.object(wizard,'REGISTRY',THREE):
            for key,expected in [('adguard',{'dashboard','panel-access','edit-dns','dns-off'}),
                                 ('tailscale',{'ts','ts-info'}),('summary',{'local-info'})]:
                actions=wizard.app_actions(key,state,False)
                self.assertEqual({act for _,act,_ in actions},expected|{'remove-app'})
                self.assertEqual(actions[-1][1:],('remove-app',key))
        self.assertEqual(set(wizard.STEPS),set(wizard.APP_ACTIONS))

    def test_each_app_keeps_its_number_and_bypasses_a_second_picker(self):
        with patch.object(wizard,'REGISTRY',THREE):
            for first in THREE.keys:
                state=site(first)
                state.can_add=True
                for index,key in enumerate(THREE.keys,1):
                    if first==key:continue
                    with patch('builtins.input',side_effect=[str(index)]),redirect_stdout(StringIO()) as view:
                        result=wizard.maintenance([],None,state,'10.73.0.1',True)
                    self.assertEqual(wizard.addition_key(result,state),key)
                    for i,k in enumerate(THREE.keys,1):
                        self.assertRegex(view.getvalue(),str(i)+'  '+THREE.labels[k]+r' +'+
                                         ('Installed' if k==first else 'Available'))
                    state.can_add=False
                    with self.assertRaises(ValueError):wizard.addition_key(result,state)
                    state.can_add=True

    def test_back_then_delete_targets_only_selected_app(self):
        state=site(PROFILE)
        state.remove_one=state.panel_access=state.edit_dns=True
        with patch.object(wizard,'REGISTRY',THREE),patch.object(ucg,'execute') as execute, \
                redirect_stdout(StringIO()),patch('builtins.input',side_effect=['1','6','3','2','1']):
            wizard.maintenance([],None,state,'10.73.0.1',True)
        execute.assert_called_once_with([],'remove-app',('summary',PROFILE))

    def test_local_settings_read_only_the_requested_schema(self):
        state=site(PROFILE)
        with patch.object(wizard,'REGISTRY',THREE),patch.object(wizard.sp,'check_output',return_value=b'{"interval":"60"}') as fetch, \
                redirect_stdout(StringIO()) as view,patch('builtins.input',side_effect=['3','1']):
            wizard.maintenance([],None,state,'10.73.0.1',True)
        self.assertIn('Every minute',view.getvalue())
        fetch.assert_called_once_with(['cat','/data/ucg-fiber/apps/summary.json'],timeout=10)
