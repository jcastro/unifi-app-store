"""Offline regression tests. Never call host networking commands or contact a gateway."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import itertools
import json
from pathlib import Path
import shlex
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch, Mock

from gateway import movistar as ms, updates
import ucg
import wizard as w

SETTINGS = dict(parent='eth4',
                tv=dict(address='10.64.1.2/10',gateway='10.64.0.1',lans={'br10':'10.73.10.1/24'}),
                voice=dict(lans={'br0':'10.73.0.1/24'}))
STATE = dict(parents=['eth4'], defaults=['ppp0'], lans={'br0':'10.73.0.1/24','br10':'10.73.10.1/24'},
             vlans=[['eth4',6]], links=['br0','br10','eth4','lo','ppp0','eth4.6','br20'],
             addresses={'br0':['10.73.0.1/24'],'br10':['10.73.10.1/24']}, tools=['improxy','iptables','iptables-save','udhcpc'],
             sip=True,proxy_busy=False,forwarding=True,tables=['main'],priorities=[0,32766],conflicts=[],
             routes=['10.73.0.0/24','10.73.10.0/24'])
LEASE = dict(interface=ms.VOICE,ip='10.42.1.2',subnet='255.255.0.0',router='10.42.0.1')


def selected(*keys):
    return {k:deepcopy(v) for k,v in SETTINGS.items() if k in ('parent',*keys)}


class Setup(unittest.TestCase):
    def test_demo_menu(self):
        for inputs, present, absent in [
                (['1','10.64.1.2/10','10.64.0.1','2'],'TV · VLAN 2','SIP 10.31.'),
                (['2','1'],'Phone · VLAN 3','IPTV gateway'),
                (['3','bad','10.64.1.2/10','10.64.1.2','10.64.0.1','2','1'],'Try again','AdGuard settings')]:
            with self.subTest(inputs=inputs), patch('builtins.input',side_effect=['3',*inputs,'1']), \
                    patch.object(w,'movistar_inventory') as probe, patch.object(ucg,'fetch') as fetch, redirect_stdout(StringIO()) as out:
                w.main(['--demo-wizard'])
                probe.assert_not_called()
                fetch.assert_not_called()
                for word in ('Heriberto (@ghosthvj)','No changes were made','VLAN 6 unchanged',present):
                    self.assertIn(word,out.getvalue())
                self.assertNotIn(absent,out.getvalue())

    def test_cancel_and_choose_second_wan(self):
        site=ucg.Facts('arm64',{'10.73.0.1/24':['br0']},set(),False)
        sample=dict(STATE, parents=['eth1','eth4'])
        for answers in [['4'],['2','3'],['2','2','q'],['2','2','1']]:
            with patch('builtins.input',side_effect=answers),redirect_stdout(StringIO()):
                result=w.configure('movistar',site,'',sample=sample)
                if answers[-1]=='1':
                    self.assertEqual(json.loads(result.options[1]),{'movistar':selected('voice')})
                else:self.assertIsNone(result)

    def test_all_subsets_and_separate_settings(self):
        registry=ucg.REGISTRY
        self.assertEqual(registry.members('both'),('adguard','tailscale'))
        for size in (1,2,3):
            for ids in itertools.combinations(('adguard','tailscale','movistar'),size):
                profile=registry.encode(ids)
                self.assertEqual(set(registry.members(profile)),set(ids))
                expected=set(ids)-{'movistar'}
                plain=ucg.selected_sources('arm64',registry.encode(expected)) if expected else {}
                self.assertEqual(ucg.selected_sources('arm64',profile),plain)
                if 'movistar' in ids:
                    site=ucg.Facts('arm64',{},set(),True,apps=profile)
                    site.remove_one=True
                    items={item[1] for item in w.app_actions('movistar',site,False)}
                    self.assertEqual(items,{'movistar-info','movistar-clear','movistar-check','movistar-edit','remove-app' if size>1 else 'purge'})
                else:
                    with self.assertRaises(ValueError):registry.settings(profile,{'movistar':SETTINGS})

    def test_menu_clear_is_separate_from_removal_and_defaults_to_cancel(self):
        site=ucg.Facts('arm64',{},set(),True,apps='movistar')
        saved=dict(mode='active',settings=SETTINGS,revision='current')
        for consent in [False, True]:
            with patch.object(w,'maintenance_choice',return_value=('Remove','movistar-clear','')), \
                    patch.object(w,'actions',return_value=consent) as confirm, \
                    patch.object(w.sp,'check_output',return_value=json.dumps(saved)), \
                    patch.object(w.sp,'run',return_value=Mock(returncode=0)) as run, redirect_stdout(StringIO()):
                w.maintenance([],None,site,'')
                confirm.assert_called_once_with('Remove configuration',safe_default=True)
                if not consent:
                    run.assert_not_called()
                else:
                    self.assertEqual(run.call_args.args[0], [ucg.REMOTE,'movistar-clear'])
                    self.assertEqual(json.loads(run.call_args.kwargs['input']),{'revision':'current'})
        site.movistar_mode='empty'
        self.assertEqual([x[1] for x in w.app_actions('movistar',site,False)],['movistar-edit','purge'])

    def test_preview_requires_explicit_apply_even_if_settings_are_unchanged(self):
        site=ucg.Facts('arm64',{},set(),True,apps='movistar',movistar_mode='saved')
        saved=dict(mode='saved',settings=SETTINGS,revision='current')
        with patch.object(w,'maintenance_choice',return_value=('Apply','movistar-edit','')), \
                patch.object(w,'actions',return_value=True) as confirm, \
                patch.object(w.MovistarStep,'collect',return_value=w.MovistarStep(SETTINGS)), \
                patch.object(w.sp,'check_output',return_value=json.dumps(saved)), \
                patch.object(w.sp,'run',return_value=Mock(returncode=0)) as run, redirect_stdout(StringIO()):
            w.maintenance([],None,site,'')
            confirm.assert_called_once_with('Apply')
            self.assertEqual(run.call_args.args[0],[ucg.REMOTE,'movistar-edit'])
            self.assertEqual(json.loads(run.call_args.kwargs['input']),{'revision':'current','new':SETTINGS})

    def test_phone_and_tv_do_not_require_each_other(self):
        ms.check(selected('tv'),dict(STATE,sip=False,tools=['iptables','iptables-save','igmpproxy']))
        ms.check(selected('voice'),dict(STATE,proxy_busy=True,tools=['iptables','iptables-save','busybox']))

    def test_block_conflicts(self):
        for change in (dict(parents=[]),dict(defaults=[]),dict(vlans=[['eth4',3]]),dict(vlans=[['eth4',2]]),
                       dict(links=[ms.TV]),dict(forwarding=False),dict(lans={}),dict(conflicts=[ms.VOICE]),
                       dict(routes=['10.31.1.0/24']),dict(routes=['10.0.0.0/8']),dict(routes=['172.26.23.3']),
                       dict(sip=False),dict(tools=[]),dict(proxy_busy=True),dict(tables=['20603']),
                       dict(priorities=[20602]),dict(addresses={'br0':['10.64.1.1/24']})):
            with self.subTest(change=change),self.assertRaises(ValueError):
                ms.check(SETTINGS,dict(STATE,**change))

    def test_invalid_inputs(self):
        for bad in [None,{},dict(parent='eth1'),dict(SETTINGS,parent='eth4; reboot'),dict(SETTINGS,tag=6),
                    dict(SETTINGS,voice={'lans':{'eth1':'10.0.0.1/24'}}),dict(SETTINGS,voice={'lans':{}}),
                    dict(SETTINGS,tv=dict(SETTINGS['tv'],address='8.8.8.8/8')),
                    dict(SETTINGS,tv=dict(SETTINGS['tv'],gateway='10.64.1.2')),
                    dict(SETTINGS,tv=dict(SETTINGS['tv'],gateway='10.128.0.1'))]:
            with self.subTest(bad=bad),self.assertRaises(ValueError):ms.validate(bad)

    def test_dhcp_does_not_import_dns_or_external_routes(self):
        self.assertEqual(ms.lease_pair(dict(LEASE,dns='1.1.1.1',staticroutes='0.0.0.0/0 10.42.0.6 10.31.0.0/16 10.42.0.2')),
                         ('10.42.1.2/16','10.42.0.2'))
        for change in (dict(interface='br0'),dict(subnet=''),dict(router='192.0.2.1'),
                       dict(router='10.42.0.1 10.42.0.2'),dict(staticroutes='10.31.1.0/24')):
            with self.subTest(change=change),self.assertRaises(ValueError):ms.lease_pair(dict(LEASE,**change))

    def test_files_are_private_and_service_specific(self):
        for keys in [('tv',),('voice',),('tv','voice')]:
            with self.subTest(services=keys),tempfile.TemporaryDirectory() as d,patch.object(ms,'command') as cmd:
                path=Path(d)
                with patch.object(ms,'LEASE',path/'lease'):
                    plan=ms.prepare(ms.validate(selected(*keys)),STATE,path)
                cmd.assert_not_called()
                self.assertEqual(json.loads((path/'plan.json').read_text())['parent'],'eth4')
                self.assertEqual((path/'proxy.conf').exists(),'tv' in keys)
                self.assertEqual((path/'lease').exists(),'voice' in keys)
                self.assertEqual(len(list(ms.start_programs(plan))),len(keys))
                self.assertTrue(all(not p.stat().st_mode & 0o077 for p in path.iterdir()))
                if 'tv' in keys:
                    body=(path/'proxy.conf').read_text()
                    self.assertIn('downstream br10',body)
                    self.assertNotIn('downstream br0',body)
                    self.assertNotIn('eth4',body)
        text=ms.proxy_config(SETTINGS['tv'],'igmpproxy',STATE['links'])
        self.assertIn('phyint eth4.6 disabled',text)
        self.assertNotIn('quickleave',text)

    def test_offline_package_and_upgrade(self):
        with tempfile.TemporaryDirectory() as name,patch.object(ucg.sp,'run') as cmd:
            base=Path(name).resolve()
            for update in (False,True):
                d=base/str(update)
                d.mkdir()
                ucg.package(ucg.LocalPayload(d),apps='movistar',settings={} if update else {'movistar':SETTINGS},update=update)
                files=updates.inventory(d)
                self.assertIn('local/movistar.service',files)
                self.assertIn('local/movistar.py',files)
                self.assertFalse(set(files)&{'AdGuardHome','ucg-helper','tailscale','tailscaled'})
                self.assertEqual((d/'init-movistar.json').exists(),not update)
                service=(d/'local/movistar.service').read_text()
                self.assertIn(' serve\n',service)
                self.assertIn('ExecStopPost=',service)
                self.assertIn('RuntimeDirectoryPreserve=yes',service)
                self.assertIn('PrivateTmp=yes',service.splitlines())
                self.assertNotIn('RuntimeMaxSec',service)
                self.assertNotIn('movistar-test',(d/'manage').read_text())
                self.assertIn('doctor) doctor ;;',(d/'manage').read_text())
                if not update:
                    self.assertEqual(ms.settings((d/'init-movistar.json').read_text()),('active',SETTINGS))
                self.assertNotIn(' test\n',(d/'local/movistar.service').read_text())
            cmd.assert_not_called()
        with self.assertRaises(ValueError):list(ucg.local_payload('movistar',{}))


    def test_voice_dhcp_script_is_executable_outside_run(self):
        self.assertEqual(ms.LEASE.parent,Path('/tmp'))
        with tempfile.TemporaryDirectory() as d, \
                patch.object(ms,'LEASE',Path(d)/'lease'), patch.object(ms,'command'):
            path=Path(d)
            plan=ms.prepare(ms.validate(selected('voice')),STATE,path)
            program=list(ms.start_programs(plan))[0]
            self.assertEqual(program[program.index('-s')+1],str(ms.LEASE))
            self.assertEqual(ms.LEASE.stat().st_mode & 0o777,0o700)



class Lifecycle(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder=Path(temp.name).resolve()
        target=patch.object(ms,'RUN',self.folder)
        target.start()
        self.addCleanup(target.stop)
        lease=patch.object(ms,'LEASE',self.folder/'lease')
        lease.start()
        self.addCleanup(lease.stop)

    def test_repair_only_cleans_the_service_journal(self):
        # Manual recovery runs outside the unit's private /tmp namespace.
        with tempfile.TemporaryDirectory() as shared:
            unrelated=Path(shared)/'ucgf-movistar-lease'
            unrelated.write_text('leave alone')
            state=self.folder/'state.json'
            state.write_text('{}')
            with patch.object(ms,'LEASE',unrelated):
                ms.down()
            self.assertFalse(state.exists())
            self.assertEqual(unrelated.read_text(),'leave alone')

    def test_noexec_tmp_blocks_voice_before_network_changes(self):
        with patch.object(ms.os,'access',return_value=False) as executable, \
                patch.object(ms,'command') as cmd:
            with self.assertRaisesRegex(ValueError,'executable private temporary storage'):
                ms.prepare(ms.validate(selected('voice')),STATE,self.folder)
            executable.assert_called_once_with(ms.LEASE,ms.os.X_OK)
            ms.prepare(ms.validate(selected('tv')),STATE,self.folder)
            self.assertEqual(executable.call_count,1)
            cmd.assert_not_called()

    def test_firewall_and_routing_are_scoped(self):
        for dev,service in ms.devices(SETTINGS).items():
            for rule in ms.forwarding(dev,service,'owner'):
                if '-N' in rule:
                    self.assertIn(rule[-1], ms.chains(dev, 'owner').values())
                    continue
                self.assertIn('owner',rule)
                self.assertNotIn('ACCEPT',rule)
                self.assertFalse(set(rule)&{'-F','-P','-X','OUTPUT','DNAT','REDIRECT'})
                if 'RETURN' in rule and ms.chains(dev, 'owner')['FORWARD'] in rule:
                    self.assertIn(dev,rule)
                    self.assertIn('-i',rule)
                    self.assertIn('-o',rule)
                    self.assertIn(next(iter(service['lans'])),rule)
                if 'MASQUERADE' in rule:
                    self.assertIn(rule[rule.index('-d')+1],ms.RANGES[dev])
                    self.assertEqual(rule[rule.index('-o')+1], dev)
                if 'CT' in rule:
                    self.assertEqual(rule[rule.index('--dport')+1],'5070')
            for rule in ms.policies(dev,service):
                self.assertEqual(rule[rule.index('iif')+1],next(iter(service['lans'])))
                self.assertIn(rule[rule.index('to')+1],ms.RANGES[dev])
                self.assertEqual(rule[-1],ms.TABLE[dev])
                self.assertFalse(set(rule)&{'default','main','replace','flush','0.0.0.0/0'})

    def test_identity_change_never_deletes_a_foreign_interface(self):
        state={ms.TV:dict(parent='eth4',index=18,marker='original',service=SETTINGS['tv'],policies=0,firewall=0)}
        ms.save(state)
        current=dict(ifname=ms.TV,ifindex=18,link='eth4',linkinfo=dict(info_kind='vlan',info_data=dict(id=2)))
        for change,alias in [({'ifindex':19},'original'),({},'foreign'),({'link':'eth9'},'original')]:
            with patch.object(ms,'links',return_value=[dict(current,**change)]),patch.object(ms,'alias',return_value=alias), \
                 patch.object(ms,'command') as cmd,self.assertRaises(ValueError):
                try:ms.down()
                finally:cmd.assert_not_called()
        with patch.object(ms,'links',return_value=[]):
            ms.down()
            ms.down()

    def test_renewal_identical_then_replaced_then_released(self):
        ms.save({ms.VOICE:{}})
        with patch.object(ms,'owner',return_value=True),patch.object(ms,'read',return_value='[]'),patch.object(ms,'command') as cmd:
            ms.lease('bound',LEASE)
            count=cmd.call_count
            self.assertGreaterEqual(count,2)
            ms.lease('renew',LEASE)
            self.assertEqual(cmd.call_count,count)
            ms.lease('renew',dict(LEASE,ip='10.42.1.3'))
            self.assertEqual(json.loads((self.folder/'state.json').read_text())[ms.VOICE]['lease'][0],'10.42.1.3/16')
            ms.lease('deconfig',LEASE)
            self.assertNotIn('lease',json.loads((self.folder/'state.json').read_text())[ms.VOICE])
            for call in cmd.call_args_list:
                self.assertIn(ms.VOICE,call.args[0])
                self.assertNotIn('default',call.args[0])
                self.assertNotIn('replace',call.args[0])

    def test_stop_post_rolls_back_partial_setup(self):
        def create(dev, config, journal):
            journal[dev] = dict(parent='eth4',service=ms.devices(config)[dev],marker='marker',policies=1,firewall=1)
            ms.save(journal)
            if dev == ms.VOICE:raise OSError('injected')
        path=self.folder/'settings.json'
        path.write_text(json.dumps({'active':SETTINGS}))
        with patch.object(ms,'CONFIG',path),patch.object(ms,'create',side_effect=create),patch.object(ms,'owner',return_value=True), \
             patch.object(ms,'inventory',return_value=STATE),redirect_stdout(StringIO()), \
             patch.object(ms,'command',return_value=Mock(returncode=0)) as command:
            with self.assertRaisesRegex(OSError,'injected'):ms.serve()
            ms.down()
            sequence=[call.args[0] for call in command.call_args_list]
            self.assertEqual([cmd[-1] for cmd in sequence if cmd[:3]==['ip','link','del']],[ms.VOICE,ms.TV])
            self.assertEqual(len([cmd for cmd in sequence if '-D' in cmd]),2)
            self.assertEqual(len([cmd for cmd in sequence if 'rule' in cmd and 'del' in cmd]),2)
            self.assertFalse((self.folder/'state.json').exists())
            ms.down()
            self.assertEqual(command.call_count,len(sequence))

    def test_combined_install_and_remove_preserve_previous_release(self):
        # Use tiny inert local fixtures for the other apps and the real preview payload.
        both=self.folder/'original'
        extra=self.folder/'incoming'
        merged=self.folder/'merged'
        restored=self.folder/'restored'
        for d in (both,extra,merged,restored):d.mkdir()
        ucg.package(ucg.LocalPayload(extra),apps='movistar',settings={'movistar':SETTINGS},existing='both')
        files=updates.inventory(extra)
        import shutil
        for name in files:
            if name.startswith('local/'):continue
            (both/name).parent.mkdir(exist_ok=True,parents=True)
            shutil.copyfile(extra/name,both/name)
        (both/'versions').write_text('UniFi Gateway '+ucg.VERSION+' · arm64 · AdGuard Home v1.0.3 · Tailscale 1.106.6\n')
        (both/'components').write_text('both\n')
        for f in ('AdGuardHome','ucg-helper','tailscale','tailscaled'):(both/f).write_text('unchanged '+f)
        updates.refresh_manifest(both,sorted(str(p.relative_to(both)) for p in both.rglob('*') if p.is_file()))
        self.assertEqual(updates.extend(both,extra,merged),'adguard+movistar+tailscale')
        updates.without_app(merged,'movistar',restored)
        self.assertEqual(updates.verified_entries(both),updates.verified_entries(restored))
        self.assertFalse((restored/'local/movistar.service').exists())

    def test_edit_clear_and_reconfigure_do_not_replay_stale_changes(self):
        path=self.folder/'settings.json'
        path.write_text(json.dumps(SETTINGS))
        with patch.object(ms,'CONFIG',path),patch.object(ms,'inventory',return_value=STATE), \
                patch.object(ms,'stop') as stop,patch.object(ms,'start') as start:
            before=ms.snapshot()
            self.assertEqual(before['mode'],'saved')
            request={'revision':before['revision'],'new':selected('voice')}
            ms.change(request)
            self.assertEqual(ms.snapshot()['settings'],selected('voice'))
            self.assertEqual(ms.snapshot()['mode'],'active')
            with self.assertRaisesRegex(ValueError,'Settings changed'):
                ms.change(request)
            with self.assertRaisesRegex(ValueError,'Settings changed'):
                ms.change({'revision':before['revision']},clear=True)
            stop.assert_called_once()
            start.assert_called_once()
            ms.change({'revision':ms.snapshot()['revision']},clear=True)
            self.assertEqual(path.read_text().strip(),'null')
            self.assertEqual(ms.snapshot()['mode'],'empty')
            ms.change({'revision':ms.snapshot()['revision'],'new':selected('tv')})
            self.assertEqual(ms.snapshot()['settings'],selected('tv'))
            self.assertEqual(stop.call_count,3)
            self.assertEqual(start.call_count,3)

    def test_previous_and_cleared_settings_stay_off_at_boot(self):
        path=self.folder/'settings.json'
        with patch.object(ms,'CONFIG',path),patch.object(ms,'ready') as ready, \
                patch.object(ms,'command') as cmd, patch.object(ms.sp,'Popen') as launch:
            for data in [SETTINGS,None]:
                path.write_text(json.dumps(data))
                ms.serve()
            self.assertEqual(ready.call_count,2)
            launch.assert_not_called()
            cmd.assert_not_called()

    def test_incomplete_cleanup_keeps_settings_and_blocks_replacement(self):
        path=self.folder/'settings.json'
        raw=json.dumps({'active':SETTINGS})
        path.write_text(raw)
        with patch.object(ms,'CONFIG',path),patch.object(ms,'stop',side_effect=ValueError('cleanup')), \
                patch.object(ms,'start') as start:
            with self.assertRaisesRegex(ValueError,'cleanup'):
                ms.change({'revision':ms.snapshot()['revision']},clear=True)
            self.assertEqual(path.read_text(),raw)
            start.assert_not_called()

    def test_clear_write_failure_keeps_last_settings_and_restarts_previous_profile(self):
        path=self.folder/'settings.json'
        raw=json.dumps({'active':selected('voice')})
        path.write_text(raw)
        with patch.object(ms,'CONFIG',path),patch.object(ms,'stop'),patch.object(ms,'start') as start, \
                patch.object(ms.os,'fsync',side_effect=OSError('disk full')):
            with self.assertRaisesRegex(ValueError,'Previous settings kept'):
                ms.change({'revision':ms.snapshot()['revision']},clear=True)
            self.assertEqual(path.read_text(),raw)
            self.assertFalse(list(self.folder.glob('.settings.json-*')))
            start.assert_called_once()

    def test_clear_corrupt_bytes_never_reactivates_after_idle_start_failure(self):
        path=self.folder/'settings.json'
        path.write_bytes(b'\xffbroken')
        with patch.object(ms,'CONFIG',path),patch.object(ms,'stop'), \
                patch.object(ms,'start',side_effect=OSError('service failed')) as start:
            with self.assertRaisesRegex(ValueError,'Settings cleared'):
                ms.change({'revision':ms.snapshot()['revision']},clear=True)
            self.assertEqual(ms.snapshot()['mode'],'empty')
            start.assert_called_once()

    def test_failed_edit_restores_only_previous_profile(self):
        path=self.folder/'settings.json'
        raw=json.dumps({'active':selected('voice')})
        path.write_text(raw)
        with patch.object(ms,'CONFIG',path),patch.object(ms,'inventory',return_value=STATE), \
                patch.object(ms,'stop'),patch.object(ms,'start',side_effect=[ValueError('failed'),None]) as start:
            with self.assertRaisesRegex(ValueError,'Previous settings kept'):
                ms.change({'revision':ms.snapshot()['revision'],'new':selected('tv')})
            self.assertEqual(start.call_count,2)
            self.assertEqual(path.read_text(),raw)

    def test_damaged_configuration_can_only_be_cleared_explicitly(self):
        path=self.folder/'settings.json'
        path.write_text('{')
        with patch.object(ms,'CONFIG',path),patch.object(ms,'stop'),patch.object(ms,'start'):
            self.assertEqual(ms.snapshot()['mode'],'invalid')
            with self.assertRaises(ValueError):
                ms.change({'revision':'stale'},clear=True)
            ms.change({'revision':ms.snapshot()['revision']},clear=True)
            self.assertEqual(ms.snapshot()['mode'],'empty')

    def test_connectivity_skips_only_one_exact_recorded_policy(self):
        rule='20603: from 10.73.0.0/24 to 10.31.0.0/16 iif br0 lookup 20603\n'
        before=['0: from all lookup local\n',rule.replace('br0','br9'),rule.replace('20603','20604'),
                rule.replace('10.31.', '10.32.'),'32766: from all lookup main\n']
        self.assertEqual(list(ms.external_rules([rule]+before)),[rule]+before)
        ms.save({ms.VOICE:dict(service=SETTINGS['voice'],policies=1)})
        self.assertEqual(list(ms.external_rules([rule]+before+[rule])),before+[rule])

    def test_no_timeout_after_ready_and_child_exit_is_detected(self):
        path=self.folder/'settings.json'
        path.write_text(json.dumps({'active':selected('tv')}))
        proc=Mock()
        proc.poll.side_effect=[None,1]
        with patch.object(ms,'CONFIG',path),patch.object(ms,'inventory',return_value=STATE), \
                patch.object(ms,'create'),patch.object(ms.sp,'Popen',return_value=proc), \
                patch.object(ms,'verify_live') as check,patch.object(ms,'ready') as ready, \
                patch.object(ms,'rule_listener',return_value=None),patch.object(ms,'restore_policies') as restore,patch.object(ms.time,'sleep') as sleep:
            with self.assertRaisesRegex(ValueError,'unexpectedly'):
                ms.serve()
            check.assert_called_once_with(selected('tv'))
            ready.assert_called_once()
            restore.assert_not_called()
            self.assertEqual([c.args[0] for c in sleep.call_args_list],[0.25])

    def test_restore_policies_readds_rules_removed_by_unifi(self):
        def lines(items):
            return '\n'.join(' '.join(ms.rule_key(dev,spec)) for dev,spec in items)
        state={}
        for dev,service in ms.devices(SETTINGS).items():
            state[dev]=dict(marker='marker',service=service,policies=len(list(ms.policies(dev,service))),firewall=0)
        ms.save(state)
        tv=list(ms.policies(ms.TV,SETTINGS['tv']))
        voice=list(ms.policies(ms.VOICE,SETTINGS['voice']))
        kept=lines([(ms.TV,s) for s in tv[1:]]+[(ms.VOICE,s) for s in voice])
        full=kept+'\n'+lines([(ms.TV,tv[0])])
        with patch.object(ms,'read',side_effect=[kept,full]),patch.object(ms,'command') as cmd, patch.object(ms,'verify_network') as verify:
            self.assertTrue(ms.restore_policies(SETTINGS))
            verify.assert_called_once_with(SETTINGS,state)
            cmd.assert_called_once_with(tv[0])
        with patch.object(ms,'read',return_value=kept+'\n'+lines([(ms.TV,tv[0])])), \
                patch.object(ms,'command') as cmd:
            self.assertFalse(ms.restore_policies(SETTINGS))
            cmd.assert_not_called()

    def test_one_foreign_link_does_not_prevent_cleanup_of_the_other(self):
        ms.save({dev:dict(marker='marker',service=s,policies=0,firewall=0) for dev,s in ms.devices(SETTINGS).items()})
        with patch.object(ms,'owner',side_effect=[ValueError('foreign'),True]),patch.object(ms,'command') as cmd:
            with self.assertRaisesRegex(ValueError,'foreign'):ms.down()
            cmd.assert_called_once_with(['ip','link','del','dev',ms.TV])
            self.assertEqual(list(json.loads((self.folder/'state.json').read_text())),[ms.VOICE])

    def test_paused_manager_does_not_schedule_extra_wakeups(self):
        (self.folder/'current').mkdir()
        (self.folder/'current/components').write_text('movistar+tailscale\n')
        (self.folder/'manager-auto').touch()
        with patch.object(updates,'D',self.folder):
            self.assertEqual(updates.next_delay(),900)
            (self.folder/'autoupdate').touch()
            self.assertEqual(updates.next_delay(),60)


class Ports(unittest.TestCase):
    def test_switch_port_is_physical_and_bridge_member_is_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            net = Path(tmp)
            (net/'eth4'/'lower_switch0'/'device').mkdir(parents=True)
            (net/'eth5'/'device').mkdir(parents=True)
            (net/'eth6'/'device').mkdir(parents=True)
            (net/'eth6'/'master').mkdir(parents=True)
            (net/'br0'/'lower_eth5'/'device').mkdir(parents=True)
            (net/'bond0'/'lower_eth5'/'device').mkdir(parents=True)
            (net/'eth7'/'lower_eth5'/'device').mkdir(parents=True)
            (net/'eth8'/'lower_eth5'/'device').mkdir(parents=True)
            (net/'eth8'/'dsa').mkdir()
            with patch.object(ms, 'NET', net):
                self.assertTrue(ms.physical('eth4'))   # UCG-Fiber switch port (DSA)
                self.assertTrue(ms.physical('eth5'))   # direct NIC device
                self.assertFalse(ms.physical('eth6'))  # bridge member
                self.assertFalse(ms.physical('br0'))   # virtual bridge
                self.assertFalse(ms.physical('bond0'))
                self.assertFalse(ms.physical('eth7'))  # ordinary nested VLAN
                self.assertTrue(ms.physical('eth8'))   # switch port marked by the kernel
                self.assertFalse(ms.physical('eth9'))  # missing device

    def test_inventory_offers_switch_wan_and_skips_bridged_vlan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            net = root/'sys/class/net'
            flag = root/'proc/sys/net/ipv4/ip_forward'
            flag.parent.mkdir(parents=True)
            flag.write_text('1')
            (net/'eth4'/'lower_switch0'/'device').mkdir(parents=True)
            (net/'eth5'/'device').mkdir(parents=True)
            (net/'eth5'/'master').mkdir(parents=True)
            (net/'br0'/'lower_eth5'/'device').mkdir(parents=True)
            (net/'eth6'/'device').mkdir(parents=True)

            def dsa(name, tag):
                return dict(ifname=name, link='switch0', flags=['BROADCAST', 'MULTICAST', 'UP', 'LOWER_UP'],
                            linkinfo=dict(info_kind='vlan', info_data=dict(protocol='802.1ad', id=tag)))

            def vlan(name, parent, tag):
                return dict(ifname=name, link=parent, flags=['BROADCAST', 'MULTICAST', 'UP', 'LOWER_UP'],
                            linkinfo=dict(info_kind='vlan', info_data=dict(protocol='802.1Q', id=tag)))

            data = {
                ('ip', '-j', '-d', 'link', 'show'): [
                    dict(ifname='switch0', flags=['BROADCAST', 'MULTICAST', 'UP', 'LOWER_UP']),
                    dsa('eth4', 4090),
                    vlan('eth4.6', 'eth4', 6),
                    dsa('eth5', 4091),
                    vlan('eth5.6', 'eth5', 6),
                    vlan('br0.6', 'br0', 6),
                    dict(ifname='eth6', flags=['UP']),
                    dict(vlan('eth6.6', 'eth6', 6), flags=[]),
                    dict(vlan('eth4.2', 'eth4', 2), flags=[]),
                    dict(ifname='br0', flags=['BROADCAST', 'MULTICAST', 'UP', 'LOWER_UP'],
                         linkinfo=dict(info_kind='bridge')),
                ],
                ('ip', '-j', '-4', 'addr', 'show'): [
                    dict(ifname='br0', addr_info=[dict(local='10.73.0.1', prefixlen='24', scope='global')]),
                ],
                ('ip', '-j', '-4', 'route', 'show', 'table', 'all'): [
                    dict(dst='default', dev='ppp0'),
                    dict(dst='10.73.0.0/24', dev='br0'),
                ],
                ('ip', '-j', '-4', 'rule', 'show'): [],
            }

            def fake_read(*args):
                return json.dumps(data.get(args, ''))

            with patch.object(ms, 'Path', side_effect=lambda p: root / p.lstrip('/')), \
                    patch.object(ms, 'NET', net), patch.object(ms, 'read', side_effect=fake_read), \
                    patch.object(ms.shutil, 'which', return_value=None):
                state = ms.inventory()
                table=data[('ip', '-j', '-4', 'route', 'show', 'table', 'all')]
                for destination in ('default','0.0.0.0/0'):
                    table.append(dict(dst=destination,nexthops=[dict(dev='br0'),dict(dev='eth4.6')]))
                    multi=ms.inventory()
                    self.assertNotIn('br0',multi['lans'])
                    self.assertEqual(multi['defaults'],['br0','eth4.6','ppp0'])
                    table.pop()
                links = {r['ifname']: r for r in data[('ip', '-j', '-d', 'link', 'show')]}
                links['eth6.6']['flags'] = ['UP']
                self.assertEqual(ms.inventory()['parents'], ['eth4', 'eth6'])
                for port, change in [('eth6', {'flags':['UP','NO-CARRIER']}),
                                     ('eth6.6', {'operstate':'DOWN'}),
                                     ('eth6', {'master':'br0'}),
                                     ('eth6.6', {'master':'br0'})]:
                    with self.subTest(port=port,change=change), patch.dict(links[port], change):
                        self.assertEqual(ms.inventory()['parents'], ['eth4'])
            self.assertEqual(state['parents'], ['eth4'])
            self.assertIn(('eth4', 2), state['vlans'])
            self.assertTrue(state['forwarding'])
            self.assertEqual(state['lans'], {'br0': '10.73.0.1/24'})


class RoutingRefresh(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        runtime = patch.object(ms, 'RUN', Path(tmp.name))
        runtime.start()
        self.addCleanup(runtime.stop)
        self.cfg = selected('voice')
        self.spec = next(ms.policies(ms.VOICE, self.cfg['voice']))
        self.line = ' '.join(ms.rule_key(ms.VOICE, self.spec))
        self.state = {ms.VOICE: dict(parent='eth4', service=self.cfg['voice'], policies=1)}
        ms.save(self.state)

    def test_no_repair_if_a_bridge_became_a_default_route(self):
        table=[dict(dst='default',nexthops=[dict(dev='ppp0'),dict(dev='br0')])]
        addrs=json.dumps([dict(ifname='br0',addr_info=[dict(local='10.73.0.1',prefixlen=24)])])
        with patch.object(ms,'routes',return_value=table),patch.object(ms,'owner',return_value=True), \
                patch.object(ms,'read',side_effect=['','',addrs]),patch.object(ms,'command') as cmd:
            with self.assertRaisesRegex(ValueError,'selected LAN'):
                ms.restore_policies(self.cfg)
            cmd.assert_not_called()

    def test_partial_cleanup_skips_a_replaced_policy_and_preserves_a_changed_rule(self):
        marker = 'ucgf-movistar-3-0011223344556677'
        self.state[ms.VOICE].update(gates=True, marker=marker, firewall=2)
        ms.save(self.state)
        foreign = self.line.replace('lookup', 'fwmark 1 lookup')
        stale = '-A FORWARD -m comment --comment '+marker+' -j DROP'
        with patch.object(ms, 'owner', return_value=False), \
                patch.object(ms, 'read', side_effect=[foreign, stale, foreign, '']), \
                patch.object(ms, 'command', return_value=Mock(returncode=0)) as cmd:
            with self.assertRaisesRegex(ValueError, 'remaining firewall rules'):
                ms.down()
            self.assertTrue((ms.RUN/'state.json').is_file())
            ms.down()
            self.assertFalse((ms.RUN/'state.json').exists())
            self.assertTrue(all(call.args[0][5] == '-X' for call in cmd.call_args_list))

    def test_conflicting_or_duplicate_rule_never_triggers_a_write(self):
        for rules in [self.line+'\n'+self.line, self.line.replace('br0', 'br10'),
                      '20603: from all lookup main', '20: from all lookup 20603']:
            with self.subTest(rules=rules), patch.object(ms, 'read', return_value=rules), \
                    patch.object(ms, 'command') as cmd, self.assertRaisesRegex(ValueError, 'Conflicting'):
                try:
                    ms.restore_policies(self.cfg)
                finally:
                    cmd.assert_not_called()

    def test_aborted_changes_do_not_recreate_removed_or_foreign_state(self):
        with patch.object(ms, 'read', return_value=''), patch.object(ms, 'command') as cmd:
            with patch.object(ms, 'verify_network', side_effect=ValueError('bridge changed')):
                with self.assertRaisesRegex(ValueError, 'bridge changed'):
                    ms.restore_policies(self.cfg)
            self.state[ms.VOICE]['policies'] = 0
            ms.save(self.state)
            with self.assertRaisesRegex(ValueError, 'Incomplete'):
                ms.restore_policies(self.cfg)
            (ms.RUN/'state.json').unlink()
            self.assertFalse(ms.restore_policies(self.cfg))
            cmd.assert_not_called()

    def test_fallback_checks_rules_and_retries_transient_errors(self):
        child = Mock()
        child.poll.side_effect = [None, None, 2]
        with patch.object(ms.time, 'sleep') as sleep, patch.object(ms, 'restore_policies',
                side_effect=[OSError('busy'), True]) as restore, redirect_stdout(StringIO()):
            with self.assertRaisesRegex(ValueError, 'unexpectedly'):
                ms.watch(self.cfg, [child], None)
            self.assertEqual([x.args[0] for x in sleep.call_args_list], [10, 10])
            self.assertEqual(restore.call_count, 2)

    def test_notification_burst_reconciles_once_and_closes_socket(self):
        child, listener = Mock(), Mock()
        child.poll.side_effect = [None, None, 1]
        listener.recv.side_effect = [b'delete', b'delete', BlockingIOError()]
        with patch.object(ms.select, 'select', side_effect=[([listener], [], []), ([], [], [])]), \
                patch.object(ms, 'restore_policies') as restore, patch.object(ms.time, 'sleep'):
            with self.assertRaisesRegex(ValueError, 'unexpectedly'):
                ms.watch(self.cfg, [child], listener)
        restore.assert_called_once_with(self.cfg)
        listener.close.assert_called_once()

    def test_missing_policy_during_check_waits_for_owner_without_writing(self):
        with patch.object(ms, 'settings', return_value=('active',self.cfg)), \
                patch.object(ms,'CONFIG',ms.RUN/'state.json'), patch.object(ms.time,'sleep'), \
                patch.object(ms,'verify_live',side_effect=[ms.MissingPolicies(),None]) as live, \
                patch.object(ms,'command') as cmd:
            ms.main(['check'])
            self.assertEqual(live.call_count,2)
            cmd.assert_not_called()

    def test_lookups_check_effective_routes_and_each_lan_in_a_single_batch(self):
        cfg=deepcopy(self.cfg)
        cfg['voice']['lans']['br8']='192.168.8.2/30'
        with patch.object(ms.sp, 'run',return_value=Mock(returncode=0,
                stdout='x dev wan-msphone table 20603\ny dev wan-msphone table 20603\n')) as run:
            ms.verify_paths(cfg)
            run.assert_called_once()
            batch=run.call_args.kwargs['input']
            self.assertIn('10.31.255.134 from 192.168.8.1 iif br8',batch)
            self.assertIn('10.31.255.134 from 10.73.0.2 iif br0',batch)
            run.return_value.stdout='x dev wan-msphone table 20603\ny dev eth4.6 table main\n'
            with self.assertRaisesRegex(ValueError,'br8'):
                ms.verify_paths(cfg)
            run.return_value.stdout=''
            with self.assertRaisesRegex(ValueError,'routing decisions'):
                ms.verify_paths(cfg)

    def test_firewall_respects_native_denies_and_contains_provider_fallback(self):
        for dev, service in ms.devices(SETTINGS).items():
            rules=list(ms.forwarding(dev,service,'test'))
            self.assertFalse(any('ACCEPT' in rule for rule in rules))
            guards=[rule for rule in rules if '!' in rule]
            self.assertEqual(len(guards),len(ms.RANGES[dev]))
            for guard in guards:
                self.assertIn(dev, guard)
                self.assertEqual(guard[-1], 'DROP')
                self.assertEqual(guard[guard.index('-i')+1], next(iter(service['lans'])))
            self.assertTrue(any('ACCEPT' in rule for rule in ms.forwarding(dev,service,'test',legacy=True)))

    def test_same_marker_count_does_not_hide_changed_order_or_target(self):
        dev=ms.VOICE
        service=self.cfg['voice']
        mark='ucgf-movistar-3-0011223344556677'
        rules=list(ms.forwarding(dev, service, mark))
        item=dict(service=service, marker=mark, firewall=len(rules))
        def render():
            groups={}
            for cmd in rules:
                if cmd[5]=='-N':
                    continue
                group=groups.setdefault((cmd[4],cmd[6]),[])
                group.insert(0 if cmd[5]=='-I' else len(group),'-A '+' '.join(cmd[6:]))
            return [line for (table,_),group in groups.items() for line in ['*'+table,*group]]
        saved=render()
        ms.verify_firewall(dev,item,saved)
        quoted=[s.replace(mark,'"'+mark+'"') for s in saved]
        with patch.object(ms.shlex,'split',side_effect=AssertionError('unexpected fallback')):
            ms.verify_firewall(dev,item,quoted)
        altered=[s.replace('-j RETURN','-j ACCEPT') for s in saved]
        gate=ms.chains(dev,mark)['FORWARD']
        flip=saved.copy()
        idx=[i for i,line in enumerate(flip) if line.startswith('-A '+gate+' ')]
        flip[idx[0]],flip[idx[-1]]=flip[idx[-1]],flip[idx[0]]
        for damaged in (altered, flip, saved+['-A '+gate+' -j RETURN'],
                        quoted+['-A INPUT -m comment --comment "extra words" -j '+gate]):
            with self.assertRaisesRegex(ValueError,'Firewall rules changed'):
                ms.verify_firewall(dev,item,damaged)

    def test_owner_tokenization_does_not_reinterpret_quotes(self):
        mark='ucgf-movistar-2-0011223344556677'
        for value in (mark, '"'+mark+'"', "'"+mark+"'", '"extra words"', '"á 💬"', r'a\ b'):
            line=f'-A FORWARD -m comment --comment {value} -j RETURN'
            self.assertEqual(ms.firewall_tokens(line,mark),shlex.split(line))
        with self.assertRaises(ValueError):
            ms.firewall_tokens('-A FORWARD --comment "unterminated',mark)
