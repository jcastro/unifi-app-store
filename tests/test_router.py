"""Native installation and update tests without privileges or networking."""
import contextlib,hashlib,io,json,os,shutil,ssl,subprocess as sp,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch,Mock
import command,router,ucg
from gateway import updates as up
from test_options import facts

class Native(unittest.TestCase):
    def setUp(self):
        c=contextlib.redirect_stdout(io.StringIO())
        c.__enter__();self.out=c
        self.addCleanup(c.__exit__,None,None,None)
    def test_select_known_ssh_origin(self):
        with patch.object(router.w,'ask') as ask:
            self.assertEqual(router.select_admin(facts()),'10.24.0.1')
            ask.assert_not_called()
    def test_debug_does_not_assume_client(self):
        before=facts()
        before.peer=''
        with patch.object(router.w,'ask') as ask:
            self.assertEqual(router.select_admin(before),'10.24.0.1')
            ask.assert_not_called()
            self.assertEqual(before.peer,'')
    def test_guest_cannot_be_primary(self):
        before=facts();before.peer='172.30.0.18'
        self.assertEqual(router.select_admin(before),'10.24.0.1')
    def test_dns_devices_menu_add_cancel_remove_and_manual_entry(self):
        mac='02:00:00:00:00:AB'
        row=dict(dev='br0',addr='10.24.0.1/24',src='10.24.0.0/24',zone='UBIOS_LAN_LOCAL_USER')
        with tempfile.TemporaryDirectory() as work,patch.object(router,'D',Path(work)), \
                patch.object(router,'nearby_devices',return_value={mac:'10.24.0.2'}) as near, \
                patch.object(ucg,'execute') as write:
            path=Path(work)/'lan.json'
            path.write_text(json.dumps([row]))
            digest=hashlib.sha256(path.read_bytes()).hexdigest()
            with patch('builtins.input',side_effect=['1','1','2']):router.dns_exceptions()
            write.assert_not_called()
            with patch('builtins.input',side_effect=['1','1','1']):router.dns_exceptions()
            write.assert_called_once_with([],'edit-dns',(digest,'--native-device=br0='+mac))
            write.reset_mock()
            near.return_value={}
            with patch('builtins.input',side_effect=['1',mac.lower().replace(':','-'),'1']):router.dns_exceptions()
            write.assert_called_once_with([],'edit-dns',(digest,'--native-device=br0='+mac))
            path.write_text(json.dumps([dict(row,native_macs=mac)]))
            with patch('builtins.input',side_effect=['2','1']):router.dns_exceptions()
            self.assertEqual(write.call_args.args[2],(hashlib.sha256(path.read_bytes()).hexdigest(),'--native-device=br0='))

    def test_dns_devices_never_offer_other_interfaces_or_invalid_addresses(self):
        row=dict(dev='br0',addr='10.24.0.1/24',src='10.24.0.0/24')
        a='02:00:00:00:00:11'
        b='02:00:00:00:00:12'
        items=[dict(dst='10.24.0.2',lladdr=a),dict(dst='10.24.0.3',lladdr=b,dev='br5'),
               dict(dst='10.29.0.2',lladdr=b),dict(dst='10.24.0.1',lladdr=b),dict(dst='bad')]
        with patch.object(router.sp,'check_output',return_value=json.dumps(items).encode()):
            self.assertEqual(router.nearby_devices(row),{a:'10.24.0.2'})

    def test_network_change_keeps_primary_unchecked(self):
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)),patch.object(ucg,'execute') as cmd:
            base=Path(d)
            (base/'address').write_text('10.24.0.1/23')
            (base/'extra-lans').write_text('172.30.0.17/28')
            (base/'lan.json').write_text(json.dumps([dict(addr='10.24.0.1/23',src='10.24.0.0/23',
                                                       dev='br0',zone='UBIOS_LAN_LOCAL_USER')]))
            with patch('builtins.input',side_effect=['2','cancel']):router.edit_dns()
            cmd.assert_not_called()
            with patch('builtins.input',side_effect=['2','1']):router.edit_dns()
            self.assertEqual(cmd.call_args.args[1],'edit-dns')
            self.assertEqual(cmd.call_args.args[2][1:],('172.30.0.17/28=172.30.0.16/28',))

    def test_dns_editor_omits_retired_sources_without_forgetting_them(self):
        primary='10.24.0.1/23'
        extra='172.30.0.17/28'
        active=dict(addr=primary,src='10.24.0.0/23',dev='br0',zone='UBIOS_LAN_LOCAL_USER')
        f=facts()
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)), \
                patch.object(router.w.selector,'network_picker',return_value=None) as picker, \
                patch.object(ucg,'execute') as write:
            base=Path(d)
            (base/'address').write_text(primary)
            (base/'extra-lans').write_text(extra)
            (base/'lan.json').write_text(json.dumps([active]))
            dev=f.addresses.pop(extra)
            router.edit_dns(facts=f)
            self.assertEqual(picker.call_args.args[0],['10.24.0.0/23 · br0 · LAN'])
            self.assertEqual(picker.call_args.kwargs['initial'],[0])
            self.assertEqual((base/'extra-lans').read_text(),extra)
            f.addresses[extra]=dev
            router.edit_dns(facts=f)
            self.assertEqual(picker.call_args.args[0],['10.24.0.0/23 · br0 · LAN','172.30.0.16/28 · br4 · GUEST'])
            self.assertEqual(picker.call_args.kwargs['initial'],[0])
            f.addresses.pop(extra)
            router.edit_dns(facts=f)
            f.addresses.clear()
            with self.assertRaisesRegex(ValueError,'available'):
                router.edit_dns(facts=f)
            write.assert_not_called()

    def test_local_network_editor_with_remote_filter(self):
        rows=[dict(addr=addr,src=src,dev=dev,zone='UBIOS_LAN_LOCAL_USER') for addr,src,dev in
              [('10.24.0.1/23','10.24.0.0/23','br0'),('10.24.2.1/24','10.24.2.0/24','br2')]]
        raw=json.dumps(rows).encode()
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)), \
                patch.object(router.w,'maintenance_choice',return_value=('Change DNS networks','edit-dns','')):
            base=Path(d)
            (base/'current').mkdir()
            (base/'current/manage').write_bytes((ucg.GATEWAY/'manage').read_bytes())
            (base/'enabled').touch()
            (base/'address').write_text(rows[0]['addr'])
            (base/'extra-lans').write_text(rows[1]['addr'])
            (base/'lan.json').write_bytes(raw)
            (base/'tsdns.json').write_text('unchanged')
            state=facts()
            state.addresses[rows[1]['addr']]=['br2']
            state.zones['br2']=rows[1]['zone']
            for failure,message in [(None,'Local DNS networks updated'),
                                    (sp.CalledProcessError(1,['manage']),'Status and diagnostics'),
                                    (ValueError('Selection changed'),'Selection changed')]:
                with self.subTest(message=message),contextlib.redirect_stdout(io.StringIO()) as out, \
                        patch('builtins.input',side_effect=['1','1']),patch.object(ucg,'execute',side_effect=failure) as cmd:
                    run=Mock()
                    result=router.maintenance(run,state,'10.24.0.1',False)
                    self.assertEqual(result,'again')
                    with patch.object(router.w,'continue_menu',return_value=True):
                        self.assertTrue(router.w.return_to_catalog(result))
                    cmd.assert_called_once_with([],'edit-dns',(hashlib.sha256(raw).hexdigest(),'10.24.0.1/23=10.24.0.0/23'))
                    run.assert_not_called()
                    self.assertIn('UniFi DNS',out.getvalue())
                    self.assertIn(message,' '.join(out.getvalue().split()))
                    self.assertNotIn('Tailscale',out.getvalue())
                    self.assertEqual((base/'tsdns.json').read_text(),'unchanged')

    def test_new_menu_warns_before_old_manager_can_touch_remote_filter(self):
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)),patch.object(ucg,'execute') as cmd:
            base=Path(d)
            (base/'current').mkdir()
            (base/'current/manage').write_text('edit-dns) lock;')
            for file in ('enabled','tsdns.json','lan.json'):(base/file).touch()
            for action in ('dns-off','edit-dns'):
                with self.subTest(action=action),contextlib.redirect_stdout(io.StringIO()) as out, \
                        patch.object(router.w,'maintenance_choice',return_value=('DNS',action,'')):
                    run=Mock()
                    self.assertEqual(router.maintenance(run,facts(),'10.24.0.1',False),'again')
                    self.assertIn('Update and keep selected apps and data',out.getvalue())
                    cmd.assert_not_called()
                    run.assert_not_called()

    def test_resume_exact_dns_selection(self):
        primary=dict(addr='10.24.0.1/23',src='10.24.1.14/32',dev='br0',zone='UBIOS_LAN_LOCAL_USER')
        guest=dict(addr='172.30.0.17/28',src='172.30.0.16/28',dev='br4',zone='UBIOS_GUEST_LOCAL_USER')
        for rows,expected in [
                ([primary],['10.24.0.1/23=10.24.1.14/32']),
                ([guest],['172.30.0.17/28=172.30.0.16/28']),
                ([dict(r,target='10.24.0.1') for r in (primary,guest)],
                 ['--shared-listener','10.24.0.1/23=10.24.1.14/32','172.30.0.17/28=172.30.0.16/28'])]:
            with self.subTest(rows=rows),tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)), \
                    patch.object(ucg,'execute') as preview,patch.object(router,'apply_dns') as apply:
                (Path(d)/'address').write_text(primary['addr'])
                (Path(d)/'extra-lans').write_text(guest['addr'])
                paused=Path(d)/'lan-paused.json'
                paused.write_text(json.dumps(rows))
                before,run=facts(),Mock()
                with patch('builtins.input',side_effect=['','','','1']):
                    router.reenable(before,run)
                    preview.assert_called_once_with([],'lan-preview',expected)
                    apply.assert_not_called()
                    router.reenable(before,run)
                    apply.assert_called_once_with(expected,before,run)
                self.assertEqual(json.loads(paused.read_text()),rows)

    def test_paused_picker_precedes_preview_and_keeps_per_device_limits(self):
        primary=dict(addr='10.24.0.1/23',src='10.24.1.14/32',dev='br0',zone='UBIOS_LAN_LOCAL_USER')
        guest='172.30.0.17/28'
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)), \
                patch.object(router.w.selector,'network_picker') as picker, \
                patch.object(ucg,'execute') as preview,patch.object(router,'apply_dns') as apply, \
                patch.object(router.w,'show_dhcp'),patch.object(router.w,'actions',return_value=True):
            root=Path(d)
            (root/'address').write_text(primary['addr'])
            (root/'extra-lans').write_text(guest)
            saved=root/'lan-paused.json'
            raw=json.dumps([primary])
            saved.write_text(raw)
            before,run=facts(),Mock()
            picker.return_value=None
            router.reenable(before,run)
            self.assertEqual(picker.call_args.args[0],['10.24.1.14/32 · br0 · LAN','172.30.0.16/28 · br4 · GUEST'])
            self.assertEqual(picker.call_args.kwargs['initial'],[0])
            preview.assert_not_called()
            apply.assert_not_called()
            picker.return_value=[1]
            scopes=[guest+'=172.30.0.16/28']
            router.reenable(before,run)
            preview.assert_called_once_with([],'lan-preview',scopes)
            apply.assert_called_once_with(scopes,before,run)
            self.assertEqual(saved.read_text(),raw)

    def test_verified_resume_commits_only_after_local_checks(self):
        primary=dict(addr='10.24.0.1/23',src='10.24.1.14/32',dev='br0',zone='UBIOS_LAN_LOCAL_USER')
        guest=dict(addr='172.30.0.17/28',src='172.30.0.16/28',dev='br4',zone='UBIOS_GUEST_LOCAL_USER')
        for outcome in ('keep','cancel','edited'):
            with self.subTest(outcome=outcome),tempfile.TemporaryDirectory() as d, \
                    patch.object(router,'D',Path(d)),patch.object(router.w,'actions',return_value=True), \
                    patch.object(router.w,'dns_picker',return_value=[1]),patch.object(router.w,'show_dhcp') as dhcp, \
                    patch.object(router,'probe'),patch.object(router.w,'check_domain') as upstream:
                root=Path(d)
                (root/'address').write_text(primary['addr'])
                (root/'extra-lans').write_text(guest['addr'])
                (root/'current').mkdir()
                (root/'ports.conf').write_text('1053 13000 13443')
                for path in ('manage','lan.py'):shutil.copyfile(ucg.GATEWAY/path,root/'current'/path)
                (root/'lan-paused.json').write_text(json.dumps([primary]))
                old=hashlib.sha256((root/'lan-paused.json').read_bytes()).hexdigest()
                active=json.dumps([primary if outcome=='edited' else guest]).encode()
                new=hashlib.sha256(active).hexdigest()
                events=[]
                def action(ssh,cmd,args):
                    events.append((cmd,args))
                    if cmd=='lan-on':(root/'lan.json').write_bytes(active)
                with patch.object(ucg,'execute',side_effect=action):
                    if outcome=='keep':router.reenable(facts(),lambda _:facts())
                    elif outcome=='cancel':
                        upstream.side_effect=TimeoutError
                        with self.assertRaises(TimeoutError):router.reenable(facts(),lambda _:facts())
                    else:
                        with self.assertRaisesRegex(ValueError,'settings changed'):
                            router.reenable(facts(),lambda _:facts())
                    self.assertEqual(events[2],('lan-on',['--resume-from='+old,
                        '--confirmed-links=br4:UBIOS_GUEST_LOCAL_USER',guest['addr']+'='+guest['src']]))
                    if outcome=='edited':
                        self.assertEqual(len(events),3)
                        upstream.assert_not_called()
                    else:
                        self.assertEqual(events[-1],('lan-finish',[outcome,old,new]))
                    self.assertEqual(dhcp.call_count,int(outcome=='keep'))

    def test_first_activation_never_cancels_another_edit_with_a_downloaded_menu(self):
        primary=dict(addr='10.24.0.1/23',src='10.24.1.14/32',dev='br0',zone='UBIOS_LAN_LOCAL_USER')
        other=dict(primary,src='10.24.0.0/23')
        active=json.dumps([primary]).encode()
        token=hashlib.sha256(active).hexdigest()
        for generation in ('legacy','previous','current'):
            current=generation=='current'
            with self.subTest(generation=generation),tempfile.TemporaryDirectory() as work, \
                    patch.object(router,'D',Path(work)),patch.object(router,'probe'):
                root=Path(work)
                (root/'current').mkdir()
                if generation=='legacy':(root/'current/lan.py').write_text('# older manager')
                else:shutil.copyfile(ucg.GATEWAY/'lan.py',root/'current/lan.py')
                manager=root/'current/manage'
                if current:shutil.copyfile(ucg.GATEWAY/'manage',manager)
                else:manager.write_text('lan-on) lock;\nlan-finish) lock;')
                (root/'ports.conf').write_text('1053 13000 13443')
                (root/'lan.json').write_bytes(active)
                def change(*args):
                    (root/'lan.json').write_text(json.dumps([other]))
                    raise TimeoutError
                before=facts()
                if generation=='legacy':before.zones.clear()
                with patch.object(router.w,'check_domain',side_effect=change),patch.object(ucg,'execute',return_value=token) as cmd:
                    with self.assertRaises(TimeoutError if current else ValueError):
                        router.apply_dns([primary['addr']+'='+primary['src']],before,Mock())
                calls=cmd.call_args_list
                self.assertEqual(calls[1].args[2][0]=='--resume-from=none',current)
                self.assertNotIn('dns-off',[c.args[1] for c in calls])
                if current:self.assertEqual(calls[-1].args,([],'lan-finish',['cancel','none',token]))
                else:self.assertEqual(len(calls),2)

    def test_editor_rejects_a_changed_active_network_before_confirmation(self):
        rows=[dict(addr='10.24.0.1/23',src='10.24.0.0/23',dev='br0',zone='UBIOS_LAN_LOCAL_USER'),
              dict(addr='172.30.0.17/28',src='172.30.0.16/28',dev='br4',zone='UBIOS_GUEST_LOCAL_USER')]
        with tempfile.TemporaryDirectory() as folder,patch.object(router,'D',Path(folder)), \
                patch.object(router.w,'dns_picker') as picker,patch.object(ucg,'execute') as execute:
            root=Path(folder)
            (root/'lan.json').write_text(json.dumps(rows))
            (root/'address').write_text(rows[0]['addr'])
            (root/'extra-lans').write_text(rows[1]['addr'])
            state=facts()
            state.zones['br4']='UBIOS_CUSTOM4_LOCAL_USER'
            with self.assertRaisesRegex(ValueError,'changed'):router.edit_dns(facts=state)
            state.addresses.pop(rows[1]['addr'])
            with self.assertRaisesRegex(ValueError,'unavailable'):router.edit_dns(facts=state)
            picker.assert_not_called()
            execute.assert_not_called()
            self.assertEqual(json.loads((root/'lan.json').read_text()),rows)

    def test_paused_picker_never_adds_a_hidden_network_or_discards_an_invalid_selection(self):
        primary=dict(addr='10.24.0.1/23',src='10.24.1.14/32',dev='br0',zone='UBIOS_LAN_LOCAL_USER')
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)), \
                patch.object(router.w.selector,'network_picker',return_value=None) as picker, \
                patch.object(ucg,'execute') as cmd:
            root=Path(d)
            (root/'address').write_text(primary['addr'])
            (root/'extra-lans').write_text('172.30.0.17/28')
            (root/'allowed-dns').write_text('10.24.1.14/32\n172.30.0.19/32')
            saved=root/'lan-paused.json'
            saved.write_text(json.dumps([primary]))
            before=facts()
            before.addresses['10.24.0.81/28']=['br9']
            router.reenable(before,Mock())
            self.assertEqual(picker.call_args.args[0],['172.30.0.19/32 · br4 · GUEST'])
            self.assertEqual(picker.call_args.kwargs['initial'],[])
            saved.write_text(json.dumps([dict(primary,src='10.24.0.0/23')]))
            with self.assertRaises(ValueError):router.reenable(facts(),Mock())
            picker.assert_called_once()
            cmd.assert_not_called()

    def test_unused_cli_listeners_cannot_prevent_resuming_one_saved_client(self):
        primary=dict(addr='10.24.0.1/23',src='10.24.1.14/32',dev='br0',zone='UBIOS_LAN_LOCAL_USER')
        guest=dict(addr='172.30.0.17/28',src='172.30.0.19/32',dev='br4',zone='UBIOS_GUEST_LOCAL_USER')
        cases=[(primary,[]),(primary,[guest['src'],'172.30.0.20/32']),
               (guest,[primary['src'],'10.24.1.15/32'])]
        for selected,extra in cases:
            with self.subTest(extra=extra),tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)), \
                    patch.object(router.w.selector,'network_picker') as picker,patch.object(ucg,'execute') as preview, \
                    patch.object(router.w,'actions',return_value=True),patch.object(router.w,'show_dhcp'), \
                    patch.object(router,'apply_dns') as apply:
                root=Path(d)
                (root/'address').write_text(primary['addr'])
                (root/'extra-lans').write_text(guest['addr'])
                (root/'allowed-dns').write_text('\n'.join([selected['src'],*extra]))
                saved=root/'lan-paused.json'
                saved.write_text(json.dumps([selected]))
                expected=[selected['addr']+'='+selected['src']]
                before,run=facts(),Mock()
                router.reenable(before,run)
                picker.assert_not_called()
                preview.assert_called_once_with([],'lan-preview',expected)
                apply.assert_called_once_with(expected,before,run)
                self.assertEqual(json.loads(saved.read_text()),[selected])
                (root/'allowed-dns').write_text('10.24.1.77/32')
                with self.assertRaisesRegex(ValueError,'outside the configured DNS limits'):
                    router.reenable(before,run)
                self.assertEqual(apply.call_count,1)

    def test_paused_shared_listener_still_requires_the_management_address(self):
        row=dict(addr='10.24.0.1/23',src='10.24.0.0/23',dev='br0',
                 zone='UBIOS_LAN_LOCAL_USER',target='10.24.0.1')
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)), \
                patch.object(router.w.selector,'network_picker',return_value=[1]), \
                patch.object(ucg,'execute') as cmd:
            (Path(d)/'address').write_text(row['addr'])
            (Path(d)/'extra-lans').write_text('172.30.0.17/28')
            (Path(d)/'lan-paused.json').write_text(json.dumps([row]))
            with self.assertRaisesRegex(ValueError,'management network'):router.reenable(facts(),Mock())
            cmd.assert_not_called()

    def test_external_change_during_confirmation_leaves_filtering_paused(self):
        row=dict(addr='10.24.0.1/23',src='10.24.1.14/32',dev='br0',zone='UBIOS_LAN_LOCAL_USER')
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)), \
                patch.object(router,'apply_dns') as apply,patch.object(ucg,'execute') as cmd:
            root=Path(d)
            (root/'address').write_text(row['addr'])
            saved=root/'lan-paused.json'
            replacement=json.dumps([dict(row,src='10.24.1.15/32')])
            def confirm(*args,**kwargs):
                saved.write_text(replacement)
                return True
            for present in (False,True):
                if present:saved.write_text(json.dumps([row]))
                with patch.object(router.w,'actions',side_effect=confirm), \
                        self.assertRaisesRegex(ValueError,'selection changed'):
                    router.reenable(facts(),Mock())
                self.assertEqual(saved.read_text(),replacement)
            self.assertEqual([x.args[1] for x in cmd.call_args_list],['lan-preview','lan-preview'])
            apply.assert_not_called()

    def test_resume_rejects_empty_redirected_or_missing_scope_inventories(self):
        row=dict(addr='10.24.0.1/23',src='10.24.0.0/23',dev='br0',zone='UBIOS_LAN_LOCAL_USER')
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)), \
                patch.object(ucg,'execute') as cmd:
            root=Path(d)
            (root/'address').write_text(row['addr'])
            (root/'lan-paused.json').write_text(json.dumps([row]))
            limits=root/'allowed-dns'
            limits.write_text('')
            with self.assertRaisesRegex(ValueError,'Empty DNS'):router.reenable(facts(),Mock())
            limits.unlink()
            limits.symlink_to(root/'other')
            with self.assertRaisesRegex(ValueError,'Invalid DNS'):router.reenable(facts(),Mock())
            limits.unlink()
            current=facts()
            current.addresses.clear()
            current.zones.clear()
            with self.assertRaisesRegex(ValueError,'network changed'):router.reenable(current,Mock())
            cmd.assert_not_called()

    def test_invalid_saved_selection_never_falls_back_to_all(self):
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)),patch.object(ucg,'execute') as cmd:
            base=Path(d)
            (base/'address').write_text('10.24.0.1/23')
            saved=base/'lan-paused.json'
            row=dict(addr='10.24.0.1/23',src='10.24.0.0/23',dev='br0',zone='UBIOS_LAN_LOCAL_USER')
            for value in ('','[]',json.dumps([dict(row,dev='br9')]),json.dumps([dict(row,zone='UBIOS_GUEST_LOCAL_USER')])):
                saved.write_text(value)
                with self.assertRaises(ValueError):router.reenable(facts(),Mock())
            saved.unlink()
            saved.symlink_to(base/'missing')
            with self.assertRaises(ValueError):router.reenable(facts(),Mock())
            cmd.assert_not_called()

    def test_legacy_reenable_requires_a_choice(self):
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)),patch.object(ucg,'execute') as cmd:
            (Path(d)/'address').write_text('10.24.0.1/23')
            (Path(d)/'extra-lans').write_text('172.30.0.17/28')
            with patch('builtins.input',side_effect=['','q','2','2']):
                router.reenable(facts(),Mock())
                cmd.assert_not_called()
                router.reenable(facts(),Mock())
                cmd.assert_called_once_with([],'lan-preview',['172.30.0.17/28=172.30.0.16/28'])

    def test_local_service_has_no_rules_to_remove(self):
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)),patch.object(router.w,'maintenance'):
            state=facts()
            state.panel_access=True
            (Path(d)/'tsdns.json').touch()
            router.maintenance(Mock(),state,'10.24.0.1',False)
            self.assertEqual([x[1] for x in router.w.adguard_actions(state,False)],['dashboard','panel-access'])
            (Path(d)/'scope').touch()
            router.maintenance(Mock(),state,'10.24.0.1',False)
            self.assertIn('dns-off',[x[1] for x in router.w.adguard_actions(state,False)])

    def test_delete_requires_explicit_selection(self):
        f=facts()
        f.remove_one=True
        for action in ['remove-app','purge']:
            for answer in ['','yes','delete','DELETE','2','1']:
                run=Mock()
                with patch.object(router.w,'maintenance_choice',return_value=('Delete',action,'adguard')), \
                     patch('builtins.input',side_effect=[answer]), \
                     patch.object(ucg,'execute') as cmd:
                    router.w.maintenance([],run,f,'10.24.0.1')
                    self.assertEqual(cmd.called,action=='remove-app' and answer=='1')
                    self.assertEqual(run.called,action=='purge' and answer=='1')

    def test_local_transport(self):
        self.assertEqual(ucg.transport([],['echo','a b']),['echo','a b'])
        self.assertEqual(ucg.transport(['ssh','example'],['echo','a b']),['ssh','example',"echo 'a b'"])
        with self.assertRaises(ValueError):ucg.transport(None,['example'])
    def test_no_password_in_maintenance(self):
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)),patch('builtins.print') as output:
            (Path(d)/'panel.conf').write_text('10.24.0.1/23 10.24.1.43/32')
            (Path(d)/'ports.conf').write_text('1053 13000 13443')
            router.panel_details('EPHEMERAL')
            self.assertEqual(str(output.call_args_list).count('EPHEMERAL'),1)
            output.reset_mock()
            router.panel_details()
            self.assertIn('https://10.24.0.1:13443/',str(output.call_args_list))
            self.assertNotIn('EPHEMERAL',str(output.call_args_list))
            self.assertNotIn('admin',str(output.call_args_list))
    def test_automatic_secret(self):
        with patch.object(ucg,'generated_password','random-local-password'),patch.object(ucg.os.path,'isfile',return_value=False), \
             patch.object(sys,'platform','linux'),patch.object(ucg,'linux_bcrypt',return_value='OK') as encrypt:
            self.assertEqual(ucg.credentials(False),'OK')
            encrypt.assert_called_once_with('random-local-password')
    def test_adguard_password_never_falls_back_to_echo(self):
        import warnings
        for fail_at in (1,2):
            for failure in ('echo','eof'):
                def read(prompt):
                    if ask.call_count==fail_at:
                        if failure=='eof':raise EOFError
                        warnings.warn('fixture warning',ucg.getpass.GetPassWarning)
                        self.fail('Password would be read with echo enabled')
                    return 'private-fixture'
                with self.subTest(fail_at=fail_at,failure=failure),patch.object(sys.stdin,'isatty',return_value=True), \
                        patch.object(ucg.getpass,'getpass',side_effect=read) as ask,patch.object(sp,'run') as command:
                    with self.assertRaisesRegex(ValueError,'hidden input' if failure=='echo' else 'canceled') as error:
                        ucg.credentials(False)
                    self.assertNotIn('private-fixture',str(error.exception))
                    command.assert_not_called()
    def test_cancel_native(self):
        before=facts();before.existing=False
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)/'state'), \
          patch.object(ucg,'execute',return_value=before),patch.object(ucg,'main') as cli,patch('builtins.input',side_effect=['2','','no']):
            router.wizard()
            self.assertEqual([x.args[0][-1] for x in cli.call_args_list],['plan'])
    def test_status_returns_to_main_menu_then_exit(self):
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)), \
                patch.object(ucg,'execute',return_value=facts()) as query, \
                patch.object(router.w,'wizard_status') as status, \
                patch.object(router.w,'continue_menu',return_value=True) as resume, \
                patch.object(router.w.selector,'catalog',side_effect=[':status',':exit']):
            (Path(d)/'current').mkdir()
            (Path(d)/'current/open').touch()
            router.session(False,False)
            resume.assert_called_once()
            status.assert_called_once()
            self.assertEqual(query.call_count,2)

    def test_movistar_notice_waits_and_returns_to_the_same_app(self):
        state=facts()
        state.can_add=state.gateway_python=True
        def wait_for_back():
            self.assertIn('Unsupported connection.',sys.stdout.getvalue())
            self.assertEqual(catalog.call_count,1)
            return True
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)), \
                patch.object(ucg,'execute',return_value=state) as query,patch.object(ucg,'main') as cli, \
                patch.object(router.w,'movistar_inventory',return_value=dict(parents=[],defaults=['ppp0'],lans={})), \
                patch.object(router.w,'continue_menu',side_effect=wait_for_back) as back, \
                patch.object(router.w.selector,'catalog',side_effect=['movistar',':exit']) as catalog:
            router.session(False,False)
            back.assert_called_once_with()
            self.assertEqual(catalog.call_args.kwargs['initial'],'movistar')
            self.assertEqual([call.args[1] for call in query.call_args_list],['doctor','doctor'])
            cli.assert_not_called()

    def test_saved_installation_is_not_shown_as_active(self):
        state=ucg.Facts.parse('UCG_ARCH=arm64\nUCG_OS=6.0.19\nUCG_NETWORK=11.1.61\n'
                              'UCG_EXISTS=1\nUCG_APPS=both\nUCG_BUSY=53\nUCG_SAVED_ONLY=1\n')
        self.assertTrue(state.saved_only)
        for key in ('adguard','tailscale'):
            self.assertEqual([x[1] for x in router.w.app_actions(key,state,False)],['repair','purge'])
        with patch('builtins.input',side_effect=['1','3','q']),contextlib.redirect_stdout(io.StringIO()) as result:
            self.assertEqual(router.w.maintenance_choice(state,True,False)[1],'exit')
        text=result.getvalue()
        self.assertIn('Saved data',text)
        self.assertNotIn('Installed',text)
        self.assertNotIn('Change dashboard access',text)
        self.assertIn('Restore saved apps and settings',text)

    def test_no_implicit_update(self):
        before=facts();before.updates=True
        go=Mock()
        with patch('builtins.input',side_effect=[str(len(ucg.REGISTRY.keys)+2)]):router.w.maintenance([],go,before,'10.24.0.1',True)
        go.assert_called_once_with('status')
    def test_restart_notice_before_confirmation(self):
        for key, word in [('2', 'REPAIR'), ('3', 'UPDATE'), ('4', 'ROLLBACK')]:
            with self.subTest(word=word):
                go = Mock()
                output = io.StringIO()

                def pick(title,labels,**kw):
                    group,action={'UPDATE':('Updates','Update and keep'), 'ROLLBACK':('Maintenance','Roll back'),
                                  'REPAIR':('Maintenance','Repair')}[word]
                    self.assertEqual(title,group)
                    prefix=action
                    return next(i for i,label in enumerate(labels,1) if label.startswith(prefix))

                def cancel(prompt):
                    self.assertIn('1  '+('Roll back' if word=='ROLLBACK' else word.title()),output.getvalue())
                    self.assertIn('2  Cancel',output.getvalue())
                    self.assertIn('Services may restart', output.getvalue())
                    return 'no'

                with contextlib.redirect_stdout(output), patch.object(router.w, 'choice', side_effect=pick), \
                     patch.object(router.w.selector,'catalog',return_value=':updates' if word=='UPDATE' else ':maintenance'), patch('builtins.input', side_effect=cancel):
                    router.w.maintenance([], go, facts(), '10.24.0.1')
                go.assert_not_called()

    def test_repair_keeps_automatic_check_history_separate_from_live_connectivity(self):
        w=router.w
        enabled='· Offline recovery · enabled\n'
        failed='· Last recovery failed. Check the recovery service journal.\n'
        for output,expected in ((enabled+failed,'may predate Repair'),(enabled+'· Check recovery · Tailscale HTTPS','may predate Repair'),
                                ('· Check offline recovery · use Repair\n'+failed,'ucgf-recovery.timer'),
                                ('','No status data'),(enabled+'· Offline recovery · services checked','')):
            with self.subTest(output=output),w.navigation(),contextlib.redirect_stdout(io.StringIO()) as out, \
                    patch.object(w,'maintenance_choice',return_value=('Repair','repair','REPAIR')), \
                    patch.object(w,'actions',return_value=True),patch.object(sp,'run',return_value=sp.CompletedProcess([],0,output.encode())):
                w._position.get().action='repair'
                def run(cmd):
                    if cmd=='status':return w.wizard_status([])
                    if cmd=='doctor':return facts()
                    self.assertEqual(cmd,'repair')
                w.maintenance([],run,facts(),'10.24.0.1')
                text=' '.join(out.getvalue().split())
                self.assertIn('TCP 8883',text)
                self.assertNotIn('repaired',text.lower())
                if expected:self.assertGreater(text.index(expected),text.index('TCP 8883'))
                else:self.assertNotIn('may predate',text)
                if failed in output:self.assertIn('Last recovery failed',text)

    def test_final_repair_notice_distinguishes_dashboard_from_cloud_https(self):
        enabled='· Offline recovery · enabled\n· Check recovery · '
        notice=router.w.repair_notice(enabled+'Tailscale HTTPS\nTCP 8883 · detected · HTTPS · OK')
        self.assertIn('Last recovery alert · Tailscale, HTTPS dashboard.',notice)
        self.assertIn('may predate Repair',notice)
        for invalid in ('HTTPS private-fixture','HTTPS HTTPS','private-fixture'):
            with self.subTest(invalid=invalid):
                result=router.w.repair_notice(enabled+invalid)
                self.assertEqual(result,router.w.repair_notice(enabled))
                self.assertNotIn('private-fixture',result)

    def test_repair_and_status_explain_a_verified_earlier_alert_consistently(self):
        w=router.w
        enabled='· Offline recovery · enabled\n'
        earlier='· This alert predates the last update or repair.\n'
        failed='· Last recovery failed. Check the recovery service journal.\n'
        warning='· Check recovery · Tailscale HTTPS\n'
        for unit in ('',failed):
            output=enabled+unit+warning+earlier
            notice=w.repair_notice(output)
            self.assertIn(('Recovery',notice,'gold'),w.status_summary(output))
            self.assertIn('If unchanged, see Details.',notice)
            self.assertIn('Before update or repair · Tailscale, HTTPS dashboard',notice)
            self.assertNotEqual(w.repair_notice(enabled+unit+warning),notice)
        self.assertNotIn('private-fixture',w.repair_notice(enabled+'· Check recovery · private-fixture\n'+earlier))

    def test_repair_failures_do_not_repeat_repair_or_hide_connection_errors(self):
        w=router.w
        for step in ('repair','status'):
            for error in (sp.CalledProcessError(1,['private-fixture']),sp.TimeoutExpired(['private-fixture'],3),
                          OSError('private-fixture'),sp.CalledProcessError(255,['ssh']),KeyboardInterrupt(),EOFError()):
                called=[]
                def run(cmd):
                    called.append(cmd)
                    if cmd==step:raise error
                with self.subTest(step=step,error=type(error)),contextlib.redirect_stdout(io.StringIO()) as out, \
                        patch.object(w,'maintenance_choice',return_value=('Repair','repair','REPAIR')), \
                        patch.object(w,'actions',return_value=True):
                    if isinstance(error,(KeyboardInterrupt,EOFError)) or getattr(error,'returncode',0)==255:
                        with self.assertRaises(type(error)):w.maintenance(['ssh'],run,facts(),'10.24.0.1')
                    else:
                        w.maintenance(['ssh'],run,facts(),'10.24.0.1')
                        self.assertIn('Repair not confirmed' if step=='repair' else 'Could not verify services',out.getvalue())
                        self.assertNotIn('private-fixture',out.getvalue())
                    self.assertEqual(called,['repair'] if step=='repair' else ['repair','status'])

    def test_repair_keeps_the_notice_when_the_final_gateway_read_fails(self):
        notice='Before update or repair · Tailscale. Reopen Status in 5 min. If unchanged, see Details.'
        missing=facts()
        missing.link=()
        changed=facts()
        changed.link=(*changed.link[:3],'changed')
        for result in (ValueError('private-fixture'),OSError('private-fixture'),
                       sp.TimeoutExpired(['private-fixture'],3),sp.CalledProcessError(1,['private-fixture']),
                       missing,changed,sp.CalledProcessError(255,['ssh']),KeyboardInterrupt(),EOFError()):
            run=Mock(side_effect=[None,notice,result])
            with self.subTest(result=result),contextlib.redirect_stdout(io.StringIO()) as out, \
                    patch.object(router.w,'maintenance_choice',return_value=('Repair','repair','REPAIR')), \
                    patch.object(router.w,'actions',return_value=True):
                if result is changed:
                    with self.assertRaisesRegex(RuntimeError,'connectivity, routes or DNS changed'):
                        router.w.maintenance([],run,facts(),'10.24.0.1')
                elif isinstance(result,(KeyboardInterrupt,EOFError)) or getattr(result,'returncode',0)==255:
                    with self.assertRaises(type(result)):
                        router.w.maintenance(['ssh'],run,facts(),'10.24.0.1')
                else:
                    router.w.maintenance([],run,facts(),'10.24.0.1')
                    text=' '.join(out.getvalue().split())
                    self.assertIn('Could not verify gateway connectivity after Repair',text)
                    self.assertIn(notice,text)
                    self.assertNotIn('private-fixture',text)
                self.assertEqual([call.args[0] for call in run.call_args_list],['repair','status','doctor'])

    def test_repair_keeps_the_final_error_visible_above_back_on_a_short_console(self):
        w=router.w
        notice=w.repair_notice('· Offline recovery · enabled\n· Check recovery · Tailscale HTTPS\n'
                              '· This alert predates the last update or repair.')
        for size,proceed in (((30,10),True),((30,10),False),((80,24),True)):
            run=Mock(side_effect=[None,notice,ValueError('bad read')])
            with self.subTest(size=size,proceed=proceed),w.navigation(),contextlib.redirect_stdout(io.StringIO()) as out, \
                    patch.object(w.selector,'reserved_rows',2),patch.object(w.selector,'terminal_size',return_value=os.terminal_size(size)), \
                    patch.object(w,'maintenance_choice',return_value=('Repair','repair','REPAIR')), \
                    patch.object(w,'actions',side_effect=[True,proceed]) as action:
                w.maintenance([],run,facts(),'10.24.0.1')
                self.assertEqual(action.call_count,2 if size[1]==10 else 1)
                self.assertEqual(run.call_count,3)
                self.assertIn('Check Site Manager',' '.join(out.getvalue().split()))
                self.assertEqual('If unchanged' in ' '.join(out.getvalue().split()),proceed)
                self.assertEqual(w._position.get().immediate,not proceed)

    def test_automatic_link_validation(self):
        url='https://release-assets.githubusercontent.com/asset?exp=1&sig=a%2Bb'
        line=command.command(url,'a'*64)
        self.assertEqual(line.count('\n'),0)
        self.assertIn('sha256sum',line)
        self.assertNotIn('Bearer',line)
        self.assertEqual(sp.run(['bash','-n','-c',line]).returncode,0)
        self.assertEqual(sp.run(['sh','-n','-c',line]).returncode,0)
        for bad in [url.replace('https','http'),url.replace('githubusercontent','incorrect'),url+"'",
                    url+'$(echo 1)',url+'\n',url.split('?')[0]]:
            with self.assertRaises(ValueError):command.command(bad,'f'*64)
        with self.assertRaises(ValueError):command.command(url,'unknown')

class RemovalNavigation(unittest.TestCase):
    """Run the actual catalog against a disposable installation on disk."""
    def setUp(self):
        stack=contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.out=stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.base=Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.state=self.base/'managed'
        self.ui=self.state/'current/ui'
        self.ui.mkdir(parents=True)
        (self.ui/'install.sh').write_bytes(b'# verified test launcher')
        up.refresh_manifest(self.ui.parent,['ui/install.sh'])
        (self.state/'current/open').touch()
        (self.state/'current/manage').write_text('remove-app) lock;')
        (self.state/'enabled').touch()
        self.site=facts()
        self.site.apps='adguard'
        self.site.panel_access=True
        self.site.can_add=True
        stack.enter_context(patch.object(router,'D',self.state))
        stack.enter_context(patch.object(ucg,'execute',side_effect=self.execute))
        self.run=stack.enter_context(patch.object(ucg,'main',side_effect=self.remove))
        self.resume=stack.enter_context(patch.object(router.w,'continue_menu',return_value=False))
        # A local model lookup is separate from the download being tested.
        stack.enter_context(patch.object(router.sp,'check_output',return_value='UCG Ultra'))
        self.download=stack.enter_context(patch.object(router.sp,'run',side_effect=AssertionError('unexpected download')))
        stack.callback(os.chdir,Path.cwd())

    def execute(self,ssh,action,args,**kwargs):
        if action=='remove-app':
            self.assertEqual(args,('adguard','both'))
            self.site.apps='tailscale'
        else:self.assertEqual(action,'doctor')
        return self.site

    def remove(self,argv,connection):
        self.assertEqual(argv[4:],['purge','--confirm','DELETE'])
        shutil.rmtree(self.state)
        self.site.existing=False

    def play(self,answers,installed=False,**kwargs):
        if installed:
            os.chdir(self.state)
        with patch.object(ucg,'ROOT',self.ui if installed else ucg.ROOT), \
             patch('builtins.input',side_effect=answers) as prompt:
            router.session(installed,False,**kwargs)
            self.assertEqual(prompt.call_count,len(answers))

    def test_last_app_returns_to_catalog_until_quit(self):
        self.play(['1','3','1','q'])
        self.assertFalse(self.state.exists())
        self.run.assert_called_once()
        self.resume.assert_not_called()
        empty=self.out.getvalue().split('All apps and the manager were removed.')[-1]
        self.assertIn('Choose one app',empty)
        self.assertEqual(empty.count('Available'),len(ucg.REGISTRY.keys))
        self.assertNotIn('Installed',empty)

    def test_local_shortcut_survives_deleting_its_own_directory(self):
        self.site.apps='tailscale'
        self.play(['2','3','1','q'],True)
        self.assertFalse(self.ui.exists())
        self.assertEqual(Path.cwd(),self.base)
        self.download.assert_not_called()
        self.resume.assert_not_called()

    def populate_menu(self):
        for name in ucg.menu_files():
            path=self.ui/name
            path.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(ucg.ROOT/name,path)
        for name in (*ucg.CORE_FILES,'open'):
            shutil.copyfile(ucg.GATEWAY/name,self.ui.parent/name)
        (self.ui.parent/'private-data').write_text('must stay out')
        up.refresh_manifest(self.ui.parent,[*('ui/'+key for key in ucg.menu_files()),
                                             *ucg.CORE_FILES,'open','private-data'])

    def test_reinstall_preview_without_falling_back_to_public_release(self):
        self.populate_menu()
        directories=[]
        def start(cmd):
            self.assertFalse(self.state.exists())
            self.assertEqual(cmd[:2],[sys.executable,'-EsB'])
            self.assertEqual(cmd[3:],['--new','movistar'])
            directory=Path(cmd[2]).parent
            directories.append(directory)
            expected=set(ucg.menu_files())|{'gateway/'+f for f in (*ucg.CORE_FILES,'open')}
            self.assertEqual({str(f.relative_to(directory)) for f in directory.rglob('*') if f.is_file()},expected)
            return sp.CompletedProcess(cmd,0)
        self.download.side_effect=start
        self.play(['1','3','1','3'],True)
        self.assertEqual(len(directories),1)
        self.assertFalse(directories[0].exists())

    def test_changed_menu_file_stops_before_purge(self):
        self.populate_menu()
        (self.ui/'gateway/movistar.py').write_text('modified')
        with self.assertRaisesRegex(ValueError,'Unverified'):
            self.play(['1','3','1'],True)
        self.run.assert_not_called()
        self.assertTrue(self.state.exists())

    def test_saved_data_purge_allows_reselection_and_cleans_up_launcher(self):
        self.site.saved_only=True
        paths=[]
        def start(cmd):
            self.assertFalse(self.state.exists())
            self.assertEqual(cmd[0],'bash')
            self.assertEqual(cmd[2:],['--new','adguard'])
            paths.append(Path(cmd[1]))
            self.assertEqual(paths[-1].read_bytes(),b'# verified test launcher')
            return sp.CompletedProcess(cmd,0)
        self.download.side_effect=start
        self.play(['1','2','1','1'],True)
        self.assertEqual(len(paths),1)
        self.assertFalse(paths[0].exists())

    def test_offline_download_failure_keeps_catalog_open(self):
        self.download.side_effect=lambda cmd:sp.CompletedProcess(cmd,1)
        self.play(['1','3','1','2','q'],True)
        self.assertEqual(self.out.getvalue().count('Choose one app'),2)
        self.assertFalse(self.state.exists())

    def test_removing_one_app_refreshes_remaining_app(self):
        self.site.apps='both'
        self.play(['1','3','1','q'])
        self.assertTrue(self.state.exists())
        self.assertEqual(self.site.apps,'tailscale')
        self.resume.assert_not_called()
        self.assertRegex(self.out.getvalue(),r'Tailscale +Installed')
        self.assertRegex(self.out.getvalue(),r'AdGuard Home +Available')

    def test_cancel_does_not_empty_the_store(self):
        self.play(['1','3','2','4','q'])
        self.resume.assert_not_called()
        self.assertEqual(self.out.getvalue().count('Delete AdGuard Home and the manager'),2)
        self.run.assert_not_called()
        self.assertTrue(self.state.exists())
        self.assertNotIn('were removed',self.out.getvalue())

    def test_failed_or_incomplete_deletion_does_not_report_success(self):
        self.run.side_effect=sp.CalledProcessError(1,['purge'])
        with self.assertRaises(sp.CalledProcessError):self.play(['1','3','1'])
        self.run.side_effect=None
        with self.assertRaisesRegex(ValueError,'still present'):self.play(['1','3','1'])
        self.assertNotIn('were removed',self.out.getvalue())

    def test_new_app_is_used_only_once_and_requires_a_clean_gateway(self):
        with self.assertRaisesRegex(ValueError,'fresh setup'):router.wizard(new='adguard')
        shutil.rmtree(self.state)
        self.site.existing=False
        for invalid in ('both','unknown',''):
            with self.assertRaisesRegex(ValueError,'fresh setup'):router.wizard(new=invalid)
        self.resume.return_value=True
        with patch.object(router.w,'configure',return_value=None) as configure:
            self.play(['q'],new='adguard')
        configure.assert_called_once_with('adguard',self.site,'10.24.0.1',ssh=[])


class ScreenOutput(unittest.TestCase):
    def test_partial_update_summary_describes_the_last_batch(self):
        prefix='Last check · 2026-01-05 13:15:00 · '
        receipt=prefix+'Updated AdGuard Home 1.2.0 · Could not verify Tailscale'
        self.assertIn(('Review',receipt,'gold'),router.w.status_summary(receipt+' · check update'))
        older=prefix+'check update'
        self.assertIn(('Review',older,'gold'),router.w.status_summary(older))

    def render(self,lines,**kwargs):
        body=io.StringIO()
        with contextlib.redirect_stdout(body):
            router.w.display_status('\n'.join(lines),**kwargs)
        return body.getvalue()

    def test_https_failure_before_app_checks_shows_only_confirmed_problems(self):
        header='UniFi Gateway 1.8.16 · arm64 · AdGuard Home v0.107.70 · Tailscale 1.98.0 · NetBird 0.60.0'
        earlier=['· Offline recovery · enabled','· Check recovery · Tailscale HTTPS',
                 '· This alert predates the last update or repair.']
        for error,label in [('ERROR: HTTPS dashboard failed to start','HTTPS dashboard failed to start'),
                            ('ERROR: HTTPS certificate expired','HTTPS dashboard certificate expired')]:
            with self.subTest(error=error):
                lines=[header,*earlier,error]
                summary=router.w.status_summary('\n'.join(lines),failed=True)
                self.assertEqual(summary[0],('AdGuard',label,'error'))
                self.assertEqual([row[0] for row in summary],['AdGuard','Checks','Recovery'])
                self.assertIn('Before update or repair',summary[-1][1])
                self.assertIn(error,self.render(lines))

    def test_late_https_failure_keeps_service_evidence_and_warnings(self):
        lines=['ucgf-adguard.service active / enabled','ucgf-tailscale.service failed / enabled',
               'ucgf-dns.service active / enabled','HTTPS dashboard failed to start']
        summary=router.w.status_summary('\n'.join(lines),failed=True)
        self.assertEqual(summary[0],('AdGuard','HTTPS dashboard failed to start','error'))
        self.assertNotIn('Check DNS and dashboard',str(summary))
        self.assertIn(('Review','tailscale service · failed / enabled','gold'),summary)
        alerts=['· Tailscale · Running','UCG_LINK=yes yes unknown unknown',
                '· HTTPS certificate expires in less than 30 days']
        summary=router.w.status_summary('\n'.join(alerts))
        self.assertIn(('Tailscale','Connected','green'),summary)
        self.assertIn(('UniFi','Cloud checks passed','green'),summary)
        self.assertIn(('Review','HTTPS certificate expires in less than 30 days','gold'),summary)

    def test_interrupted_check_does_not_blame_unchecked_apps_or_cloud(self):
        header=('UniFi Gateway 1.8.16 · arm64 · AdGuard Home v0.107.70 · Tailscale 1.98.0'
                ' · NetBird 0.60.0 · Local stopliga 0.1.1 · Local movistar 0.1.0')
        units={'adguard':'AdGuard','tailscale':'Tailscale','app-stopliga':'StopLiga',
               'app-netbird':'NetBird','app-movistar':'Movistar'}
        for service,label in units.items():
            unit='ucgf-'+service+'.service'
            for error,reason in (
                    (f'Startup check prevented {unit} from starting. Check the version and unit log.','Startup check failed'),
                    (f'Check failed (both) · {unit} inactive. Check journalctl.','Service inactive')):
                with self.subTest(service=service,reason=reason):
                    lines=[header]+[f'ucgf-{name}.service active / enabled' for name in units]+[error]
                    summary=router.w.status_summary('\n'.join(lines),failed=True)
                    self.assertEqual(summary,[(label,reason,'error'),('Checks','Incomplete. Open Details.','error')])
                    self.assertIn(error,self.render(lines))

    def test_concurrent_failed_probes_keep_the_specific_causes(self):
        lines=['UniFi Gateway 1.8.16 · arm64 · AdGuard Home v0.107.70 · Tailscale 1.98.0',
               'ucgf-adguard.service active / enabled','ucgf-tailscale.service active / enabled',
               'Check failed (both) · Tailscale unavailable · AdGuard DNS blocking failed over UDP'
               ' · ucgf-tailscale.service inactive · ucgf-app-stopliga.service inactive. Check journalctl.']
        summary=router.w.status_summary('\n'.join(lines),failed=True)
        self.assertIn(('AdGuard','Check DNS protection and dns-healthcheck.test','error'),summary)
        self.assertIn(('Tailscale','Service inactive','error'),summary)
        self.assertIn(('StopLiga','Service inactive','error'),summary)
        self.assertEqual(len(summary),4)
        single=router.w.status_summary('Check failed (both) · Tailscale Starting. Check journalctl.',failed=True)
        self.assertIn(('Tailscale','Check connection','gold'),single)

    def test_evidence_after_a_service_check_survives_a_later_failure(self):
        lines=['· Tailscale · Running','· AdGuard Home · DNS blocking verified over UDP and TCP · private dashboard HTTP 401',
               'ucgf-dns.service active / enabled','· DNS rules verified on all selected networks',
               'StopLiga · No active blocks · policy off · 10:11:12','UCG_LINK=yes yes unknown unknown']
        summary=router.w.status_summary('\n'.join(lines),failed=True)
        for label in ('AdGuard','Tailscale','StopLiga','UniFi'):
            self.assertTrue(any(name==label and tone=='green' for name,_,tone in summary))
        self.assertIn(('Checks','Incomplete. Open Details.','error'),summary)

    def test_completed_service_error_survives_a_truncated_separator(self):
        prefix='Check failed (both) · ucgf-adguard.service '
        for suffix in ('inactive','inactive ','inactive ·','inactive · ','inactive. Check journalctl.'):
            with self.subTest(suffix=suffix):
                summary=router.w.status_summary(prefix+suffix,failed=True)
                self.assertIn(('AdGuard','Service inactive','error'),summary)
        for suffix in ('inactiv','inactive-state','inactiveX','active',''):
            with self.subTest(suffix=suffix):
                self.assertNotIn('AdGuard',str(router.w.status_summary(prefix+suffix,failed=True)))

    def test_failed_checks_preserve_other_explicit_warnings_without_guessing(self):
        lines=['· Movistar · ','· Check Movistar settings and network status.',
               '· Check NetBird settings','ERROR: Missing local file · local/stopliga.py']
        summary=router.w.status_summary('\n'.join(lines),failed=True)
        self.assertIn(('Movistar','Check TV and phone','gold'),summary)
        self.assertIn(('NetBird','Check settings','gold'),summary)
        self.assertIn(('StopLiga','Check app files','error'),summary)
        self.assertNotIn('green',str(summary))
        for issue,path,name in (
                ('Missing local file','netbird','NetBird'),
                ('Missing or invalid checksum','local/netbird.py netbird','NetBird'),
                ('Local file changed','local/movistar.py','Movistar'),
                ('Local file changed','local/stopliga.py','StopLiga')):
            with self.subTest(path=path):
                output='ERROR: '+issue+' · '+path
                self.assertIn((name,'Check app files','error'),router.w.status_summary(output,failed=True))
                self.assertNotIn('Check app files',str(router.w.status_summary(output+'.old',failed=True)))

    def test_status_errors_take_precedence_over_partial_success_lines(self):
        lines=['· Movistar · active','· Check Movistar settings and network status.',
               'NetBird · Connected','· Check NetBird settings',
               'StopLiga · No active blocks · policy off · 10:11:12','· Check StopLiga settings']
        for failed in (False,True):
            with self.subTest(failed=failed):
                summary=router.w.status_summary('\n'.join(lines),failed=failed)
                self.assertNotIn('green',str(summary))
                self.assertEqual({name for name,_,_ in summary if name!='Checks'},{'Movistar','NetBird','StopLiga'})

    def test_status_uses_the_latest_tailscale_observation(self):
        from gateway import ts_options as ts
        from test_options import prefs
        for state,node,label,heading in (
                ('Running',{'Online':True},'Connected','connected'),
                ('Running',{'Online':False},'Connection unconfirmed','connection unconfirmed'),
                ('Running',{},'Connection unconfirmed','connection unconfirmed'),
                ('Stopped',{},'Paused','paused'),('NeedsLogin',{},'Not linked','not linked')):
            with self.subTest(state=state,node=node):
                snapshot=json.dumps({'BackendState':state,'Self':node})
                with patch.object(ts,'ts',side_effect=[snapshot,json.dumps(prefs())]), \
                        patch.object(ts,'load_routes',return_value=None),contextlib.redirect_stdout(io.StringIO()) as info:
                    ts.report()
                lines=['ucgf-tailscale.service active / enabled','· Tailscale · Running',*info.getvalue().splitlines()]
                summary=router.w.status_summary('\n'.join(lines))
                self.assertEqual(summary,[('Tailscale',label,'green' if label=='Connected' else 'gold')])
                for preparing in (False,True):
                    shown=self.render(lines,preparing=preparing)
                    self.assertIn('Tailscale · '+heading+' · gateway',shown)
                    if label!='Connected':self.assertNotIn('Tailscale · connected',shown)
                    if label=='Connection unconfirmed':self.assertIn('Tailscale service connection unconfirmed.',shown)

    def test_incomplete_second_read_cannot_confirm_tailscale_connectivity(self):
        error='· Cannot read public node preferences.'
        for state,label in [('Running','Connection unconfirmed'),('Stopped','Paused')]:
            with self.subTest(state=state):
                lines=['ucgf-tailscale.service active / enabled','· Tailscale · '+state,error]
                summary=router.w.status_summary('\n'.join(lines))
                self.assertIn(('Tailscale',label,'gold'),summary)
                self.assertNotIn(('Tailscale','Connected','green'),summary)
                self.assertIn(error,self.render(lines))

    def test_only_hide_expected_intermediate_state(self):
        pending=['ucgf-dns.service inactive / disabled',
                 'udp 127.0.0.1:1053','tcp 10.24.0.1%br0:13443']
        alerts=['· Manual app updates','· Manual manager updates',
                'ucgf-dns.service failed / enabled','· HTTPS certificate expires in less than 30 days',
                '· Check DNS over Tailscale. Tunnel verification is pending.']
        self.assertEqual(self.render(pending+alerts,preparing=True).splitlines(),alerts)
        self.assertEqual(self.render(pending+alerts).splitlines(),pending+alerts)

    def test_wizard_reports_real_settings(self):
        ts=dict(state='Stopped',hostname='edge',incoming=True,exit_node=False,subnets=['10.24.0.0/23'],protected=True)
        lans=[dict(dev='br0',addr='10.24.0.1/23',src='10.24.1.34/32',zone='UBIOS_LAN_LOCAL_USER')]
        result=self.render([json.dumps(ts),json.dumps(lans),'UCG_LINK=unknown yes '+'a'*64+' '+'b'*64])
        for text in ['paused · edge','10.24.0.0/23','10.24.1.34/32 → 10.24.0.1',
                     'TCP 8883 · unconfirmed','HTTPS · OK']:
            self.assertIn(text,result)
        self.assertNotIn('UCG_LINK',result)
        self.assertNotIn('connected',result)

    def test_unrecognized_diagnostics_survive(self):
        lines=['[{"missing":"value"}]','{"state":"Running"}','[{','UCG_LINK=unavailable',
               'unexpected alert','[{"dev":"x","src":"y","addr":null,"zone":"z"}]']
        self.assertEqual(self.render(lines,preparing=True).splitlines(),lines)

    def test_status_failure_keeps_output(self):
        body=io.StringIO()
        fail=sp.CompletedProcess(['manage','status'],9,stdout=b'ucgf-dns.service inactive / disabled\n')
        with patch.object(ucg.sp,'run',return_value=fail) as run,contextlib.redirect_stdout(body),self.assertRaises(sp.CalledProcessError) as err:
            router.w.wizard_status([],preparing=True)
        self.assertEqual(err.exception.returncode,9)
        self.assertIn('inactive / disabled',body.getvalue())
        self.assertEqual(run.call_args.args[0],[ucg.REMOTE,'status'])
        self.assertNotIn('stderr',run.call_args.kwargs)

    def test_interactive_status_without_data_stays_in_the_menu(self):
        for result in (sp.CompletedProcess([],0,stdout=b' \n'),sp.CompletedProcess([],1,stdout=b''),
                       FileNotFoundError('private-path'),sp.TimeoutExpired(['private-path'],10)):
            with self.subTest(result=result),router.w.navigation(),contextlib.redirect_stdout(io.StringIO()) as out, \
                    patch.object(sp,'run',side_effect=[result]),patch.object(router.w,'actions') as prompt:
                router.w._position.get().focus=':status'
                router.w.wizard_status([])
                self.assertIn('No diagnostic data',out.getvalue())
                self.assertNotIn('private-path',out.getvalue())
                self.assertNotIn('Filtering DNS',out.getvalue())
                prompt.assert_not_called()

    def test_dashboard_missing_or_incomplete_settings_never_print_partial_details(self):
        good='10.24.0.1/23 10.24.1.43/32'
        ports='1053 13000 13443'
        for panel,values in ((None,ports),('10.24.0.1/23',ports),('10.24.0.1/23 private-value',ports),
                             (good,None),(good,''),(good,'1053 13000'),(good,'1053 13000 13000')):
            with self.subTest(panel=panel,ports=values),tempfile.TemporaryDirectory() as d, \
                    patch.object(router,'D',Path(d)),contextlib.redirect_stdout(io.StringIO()) as out:
                if panel is not None:(Path(d)/'panel.conf').write_text(panel)
                if values is not None:(Path(d)/'ports.conf').write_text(values)
                router.panel_details('EPHEMERAL')
                self.assertIn('Could not read dashboard settings',out.getvalue())
                for value in ('10.24.', 'private-value', 'EPHEMERAL', 'https://'):
                    self.assertNotIn(value,out.getvalue())

    def test_dashboard_read_errors_leave_settings_untouched(self):
        good=b'10.24.0.1/23 10.24.1.43/32'
        for action in ('dashboard','panel-access'):
            for response in ([b''],[sp.TimeoutExpired(['private-path'],10)],
                             [sp.CalledProcessError(1,['private-path'],stderr=b'private-value')],
                             [good,b'1053'] if action=='dashboard' else [good]):
                current=facts()
                current.zones.clear()
                with self.subTest(action=action,response=response),contextlib.redirect_stdout(io.StringIO()) as out, \
                        patch.object(router.w,'maintenance_choice',return_value=('AdGuard Home',action,'')), \
                        patch.object(sp,'check_output',side_effect=response) as read,patch.object(ucg,'execute') as write:
                    router.w.maintenance(['ssh','example'],Mock(),current,'10.24.0.1')
                    self.assertIn('Could not read dashboard settings',out.getvalue())
                    self.assertNotIn('private-',out.getvalue())
                    self.assertNotIn('10.24.',out.getvalue())
                    self.assertEqual(read.call_args.kwargs['stderr'],sp.PIPE)
                    write.assert_not_called()

    def test_read_errors_do_not_swallow_interrupts_or_a_lost_connection(self):
        for action in ('dashboard','panel-access','status'):
            for error in (sp.CalledProcessError(255,['ssh']),EOFError(),KeyboardInterrupt()):
                with self.subTest(action=action,error=error),router.w.navigation(), \
                        contextlib.redirect_stdout(io.StringIO()),patch.object(sp,'run',side_effect=error), \
                        patch.object(sp,'check_output',side_effect=error), \
                        patch.object(router.w,'maintenance_choice',return_value=('AdGuard Home',action,'')), \
                        self.assertRaises(type(error)):
                    if action=='status':
                        router.w._position.get().action='status'
                        router.w.wizard_status(['ssh','example'])
                    else:
                        router.w.maintenance(['ssh','example'],Mock(),facts(),'10.24.0.1')

    def test_status_success_displays_summary_only_in_wizard(self):
        body=io.StringIO()
        ok=sp.CompletedProcess(['manage','status'],0,stdout=b'preflight\nucgf-dns.service inactive / disabled\n')
        with patch.object(ucg.sp,'run',return_value=ok) as run,contextlib.redirect_stdout(body):
            router.w.wizard_status(['ssh','example'],preparing=True)
            self.assertEqual(run.call_args.args[0],['ssh','example',ucg.REMOTE+' status'])
            self.assertIn('preflight',body.getvalue())
            self.assertNotIn('inactive',body.getvalue())
            ucg.execute([],'status')
            self.assertNotIn('stdout',run.call_args.kwargs)

    def test_fingerprint_in_final_screen(self):
        with tempfile.TemporaryDirectory() as d,patch.object(router,'D',Path(d)):
            (Path(d)/'panel.conf').write_text('10.24.0.1/23 10.24.1.43/32')
            (Path(d)/'ports.conf').write_text('1053 13000 13443')
            (Path(d)/'tls').mkdir()
            cer=Path(d)/'tls/cert.pem'
            for content in ['broken',ssl.DER_cert_to_PEM_cert(b'test-certificate')]:
                cer.write_text(content)
                out=io.StringIO()
                with contextlib.redirect_stdout(out):router.panel_details('EPHEMERAL')
                self.assertEqual(out.getvalue().count('EPHEMERAL'),1)
                if content=='broken':self.assertIn('Open Status',out.getvalue())
                else:self.assertIn(hashlib.sha256(b'test-certificate').hexdigest().upper(),out.getvalue())


class Vendor(unittest.TestCase):
    def test_interval(self):
        self.assertTrue(up.due(123,{}))
        self.assertFalse(up.due(86449,{'time':50,'ok':True}))
        self.assertTrue(up.due(86450,{'time':50,'ok':True}))
        self.assertTrue(up.due(1024,{'time':5000,'ok':True}))
        self.assertFalse(up.due(3599,{'time':10,'ok':False}))
        self.assertTrue(up.due(3610,{'time':10,'ok':False}))
    def test_stable_releases(self):
        self.assertTrue(up.available('1.2.9','1.2.10'))
        self.assertFalse(up.available('1.2.10','1.2.10'))
        self.assertFalse(up.available('1.2.10','1.2.9'))
        for x in ['v1.4.0','1.2.4-rc1','2.1.0','1.2.03','1.x.2','1.3.2\n','1.3.2/','1.2']:
            with self.assertRaises(ValueError):up.available('1.0.0',x)
    def test_parse_releases(self):
        self.assertEqual(up.versions('UniFi Gateway 1.4.0 · arm64 · Tailscale 1.106.6'),{'tailscale':'1.106.6'})
        self.assertEqual(up.versions('Cloud · arm · AdGuard Home v1.0.3'),{'adguard':'1.0.3'})
    def test_unrecognized_app_record_is_not_silently_discarded(self):
        original='UniFi Gateway 1.8.10 · arm64 · Tailscale 1.106.6'
        for part in ('Unknown 0.1.0','AdGuard Home','Tailscale','Tailscale 1.106.6','Local',' · '):
            with self.subTest(part=part),self.assertRaises(ValueError):
                up.versions(original+' · '+part)

    def test_validate_ag_origin(self):
        name='AdGuardHome_linux_arm64.tar.gz'
        asset=dict(name=name,state='uploaded',browser_download_url='https://github.com/AdguardTeam/AdGuardHome/releases/download/v1.0.4/'+name,digest='sha256:'+'1'*64)
        info=dict(assets=[asset],tag_name='v1.0.4',draft=False,prerelease=False)
        with patch.object(up,'get',return_value=json.dumps(info)):
            self.assertEqual(up.metadata('adguard','arm64').release,'1.0.4')
        for change in (dict(assets=[dict(asset,digest=None)]),dict(assets=[dict(asset,browser_download_url='http://invalid.local/')]),
                       dict(draft=True),dict(prerelease=True),dict(assets=[]),dict(assets=[asset,asset])):
            with patch.object(up,'get',return_value=json.dumps(dict(info,**change))),self.assertRaises(ValueError):
                up.metadata('adguard','arm64')
    def test_validate_ts_origin(self):
        obj=dict(TarballsVersion='1.106.6',Tarballs={'amd64':'tailscale_1.106.6_amd64.tgz'})
        with patch.object(up,'get',side_effect=[json.dumps(obj),b'0'*64]):
            self.assertEqual(up.metadata('tailscale','amd64').release,'1.106.6')
        for change in (dict(TarballsVersion='1.107.0'),dict(Tarballs={'amd64':'../other'})):
            with patch.object(up,'get',return_value=json.dumps(dict(obj,**change))),self.assertRaises(ValueError):
                up.metadata('tailscale','amd64')
    def test_untrusted_files(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            for name in ('/srv/data','../key','/test','bad | input','./../other'):
                (base/'SHA256SUMS').write_text('f'*64+'  '+name+'\n')
                with self.assertRaises(ValueError):up.inventory(base)
    def test_bad_digest(self):
        artifact=up.Artifact('tailscale','1.106.6','https://example.invalid','a'*64,{'tailscale':'client'})
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'bad'
            p.write_bytes(b'wrong')
            with self.assertRaises(ValueError):up.unpack(artifact,'arm64',p,Path(d))
            self.assertFalse((Path(d)/'tailscale').exists())
    def test_units_after_restart(self):
        service=(ucg.GATEWAY/'updates.service').read_text()
        for flag in ('autoupdate','manager-auto'):
            self.assertIn('ConditionPathExists=|/data/ucg-fiber/'+flag,service)
        self.assertIn('ExecCondition=/data/ucg-fiber/current/manage startup updates',service)
        self.assertIn('WantedBy=multi-user.target',service)
        for name in ('adguard','tailscale'):
            self.assertIn('ProtectSystem=strict',(ucg.GATEWAY/(name+'.service')).read_text())

if __name__=='__main__':unittest.main()
