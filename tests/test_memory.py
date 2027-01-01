"""AdGuard sizing on simulated gateways. Never access a live systemd manager."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from gateway import lan
import ucg


class Budget(unittest.TestCase):
    def test_large_rule_sections_keep_line_boundaries_and_byte_counts(self):
        rows=['  - ||example.test^','  - café','  - '+'x'*66000]
        rules=[rows[0]]*5000+rows[1:]
        text=('filters:\r\n  - enabled: true\r\n    id: 556\r\n    url: '+lan.REGISTRY_URL+
              '70.txt\r\nuser_rules:\r\n'+'\r\n'.join(rules)+
              '\r\nfiltering:\n  filters_update_interval: 24')
        self.assertEqual(list(lan.config_lines(text)),text.splitlines())
        self.assertEqual(lan.filter_inputs(text),([556],sum(len(rule.encode()) for rule in rules)))
        self.assertEqual(lan.update_sources(text),(86400,{556:70}))

    def test_total_available_and_observed_workload_are_independent(self):
        mib=lan.MIB
        self.assertEqual(lan.memory_plan(1024,500,0,11*mib,0),(272,192))
        self.assertEqual(lan.memory_plan(2887,740,0,11*mib,0),(272,272))
        self.assertEqual(lan.memory_plan(2887,740,0,25*mib,0),(384,368))
        self.assertEqual(lan.memory_plan(8192,4096,0,25*mib,0),(384,384))
        self.assertEqual(lan.memory_plan(2887,590,0,25*mib,0),(384,224))
        self.assertEqual(lan.memory_plan(2887,590,100,25*mib,0),(384,320))
        self.assertGreater(lan.memory_plan(4096,1200,240,2*mib,0)[1],
                           lan.memory_plan(4096,1200,80,2*mib,0)[1])
        self.assertEqual(lan.memory_plan(4096,1200,0,0,3),lan.memory_plan(4096,1200,0,24*mib,0))

    def test_bounded_for_small_and_large_gateways(self):
        for total in (768,1024,1536,2048,2887,4096,8192,32768):
            for available in (0,160,360,600,total//2,total):
                spare=available-max(160,min(1024,total//8))
                last=0
                for size in (0,1,5,11,12,25,100,1024,2**30):
                    wanted,cap=lan.memory_plan(total,available,0,size*lan.MIB,0)
                    self.assertLessEqual(last,cap)
                    self.assertLessEqual(cap,min(max(192,total//5),total//4,1024,max(0,spare),wanted))
                    if cap>=192:
                        self.assertGreaterEqual(cap-lan.go_target(cap),30)
                        self.assertGreaterEqual(lan.go_target(cap),162)
                    last=cap

    def test_initial_and_exported_layouts(self):
        enabled,custom=lan.filter_inputs(ucg.config('hash',full=True).decode())
        self.assertEqual(enabled,[v[0] for v in ucg.FILTERS])
        self.assertGreater(custom,0)
        values={'filters':[{'enabled':False,'id':1},{'id':2,'enabled':True}],
                'whitelist_filters':[{'id':3,'enabled':True}],'user_rules':['||example.test^']}
        self.assertEqual(lan.filter_inputs(json.dumps(values)),([2,3],15))
        yaml="""filters:
  - enabled: false
    name: old
    id: 1
  - id: 2
    url: https://example.test/a
    enabled: true
whitelist_filters:
  - enabled: true
    id: 3
user_rules:
  - '||example.test^'
dns:
  enabled: true
"""
        self.assertEqual(lan.filter_inputs(yaml)[0],[2,3])

    def test_ignore_unrecognized_inputs_without_echoing_them(self):
        for cfg in ['{}','filters: 1','filters: *alias','filters: []\nfilters: []',
                    'filters:\n  - id: "../x"\n    enabled: true',
                    'filters:\n  - id: 1\n    enabled: true\n    enabled: false',
                    'filters: [{"enabled":true,"id":true}]',
                    'filters: [{"id":1,"enabled":false},{"id":1,"enabled":true}]']:
            with self.subTest(cfg=cfg),self.assertRaises(ValueError):
                lan.filter_inputs(cfg)


class Gateway(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask,os.umask(0o077))
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.d=Path(temp.name)
        self.unit=self.d/'ucgf-adguard.service'
        self.base=(ucg.GATEWAY/'adguard.service').read_bytes().replace(b'13000',b'13001')
        (self.d/'adguard.service').write_bytes(self.base)
        self.receipt=self.d/'adguard-memory.sha256'
        self.info=self.d/'meminfo'
        self.ram(2887,800)
        self.slice=self.d/'system.slice'
        self.slice.mkdir()
        (self.slice/'memory.max').write_text('max')
        self.group=self.slice/self.unit.name
        self.cfg=self.d/'agh/AdGuardHome.yaml'
        self.folder=self.d/'agh/data/filters'
        self.folder.mkdir(parents=True)
        self.cfg.write_text('filters: [{"enabled":true,"id":1},{"enabled":false,"id":2}]\n')
        self.cache(1,11)
        self.cache(2,200)
        self.out=io.StringIO()
        for p in (patch.multiple(lan,D=self.d,MEMINFO=self.info,SLICE=self.slice,AG_UNIT=self.unit),
                  contextlib.redirect_stdout(self.out)):
            p.__enter__()
            self.addCleanup(p.__exit__,None,None,None)
        check=patch.object(lan,'command',return_value='NeedDaemonReload=no\nActiveState=inactive\n')
        self.ctl=check.start()
        self.addCleanup(check.stop)

    def ram(self,total,available):
        self.info.write_text(f'MemTotal: {total*1024} kB\nMemAvailable: {available*1024} kB\nSwapFree: 9999999 kB\n')

    def cache(self,fid,size):
        with (self.folder/f'{fid}.txt').open('wb') as f:f.truncate(size*lan.MIB)

    def active(self,cap,anon):
        self.group.mkdir(exist_ok=True)
        (self.group/'memory.stat').write_text(f'anon {anon*lan.MIB}\nfile {80*lan.MIB}\n')
        (self.group/'memory.max').write_text(str(cap*lan.MIB))

    def run_policy(self,action):
        lan.main('memory-'+action)

    def cap(self):
        return lan.managed_cap(self.base,self.unit.read_bytes(),self.receipt)

    def reloads(self):
        return [v for v in self.ctl.call_args_list if v.args==('systemctl','daemon-reload')]

    def running_service(self):
        self.ctl.return_value=(f'NeedDaemonReload=no\nActiveState=active\nFragmentPath={self.unit}\n'
                              f'ControlGroup=/system.slice/{self.unit.name}\nDropInPaths=\n')

    def provisional_service(self):
        self.info.unlink()
        self.run_policy('install')
        self.assertEqual(self.cap(),230)
        self.ram(2887,800)
        self.active(230,90)
        self.running_service()

    def test_provisional_limit_can_reach_240_without_shrinking_or_ignoring_pressure(self):
        self.provisional_service()
        self.cache(1,6)
        with patch.object(lan,'pressure_ok',return_value=True):
            self.run_policy('recover')
            self.assertEqual(self.cap(),230)
        self.cache(1,8)
        with patch.object(lan,'pressure_ok',return_value=False):
            self.run_policy('recover')
            self.assertEqual(self.cap(),230)
        with patch.object(lan,'pressure_ok',return_value=True):
            self.run_policy('recover')
            self.assertEqual(self.cap(),240)
            self.assertEqual(lan.memory_capacity()[-1],240)
            self.assertEqual(len(self.reloads()),1)

    def test_provisional_limit_waits_for_the_full_256_mib_budget(self):
        self.provisional_service()
        self.cache(1,10)
        with patch.object(lan,'pressure_ok',return_value=True):
            self.ram(2887,525)  # Only 240 MiB after the reserve.
            self.run_policy('recover')
            self.assertEqual(self.cap(),230)
            self.ram(2887,526)
            self.run_policy('recover')
            self.run_policy('recover')
            self.assertEqual(self.cap(),256)
            self.assertEqual(lan.memory_capacity()[-1],256)
            self.assertEqual(len(self.reloads()),1)

    def test_last_step_respects_pressure_and_reserve(self):
        self.ram(2887,620)
        self.run_policy('install')
        self.assertEqual(self.cap(),256)
        self.active(256,100)
        self.running_service()
        with patch.object(lan,'pressure_ok',return_value=False):
            self.ram(2887,540)
            self.run_policy('recover')
            self.assertEqual(self.cap(),256)
        with patch.object(lan,'pressure_ok',return_value=True):
            self.ram(2887,531)
            self.run_policy('recover')
            self.assertEqual(self.cap(),256)
            self.ram(2887,532)
            self.cache(1,13)
            self.run_policy('recover')  # partial 16 MiB step
            self.assertEqual(self.cap(),256)
            self.cache(1,11)
            self.run_policy('recover')
            self.run_policy('recover')
            self.assertEqual(self.cap(),272)
            self.assertEqual(lan.memory_capacity()[-1],272)
            self.assertEqual(len(self.reloads()),1)
        self.ram(2887,510)
        self.run_policy('status')
        self.assertIn('Less spare RAM',self.out.getvalue())
        self.assertNotIn('Warning · Limited RAM',self.out.getvalue().split('AdGuard memory ·')[-1])

    def test_running_cgroup_left_behind_by_systemd(self):
        self.run_policy('install')
        self.active(272,100)
        self.running_service()
        self.cache(1,25)
        self.run_policy('recover')
        self.assertEqual(self.cap(),384)
        self.assertEqual(lan.memory_capacity()[-1],384)
        self.assertIn('Running limit verified',self.out.getvalue())
        self.run_policy('recover')
        self.assertEqual(len(self.reloads()),1)

    def test_live_retry_requires_known_limit_and_available_ram(self):
        self.run_policy('install')
        self.active(272,100)
        self.running_service()
        self.cache(1,25)
        real_open=os.open
        def deny(path,*args,**kw):
            if path==self.group/'memory.max':raise PermissionError
            return real_open(path,*args,**kw)
        with patch.object(lan.os,'open',side_effect=deny):
            self.run_policy('recover')
        self.assertIn('Could not verify',self.out.getvalue())
        self.assertEqual(self.cap(),384)
        self.assertEqual(lan.memory_capacity()[-1],272)
        self.ram(2887,500)
        self.run_policy('recover')
        self.assertEqual(lan.memory_capacity()[-1],272)
        self.ram(2887,800)
        self.active(256,100)  # unrelated external limit
        self.run_policy('recover')
        self.assertEqual(lan.memory_capacity()[-1],256)
        self.active(272,100)
        self.run_policy('recover')
        self.assertEqual(lan.memory_capacity()[-1],384)
        self.assertEqual(len(self.reloads()),1)

    def test_live_limit_rejects_dropins_wrong_group_and_symlinks(self):
        self.run_policy('install')
        self.active(272,100)
        self.running_service()
        self.cache(1,25)
        for field in ('ControlGroup=/unexpected','FragmentPath=/unexpected','DropInPaths=/custom.conf',
                      'ActiveState=activating'):
            self.running_service()
            self.ctl.return_value+=field+'\n'
            self.run_policy('recover')
            self.assertEqual(lan.memory_capacity()[-1],272)
        self.running_service()
        path=self.group/'memory.max'
        path.rename(self.d/'other')
        path.symlink_to(self.d/'other')
        self.run_policy('recover')
        self.assertEqual((self.d/'other').read_text(),str(272*lan.MIB))

    def test_small_large_disabled_and_deleted_cache_files(self):
        self.assertEqual(lan.filter_load(self.d/'agh'),(1,11*lan.MIB,0))
        self.cache(1,25)
        self.assertEqual(lan.filter_load(self.d/'agh'),(1,25*lan.MIB,0))
        (self.folder/'1.txt').unlink()
        self.assertEqual(lan.filter_load(self.d/'agh'),(1,0,1))
        (self.folder/'1.txt').symlink_to(self.info)
        with self.assertRaises(ValueError):lan.filter_load(self.d/'agh')

    def test_resize_without_service_restart_or_user_setting_changes(self):
        original=self.cfg.read_bytes()
        self.run_policy('install')
        self.assertEqual(self.cap(),272)
        self.assertIn(b'--web-addr 127.0.0.1:13001',self.unit.read_bytes())
        self.assertEqual(self.unit.stat().st_mode&0o777,0o644)
        self.assertEqual(self.receipt.stat().st_mode&0o777,0o600)
        self.active(272,100)
        self.cache(1,25)
        self.run_policy('recover')
        self.assertEqual(self.cap(),384)
        self.assertEqual(len(self.reloads()),1)
        self.run_policy('status')
        self.assertIn('Active lists 1',self.out.getvalue())
        self.assertIn('Running limit 272 MiB',self.out.getvalue())
        self.assertIn('Saved limit 384 MiB',self.out.getvalue())
        self.active(384,100)
        self.cache(1,1)
        for free in (400,590,800):
            self.ram(2887,free)
            self.run_policy('recover')
        self.assertEqual(self.cap(),384)
        self.assertEqual(len(self.reloads()),1)
        self.assertTrue(all(c.args[1] in ('show','daemon-reload') for c in self.ctl.call_args_list))
        self.assertEqual(self.cfg.read_bytes(),original)
        self.assertEqual((self.d/'adguard.service').read_bytes(),self.base)

    def test_smaller_cache_on_a_stopped_service_and_lost_unit(self):
        self.run_policy('install')
        self.cache(1,1)
        self.run_policy('recover')
        self.assertEqual(self.cap(),192)
        self.unit.unlink()
        self.run_policy('recover')
        self.assertEqual(self.cap(),192)
        self.assertEqual(len(self.reloads()),2)

    def test_parent_limit_and_low_memory_do_not_create_restart_loops(self):
        (self.slice/'memory.max').write_text(str(2048*lan.MIB))
        (self.slice/'memory.current').write_text(str(1568*lan.MIB))
        self.run_policy('install')
        self.assertEqual(self.cap(),224)
        self.active(224,90)
        self.ram(2887,60)
        self.run_policy('recover')
        self.run_policy('status')
        self.assertEqual(self.cap(),224)
        self.assertIn('Limited RAM',self.out.getvalue())
        self.assertFalse(self.reloads())

    def test_fresh_install_with_insufficient_capacity(self):
        self.ram(2887,400)
        with self.assertRaisesRegex(ValueError,'Insufficient memory'):self.run_policy('install')
        self.assertFalse(self.unit.exists())
        self.assertFalse(self.receipt.exists())

    def test_status_and_minor_demand_changes_are_read_only(self):
        self.run_policy('install')
        self.active(272,90)
        self.cache(1,13)
        with patch.object(lan,'write_atomic',side_effect=AssertionError):
            self.run_policy('recover')
            self.run_policy('status')
        self.assertFalse(self.reloads())
        self.assertEqual(self.cap(),272)

    def test_unavailable_cgroup_or_config_is_conservative(self):
        self.run_policy('install')
        self.active(272,88)
        self.cfg.write_text('filters: *alias')
        self.run_policy('recover')
        self.run_policy('install')
        self.assertEqual(self.cap(),272)
        self.unit.unlink()
        self.info.unlink()
        self.run_policy('install')
        self.assertEqual(self.cap(),230)
        self.assertIn(b'GOMEMLIMIT=200MiB',self.unit.read_bytes())

    def test_verify_every_other_directive_and_refuse_external_edits(self):
        self.run_policy('install')
        for edited in (self.base,self.unit.read_bytes().replace(b'272M',b'288M'),
                       self.unit.read_bytes()+b'\nEnvironment=UNKNOWN=yes\n'):
            self.unit.write_bytes(edited)
            with self.assertRaises(ValueError):self.run_policy('recover')
            self.assertEqual(self.unit.read_bytes(),edited)
        self.receipt.write_text(hashlib.sha256(edited).hexdigest())
        with self.assertRaises(ValueError):self.run_policy('recover')
        self.unit.unlink()
        self.unit.symlink_to(self.cfg)
        with self.assertRaises(ValueError):self.run_policy('install')

    def test_interrupted_atomic_replacement_keeps_old_unit_verifiable(self):
        self.run_policy('install')
        self.active(272,114)
        self.cache(1,25)
        original=lan.write_atomic
        def fail(path,data,mode):
            if path==self.unit:raise OSError('Interrupted')
            original(path,data,mode)
        with patch.object(lan,'write_atomic',side_effect=fail),self.assertRaises(OSError):
            self.run_policy('recover')
        self.assertEqual(self.cap(),272)
        self.run_policy('recover')
        self.assertEqual(self.cap(),384)

    def test_interrupted_reload_is_retried_without_rewriting(self):
        self.run_policy('install')
        self.active(272,100)
        self.ctl.return_value='NeedDaemonReload=yes\nActiveState=active\n'
        with patch.object(lan,'write_atomic',side_effect=AssertionError):
            self.run_policy('recover')
        self.assertEqual(len(self.reloads()),1)

    def test_running_with_a_missing_service_cgroup_never_shrinks(self):
        self.run_policy('install')
        self.cache(1,1)
        self.ctl.return_value='NeedDaemonReload=no\nActiveState=active\n'
        self.run_policy('recover')
        self.run_policy('install')
        self.assertEqual(self.cap(),272)
        self.cache(1,25)
        self.run_policy('recover')
        self.assertEqual(self.cap(),384)
        self.assertFalse(self.group.exists())
        self.active(272,100)
        self.running_service()
        self.run_policy('recover')
        self.assertEqual(lan.memory_capacity()[-1],384)

    def test_controller_not_supported_and_invalid_config_never_erase_live_settings(self):
        self.run_policy('install')
        self.ctl.return_value='NeedDaemonReload=no\nActiveState=active\n'
        (self.slice/'memory.max').unlink()
        self.run_policy('recover')
        self.run_policy('status')
        self.assertIn('Cannot size',self.out.getvalue())
        self.assertEqual(self.cap(),272)
        self.unit.unlink()
        self.run_policy('install')
        self.assertEqual(self.cap(),230)

    def test_restore_with_new_ports_keeps_all_non_memory_fields(self):
        self.run_policy('install')
        self.base=self.base.replace(b'13001',b'13008')
        (self.d/'adguard.service').write_bytes(self.base)
        self.run_policy('install')
        self.assertEqual(self.cap(),272)
        self.assertIn(b'--web-addr 127.0.0.1:13008',self.unit.read_bytes())

    def test_check_files_only_without_reading_or_disclosing_filter_content(self):
        cfg=self.cfg.read_text().replace('"enabled":true','"enabled":true,"url":"https://example.test/PRIVATE"')
        self.cfg.write_text(cfg)
        self.run_policy('install')
        self.run_policy('status')
        self.assertNotIn('PRIVATE',self.out.getvalue())
        self.assertEqual(self.cfg.read_text(),cfg)

class Refresh(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d=Path(tmp.name)
        p=patch.object(lan,'D',self.d)
        p.start()
        self.addCleanup(p.stop)
        self.active,self.root=lan.cache_paths()
        self.active.mkdir(parents=True)
        self.raw=('filtering:\n  filters_update_interval: 24\nfilters:\n  - enabled: true\n'
                  '    id: 556\n    url: '+lan.REGISTRY_URL+'70.txt\n')
        self.cfg=self.d/'agh/AdGuardHome.yaml'
        self.cfg.write_text(self.raw)
        self.src=lan.update_sources(self.raw)[1]
        self.assertEqual(self.src,{556:70})
        self.old=self.active/'556.txt'
        self.old.write_text('||old.example^\n'*200)
        self.sig=lan.cache_signature(self.active,self.src)

    def test_idle_maintenance_parses_settings_once_and_skips_memory_poll(self):
        with patch.object(lan,'filter_inputs',wraps=lan.filter_inputs) as parse, \
                patch.object(lan,'memory_capacity') as memory,patch.object(lan,'registry_download') as download:
            lan.review_cache()
            parse.assert_called_once_with(self.raw)
            memory.assert_not_called()
            download.assert_not_called()

    def prepare(self,line='||new.example^\n'):
        def fetch(number,path,seconds):
            self.assertEqual(number,70)
            self.assertTrue(0<seconds<=25)
            path.write_text(line*200)
        with patch.object(lan,'pressure_ok',return_value=True):
            return lan.prepare_cache(self.active,self.root,self.src,self.sig,{556},fetch)

    def activate(self):
        lan.activate_cache(self.active,self.root,self.sig,self.src,self.raw)

    @staticmethod
    def exchange(a,b):
        tmp=b.parent/'swap'
        a.rename(tmp)
        b.rename(a)
        tmp.rename(b)

    def test_strict_schedule_and_source(self):
        for old,new in [('24','0'),('24','-1'),('https:','http:'),('70.txt','70.txt?secret'),
                        ('github.io','github.io.example'),('70.txt','../1.txt')]:
            with self.assertRaises(ValueError):lan.update_sources(self.raw.replace(old,new))
        self.assertEqual(lan.update_sources(self.raw)[0],86400)
        with patch.object(lan.sp,'run') as command:
            with self.assertRaises(ValueError):lan.registry_download('../',self.root/'bad',3)
            command.assert_not_called()

    def test_incomplete_download_never_replaces_cache(self):
        for bad in ['<html>','\x00','! just a comment\n','']:
            with self.assertRaises(ValueError):self.prepare(bad)
            self.assertTrue(self.old.read_text().startswith('||old'))
            self.assertFalse((self.root/'next').exists())
        self.assertFalse(self.prepare('||old.example^\n'))
        self.assertFalse((self.root/'pending').exists())

    def test_digest_handles_block_boundaries_and_mixed_rules(self):
        long=b'x'*65535
        data=(long+b'\n'+b'a\n'*32768+b'\n! comment\n# note\n[header]\n  rule  \r\n'
              +b'z\n'+long+b'\n'+b'another')
        self.old.write_bytes(data)
        expected=long+b'\n'+b'a\n'*32768+b'rule\nz\n'+long+b'\nanother\n'
        self.assertEqual(lan.list_digest(self.old),(hashlib.sha256(expected).hexdigest(),32773))
        for invalid in (long+b'x\n',long+b'xx',b'rule\0',b'\t<html>',b'! comment\n\t\n'):
            self.old.write_bytes(invalid)
            with self.assertRaises(ValueError):lan.list_digest(self.old)
        for bad in (b'\0',b' <bad>\r\n',long+b'xx\n'):
            self.old.write_bytes(b'a\n'*32767+bad)
            with self.assertRaises(ValueError):lan.list_digest(self.old)

    def test_inline_special_characters_and_hosts_preserve_exact_digest(self):
        raw=b'0.0.0.0 host.test\n||a.test^$replace=/[a]/!/#\na<b\nx\ty\none\vword\n'
        for size in (1,2000):
            for suffix in (b'',b'next',b' \t\n!ignore\n  #skip\n[block]\n space  \n',b'\rtest\f\n'):
                data=raw*size+suffix
                self.old.write_bytes(data)
                lines=[s.strip() for s in data.split(b'\n')]
                keep=[s+b'\n' for s in lines if s and not s.startswith((b'!',b'#',b'['))]
                self.assertEqual(lan.list_digest(self.old),(hashlib.sha256(b''.join(keep)).hexdigest(),len(keep)))
        for special in (b'!',b'[',b'#',b'\t',b' ',b'\r',b'\v',b'\f'):
            self.old.write_bytes(b'number\n'+special+b'<html>\n')
            if special in b'![#':
                self.assertEqual(lan.list_digest(self.old),(hashlib.sha256(b'number\n').hexdigest(),1))
            else:
                with self.assertRaises(ValueError):lan.list_digest(self.old)

    def test_filter_attempt_after_clock_reset_keeps_one_finite_cooldown(self):
        marker=self.root/'attempt'
        now=int(lan.time.time())
        lan.write_private(marker,b'1\n')
        os.utime(marker,(now+86400,now+86400))
        with patch.object(lan,'pressure_ok',return_value=True), \
                patch.object(lan,'memory_capacity',return_value=(3000,1200,100,384)), \
                patch.object(lan,'cache_weight',return_value=24*lan.MIB), \
                patch('shutil.disk_usage',return_value=Mock(free=512*lan.MIB)), \
                patch.object(lan,'prepare_cache',return_value=False) as prepare:
            for delta in (0,1000,1802):
                stamp=now+delta-86400+500
                os.utime(self.old,(stamp,stamp))
                with patch.object(lan.time,'time',return_value=now+delta):lan.review_cache()
                self.assertEqual(prepare.call_count,int(delta>=1800))

    def test_filter_attempt_link_does_not_change_another_file(self):
        marker=self.root/'attempt'
        marker.symlink_to(self.old)
        before=self.old.stat()
        with self.assertRaises(ValueError):lan.filter_cooldown(marker,1800,b'1\n')
        self.assertTrue(marker.is_symlink())
        self.assertEqual(before.st_mtime_ns,self.old.stat().st_mtime_ns)

    def test_low_memory_after_download_discards_only_uncommitted_files(self):
        now=lan.time.time()
        stamp=now-86400+500
        os.utime(self.old,(stamp,stamp))
        def download(number,path,seconds):
            path.write_text('||new.example^\n'*200)
        with patch.object(lan,'pressure_ok',side_effect=[True,True,False]), \
                patch.object(lan,'memory_capacity',return_value=(3000,1200,100,384)), \
                patch.object(lan,'cache_weight',return_value=24*lan.MIB), \
                patch.object(lan,'registry_download',side_effect=download), \
                patch('shutil.disk_usage',return_value=Mock(free=512*lan.MIB)), \
                patch.object(lan,'service_action') as service:
            with self.assertRaisesRegex(ValueError,'Low memory'):lan.review_cache()
            service.assert_not_called()
        self.assertFalse((self.root/'next').exists())
        self.assertFalse((self.root/'pending').exists())
        self.assertIn('old',self.old.read_text())

    def test_success_and_retry_and_two_failures(self):
        for answers in ([True],[False,True],[False,False]):
            self.old.write_text('||old.example^\n'*200)
            self.sig=lan.cache_signature(self.active,self.src)
            self.assertTrue(self.prepare())
            with patch.object(lan,'cache_exchange',self.exchange),patch.object(lan,'service_action') as act,patch.object(lan,'filters_ready',side_effect=answers):
                if any(answers):self.activate()
                else:
                    with self.assertRaises(RuntimeError):self.activate()
                self.assertEqual(act.call_args.args,('start',))
            self.assertFalse((self.root/'pending').exists())
            self.assertEqual(self.cfg.read_text(),self.raw)
            self.assertEqual('||new' in self.old.read_text(),any(answers))
            self.assertEqual((self.root/'warning').exists(),not any(answers))

    def test_power_loss_after_exchange(self):
        self.prepare()
        with patch.object(lan,'cache_exchange',self.exchange),patch.object(lan,'service_action'),patch.object(lan,'filters_ready',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):self.activate()
            self.assertIn('new',self.old.read_text())
            lan.repair_cache()
            self.assertIn('old',self.old.read_text())
            lan.repair_cache()
            self.assertFalse((self.root/'pending').exists())

    def test_concurrent_user_edits_are_preserved(self):
        self.prepare()
        self.cfg.write_text(self.raw+'# operator change\n')
        with patch.object(lan,'cache_exchange') as swap,patch.object(lan,'service_action') as service:
            with self.assertRaises(ValueError):self.activate()
            swap.assert_not_called()
            service.assert_not_called()
        self.assertIn('operator change',self.cfg.read_text())
        self.assertIn('old',self.old.read_text())

    def assert_cancelled_during_stop(self,change):
        self.assertTrue(self.prepare())
        def action(verb):
            if verb=='stop':change()
        with patch.object(lan,'cache_exchange') as swap,patch.object(lan,'service_action',side_effect=action) as service:
            with self.assertRaisesRegex(ValueError,'Settings or filters changed'):self.activate()
            lan.main('cache-repair')
            swap.assert_not_called()
            self.assertEqual([c.args[0] for c in service.call_args_list],['stop','start'])
        self.assertFalse((self.root/'pending').exists())
        self.assertFalse((self.root/'warning').exists())

    def test_native_refresh_during_stop_preserves_new_list_and_allows_next_update(self):
        native='||refreshed.example^\n'*200
        def refresh():
            tmp=self.active/'native'
            tmp.write_text(native)
            tmp.replace(self.old)
        self.assert_cancelled_during_stop(refresh)
        self.assertEqual(self.old.read_text(),native)
        self.sig=lan.cache_signature(self.active,self.src)
        self.assertTrue(self.prepare())

    def test_settings_change_during_stop_does_not_report_a_rollback(self):
        edited=self.raw+'# operator change\n'
        self.assert_cancelled_during_stop(lambda:self.cfg.write_text(edited))
        self.assertEqual(self.cfg.read_text(),edited)
        self.assertIn('old',self.old.read_text())

    def test_failed_stop_does_not_clear_a_replaced_recovery_record(self):
        self.assertTrue(self.prepare())
        pending=self.root/'pending'
        def action(verb):
            if verb=='stop':
                pending.write_bytes(b'changed')
                raise OSError('Stop failed')
        with patch.object(lan,'cache_exchange') as swap,patch.object(lan,'service_action',side_effect=action) as service:
            with self.assertRaisesRegex(OSError,'Stop failed'):self.activate()
            swap.assert_not_called()
            self.assertEqual(service.call_args.args,('start',))
        self.assertEqual(pending.read_bytes(),b'changed')

    def test_interruption_during_stop_cannot_publish_a_stale_witness(self):
        self.assertTrue(self.prepare())
        def interrupt(verb):
            self.assertEqual(verb,'stop')
            self.old.write_text('||refreshed.example^\n'*200)
            raise KeyboardInterrupt
        with patch.object(lan,'cache_exchange') as swap,patch.object(lan,'service_action',side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):self.activate()
            lan.main('cache-repair')
            lan.main('cache-repair')
            swap.assert_not_called()
        self.assertIn('refreshed',self.old.read_text())
        self.assertFalse((self.root/'pending').exists())
        self.sig=lan.cache_signature(self.active,self.src)
        self.assertTrue(self.prepare())

    def test_journal_exists_before_first_exchange_and_recovers_after_interruption(self):
        self.assertTrue(self.prepare())
        pending=self.root/'pending'
        def interrupt(*args):
            self.assertTrue(pending.is_file())
            self.assertEqual(pending.stat().st_mode&0o777,0o600)
            raise KeyboardInterrupt
        with patch.object(lan,'cache_exchange',side_effect=interrupt) as swap,patch.object(lan,'service_action'):
            with self.assertRaises(KeyboardInterrupt):self.activate()
            lan.main('cache-repair')
            lan.main('cache-repair')
            swap.assert_called_once()
        self.assertFalse(pending.exists())
        self.assertIn('old',self.old.read_text())

    def test_a_late_journal_cannot_be_overwritten(self):
        self.assertTrue(self.prepare())
        pending=self.root/'pending'
        def action(verb):
            if verb=='stop':pending.write_bytes(b'other writer')
        with patch.object(lan,'cache_exchange',side_effect=AssertionError('unexpected exchange')) as swap,patch.object(lan,'service_action',side_effect=action) as service:
            with self.assertRaises((ValueError,FileExistsError)):self.activate()
            swap.assert_not_called()
            self.assertEqual([x.args[0] for x in service.call_args_list],['stop','start'])
        self.assertEqual(pending.read_bytes(),b'other writer')

    def test_failed_restart_after_cancel_is_not_merely_deferred(self):
        self.assertTrue(self.prepare())
        def action(verb):
            if verb=='stop':self.cfg.write_text(self.raw+'# changed\n')
            else:raise OSError('Start failed')
        with patch.object(lan,'cache_exchange') as swap,patch.object(lan,'service_action',side_effect=action), \
                patch.object(lan,'review_cache',side_effect=self.activate):
            with self.assertRaisesRegex(RuntimeError,'AdGuard restart'):lan.main('cache-review')
            swap.assert_not_called()
        self.assertFalse((self.root/'pending').exists())

    def test_repair_rejects_broken_or_external_journals(self):
        for target in (self.d/'missing',self.cfg):
            pending=self.root/'pending'
            pending.symlink_to(target)
            with patch.object(lan,'service_action') as service:
                with self.assertRaisesRegex(RuntimeError,'Filter recovery incomplete'):lan.main('cache-repair')
                service.assert_not_called()
            self.assertTrue(pending.is_symlink())
            pending.unlink()

    def test_error_after_rename_still_recovers_the_previous_generation(self):
        self.assertTrue(self.prepare())
        def exchange(a,b):
            self.exchange(a,b)
            if 'new' in self.old.read_text():raise OSError('Directory sync failed')
        with patch.object(lan,'cache_exchange',exchange),patch.object(lan,'service_action') as service:
            with self.assertRaisesRegex(OSError,'Directory sync failed'):self.activate()
            self.assertEqual(service.call_args.args,('start',))
        self.assertIn('old',self.old.read_text())
        self.assertFalse((self.root/'pending').exists())
        self.assertTrue((self.root/'warning').exists())

    def test_symlink_and_wrong_directory_refused(self):
        self.old.unlink()
        self.old.symlink_to(self.cfg)
        with self.assertRaises(ValueError):lan.cache_signature(self.active,self.src)
        with self.assertRaises(ValueError):self.prepare()
        self.assertEqual(self.cfg.read_text(),self.raw)

    @unittest.skipUnless(os.uname().sysname=='Linux','Linux directory exchange')
    def test_actual_exchange(self):
        self.prepare()
        with patch.object(lan,'service_action'),patch.object(lan,'filters_ready',return_value=True):
            self.activate()
        self.assertIn('new',self.old.read_text())
        self.assertIn('old',(self.root/'next/556.txt').read_text())

    def test_schedule_duplicates_and_bounds(self):
        for hours in [False,0,169,1000]:
            data={'filtering':{'filters_update_interval':hours},'filters':[
                {'enabled':True,'id':12,'url':lan.REGISTRY_URL+'12.txt'}]}
            with self.assertRaises(ValueError):lan.update_sources(json.dumps(data))
        with self.assertRaises(ValueError):lan.update_sources(self.raw.replace('    id:', '    id: 556\n    id:'))

    def test_burst_and_safe_release(self):
        unit=self.d/'adguard.service'
        base=(ucg.GATEWAY/'adguard.service').read_bytes()
        unit.write_bytes(base)
        target=self.d/'ucgf-adguard.service'
        target.write_bytes(lan.memory_unit(base,272))
        (self.d/'adguard-memory.sha256').write_text(hashlib.sha256(target.read_bytes()).hexdigest())
        group=self.d/'slice'/target.name
        group.mkdir(parents=True)
        limit=group/'memory.max'
        limit.write_text(str(272*lan.MIB))
        used=group/'memory.current'
        used.write_text(str(250*lan.MIB))
        swap=group/'memory.swap.current'
        swap.write_text('0')
        props=('NeedDaemonReload=no\nActiveState=active\nFragmentPath='+str(target)+
               '\nControlGroup=/system.slice/'+target.name+'\nDropInPaths=\n')
        def capacity():return 2887,800,102,int(limit.read_text())//lan.MIB
        with patch.multiple(lan,AG_UNIT=target,SLICE=group.parent,memory_capacity=capacity),patch.object(lan,'command',return_value=props):
            lan.review_headroom(self.root,272,2887,420,102,True)
            self.assertEqual(capacity()[-1],272)
            lan.review_headroom(self.root,272,2887,800,102,True)
            self.assertEqual(capacity()[-1],336)
            window=self.root/'window'
            future=lan.time.time()+86400
            os.utime(window,(future,future))
            lan.review_headroom(self.root,336,2887,800,102,False)
            self.assertLess(window.stat().st_mtime,lan.time.time()+1)
            self.assertEqual(capacity()[-1],336)
            os.utime(window,(1,1))
            lan.review_headroom(self.root,336,2887,800,102,False)
            self.assertEqual(capacity()[-1],336)
            used.write_text(str(125*lan.MIB))
            swap.write_text(str(4*lan.MIB))
            lan.review_headroom(self.root,336,2887,800,102,False)
            self.assertEqual(capacity()[-1],336)
            swap.write_text('0')
            def growing_during_inspection(*args):
                swap.write_text(str(4*lan.MIB))
                return props
            with patch.object(lan,'command',side_effect=growing_during_inspection):
                lan.review_headroom(self.root,336,2887,800,102,False)
            self.assertEqual(capacity()[-1],336)
            self.assertTrue(window.exists())
            swap.write_text('0')
            lan.review_headroom(self.root,336,2887,800,102,False)
            self.assertEqual(capacity()[-1],272)
            self.assertFalse(window.exists())
            lan.review_headroom(self.root,272,2887,546,102,True)
            self.assertEqual(capacity()[-1],288)
            self.assertEqual(json.loads(window.read_text()),[272,288])

    def test_cached_density_invalidates_on_change(self):
        self.assertEqual(lan.cache_weight(self.active,self.root,self.sig,1),4800)
        with patch.object(lan,'write_private',side_effect=AssertionError):
            self.assertEqual(lan.cache_weight(self.active,self.root,self.sig,1),4800)
        self.old.write_text('||test.example^\n'*300)
        self.assertEqual(lan.cache_weight(self.active,self.root,lan.cache_signature(self.active,self.src),1),7200)

    def test_overlay_directory_identity_change(self):
        import shutil
        self.prepare()
        def replace_inodes(a,b):
            temp=a.parent/'temporary'
            shutil.copytree(a,temp)
            shutil.rmtree(a)
            shutil.copytree(b,a)
            shutil.rmtree(b)
            shutil.copytree(temp,b)
        with patch.object(lan,'cache_exchange',replace_inodes),patch.object(lan,'service_action'),patch.object(lan,'filters_ready',return_value=True):
            self.activate()
        self.assertIn('new',self.old.read_text())

    def test_reject_ambiguous_generation_before_stopping_service(self):
        self.prepare()
        (self.root/'pending').write_text(json.dumps({'key':556,'old':'a','new':'b'}))
        with patch.object(lan,'service_action') as act,self.assertRaises(ValueError):
            lan.repair_cache()
        act.assert_not_called()
