"""Private Tailscale ping, with no external packets or host changes."""
import os
from pathlib import Path
import socket
import stat
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from gateway import ts_options as ts


class PrivateClient(unittest.TestCase):
    """Run the actual ping entry point against a private local stream socket."""
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir='/tmp')
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.path=self.root/'echo.sock'
        self.listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.addCleanup(self.listener.close)
        self.listener.bind(str(self.path))
        self.listener.listen(1)
        self.listener.settimeout(3)
        self.entry=self.root/'ping'
        script=Path(ts.__file__).with_name('manage').read_text().split('\nD=/data/ucg-fiber\n')[0]
        self.assertIn('exec /usr/bin/python3 -IBS -c',script)
        self.script=script.replace('/run/ucg-fiber',str(self.root)).replace('/usr/bin/python3','"$PY"')
        self.entry.write_text(self.script.replace('/usr/bin/socat',str(self.root/'missing'))+'\nexit 90\n')
        self.command=['/bin/bash',str(self.entry),'-c','1','-W','3','2001:db8::1']
        self.env={'PY':sys.executable}

    def exchange(self,reply,*,ignored=False):
        cmd=self.command
        if ignored:
            launcher='import os,signal,sys;signal.signal(signal.SIGCHLD,signal.SIG_IGN);os.execv(sys.argv[1],sys.argv[1:])'
            cmd=[sys.executable,'-IBS','-c',launcher,*cmd]
        with sp.Popen(cmd,env=self.env,stdout=sp.PIPE,stderr=sp.PIPE) as proc:
            try:
                conn,_=self.listener.accept()
                with conn:
                    conn.settimeout(2)
                    data=b''
                    while not data.endswith(b'\n') and len(data)<41:
                        chunk=conn.recv(41-len(data))
                        if not chunk:break
                        data+=chunk
                    self.assertEqual(data,b'2001:db8::1\n')
                    if reply is None:
                        # A partial success without EOF must expire on the same deadline.
                        conn.sendall(b'1')
                        proc.wait(timeout=6)
                    else:
                        for i,chunk in enumerate(reply):
                            if i:
                                with self.assertRaises(sp.TimeoutExpired):proc.wait(timeout=.05)
                            conn.sendall(chunk)
                self.assertEqual(proc.communicate(timeout=2),(b'',b''))
                return proc.returncode
            finally:
                if proc.poll() is None:proc.kill()

    def test_python_client_needs_the_exact_reply_and_eof(self):
        for reply in ((b'1',),(),(b'0',),(b'1\n',),(b'1\0',),(b'1',b'2')):
            with self.subTest(reply=reply):
                self.assertEqual(self.exchange(reply),0 if reply==(b'1',) else 1)
        self.assertEqual(self.exchange((b'0',),ignored=True),1)

    def test_python_client_does_not_wait_forever_for_eof(self):
        self.assertEqual(self.exchange(None),1)

    def test_missing_or_linked_socket_cannot_start_a_client(self):
        other=self.root/'other'
        self.path.rename(other)
        for link in (False,True):
            if link:self.path.symlink_to(other)
            result=sp.run(self.command,capture_output=True,timeout=2,env={'PY':'/bin/true'})
            self.assertEqual(result.returncode,1)
            self.assertEqual((result.stdout,result.stderr),(b'',b''))

    def test_socat_keeps_its_bounded_protocol_and_rejects_trailing_data(self):
        stub=r'''
relay(){
    [[ $* == "-t 4 -T 4 - UNIX-CONNECT:$SOCKET" ]] || return 91
    IFS= read -r target
    [[ $target == 2001:db8::1 ]] || return 92
    printf '%b' "$REPLY"
    return "$CODE"
}
'''
        self.entry.write_text(stub+self.script.replace('/usr/bin/socat -t','relay -t').replace('/usr/bin/socat','/bin/bash'))
        for reply,code in (('1',0),('1',1),('11',0),('',0),(r'1\n',0),(r'1\0',0)):
            with self.subTest(reply=reply,code=code):
                env=dict(self.env,REPLY=reply,CODE=str(code),SOCKET=str(self.path))
                result=sp.run(self.command,capture_output=True,timeout=2,env=env)
                self.assertEqual(result.returncode,0 if reply=='1' and not code else 1)
        # A newly installed socat must not displace a selected Python client.
        (self.root/'echo-bin').mkdir()
        (self.root/'echo-bin/python-client').touch()
        self.assertEqual(self.exchange((b'1',)),0)


class Echo(unittest.TestCase):
    def test_numeric_addresses_only(self):
        for raw in ('192.0.2.3','2001:db8::1','127.0.0.1','::1'):
            self.assertEqual(ts.echo_target(raw.encode()+b'\n'),raw)
        self.assertEqual(ts.echo_target(b'::ffff:192.0.2.3\n'),'192.0.2.3')
        for raw in (b'',b'127.0.0.1',b'::1%lo\n',b'-c 9\n',b'example.org\n',b'0.0.0.0\n',
                    b'239.0.0.1\n',b'::\n',b'ff02::1\n',b'::ffff:224.0.0.1\n',
                    b'255.255.255.255\n',b'::1\n::1\n',b'::1\0\n',b'\xff\n',b'1'*58+b'\n'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                ts.echo_target(raw)

    def test_new_invocation_never_reuses_previous_unit(self):
        with patch.dict(os.environ,INVOCATION_ID='a'*32):
            a=ts.echo_unit()
        with patch.dict(os.environ,INVOCATION_ID='b'*32):
            self.assertNotEqual(a,ts.echo_unit())
        for bad in ('', 'bad.service', '0'*33, '../anything'):
            with patch.dict(os.environ,INVOCATION_ID=bad),self.assertRaises(ValueError):
                ts.echo_unit()

    def test_native_socket_needs_no_helper(self):
        with patch.object(socket,'socket',return_value=unittest.mock.MagicMock()),patch.object(ts,'run') as run, \
                patch.object(ts,'echo_tool',side_effect=AssertionError('unexpected helper lookup')):
            ts.prepare_echo()
            run.assert_not_called()

    def test_split_and_merged_system_paths_keep_the_same_service_limits(self):
        executable=Mock(st_mode=stat.S_IFREG|0o755,st_uid=0)
        directory=Mock(st_mode=stat.S_IFDIR|0o700,st_uid=0)
        real_stat=os.stat
        def lookup(path,*args,**kwargs):
            if str(path).startswith(('/bin/','/usr/bin/')):
                if path not in tools:raise FileNotFoundError(path)
                return executable
            return real_stat(path,*args,**kwargs)
        for prefix,socat in (('/usr/bin/',True),('/bin/',False),('/usr/bin/',False)):
            tools={prefix+'ping',prefix+'systemctl','/usr/bin/systemd-run','/usr/bin/python3'}
            if socat:tools.add('/usr/bin/socat')
            with self.subTest(prefix=prefix,socat=socat),tempfile.TemporaryDirectory() as tmp, \
                    patch.object(ts,'ECHO_DIR',Path(tmp)),patch.dict(os.environ,INVOCATION_ID='a'*32), \
                    patch.object(ts,'run') as run,patch.object(os,'stat',side_effect=lookup), \
                    patch.object(os,'access',return_value=True),patch.object(Path,'lstat',return_value=directory), \
                    patch.object(socket,'socket',side_effect=PermissionError()):
                ts.prepare_echo()
                folder=Path(tmp)/'echo-bin'
                self.assertEqual(os.readlink(folder/'ping'),str(ts.C/'manage'))
                self.assertEqual((folder/'python-client').is_file(),not socat)
                cmd=run.call_args.args
                self.assertEqual(cmd[0],'/usr/bin/systemd-run')
                self.assertEqual(cmd[-4:],('/usr/bin/python3','-IBS',str(ts.C/'ts_options.py'),'serve-echo'))
                self.assertIn('--unit='+ts.echo_unit(),cmd)
                for prop in ('CapabilityBoundingSet=CAP_NET_RAW','NoNewPrivileges=yes','MemoryMax=32M',
                             'TasksMax=5','ProtectSystem=strict','RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6'):
                    self.assertIn('--property='+prop,cmd)
                self.assertIn('--socket-property=SocketMode=0600',cmd)
                self.assertIn('--socket-property=ListenStream='+str(Path(tmp)/'echo.sock'),cmd)
                self.assertEqual(ts.echo_tool(*ts.ECHO_PING),prefix+'ping')
                with patch.object(Path,'is_socket',return_value=True):
                    ts.stop_echo()
                run.assert_called_with(prefix+'systemctl','stop',ts.echo_unit()+'.socket',timeout=5)

    def test_untrusted_tools_never_select_a_fallback(self):
        for uid,mode,executable in ((1,0o100755,True),(0,0o100775,True),(0,0o100757,True),
                                    (0,0o040755,True),(0,0o100644,False)):
            with self.subTest(uid=uid,mode=mode),patch.object(os,'stat',return_value=Mock(
                    st_mode=mode,st_uid=uid)) as lookup,patch.object(os,'access',return_value=executable):
                with self.assertRaises(ValueError):ts.echo_tool('/usr/bin/ping','/bin/ping')
                lookup.assert_called_once_with('/usr/bin/ping')
        with patch.object(os,'stat',side_effect=FileNotFoundError):
            with self.assertRaises(ValueError):ts.echo_tool(*ts.ECHO_PING)

    def test_unit_permissions_and_lifecycle(self):
        unit=Path(ts.__file__).with_name('tailscale.service').read_text()
        self.assertIn('NoNewPrivileges=yes\nCapabilityBoundingSet=\n',unit)
        self.assertNotIn('CAP_NET_RAW',unit)
        self.assertIn('ExecStartPre=-/usr/bin/python3 -IBS',unit)
        self.assertIn('ExecStopPost=-/usr/bin/python3 -IBS',unit)
        with patch.dict(os.environ,LISTEN_PID='invalid'),self.assertRaises(ValueError):
            ts.serve_echo()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with patch.object(ts,'ECHO_DIR',root),patch.object(ts,'run') as run:
                ts.stop_echo()
                run.assert_not_called()
            # A ping invocation can never fall through to a manager action.
            link=root/'ping'
            link.symlink_to(Path(ts.__file__).with_name('manage').resolve())
            for args in (['remove'],['-c','2','-W','3','127.0.0.1'],
                         ['-c','1','-W','3','invalid;echo foo'],['-c','1','-W','3','::1','extra']):
                self.assertEqual(sp.run(['bash',str(link),*args],timeout=3).returncode,2)

    def test_relay_reports_only_real_success_and_limits_rate(self):
        for code in (0,1,2,-9):
            clients=[Mock() for _ in range(10)]
            listener=Mock()
            listener.accept.side_effect=[(v,None) for v in clients]
            for client in clients:
                client.recv.side_effect=[b'127.0.',b'0.1\n']
            def select(*args):
                if listener.accept.call_count<len(clients):return ([listener],[],[])
                tick.return_value+=6
                return ([],[],[])
            with patch.object(ts.time,'monotonic',return_value=1.0) as tick,patch.object(ts.sp,'Popen') as launch, \
                    patch.object(ts,'echo_tool',return_value='/usr/bin/ping'):
                launch.side_effect=lambda *a,**kw:Mock(pid=-1,returncode=code,poll=Mock(return_value=code))
                ts.echo_loop(listener,select)
                self.assertEqual(launch.call_count,8)
                self.assertEqual(launch.call_args.args[0],['/usr/bin/ping','-n','-c','1','-W','3','-w','3','127.0.0.1'])
                for i,client in enumerate(clients):
                    client.close.assert_called_once()
                    if code==0 and i<8:client.sendall.assert_called_once_with(b'1')
                    else:client.sendall.assert_not_called()

    def test_child_completion_wakes_relay_without_fixed_delay(self):
        client,listener=Mock(),Mock()
        listener.accept.return_value=(client,None)
        client.recv.return_value=b'::1\n'
        child=Mock(pid=1234,returncode=0)
        child.poll.side_effect=[None,0]
        def select(readers,w,x,delay):
            if not listener.accept.called:return [listener],[],[]
            if len(readers)==2:
                self.assertEqual(readers[1],54)
                self.assertGreater(delay,3)
                return [54],[],[]
            tick.return_value+=6
            return [],[],[]
        with patch.object(ts.time,'monotonic',return_value=1.0) as tick,patch.object(ts.sp,'Popen',return_value=child) as launch, \
                patch.object(ts,'echo_tool',return_value='/bin/ping'), \
                patch.object(os,'pidfd_open',create=True,return_value=54),patch.object(os,'close') as close:
            ts.echo_loop(listener,select)
            self.assertEqual(launch.call_args.args[0],['/bin/ping','-n','-c','1','-W','3','-w','3','::1'])
            close.assert_called_once_with(54)
            client.sendall.assert_called_once_with(b'1')

    def test_stalled_hosts_are_bounded_and_do_not_report_success(self):
        clients=[Mock() for _ in range(6)]
        for client in clients:client.recv.return_value=b'::1\n'
        listener=Mock()
        listener.accept.side_effect=[(v,None) for v in clients]
        def select(*args):
            if listener.accept.call_count<len(clients):return ([listener],[],[])
            tick.return_value+=6
            return ([],[],[])
        with patch.object(ts.time,'monotonic',return_value=1.0) as tick,patch.object(ts.sp,'Popen') as launch, \
                patch.object(ts,'echo_tool',return_value='/usr/bin/ping'):
            children=[Mock(pid=-1,returncode=-9,poll=Mock(return_value=None)) for _ in range(4)]
            launch.side_effect=children
            ts.echo_loop(listener,select)
            self.assertEqual(launch.call_count,4)
            for child in children:
                child.kill.assert_called_once()
                child.wait.assert_called_once()
            for client in clients:
                client.sendall.assert_not_called()
                client.close.assert_called_once()
