"""Verify the effective cgroup, not just the rendered file, on a disposable Linux VM."""
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]


def run(*args,check=True):
    return sp.run(['sudo','-n',*map(str,args)],check=check,timeout=30,text=True,capture_output=True)


def exercise(data):
    unit=Path('/run/systemd/system')/('uas-memory-'+secrets.token_hex(8)+'.service')
    group=Path('/sys/fs/cgroup/system.slice')/unit.name
    if unit.exists() or unit.is_symlink() or group.exists():
        raise RuntimeError('Test name collision')
    # No vendor process, DNS ports, external network or persistent unit.
    template=(ROOT/'gateway/adguard.service').read_text()
    start=template.index('# adaptive-adguard-memory-v1')
    end=template.index('NoNewPrivileges=')
    (data/'adguard.service').write_text('# ucg-fiber-tools v1\n[Service]\n'+template[start:end]+
        'ExecStart=/usr/bin/sleep 120\nDynamicUser=yes\nPrivateNetwork=yes\nNoNewPrivileges=yes\n')
    folder=data/'agh/data/filters'
    folder.mkdir(parents=True)
    settings=data/'agh/AdGuardHome.yaml'
    initial='filters:\n  - enabled: true\n    id: 1\n'
    settings.write_text(initial)
    def cache(size):
        with (folder/'1.txt').open('wb') as f:f.truncate(size*1024**2)
    def ctl(action):
        run('systemctl',action,unit.name)
    def pid():
        result=int(run('systemctl','show','-p','MainPID','--value',unit.name).stdout)
        if result<2:raise RuntimeError('Test process is not running')
        return result
    def check_limit(mib):
        for _ in range(40):
            actual=(group/'memory.max').read_text().strip()
            if actual==str(mib*1024**2):return
            time.sleep(.1)
        raise RuntimeError(f'Expected {mib} MiB in memory.max, found {actual} bytes')
    def apply(mode):
        # Substitute only the private paths. Read actual RAM and cgroup files.
        code=('import sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); '
              'from gateway import lan; lan.D=Path(sys.argv[2]); lan.AG_UNIT=Path(sys.argv[3]); '
              'lan.main(sys.argv[4])')
        run('/usr/bin/python3','-IB','-c',code,ROOT,data,unit,'memory-'+mode)
    # A small runner may expose less than its nominal RAM. Assert the exact
    # 20% ceiling in 16 MiB steps, independently of the implementation.
    total=next(int(line.split()[1])//1024 for line in Path('/proc/meminfo').read_text().splitlines()
               if line.startswith('MemTotal:'))
    parent=(group.parent/'memory.max').read_text().strip()
    if parent!='max':total=min(total,int(parent)//1024**2)
    ceiling=max(192,total//80*16)
    initial_cap=224 if ceiling>=256 else 192
    grown=min(304,ceiling)
    if grown<initial_cap+32:grown=initial_cap
    try:
        cache(5 if initial_cap==224 else 1)
        apply('install')
        run('systemctl','daemon-reload')
        ctl('start')
        before=pid()
        check_limit(initial_cap)
        cache(15)
        apply('recover')
        check_limit(grown)
        cache(1)
        apply('recover')
        check_limit(grown)
        if pid()!=before or settings.read_text()!=initial:raise RuntimeError('Service was disrupted')
        ctl('stop')
        run('rm','--',unit)
        apply('recover')
        ctl('start')
        check_limit(192)
        print(f'Actual cgroup {initial_cap} -> {grown} -> {grown} -> 192 MiB, PID stability and recovery passed')
    finally:
        run('systemctl','stop',unit.name,check=False)
        run('rm','-f','--',unit)
        run('systemctl','daemon-reload')


if __name__=='__main__':
    if (sys.platform!='linux' or os.getuid()==0 or os.getenv('GITHUB_ACTIONS')!='true'
            or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted'):
        sys.exit('Run this test only on disposable Linux runners in GitHub Actions.')
    try:
        with tempfile.TemporaryDirectory(prefix='uas-memory-') as tmp:
            exercise(Path(tmp))
    except sp.CalledProcessError as e:
        sys.exit('Systemd memory check failed · '+e.stderr.strip())
