"""Real IPv4 policy and firewall checks inside a disposable Linux network namespace."""
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gateway import movistar as ms


def run(*args):
    sp.run(args, check=True)


def network():
    # The test creates all links locally. Do not run in a gateway or host namespace.
    if os.getuid() != 0 or os.getpid() != 1 or socket.if_nameindex() != [(1, 'lo')]:
        sys.exit('Use unshare --net --pid --fork --mount-proc with an empty network')
    # A new network namespace needs its own view of /sys/class/net.
    run('mount', '-t', 'sysfs', '-o', 'ro,nosuid,nodev,noexec', 'sysfs', '/sys')
    run('ip', 'link', 'set', 'lo', 'up')
    for dev in ('eth4', 'br5'):
        peer = 'peer-' + dev
        run('ip', 'link', 'add', dev, 'type', 'veth', 'peer', 'name', peer)
        for link in (dev, peer):
            run('ip', 'link', 'set', 'dev', link, 'up')
    run('ip', 'addr', 'add', '192.0.2.2/24', 'dev', 'eth4')
    run('ip', 'route', 'add', 'default', 'via', '192.0.2.1', 'dev', 'eth4')
    run('ip', 'addr', 'add', '10.10.5.1/24', 'dev', 'br5')
    Path('/proc/sys/net/ipv4/ip_forward').write_text('1')
    run('iptables', '-A', 'FORWARD', '-i', 'br5', '-d', '172.26.23.3', '-j', 'DROP')


def snapshot():
    return (ms.read('ip', '-4', 'rule'), ms.read('ip', '-4', 'route'),
            [line for line in ms.read('iptables-save').splitlines() if line.startswith('-A ')])


def main():
    network()
    config = ms.validate(dict(parent='eth4', tv=dict(address='10.64.1.2/10',
                         gateway='10.64.0.1', lans={'br5':'10.10.5.1/24'})))
    before = snapshot()
    with tempfile.TemporaryDirectory() as tmp:
        ms.RUN = Path(tmp)
        state = {}
        try:
            ms.create(ms.TV, config, state)
            ms.verify_live(config)
            assert not any('-j ACCEPT' in line for line in snapshot()[2])
            for args in ms.policies(ms.TV, config['tv']):
                args[3] = 'del'
                run(*args)
            assert ms.restore_policies(config)
            assert not ms.restore_policies(config)
            ms.verify_live(config)
            override = ['priority', '20100', 'iif', 'br5', 'lookup', 'main']
            run('ip', 'rule', 'add', *override)
            try:
                ms.verify_live(config)
            except ValueError as exc:
                assert 'Another policy' in str(exc), exc
            else:
                raise AssertionError('The effective route conflict was missed')
            run('ip', 'rule', 'del', *override)
            ms.verify_live(config)
        finally:
            ms.down()
        assert snapshot() == before
        assert not (ms.RUN/'state.json').exists()
    print('Movistar · real policy restoration, conflicting route, native rules and cleanup passed')


if __name__ == '__main__':
    main()
