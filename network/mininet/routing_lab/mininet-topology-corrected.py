#!/usr/bin/env python3
"""DDoS lab: ISP--A/B (eBGP); A/B--C/D/E (OSPF); C/D/E--server.
Run: sudo python3 mininet-topology-corrected.py
Requires FRR configs installed by setup-corrected-frr.sh.
"""
import os
import subprocess
import time
from mininet.cli import CLI
from mininet.link import Link
from mininet.log import info, setLogLevel
from mininet.net import Mininet

NODES = ('client', 'tester', 'isp', 'A', 'B', 'C', 'D', 'E', 'server')
ROUTERS = ('isp', 'A', 'B', 'C', 'D', 'E')
DAEMONS = {
    'isp': ('zebra', 'bgpd'),
    'A': ('zebra', 'ospfd', 'bgpd'),
    'B': ('zebra', 'ospfd', 'bgpd'),
    'C': ('zebra', 'ospfd'),
    'D': ('zebra', 'ospfd'),
    'E': ('zebra', 'ospfd'),
}
LINKS = (
    ('client','cl0','10.10.1.2/24','isp','ispcl','10.10.1.1/24'),
    ('tester','ts0','10.10.2.2/24','isp','ispts','10.10.2.1/24'),
    ('isp','ia','10.0.1.1/30','A','ai','10.0.1.2/30'),
    ('isp','ib','10.0.2.1/30','B','bi','10.0.2.2/30'),
    ('A','ac','10.0.17.1/30','C','ca','10.0.17.2/30'),
    ('B','bc','10.0.18.1/30','C','cb','10.0.18.2/30'),
    ('A','veth-ad','10.0.11.1/30','D','veth-da','10.0.11.2/30'),
    ('A','ae','10.0.12.1/30','E','ea','10.0.12.2/30'),
    ('B','bd','10.0.13.1/30','D','db','10.0.13.2/30'),
    ('B','be','10.0.14.1/30','E','eb','10.0.14.2/30'),
    ('C','cd','10.0.15.1/30','D','dc','10.0.15.2/30'),
    ('C','ce','10.0.16.1/30','E','ec','10.0.16.2/30'),
    ('C','cs0','10.20.3.1/24','server','sc0','10.20.3.10/24'),
    ('D','ds0','10.20.1.1/24','server','sd0','10.20.1.10/24'),
    ('E','es0','10.20.2.1/24','server','se0','10.20.2.10/24'),
)

def checked(node, cmd):
    out, err, code = node.pexec(cmd)
    if code:
        raise RuntimeError(f'{node.name}: {cmd}: {out}{err}')

def start_frr(nodes, started):
    for name, daemons in DAEMONS.items():
        cfg = f'/etc/frr/ddos-{name}'
        run = f'/run/frr/ddos-{name}'
        for daemon in daemons:
            if not os.path.isfile(f'{cfg}/{daemon}.conf'):
                raise FileNotFoundError(f'{cfg}/{daemon}.conf')
        subprocess.run(['install','-d','-o','frr','-g','frr','-m','750',run],check=True)
        for daemon in daemons:
            args = [f'/usr/lib/frr/{daemon}', '-f', f'{cfg}/{daemon}.conf',
                    '-i', f'{run}/{daemon}.pid', '-z', f'{run}/zserv.api',
                    '--vty_socket',run]
            with open(f'{run}/{daemon}.log','ab',buffering=0) as log:
                p = nodes[name].popen(args,stdin=subprocess.DEVNULL,
                                      stdout=log,stderr=subprocess.STDOUT)
            started.append(p)
            time.sleep(0.5)
            if p.poll() is not None:
                raise RuntimeError(f'{name}/{daemon} exited: check {run}/{daemon}.log')
            info(f'*** Started {daemon} on ddos-{name} (PID {p.pid})\n')

def stop_frr(started):
    for p in reversed(started):
        if p.poll() is None:
            p.terminate()
    for p in reversed(started):
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()

def monitor_upstream_defaults(nodes, started):
    """
    Lab-only monitor for restoring ISP default routes
    when the ISP-facing link comes back up.
    """

    for name, interface, gateway in (
        ('A', 'ai', '10.0.1.1'),
        ('B', 'bi', '10.0.2.1'),
    ):
        script = (
            'while :; do '
            f'if [ "$(cat /sys/class/net/{interface}/carrier '
            '2>/dev/null)" = 1 ] '
            f'&& ! ip route show default | grep -Fq '
            f'"via {gateway} dev {interface}"; '
            f'then ip route replace default via {gateway} '
            f'dev {interface} metric 5; fi; '
            'sleep 1; '
            'done'
        )

        proc = nodes[name].popen(
            ['/bin/sh', '-c', script],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        started.append(proc)

        info(
            f'*** Monitoring ISP route recovery '
            f'on ddos-{name}\n'
        )


def setup_rtbh(nodes):
    """Initialize the ISP discard interface for lab-only RTBH."""
    isp = nodes['isp']

    subprocess.run(['modprobe', 'dummy'], check=True)

    checked(isp, 'ip link add rtbh0 type dummy')
    checked(isp, 'ip link set rtbh0 up')
    checked(isp, 'ip addr add 192.0.2.2/30 dev rtbh0')

    checked(
        isp,
        'ip neigh replace 192.0.2.1 '
        'lladdr 02:00:00:00:00:01 '
        'nud permanent dev rtbh0'
    )

    info('*** ISP RTBH discard interface initialized\n')


def main():
    net = Mininet(controller=None,build=False,link=Link,autoSetMacs=False)
    started = []
    try:
        nodes = {name:net.addHost('ddos-'+name,ip=None) for name in NODES}
        for a,ai,aa,b,bi,ba in LINKS:
            net.addLink(nodes[a],nodes[b],intfName1=ai,intfName2=bi)
        net.build()
        net.start()
        for a,ai,aa,b,bi,ba in LINKS:
            for node,intf,address in ((nodes[a],ai,aa),(nodes[b],bi,ba)):
                checked(node,f'ip addr flush dev {intf}')
                checked(node,f'ip addr add {address} dev {intf}')
                checked(node,f'ip link set {intf} up')
        for name,node in nodes.items():
            checked(node,'ip link set lo up')
            if name in ROUTERS:
                checked(node,'sysctl -qw net.ipv4.ip_forward=1')
            checked(node,'sysctl -qw net.ipv4.conf.all.rp_filter=0')
            checked(node,'sysctl -qw net.ipv4.conf.default.rp_filter=0')
            for intf in node.intfList():
                if intf.name != 'lo':
                    checked(node,f'sysctl -qw net.ipv4.conf.{intf.name}.rp_filter=0')

        # ISP learns server networks dynamically through BGP.
        # Internal routers C, D and E learn default routes through OSPF.
        # The multi-homed server uses D for its default return path.
        routes = {
            'client': ('default via 10.10.1.1',),
            'tester': ('default via 10.10.2.1',),
            'server': ('default via 10.20.1.1',),
            'A': ('default via 10.0.1.1 metric 5',),
            'B': ('default via 10.0.2.1 metric 5',),
        }
        for name, entries in routes.items():
            for route in entries:
                checked(nodes[name], 'ip route replace ' + route)

        setup_rtbh(nodes)
        start_frr(nodes,started)
        monitor_upstream_defaults(nodes,started)
        info('\n*** Wait ~20 seconds for OSPF and BGP convergence.\n')
        info("*** BGP: sh vtysh --vty_socket /run/frr/ddos-isp -d bgpd -c 'show ip bgp summary'\n")
        info("*** OSPF C: sh vtysh --vty_socket /run/frr/ddos-C -d ospfd -c 'show ip ospf neighbor'\n")
        info("*** Test: py print(net.get('ddos-client').cmd('ping -c 3 10.20.3.10'))\n")
        CLI(net)


    finally:
        stop_frr(started)
        net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    main()
