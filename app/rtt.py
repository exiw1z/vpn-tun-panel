#!/usr/bin/env python3
"""Measure the network RTT (TCP handshake) from this server to every node.

The panel shows two numbers per node:
  * delay — a full HTTPS request through the proxy (Clash "delay");
  * RTT   — plain network round-trip to the node itself.

The second one is what a phone shows as "ping": it does not include the TLS
handshake nor the node's own route to the internet. Connections are bound to
the physical WAN interface so they bypass the TUN, exactly like a ping from
the host. Results are cached in rtt.json for the web panel (read-only for it).
"""
import json
import os
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import libvpn as L

OUT = os.path.join(L.BASE, 'rtt.json')
TIMEOUT = 1.0
ATTEMPTS = 3


def wan_iface():
    """Physical default-route interface (the TUN never appears here)."""
    try:
        out = subprocess.run(['ip', '-4', 'route', 'show', 'default'],
                             capture_output=True, text=True, timeout=5).stdout
        for line in out.splitlines():
            parts = line.split()
            if 'dev' in parts:
                return parts[parts.index('dev') + 1]
    except Exception:
        pass
    return ''


def measure(host, port, iface):
    family = socket.AF_INET6 if ':' in host else socket.AF_INET
    best = None
    for _ in range(ATTEMPTS):
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(TIMEOUT)
        try:
            if iface:
                # Needs CAP_NET_RAW (the timer runs as root).  Without the
                # bind the connection would be captured by our own TUN and
                # the result would be a meaningless ~1 ms.
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                             iface.encode())
            start = time.perf_counter()
            s.connect((host, int(port)))
            ms = (time.perf_counter() - start) * 1000
            best = ms if best is None else min(best, ms)
        except OSError:
            pass
        finally:
            s.close()
    return round(best) if best is not None else None


def icmp_rtt(host, iface):
    """Fallback for nodes that filter new TCP connections (e.g. anti-DDoS)."""
    cmd = ['ping', '-n', '-q', '-c', '2', '-W', '1']
    if ':' in host:
        cmd.append('-6')
    if iface:
        cmd += ['-I', iface]
    cmd.append(host)
    env = dict(os.environ, LC_ALL='C')
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=8,
                           env=env)
        for line in r.stdout.splitlines():
            if 'rtt min/avg/max' in line:
                return round(float(line.split('=')[1].split('/')[1]))
    except Exception:
        pass
    return None


def main():
    iface = wan_iface()
    subs, state = L.load_state()
    entries = L.effective(L.collect(subs, state))
    seen = {}
    rtt = {}
    for e in entries:
        key = (e['server'], int(e['port']))
        if key not in seen:
            value = measure(key[0], key[1], iface)
            if value is None:
                value = icmp_rtt(key[0], iface)
            seen[key] = value
        if seen[key] is not None:
            rtt[e['tag']] = seen[key]

    payload = {'updated_at': time.time(), 'iface': iface, 'rtt': rtt}
    tmp = OUT + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(payload, f, ensure_ascii=False)
    os.chmod(tmp, 0o644)
    os.replace(tmp, OUT)
    print(json.dumps(payload, ensure_ascii=False))


if __name__ == '__main__':
    main()
