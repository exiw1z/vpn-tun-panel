#!/usr/bin/env python3
"""Generate a Mihomo (Clash Meta) config: TUN inbound + VLESS proxies.

Reads subscriptions.json / configs.json (shared with the web panel).
Usage: gen.py [--refresh] [--json]
"""
import ipaddress
import json
import os
import subprocess
import sys
import tempfile

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import libvpn as L

MARK = 123456
MIHOMO = os.environ.get('VPN_TUN_MIHOMO', '/usr/local/bin/mihomo')
HOME = os.path.join(L.BASE, 'mihomo')
RULES_DIR = os.path.join(HOME, 'rules')
CONTROLLER = '127.0.0.1:9090'


def _quote_ambiguous(dumper, data):
    """Force quotes for strings YAML would otherwise read as numbers/bools."""
    style = None
    try:
        if not isinstance(yaml.safe_load(data), str):
            style = '"'
    except Exception:
        style = '"'
    return dumper.represent_scalar('tag:yaml.org,2002:str', data, style=style)


yaml.SafeDumper.add_representer(str, _quote_ambiguous)


class _Quoted(str):
    """A string that must always be emitted in quotes."""


def _quote_always(dumper, data):
    return dumper.represent_scalar('tag:yaml.org,2002:str', data, style='"')


yaml.SafeDumper.add_representer(_Quoted, _quote_always)


def secret():
    if os.path.exists(L.SECRET_FILE):
        with open(L.SECRET_FILE, encoding='utf-8') as f:
            return f.read().strip()
    import base64
    s = base64.urlsafe_b64encode(os.urandom(24)).decode().rstrip('=')
    L.write_text(L.SECRET_FILE, s, 0o600)
    return s


def _pure_ip(value):
    """Return a bare IP for default-nameserver (Mihomo requires a pure IP)."""
    text = str(value or '').strip()
    if text.startswith('[') and ']' in text:
        text = text[1:text.index(']')]
    elif text.count(':') == 1:
        text = text.split(':', 1)[0]
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        return '77.88.8.8'


def _doh(remote):
    text = str(remote or '').strip()
    if '://' in text:
        return text if '#' in text else text + '#proxy'
    if text.count(':') > 1 and not text.startswith('['):
        text = '[%s]' % text
    return 'https://%s/dns-query#proxy' % text


def build_proxy(e):
    p = {
        'name': e['tag'],
        'type': 'vless',
        'server': e['server'],
        'port': int(e['port']),
        'uuid': e['uuid'],
        'udp': True,
        'packet-encoding': 'xudp',
    }
    if e.get('flow'):
        p['flow'] = e['flow']

    sec = e.get('security') or 'none'
    if sec in ('reality', 'tls'):
        p['tls'] = True
        p['servername'] = e.get('sni') or e['server']
        if e.get('fp'):
            p['client-fingerprint'] = e['fp']
        if e.get('alpn'):
            p['alpn'] = [a for a in e['alpn'].split(',') if a]
        if sec == 'reality':
            reality = {
                'public-key': e.get('pbk', ''),
                'short-id': _Quoted(e.get('sid', '')),
            }
            # Modern Xray REALITY servers expect the hybrid
            # X25519MLKEM768 key share. Providers can opt out with
            # support-x25519mlkem768=0 in the URI.
            if e.get('support_x25519') is not False:
                reality['support-x25519mlkem768'] = True
            p['reality-opts'] = reality

    net = e.get('network') or 'tcp'
    if net == 'grpc':
        p['network'] = 'grpc'
        service = e.get('service_name') or ''
        if not service:
            # Xray serves an empty gRPC service name at "//Tun"; Mihomo would
            # otherwise fall back to "GunService" and the handshake fails.
            service = '//Tun'
        p['grpc-opts'] = {'grpc-service-name': service}
    elif net == 'ws':
        p['network'] = 'ws'
        p['ws-opts'] = {
            'path': e.get('path') or '/',
            'headers': {'Host': e.get('host') or ''},
        }
    elif net == 'httpupgrade':
        p['network'] = 'ws'
        p['ws-opts'] = {
            'path': e.get('path') or '/',
            'headers': {'Host': e.get('host') or ''},
            'v2ray-http-upgrade': True,
        }
    elif net == 'http':
        p['network'] = 'http'
        p['http-opts'] = {
            'path': [e.get('path') or '/'],
            'headers': {'Host': [e.get('host') or '']},
        }
    elif net == 'xhttp':
        opts = {
            'path': e.get('path') or '/',
            'host': e.get('host') or '',
        }
        if e.get('mode'):
            opts['mode'] = e['mode']
        if e.get('x_padding_bytes'):
            opts['x-padding-bytes'] = str(e['x_padding_bytes'])
        p['network'] = 'xhttp'
        p['xhttp-opts'] = opts
    return p


# meta-rules-dat names some country sets differently from the usual code.
GEOSITE_ALIAS = {'ru': 'category-ru'}


def _provider(tag, kind, code):
    path = GEOSITE_ALIAS.get(code, code) if kind == 'geosite' else code
    return {
        'type': 'http',
        'behavior': 'domain' if kind == 'geosite' else 'ipcidr',
        'format': 'mrs',
        'url': ('https://raw.githubusercontent.com/MetaCubeX/'
                'meta-rules-dat/meta/geo/%s/%s.mrs' % (kind, path)),
        'path': os.path.join(RULES_DIR, tag + '.mrs'),
        'interval': 86400,
    }


def _target(action):
    if action == 'direct':
        return 'DIRECT'
    if action == 'block':
        return 'REJECT'
    return 'proxy'


def _ip_rule(value, action):
    kind = 'IP-CIDR6' if ':' in str(value) else 'IP-CIDR'
    return '%s,%s,%s,no-resolve' % (kind, value, action)


def build_rules(routes, direct_ips, direct_domains):
    """Translate routes.json into Mihomo rules and rule-providers."""
    rules = []
    providers = {}

    # The proxy servers themselves must never be sent through the tunnel.
    for cidr in sorted(direct_ips):
        rules.append(_ip_rule(cidr, 'DIRECT'))
    for host in sorted(direct_domains):
        rules.append('DOMAIN,%s,DIRECT' % host)
    if routes['bypass_private']:
        rules.append('GEOIP,LAN,DIRECT,no-resolve')

    def add_set(kind, code):
        tag = '%s-%s' % (kind, code)
        if tag not in providers:
            providers[tag] = _provider(tag, kind, code)
        return tag

    for r in routes.get('rules') or []:
        if not r.get('enabled', True):
            continue
        kind = r['type']
        action = _target(r.get('action') or 'proxy')
        if kind == 'geosite':
            for v in r['values']:
                rules.append('RULE-SET,%s,%s' % (add_set(kind, v), action))
        elif kind == 'geoip':
            for v in r['values']:
                rules.append('RULE-SET,%s,%s,no-resolve' %
                             (add_set(kind, v), action))
        elif kind == 'port':
            for v in r['values']:
                rules.append('DST-PORT,%s,%s' % (v, action))
        elif kind == 'port_range':
            for v in r['values']:
                lo, _, hi = v.partition(':')
                rules.append('DST-PORT,%s,%s' % (
                    '%s-%s' % (lo, hi or lo) if hi else lo, action))
        elif kind == 'domain':
            for v in r['values']:
                rules.append('DOMAIN,%s,%s' % (v, action))
        elif kind == 'domain_suffix':
            for v in r['values']:
                rules.append('DOMAIN-SUFFIX,%s,%s' % (v.lstrip('.'), action))
        elif kind == 'domain_keyword':
            for v in r['values']:
                rules.append('DOMAIN-KEYWORD,%s,%s' % (v, action))
        elif kind == 'domain_regex':
            for v in r['values']:
                rules.append('DOMAIN-REGEX,%s,%s' % (v, action))
        elif kind == 'ip_cidr':
            for v in r['values']:
                rules.append(_ip_rule(v, action))
        elif kind == 'process_name':
            for v in r['values']:
                rules.append('PROCESS-NAME,%s,%s' % (v, action))
        elif kind == 'process_path':
            for v in r['values']:
                rules.append('PROCESS-PATH,%s,%s' % (v, action))

    if routes.get('bypass_ru'):
        for suffix in L.RU_DOMAIN_SUFFIXES:
            rules.append('DOMAIN-SUFFIX,%s,DIRECT' % suffix.lstrip('.'))
        rules.append('RULE-SET,%s,DIRECT' % add_set('geosite', 'ru'))
        rules.append('RULE-SET,%s,DIRECT,no-resolve' % add_set('geoip', 'ru'))

    rules.append('MATCH,%s' % _target(routes.get('default_outbound')))
    return rules, providers


def build_dns(routes, direct_domains):
    local = routes['dns_local']
    local_ip = _pure_ip(local)
    policies = {}

    def local_policy(key):
        if key and key not in policies:
            policies[key] = local

    for host in direct_domains:
        local_policy(host)

    for r in routes.get('rules') or []:
        if not r.get('enabled', True) or r.get('action') != 'direct':
            continue
        kind = r['type']
        if kind in ('domain', 'domain_suffix'):
            for v in r['values']:
                local_policy(v if kind == 'domain' else '+.' + v.lstrip('.'))
        elif kind == 'geosite':
            for v in r['values']:
                local_policy('rule-set:geosite-' + v)
    if routes.get('bypass_ru') and routes.get('dns_ru_local'):
        for suffix in L.RU_DOMAIN_SUFFIXES:
            local_policy('+.' + suffix.lstrip('.'))
        local_policy('rule-set:geosite-ru')

    if routes.get('default_outbound') == 'direct':
        nameserver = [local]
    else:
        nameserver = [_doh(routes['dns_remote'])]

    return {
        'enable': True,
        'ipv6': True,
        'enhanced-mode': 'redir-host',
        'listen': '127.0.0.1:1053',
        'use-hosts': True,
        'use-system-hosts': True,
        'default-nameserver': [local_ip],
        'nameserver': nameserver,
        'proxy-server-nameserver': [local_ip],
        'nameserver-policy': policies,
    }


def build(refresh=False, do_check=True):
    subs, state = L.load_state()
    errors = []
    dirty = False

    if refresh:
        res = L.refresh_all(subs)
        errors += [f"{x['title']}: {x['error']}" for x in res['errors']]
        dirty = True
    else:
        # fetch only subscriptions that have never been downloaded
        for sub in subs:
            if sub.get('enabled', True) and not sub.get('configs'):
                try:
                    L.refresh_sub(sub)
                    dirty = True
                except Exception as e:
                    errors.append(f"{sub.get('title') or sub.get('url')}: {e}")
    # Do not rewrite subscriptions.json unless we actually changed it: the
    # web panel may edit it concurrently (it has its own lock).
    if dirty:
        L.save_subs(subs)

    entries = L.collect(subs, state)
    active = L.effective(entries)
    if not active:
        raise RuntimeError('нет доступных конфигов: включите хотя бы один '
                           'поддерживаемый узел (tcp/grpc/ws/xhttp)')

    nodes = [build_proxy(e) for e in active]
    tags = [n['name'] for n in nodes]

    pin = ''
    try:
        pin = open(L.PIN).read().strip()
    except Exception:
        pass
    if pin not in tags:
        pin = ''
    default = pin if pin else 'auto'

    direct_ips, direct_domains = [], []
    for e in active:
        host = e['server']
        try:
            ip = ipaddress.ip_address(host)
            cidr = f'{ip}/32' if ip.version == 4 else f'{ip}/128'
            if cidr not in direct_ips:
                direct_ips.append(cidr)
        except ValueError:
            if host not in direct_domains:
                direct_domains.append(host)

    routes = L.load_routes()
    rules, providers = build_rules(routes, direct_ips, direct_domains)
    dns = build_dns(routes, direct_domains)

    if pin:
        order = [pin, 'auto'] + [t for t in tags if t != pin]
    else:
        order = ['auto'] + tags

    settings = L.load_settings()
    cfg = {
        'log-level': 'warning',
        'ipv6': True,
        'mode': 'rule',
        'routing-mark': MARK,
        'external-controller': CONTROLLER,
        'secret': secret(),
        'tun': {
            'enable': True,
            'device': 'tun0',
            'stack': 'gvisor',
            'mtu': 1500,
            'auto-route': True,
            'auto-detect-interface': True,
            'dns-hijack': ['any:53'],
        },
        'dns': dns,
        'sniffer': {
            'enable': True,
            'force-dns-mapping': True,
            'parse-pure-ip': True,
            'override-destination': False,
            'sniff': {
                'HTTP': {'ports': [80, '8080-8880']},
                'TLS': {'ports': [443, 8443]},
                'QUIC': {'ports': [443, 8443]},
            },
        },
        'proxies': nodes,
        'proxy-groups': [
            {'name': 'proxy', 'type': 'select', 'proxies': order},
            {'name': 'auto', 'type': 'url-test', 'proxies': tags,
             'url': 'https://api.telegram.org',
             'interval': int(settings['auto_interval']),
             'tolerance': int(settings['auto_tolerance']),
             'lazy': False},
        ],
        'rules': rules,
        'rule-providers': providers,
        'profile': {'store-selected': True},
    }

    os.makedirs(HOME, mode=0o700, exist_ok=True)
    os.makedirs(RULES_DIR, mode=0o700, exist_ok=True)

    fd = None
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(
            prefix='.config.yaml.', suffix='.tmp',
            dir=os.path.dirname(L.CFG) or '.')
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            fd = None
            yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False,
                           default_flow_style=False, width=4096)
            f.flush()
            os.fsync(f.fileno())

        if do_check and os.path.exists(MIHOMO):
            r = subprocess.run([MIHOMO, '-t', '-d', HOME, '-f', tmp],
                               capture_output=True, text=True, timeout=90)
            if r.returncode:
                raise RuntimeError('mihomo check: ' +
                                   (r.stderr or r.stdout).strip()[:800])
        os.replace(tmp, L.CFG)
        tmp = None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    fp = L.fingerprint(entries)
    L.save_applied(fp, tags, default, subs, state, routes)

    skipped = []
    for e in entries:
        if not e['supported']:
            skipped.append({'id': e['id'], 'name': e['name'],
                            'reason': f"{e['network']} не поддерживается Mihomo"})
        elif not e['sub_enabled']:
            skipped.append({'id': e['id'], 'name': e['name'],
                            'reason': 'подписка отключена'})
        elif not e['enabled']:
            skipped.append({'id': e['id'], 'name': e['name'],
                            'reason': 'узел выключен'})

    return {
        'nodes': len(nodes),
        'tags': tags,
        'default': default,
        'skipped': skipped,
        'errors': errors,
        'fingerprint': fp,
        'total': len(entries),
    }


def main():
    args = sys.argv[1:]
    refresh = '--refresh' in args
    as_json = '--json' in args
    try:
        res = build(refresh=refresh, do_check='--no-check' not in args)
    except Exception as e:
        if as_json:
            print(json.dumps({'ok': False, 'error': str(e)},
                             ensure_ascii=False))
        else:
            print('ОШИБКА: ' + str(e), file=sys.stderr)
        return 2
    if as_json:
        print(json.dumps(dict(res, ok=True), ensure_ascii=False))
        return 0
    print(f"узлов: {res['nodes']} из {res['total']}  "
          f"режим по умолчанию: {res['default']}")
    for e in L.collect(*L.load_state()):
        if not e['supported']:
            status = f"пропуск ({e['network']})"
        elif not (e['enabled'] and e['sub_enabled']):
            status = 'выключен'
        else:
            status = 'ok'
        print(f"  {e['name']:<38} {e['server']}:{e['port']:<6} "
              f"{e['network']:<10} {status}")
    for err in res['errors']:
        print('  ! ' + err)
    return 0


if __name__ == '__main__':
    sys.exit(main())
