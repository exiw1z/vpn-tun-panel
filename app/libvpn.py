#!/usr/bin/env python3
"""Shared data layer for the TUN VPN panel: subscriptions, configs, state."""
import base64
import hashlib
import http.client
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

BASE = os.environ.get('VPN_TUN_BASE', '/etc/vpn-tun')
SUBS_JSON = os.path.join(BASE, 'subscriptions.json')
SUBS_TXT = os.path.join(BASE, 'subs.txt')
CONFIGS_JSON = os.path.join(BASE, 'configs.json')
APPLIED_JSON = os.path.join(BASE, 'applied.json')
SETTINGS_JSON = os.path.join(BASE, 'settings.json')
ROUTES_JSON = os.path.join(BASE, 'routes.json')
CFG = os.path.join(BASE, 'config.yaml')
PIN = os.path.join(BASE, 'pin')
SECRET_FILE = os.path.join(BASE, 'clash-secret')

# Transports supported by the Mihomo core.
SUPPORTED = {'tcp', 'grpc', 'ws', 'http', 'httpupgrade', 'xhttp'}
NET_LABEL = {
    'tcp': 'TCP', 'grpc': 'gRPC', 'ws': 'WebSocket', 'http': 'HTTP/2',
    'httpupgrade': 'HTTPUpgrade', 'quic': 'QUIC', 'xhttp': 'XHTTP',
    'kcp': 'mKCP', 'splithttp': 'SplitHTTP',
}

CITY_RU = {
    'helsinki': 'Хельсинки', 'stockholm': 'Стокгольм',
    'warsaw': 'Варшава', 'frankfurt': 'Франкфурт', 'berlin': 'Берлин',
    'paris': 'Париж', 'london': 'Лондон', 'tallinn': 'Таллин',
    'vilnius': 'Вильнюс', 'moscow': 'Москва', 'omsk': 'Омск',
    'spb': 'Санкт-Петербург', 'petersburg': 'Санкт-Петербург',
    'kiev': 'Киев', 'kyiv': 'Киев', 'istanbul': 'Стамбул',
    'tokyo': 'Токио', 'singapore': 'Сингапур', 'dubai': 'Дубай',
    'newyork': 'Нью-Йорк', 'losangeles': 'Лос-Анджелес',
}
CITY_CC = {
    'Хельсинки': 'FI',
    'Стокгольм': 'SE', 'Варшава': 'PL', 'Франкфурт': 'DE', 'Берлин': 'DE',
    'Париж': 'FR', 'Лондон': 'GB', 'Таллин': 'EE', 'Вильнюс': 'LT',
    'Москва': 'RU', 'Омск': 'RU', 'Санкт-Петербург': 'RU', 'Киев': 'UA',
    'Стамбул': 'TR', 'Токио': 'JP', 'Сингапур': 'SG', 'Дубай': 'AE',
    'Нью-Йорк': 'US', 'Лос-Анджелес': 'US',
}
# Optional server-IP -> city map for nodes whose name is just an IP.
# Put it into /etc/vpn-tun/cities.json, e.g. {"203.0.113.10": "Париж"}.
# The file is optional and stays outside of the repository.
KNOWN_HOSTS = {}
try:
    with open(os.path.join(BASE, 'cities.json'), encoding='utf-8') as _f:
        _known = json.load(_f)
    if isinstance(_known, dict):
        KNOWN_HOSTS = {str(k): str(v) for k, v in _known.items()}
except Exception:
    pass

MAX_SUB_BYTES = 2 * 1024 * 1024
MAX_SUB_URI = 8192
MAX_SUB_URL = 4096
RESERVED_TAGS = {'proxy', 'auto', 'direct', 'block'}
ALLOW_PRIVATE_SUBS = os.environ.get('VPN_TUN_ALLOW_PRIVATE_SUBS') == '1'
ALLOW_PRIVATE_NODES = os.environ.get('VPN_TUN_ALLOW_PRIVATE_NODES') == '1'


def _parse_http_target(url):
    """Validate a subscription URL and return its ASCII host and port."""
    if not isinstance(url, str) or not url or len(url) > MAX_SUB_URL:
        raise ValueError('некорректная длина URL')
    if any(ord(ch) < 0x20 or ord(ch) == 0x7f or ch.isspace()
           for ch in url):
        raise ValueError('в URL есть пробелы или управляющие символы')
    try:
        p = urllib.parse.urlparse(url)
    except ValueError:
        raise ValueError('некорректный URL')
    if p.scheme not in ('http', 'https'):
        raise ValueError('разрешены только http:// и https://')
    if not p.hostname:
        raise ValueError('в URL нет хоста')
    try:
        port = p.port or (443 if p.scheme == 'https' else 80)
    except ValueError:
        raise ValueError('некорректный порт')
    if not 1 <= port <= 65535:
        raise ValueError('некорректный порт')
    host = p.hostname
    if '%' in host:
        raise ValueError('зона IPv6 в URL не допускается')
    try:
        ascii_host = str(ipaddress.ip_address(host))
    except ValueError:
        try:
            ascii_host = host.encode('idna').decode('ascii').lower()
        except (UnicodeError, ValueError):
            raise ValueError('некорректное имя хоста')
        if len(ascii_host) > 253:
            raise ValueError('слишком длинное имя хоста')
    return p, p.scheme, ascii_host, port


def _resolve_target(host, port):
    """Resolve a host once and reject non-global addresses (SSRF guard)."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise ValueError('не удалось разрешить хост: %s' % e)
    addrs = []
    for info in infos:
        addr = str(info[4][0]).split('%', 1)[0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if not ALLOW_PRIVATE_SUBS and not ip.is_global:
            raise ValueError('адрес %s не разрешён' % ip)
        if addr not in addrs:
            addrs.append(addr)
    if not addrs:
        raise ValueError('хост не вернул ни одного адреса')
    return addrs


def validate_sub_url(url):
    """Reject non-http(s) and non-public targets (basic SSRF guard)."""
    _p, _scheme, host, port = _parse_http_target(url)
    if not ALLOW_PRIVATE_SUBS:
        _resolve_target(host, port)
    return url


def now():
    return time.time()


def read_json(path, default=None):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return default if default is not None else {}


def write_bytes(path, data, mode=0o600):
    """Atomically write bytes with restrictive permissions from the start."""
    if isinstance(data, str):
        data = data.encode('utf-8')
    directory = os.path.dirname(path) or '.'
    fd = None
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(
            prefix='.' + os.path.basename(path) + '.', suffix='.tmp',
            dir=directory)
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb') as f:
            fd = None
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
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


def write_text(path, text, mode=0o600):
    write_bytes(path, (text or '').encode('utf-8'), mode)


def write_json(path, obj, mode=0o600):
    text = json.dumps(obj, ensure_ascii=False, indent=2) + '\n'
    write_text(path, text, mode)


def slug(s):
    s = ''.join(ch if (ch.isalnum() or ch in '-') else '-' for ch in str(s).lower())
    s = '-'.join(p for p in s.split('-') if p)
    return s[:48] or 'node'


def flag_cc(text):
    cps = [ord(c) for c in text if 0x1F1E6 <= ord(c) <= 0x1F1FF]
    if len(cps) >= 2:
        return (chr(ord('A') + cps[0] - 0x1F1E6) +
                chr(ord('A') + cps[1] - 0x1F1E6))
    return ''


def clean_name(text):
    # drop emoji / pictographs, keep readable words
    out = ''.join(ch for ch in str(text) if ord(ch) < 0x1F000)
    return re.sub(r'\s+', ' ', out).strip(' -·|')

def city_of(name):
    text = clean_name(name)
    if not text:
        return '', ''
    m = re.match(r'([A-Za-zА-Яа-яЁё][\w.-]*)', text)
    token = m.group(1) if m else ''
    key = token.lower().strip('.')
    ru = CITY_RU.get(key) or CITY_RU.get(key.replace('-', '')) or token
    cc = CITY_CC.get(ru, '')
    return ru, cc


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, pinned_ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self):
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPConnection):
    default_port = http.client.HTTPS_PORT

    def __init__(self, host, port, pinned_ip, context, timeout):
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip
        self._context = context

    def connect(self):
        raw = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(
                raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def _fetch_once(url, timeout):
    """Fetch a URL with DNS pinned to the validated address on each hop."""
    ctx = ssl.create_default_context()
    current = url
    for _hop in range(6):
        p, scheme, host, port = _parse_http_target(current)
        addrs = _resolve_target(host, port)
        path = p.path or '/'
        if p.query:
            path += '?' + p.query
        headers = {
            'User-Agent': 'v2rayNG/1.8.5',
            'Accept': '*/*',
            'Connection': 'close',
        }
        if p.username is not None:
            userinfo = (urllib.parse.unquote(p.username) + ':' +
                        urllib.parse.unquote(p.password or ''))
            headers['Authorization'] = 'Basic ' + base64.b64encode(
                userinfo.encode('utf-8')).decode('ascii')
        last_err = None
        redirect_to = None
        for ip in addrs:
            if scheme == 'https':
                conn = _PinnedHTTPSConnection(host, port, ip, ctx, timeout)
            else:
                conn = _PinnedHTTPConnection(host, port, ip, timeout)
            try:
                conn.request('GET', path, headers=headers)
                r = conn.getresponse()
                if r.status in (301, 302, 303, 307, 308):
                    loc = r.getheader('Location')
                    r.read(4096)
                    if not loc:
                        raise urllib.error.HTTPError(
                            current, r.status, r.reason or 'redirect',
                            r.headers, io.BytesIO(b''))
                    redirect_to = urllib.parse.urljoin(current, loc)
                    break
                if not 200 <= r.status < 300:
                    body = r.read(65536)
                    raise urllib.error.HTTPError(
                        current, r.status, r.reason or 'HTTP error',
                        r.headers, io.BytesIO(body))
                return r.read(MAX_SUB_BYTES + 1)
            except urllib.error.HTTPError:
                raise
            except ssl.SSLCertVerificationError:
                raise
            except (ssl.SSLError, OSError,
                    http.client.HTTPException) as e:
                last_err = e
                continue
            finally:
                conn.close()
        if redirect_to is not None:
            current = redirect_to
            continue
        if last_err is not None:
            raise last_err
        raise ValueError('не удалось подключиться к серверу подписки')
    raise ValueError('слишком много редиректов')


def fetch_url(url, timeout=25, attempts=3):
    """Fetch a subscription, retrying brief TLS/network failures.

    Some subscription hosts accept the TCP connection and then drop the
    TLS handshake (UNEXPECTED_EOF); a fresh connection usually succeeds.
    """
    validate_sub_url(url)
    per_try = min(timeout, 10)
    last = None
    data = None
    for n in range(attempts):
        try:
            data = _fetch_once(url, per_try)
            break
        except urllib.error.HTTPError:
            raise
        except ssl.SSLCertVerificationError:
            raise
        except (ssl.SSLError, urllib.error.URLError, TimeoutError,
                ConnectionError, http.client.HTTPException) as e:
            last = e
            if n + 1 < attempts:
                time.sleep(0.6 * (n + 1))
    if data is None:
        raise last
    if len(data) > MAX_SUB_BYTES:
        raise ValueError('ответ подписки больше %d МБ' %
                         (MAX_SUB_BYTES // (1024 * 1024)))
    return data


def decode_sub(raw):
    text = raw.decode('utf-8', 'replace').strip()
    if '://' not in text:
        try:
            text = base64.b64decode(text + '=' * (-len(text) % 4)).decode(
                'utf-8', 'replace')
        except Exception:
            pass
    return text


_VLESS_NET_RE = re.compile(r'^[a-z0-9_-]{1,32}$')
_VLESS_TOKEN_RE = re.compile(r'^[A-Za-z0-9._-]{0,64}$')
_VLESS_ALPN_RE = re.compile(r'^[A-Za-z0-9._/,+-]{0,200}$')
_VLESS_PBK_RE = re.compile(r'^[A-Za-z0-9_+/=-]{0,256}$')
_VLESS_SID_RE = re.compile(r'^[A-Za-z0-9_-]{0,64}$')
_VLESS_XPAD_RE = re.compile(r'^[0-9,-]{0,32}$')
_VLESS_HOSTHDR_RE = re.compile(r'^[A-Za-z0-9._:,\-\[\]]{0,1024}$')


def _check_vless_host(host, label):
    if not host or len(host) > 253:
        raise ValueError(f'{label}: некорректный адрес')
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7f for ch in host):
        raise ValueError(f'{label}: недопустимые символы')
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if not ALLOW_PRIVATE_NODES and not ip.is_global:
            raise ValueError(f'{label}: приватный или служебный IP не разрешён')
        return str(ip)
    try:
        ascii_host = host.encode('idna').decode('ascii').lower().rstrip('.')
    except (UnicodeError, ValueError):
        raise ValueError(f'{label}: некорректное имя хоста')
    if not ascii_host or len(ascii_host) > 253:
        raise ValueError(f'{label}: некорректное имя хоста')
    if re.fullmatch(r'[0-9.]+', ascii_host):
        raise ValueError(f'{label}: некорректный IP')
    labels = ascii_host.split('.')
    if not ALLOW_PRIVATE_NODES:
        if len(labels) < 2 or ascii_host == 'localhost' \
                or ascii_host.endswith(('.localhost', '.local', '.internal',
                                        '.home.arpa', '.lan')):
            raise ValueError(f'{label}: локальное имя хоста не разрешено')
    for part in labels:
        if not part or len(part) > 63 or not re.fullmatch(
                r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', part):
            raise ValueError(f'{label}: некорректное имя хоста')
    return ascii_host


def _vless_value(value, label, max_len, pattern=None):
    text = value if isinstance(value, str) else str(value or '')
    if len(text) > max_len:
        raise ValueError(f'{label}: слишком длинное значение')
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7f for ch in text):
        raise ValueError(f'{label}: недопустимые символы')
    if text and pattern is not None and not pattern.fullmatch(text):
        raise ValueError(f'{label}: недопустимые символы')
    return text


def parse_vless(uri):
    uri = (uri or '').strip()
    if not isinstance(uri, str) or not uri.startswith('vless://'):
        raise ValueError('ссылка не vless://')
    if len(uri) > MAX_SUB_URI:
        raise ValueError('ссылка слишком длинная')
    if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in uri):
        raise ValueError('в ссылке есть управляющие символы')
    try:
        p = urllib.parse.urlparse(uri)
        hostname = p.hostname
        port = int(p.port or 0)
        username = p.username
    except (TypeError, ValueError):
        raise ValueError('некорректная ссылка vless')
    if not hostname or not 1 <= port <= 65535 or not username:
        raise ValueError('в ссылке нет адреса, порта или UUID')
    if len(username) > 64:
        raise ValueError('некорректный UUID')
    try:
        uid = str(uuid.UUID(urllib.parse.unquote(username)))
    except (ValueError, AttributeError):
        raise ValueError('некорректный UUID')
    q = dict(urllib.parse.parse_qsl(p.query, keep_blank_values=True))
    server = _check_vless_host(hostname, 'сервер')
    net = _vless_value((q.get('type') or 'tcp').lower(), 'type', 32,
                       _VLESS_NET_RE).lower()
    if not net:
        net = 'tcp'
    sec = _vless_value((q.get('security') or 'none').lower(), 'security', 32,
                       _VLESS_NET_RE).lower()
    if not sec:
        sec = 'none'
    raw_name = urllib.parse.unquote(p.fragment or '')
    name = ''.join(ch for ch in raw_name
                   if ord(ch) >= 0x20 and ord(ch) != 0x7f)[:200].strip()
    city, cc = city_of(name)
    # XHTTP carries extra transport settings either as query fields or as a
    # JSON blob in "extra" (the format used by modern v2ray clients).
    extra = {}
    if q.get('extra'):
        try:
            data = json.loads(q['extra'])
            if isinstance(data, dict):
                extra = data
        except Exception:
            extra = {}
    mode = q.get('mode', '') or str(extra.get('mode') or '')
    x_padding = (q.get('x_padding_bytes', '') or
                 str(extra.get('xPaddingBytes') or ''))
    x25519 = q.get('support-x25519mlkem768')
    x25519 = (None if x25519 is None
              else x25519.lower() in ('1', 'true', 'yes', 'on'))
    sni = _vless_value(q.get('sni', '') or '', 'sni', 255)
    if sni:
        sni = _check_vless_host(sni, 'sni')
    fp = _vless_value(q.get('fp', '') or '', 'fp', 64, _VLESS_TOKEN_RE)
    alpn = _vless_value(q.get('alpn', '') or '', 'alpn', 200,
                        _VLESS_ALPN_RE)
    pbk = _vless_value(q.get('pbk', '') or '', 'pbk', 256, _VLESS_PBK_RE)
    sid = _vless_value(q.get('sid', '') or '', 'sid', 64, _VLESS_SID_RE)
    flow = _vless_value(q.get('flow', '') or '', 'flow', 64,
                        _VLESS_TOKEN_RE)
    service_name = _vless_value(q.get('serviceName', '') or '',
                                'serviceName', 255)
    path = _vless_value(q.get('path', '') or '', 'path', 2048)
    host = _vless_value(q.get('host', '') or '', 'host', 1024,
                        _VLESS_HOSTHDR_RE)
    mode = _vless_value(mode, 'mode', 32, _VLESS_TOKEN_RE)
    x_padding = _vless_value(x_padding, 'x_padding_bytes', 32,
                             _VLESS_XPAD_RE)
    return {
        'uri': uri,
        'server': server,
        'port': port,
        'uuid': uid,
        'network': net,
        'security': sec,
        'sni': sni,
        'fp': fp,
        'alpn': alpn,
        'pbk': pbk,
        'sid': sid,
        'flow': flow,
        'service_name': service_name,
        'path': path,
        'host': host,
        'mode': mode,
        'x_padding_bytes': x_padding,
        'support_x25519': x25519,
        'name': name or f'{server}:{port}',
        'city': city,
        'cc': cc or flag_cc(name),
        'supported': net in SUPPORTED,
    }


def _config_key(parsed):
    return '|'.join([parsed.get('server', ''),
                     str(parsed.get('port', '')),
                     parsed.get('network', ''),
                     parsed.get('security', ''),
                     parsed.get('sni', ''),
                     parsed.get('path', ''),
                     parsed.get('host', ''),
                     parsed.get('service_name', '')])


def config_id(sub_id, parsed):
    """Stable id that distinguishes CDN nodes sharing IP:port.

    UUID is deliberately not included: providers rotate it, and the
    override (enabled/name) should survive that rotation.
    """
    raw = str(sub_id) + '|' + _config_key(parsed)
    return hashlib.sha1(raw.encode()).hexdigest()[:12]


def legacy_config_id(sub_id, parsed):
    """Old id scheme, used to adopt overrides saved before the upgrade."""
    raw = '|'.join([str(sub_id), parsed['server'], str(parsed['port']),
                    parsed['network'], parsed['security']])
    return hashlib.sha1(raw.encode()).hexdigest()[:12]


def manual_id(uri):
    return hashlib.sha1(uri.encode()).hexdigest()[:12]


def _sub_default_title(url):
    try:
        host = urllib.parse.urlparse(url).hostname or ''
    except Exception:
        host = ''
    return KNOWN_HOSTS.get(host, '')


def new_sub(url, title=''):
    return {
        'id': 'sub-' + hashlib.sha1(url.encode()).hexdigest()[:8],
        'title': title or _sub_default_title(url),
        'url': url,
        'enabled': True,
        'configs': [],
        'last_fetch': 0,
        'last_error': '',
        'created': now(),
    }


_new_sub = new_sub


def load_subs():
    data = read_json(SUBS_JSON, None)
    if not data:
        urls = []
        try:
            with open(SUBS_TXT, encoding='utf-8') as f:
                urls = [l.strip() for l in f
                        if l.strip() and not l.strip().startswith('#')]
        except Exception:
            pass
        data = {'version': 1, 'subscriptions': [_new_sub(u) for u in urls]}
        write_json(SUBS_JSON, data)
        sync_subs_txt(data['subscriptions'])
    subs = data.get('subscriptions') or []
    for sub in subs:
        sub.setdefault('id', 'sub-' + hashlib.sha1(
            sub.get('url', '').encode()).hexdigest()[:8])
        sub.setdefault('title', '')
        sub.setdefault('enabled', True)
        sub.setdefault('configs', [])
        sub.setdefault('last_fetch', 0)
        sub.setdefault('last_error', '')
        sub.setdefault('created', now())
    return subs


def save_subs(subs):
    write_json(SUBS_JSON, {'version': 1, 'subscriptions': subs})
    sync_subs_txt(subs)


def sync_subs_txt(subs):
    lines = [s['url'] for s in subs if s.get('enabled', True) and s.get('url')]
    write_text(SUBS_TXT, '\n'.join(lines) + ('\n' if lines else ''), 0o600)


def load_cfgstate():
    st = read_json(CONFIGS_JSON, None)
    if not isinstance(st, dict):
        st = {}
    st.setdefault('version', 1)
    st.setdefault('overrides', {})
    st.setdefault('manual', [])
    if not isinstance(st['overrides'], dict):
        st['overrides'] = {}
    if not isinstance(st['manual'], list):
        st['manual'] = []
    return st


def save_cfgstate(st):
    write_json(CONFIGS_JSON, st)


def load_state():
    return load_subs(), load_cfgstate()


def save_state(subs, st):
    save_subs(subs)
    save_cfgstate(st)


def _sub_error_text(e):
    raw = str(e) or e.__class__.__name__
    if 'UNEXPECTED_EOF' in raw or isinstance(e, ssl.SSLEOFError):
        return ('сервер подписки оборвал TLS-соединение '
                '(возможно, он перегружен)')
    if isinstance(e, urllib.error.HTTPError):
        return 'сервер подписки ответил HTTP %d' % e.code
    if isinstance(e, ssl.SSLCertVerificationError):
        return 'не удалось проверить сертификат сервера подписки'
    if 'timed out' in raw or isinstance(e, TimeoutError):
        return 'сервер подписки не ответил вовремя'
    return raw


def refresh_sub(sub, timeout=25):
    url = sub.get('url', '')
    try:
        if not url.startswith(('http://', 'https://')):
            raise ValueError('неверный URL')
        text = decode_sub(fetch_url(url, timeout=timeout))
        uris = []
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith('vless://'):
                continue
            if len(line) > MAX_SUB_URI or line in uris:
                continue
            uris.append(line)
            if len(uris) >= 500:
                break
        valid = []
        for u in uris:
            try:
                parse_vless(u)
            except Exception:
                # Skip a single broken line instead of discarding the
                # whole subscription.
                continue
            valid.append(u)
        if not valid:
            raise ValueError('в подписке не найдено корректных vless-конфигов')
        sub['configs'] = valid
        sub['last_fetch'] = now()
        sub['last_error'] = ''
        if not sub.get('title'):
            for u in valid:
                city, _ = city_of(parse_vless(u)['name'])
                if city:
                    sub['title'] = city
                    break
        return len(sub['configs'])
    except Exception as e:
        msg = _sub_error_text(e)
        if sub.get('configs'):
            msg += '; используются конфиги с прошлого обновления'
        sub['last_error'] = msg[:300]
        sub['last_fetch'] = now()
        raise RuntimeError(msg)


def refresh_all(subs, only=None, timeout=25):
    result = {'updated': 0, 'errors': []}
    for sub in subs:
        if only and sub.get('id') != only:
            continue
        if not sub.get('url'):
            continue
        try:
            refresh_sub(sub, timeout=timeout)
            result['updated'] += 1
        except Exception as e:
            result['errors'].append({'id': sub.get('id'),
                                     'title': sub.get('title') or sub.get('url'),
                                     'error': str(e)})
    return result


def _unique_tag(base, used):
    tag = slug(base)
    if tag not in used:
        used.add(tag)
        return tag
    i = 2
    while f'{tag}-{i}' in used:
        i += 1
    tag = f'{tag}-{i}'
    used.add(tag)
    return tag


def collect(subs, state):
    """All configs (including unsupported/disabled) with stable ids and tags."""
    overrides = state.get('overrides') or {}
    used = set(RESERVED_TAGS)
    out = []
    for sub in subs:
        sub_enabled = bool(sub.get('enabled', True))
        for uri in sub.get('configs') or []:
            try:
                p = parse_vless(uri)
            except Exception:
                continue
            cid = config_id(sub.get('id'), p)
            ov = overrides.get(cid) or {}
            if not ov:
                legacy = legacy_config_id(sub.get('id'), p)
                if legacy != cid:
                    ov = overrides.get(legacy) or {}
            name = (ov.get('name') or p['name'] or
                    f"{p['server']}:{p['port']}").strip()
            enabled = bool(ov.get('enabled', True))
            tag = _unique_tag(p['name'], used) if p['supported'] else ''
            out.append(dict(p, id=cid, tag=tag, name=name, enabled=enabled,
                            custom_name=bool(ov.get('name')),
                            sub_id=sub.get('id'), sub_title=sub.get('title') or '',
                            sub_enabled=sub_enabled, source='sub'))
    for m in state.get('manual') or []:
        try:
            p = parse_vless(m.get('uri', ''))
        except Exception:
            continue
        cid = m.get('id') or manual_id(p['uri'])
        ov = overrides.get(cid) or {}
        name = (ov.get('name') or m.get('name') or p['name'] or
                f"{p['server']}:{p['port']}").strip()
        enabled = bool(ov.get('enabled', True))
        tag = _unique_tag(f"m-{p['server']}-{p['port']}-{p['network']}",
                          used) if p['supported'] else ''
        out.append(dict(p, id=cid, tag=tag, name=name, enabled=enabled,
                        custom_name=bool(ov.get('name')),
                        sub_id=None, sub_title='Вручную', sub_enabled=True,
                        source='manual', created=m.get('created')))
    return out


def effective(entries):
    return [e for e in entries
            if e['supported'] and e['enabled'] and e['sub_enabled']]


def fingerprint(entries):
    keys = ('tag', 'server', 'port', 'uuid', 'network', 'security', 'sni',
            'fp', 'pbk', 'sid', 'flow', 'service_name', 'path', 'host',
            'mode', 'x_padding_bytes', 'support_x25519')
    payload = [{k: e.get(k, '') for k in keys} for e in effective(entries)]
    return hashlib.sha256(json.dumps(
        payload, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def load_applied():
    return read_json(APPLIED_JSON, {})


def save_applied(fp, tags, default, subs=None, state=None, routes=None):
    rts = routes if routes is not None else load_routes()
    data = {
        'fingerprint': fp, 'tags': tags, 'default': default,
        'routes_hash': routes_hash(rts),
        'generated_at': now(),
    }
    if subs is not None and state is not None:
        # Snapshot of the exact data behind config.yaml, so the panel can
        # undo pending changes without guessing.
        data['state'] = {'subscriptions': subs, 'configs': state,
                         'routes': rts}
    write_json(APPLIED_JSON, data)


def save_applied_state(subs, state):
    data = load_applied()
    data['state'] = {'subscriptions': subs, 'configs': state}
    write_json(APPLIED_JSON, data)


def pending(entries):
    applied = load_applied()
    if not applied:
        # Fresh installation: nothing has been applied yet, so there is
        # nothing to apply until the first usable config appears.  Without
        # this check the panel shows the "unsaved changes" banner right
        # after install, when both the applied state and the node list are
        # still empty.
        return bool(effective(entries))
    if fingerprint(entries) != (applied.get('fingerprint') or ''):
        return True
    stored = applied.get('routes_hash')
    if stored is None:
        # Applied before routing settings existed: regenerate once so the
        # snapshot includes them.
        return True
    return routes_hash() != stored


DEFAULT_SETTINGS = {
    # How often Mihomo url-test re-measures delays and may switch nodes.
    'auto_interval': 600,
    # Switch only when the best node is at least this many ms faster.
    'auto_tolerance': 50,
    # Automatically rebuild + restart the tunnel after a background
    # subscription refresh, so the panel never stays "pending".
    'auto_apply': True,
}


def load_settings():
    data = dict(DEFAULT_SETTINGS)
    raw = read_json(SETTINGS_JSON, {})
    if isinstance(raw, dict):
        data.update(raw)
    try:
        data['auto_interval'] = max(30, min(86400,
                                  int(data.get('auto_interval') or 600)))
    except (TypeError, ValueError):
        data['auto_interval'] = 600
    try:
        data['auto_tolerance'] = max(0, min(5000,
                                   int(data.get('auto_tolerance') or 50)))
    except (TypeError, ValueError):
        data['auto_tolerance'] = 50
    data['auto_apply'] = bool(data.get('auto_apply', True))
    return data


def save_settings(data):
    merged = load_settings()
    merged.update({k: v for k, v in (data or {}).items() if v is not None})
    write_json(SETTINGS_JSON, merged)


# --------------------------------------------------------------- routing

RULE_TYPES = {
    'domain': 'Домен',
    'domain_suffix': 'Суффикс домена',
    'domain_keyword': 'Ключевое слово',
    'domain_regex': 'Регэксп домена',
    'ip_cidr': 'IP / CIDR',
    'geosite': 'Geosite',
    'geoip': 'GeoIP',
    'port': 'Порт',
    'port_range': 'Диапазон портов',
    'process_name': 'Имя процесса',
    'process_path': 'Путь процесса',
}
RULE_ACTIONS = ('proxy', 'direct', 'block')
RU_DOMAIN_SUFFIXES = ['.ru', '.su', '.рф', '.xn--p1ai']
MAX_RULES = 200
MAX_RULE_VALUES = 200


def default_routes():
    return {
        'version': 1,
        'default_outbound': 'proxy',
        'bypass_private': True,
        'bypass_ru': True,
        'dns_ru_local': True,
        'dns_local': '77.88.8.8',
        'dns_remote': '1.1.1.1',
        'rules': [],
    }


def _route_values(values):
    out = []
    for v in values or []:
        v = str(v).strip()
        if v and v not in out:
            out.append(v)
    return out


def route_value_ok(kind, value):
    v = str(value or '').strip()
    if not v or len(v) > 300:
        return False
    if kind in ('domain', 'domain_suffix'):
        host = v.lstrip('.').lower()
        return bool(re.match(r'^[a-z0-9_*][a-z0-9_.-]{0,252}$', host))
    if kind == 'domain_keyword':
        return len(v) <= 100 and not any(c.isspace() for c in v)
    if kind == 'domain_regex':
        try:
            re.compile(v)
        except Exception:
            return False
        return True
    if kind == 'ip_cidr':
        try:
            ipaddress.ip_network(v, strict=False)
            return True
        except ValueError:
            return False
    if kind == 'port':
        return v.isdigit() and 1 <= int(v) <= 65535
    if kind == 'port_range':
        m = re.match(r'^(\d{1,5})(?::(\d{1,5}))?$', v)
        if not m:
            return False
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) else lo
        return 1 <= lo <= hi <= 65535
    if kind == 'geosite':
        return bool(re.match(r'^[a-z0-9][a-z0-9-]{0,63}$', v))
    if kind == 'geoip':
        return bool(re.match(r'^[a-z]{2}$', v))
    if kind == 'process_name':
        return bool(re.match(r'^[A-Za-z0-9._+-]{1,64}$', v))
    if kind == 'process_path':
        return v.startswith('/') and '\x00' not in v
    return False


def _norm_rule(raw, index=0):
    """Return a clean rule dict or None when the rule is unusable."""
    if not isinstance(raw, dict):
        return None
    kind = str(raw.get('type') or '').strip().lower()
    action = str(raw.get('action') or '').strip().lower()
    if kind not in RULE_TYPES or action not in RULE_ACTIONS:
        return None
    values = [v for v in _route_values(raw.get('values') or raw.get('value'))
              if route_value_ok(kind, v)]
    if not values:
        return None
    rid = str(raw.get('id') or '').strip()
    if not re.match(r'^r-[a-z0-9]{4,24}$', rid):
        seed = '|'.join([kind, action] + values + [str(index)])
        rid = 'r-' + hashlib.sha1(seed.encode()).hexdigest()[:10]
    name = str(raw.get('name') or '').strip()[:80] or RULE_TYPES[kind]
    return {
        'id': rid,
        'name': name,
        'type': kind,
        'values': values[:MAX_RULE_VALUES],
        'action': action,
        'enabled': bool(raw.get('enabled', True)),
    }


def _norm_dns(value, default):
    value = str(value or '').strip()
    if not value or len(value) > 253:
        return default
    if value.startswith('[') and value.endswith(']'):
        value = value[1:-1]
    if re.match(r'^[A-Za-z0-9._:-]+$', value):
        return value
    return default


def normalize_routes(raw):
    """Tolerant normalisation used when loading routes.json."""
    data = default_routes()
    if not isinstance(raw, dict):
        return data
    if raw.get('default_outbound') in ('proxy', 'direct'):
        data['default_outbound'] = raw['default_outbound']
    for key in ('bypass_private', 'bypass_ru', 'dns_ru_local'):
        if key in raw:
            data[key] = bool(raw[key])
    data['dns_local'] = _norm_dns(raw.get('dns_local'), data['dns_local'])
    data['dns_remote'] = _norm_dns(raw.get('dns_remote'), data['dns_remote'])
    rules = []
    for i, item in enumerate(raw.get('rules') or []):
        rule = _norm_rule(item, i)
        if rule and len(rules) < MAX_RULES:
            rules.append(rule)
    data['rules'] = rules
    return data


def validate_routes(raw):
    """Strict validation for the panel: raises ValueError with a message."""
    if not isinstance(raw, dict):
        raise ValueError('Ожидался объект настроек маршрутизации')
    data = default_routes()
    if raw.get('default_outbound') not in ('proxy', 'direct'):
        raise ValueError('Маршрут по умолчанию: proxy или direct')
    data['default_outbound'] = raw['default_outbound']
    for key in ('bypass_private', 'bypass_ru', 'dns_ru_local'):
        data[key] = bool(raw.get(key, data[key]))
    for key, label in (('dns_local', 'локальный DNS'),
                       ('dns_remote', 'удалённый DNS')):
        value = str(raw.get(key) or data[key]).strip()
        if value.startswith('[') and value.endswith(']'):
            value = value[1:-1]
        if not re.match(r'^[A-Za-z0-9._:-]{1,253}$', value or ''):
            raise ValueError('Некорректный адрес: %s' % label)
        data[key] = value
    rules = []
    ids = set()
    for i, item in enumerate(raw.get('rules') or []):
        if len(rules) >= MAX_RULES:
            raise ValueError('Слишком много правил (максимум %d)' % MAX_RULES)
        if not isinstance(item, dict):
            raise ValueError('Правило №%d: ожидался объект' % (i + 1))
        kind = str(item.get('type') or '').strip().lower()
        if kind not in RULE_TYPES:
            raise ValueError('Правило №%d: неизвестный тип «%s»' %
                             (i + 1, kind or '—'))
        action = str(item.get('action') or '').strip().lower()
        if action not in RULE_ACTIONS:
            raise ValueError('Правило №%d: неизвестное действие' % (i + 1))
        values = _route_values(item.get('values') or item.get('value'))
        if not values:
            raise ValueError('Правило №%d: укажите хотя бы одно значение' %
                             (i + 1))
        if len(values) > MAX_RULE_VALUES:
            raise ValueError('Правило №%d: слишком много значений' % (i + 1))
        for v in values:
            if not route_value_ok(kind, v):
                raise ValueError('Правило №%d: некорректное значение «%s»' %
                                 (i + 1, v[:80]))
        rid = str(item.get('id') or '').strip()
        if not re.match(r'^r-[a-z0-9]{4,24}$', rid) or rid in ids:
            seed = '|'.join([kind, action] + values + [str(i)])
            rid = 'r-' + hashlib.sha1(seed.encode()).hexdigest()[:10]
            n = 1
            while rid in ids:
                rid = 'r-' + hashlib.sha1(
                    (seed + '|' + str(n)).encode()).hexdigest()[:10]
                n += 1
        ids.add(rid)
        name = str(item.get('name') or '').strip()[:80]
        rules.append({
            'id': rid,
            'name': name or RULE_TYPES[kind],
            'type': kind,
            'values': values,
            'action': action,
            'enabled': bool(item.get('enabled', True)),
        })
    data['rules'] = rules
    return data


def load_routes():
    return normalize_routes(read_json(ROUTES_JSON, {}))


def save_routes(routes):
    write_json(ROUTES_JSON, normalize_routes(routes))


def routes_hash(routes=None):
    data = routes if routes is not None else load_routes()
    payload = json.dumps(normalize_routes(data), sort_keys=True,
                         ensure_ascii=False)
    return hashlib.sha256(payload.encode()).hexdigest()


def _rule_categories(routes):
    geosite, geoip = [], []
    for rule in routes.get('rules') or []:
        for v in rule.get('values') or []:
            if rule['type'] == 'geosite' and v not in geosite:
                geosite.append(v)
            if rule['type'] == 'geoip' and v not in geoip:
                geoip.append(v)
    return geosite, geoip


def _host_match(rule, host, ip):
    values = rule.get('values') or []
    kind = rule.get('type')
    if kind == 'domain':
        return host in [v.lower().lstrip('.') for v in values]
    if kind == 'domain_suffix':
        for v in values:
            suffix = v.lower().lstrip('.')
            if host == suffix or host.endswith('.' + suffix):
                return True
        return False
    if kind == 'domain_keyword':
        return any(v.lower() in host for v in values)
    if kind == 'domain_regex':
        for v in values:
            try:
                if re.search(v, host):
                    return True
            except re.error:
                continue
        return False
    if kind == 'ip_cidr' and ip is not None:
        for v in values:
            try:
                if ip in ipaddress.ip_network(v, strict=False):
                    return True
            except ValueError:
                continue
        return False
    return False


def match_route(target, routes=None, servers=()):
    """Approximate local check of which route a host takes.

    Returns {'action', 'rule', 'note'} where action is direct/proxy/block.
    Rules depending on GeoIP/Geosite/process/port cannot be evaluated
    offline and are reported through 'note'.
    """
    routes = routes or load_routes()
    target = str(target or '').strip()
    host, port = target.lower(), None
    if target.startswith('['):
        pass
    elif target.count(':') == 1:
        h, p = target.rsplit(':', 1)
        if p.isdigit():
            host, port = h.lower(), int(p)
    host = host.strip().rstrip('.')
    ip = None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    for s in servers or []:
        s = str(s or '').strip().lower()
        if s and (s == host or (ip is None and host.endswith('.' + s))):
            return {'action': 'direct', 'rule': 'Сервер подписки',
                    'note': 'адрес узла всегда идёт напрямую'}
    notes = []
    if ip is not None and not ip.is_global:
        return {'action': 'direct', 'rule': 'Локальная сеть',
                'note': 'приватные адреса идут напрямую'}
    for rule in routes.get('rules') or []:
        if not rule.get('enabled', True):
            continue
        kind = rule['type']
        matched = False
        if kind in ('port', 'port_range') and port is not None:
            for v in rule['values']:
                try:
                    if kind == 'port':
                        matched = port == int(v)
                    else:
                        lo, _, hi = v.partition(':')
                        matched = int(lo) <= port <= int(hi or lo)
                except ValueError:
                    matched = False
                if matched:
                    break
        elif kind not in ('port', 'port_range'):
            matched = _host_match(rule, host, ip)
        if matched:
            return {'action': rule['action'], 'rule': rule['name'],
                    'note': 'правило ' + RULE_TYPES.get(kind, '')}
        if kind in ('geosite', 'geoip', 'process_name', 'process_path') or \
                (kind in ('port', 'port_range') and port is None):
            notes.append(rule['name'])
    if routes.get('bypass_ru'):
        if any(host == s.lstrip('.') or host.endswith(s)
               for s in RU_DOMAIN_SUFFIXES):
            return {'action': 'direct', 'rule': 'RU-домены',
                    'note': 'российские домены идут напрямую'}
        notes.append('наборы geosite-ru/geoip-ru')
    note = ('часть правил не проверить без запуска: ' +
            ', '.join(notes[:3])) if notes else ''
    action = routes.get('default_outbound') or 'proxy'
    return {'action': action,
            'rule': 'По умолчанию',
            'note': note or ('весь остальной трафик: ' +
                             ('через VPN' if action == 'proxy'
                              else 'напрямую'))}


def public_entries(entries, with_uri=False, sub_info=None):
    keys = ('id', 'source', 'sub_id', 'sub_title', 'sub_enabled', 'name',
            'city', 'cc', 'server', 'port', 'network', 'security', 'sni',
            'supported', 'enabled', 'tag', 'service_name', 'custom_name')
    out = []
    for e in entries:
        item = {k: e.get(k) for k in keys}
        item['network_label'] = NET_LABEL.get(e['network'], e['network'].upper())
        if with_uri:
            item['uri'] = e.get('uri')
        if sub_info:
            item['sub_title'] = sub_info.get(e.get('sub_id'), e.get('sub_title') or '')
        out.append(item)
    return out
