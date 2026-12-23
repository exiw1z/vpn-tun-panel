#!/usr/bin/env python3
"""VPN TUN web panel.

Stdlib-only HTTPS server with session auth, user management,
subscription/config management and Mihomo controls.
"""
import base64
import hashlib
import hmac
import http.cookies
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.environ.get('VPN_TUN_BASE', '/etc/vpn-tun')
os.environ['VPN_TUN_BASE'] = BASE
sys.path.insert(0, BASE)
import libvpn as L  # noqa: E402

PORT = int(os.environ.get('VPN_TUN_PORT', '60001'))
BIND = os.environ.get('VPN_TUN_BIND', '0.0.0.0')
SVC = os.environ.get('VPN_TUN_SVC', 'vpn-tun')
CERT = os.environ.get('VPN_TUN_CERT', '/etc/vpn-tun/certs/fullchain.pem')
KEY = os.environ.get('VPN_TUN_KEY', '/etc/vpn-tun/certs/privkey.pem')
DRY = os.environ.get('VPN_TUN_DRY') == '1'
STATIC = os.path.join(BASE, 'static')
TEMPLATES = os.path.join(BASE, 'templates')
CLASH = os.environ.get('VPN_TUN_CLASH', 'http://127.0.0.1:9090')
USERS_FILE = os.path.join(BASE, 'users.json')
RTT_FILE = os.path.join(BASE, 'rtt.json')
GEN = os.path.join(BASE, 'gen.py')
LOGIN_ATTEMPTS = 8
ACCOUNT_LOGIN_ATTEMPTS = 20
LOGIN_WINDOW = 600
SESSION_TTL = 7 * 86400
COOKIE = 'vpn_session'
AUDIT_FILE = os.path.join(BASE, 'audit.log')
AUDIT_MAX_BYTES = 2 * 1024 * 1024
AUDIT_ROTATE_KEEP = 3
MAX_THREADS = 32
HANDSHAKE_TIMEOUT = 10
REQUEST_TIMEOUT = 30

_lock = threading.Lock()
_state_lock = threading.Lock()
_apply_lock = threading.Lock()
_audit_lock = threading.Lock()
_traffic = {'ts': 0.0, 'down': 0, 'up': 0}
_ip_cache = {'ts': 0.0, 'ip': None}
_sessions = {}
_sess_lock = threading.Lock()
_fails = {}
_fail_lock = threading.Lock()
_basic_cache = {}
_basic_lock = threading.Lock()
_users_cache = {'mtime': 0, 'data': None}
_no_admin_warned = False

try:
    _out = subprocess.run(['mihomo', '-v'], capture_output=True,
                          text=True).stdout.split()
    VERSION = _out[2].lstrip('v') if len(_out) > 2 else '?'
except Exception:
    VERSION = '?'


class ApiError(Exception):
    def __init__(self, message, code=400):
        super().__init__(message)
        self.code = code


def _as_bool(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return bool(v)
    if isinstance(v, str):
        return v.strip().lower() in ('1', 'true', 'yes', 'on', 'да')
    return bool(v)


def _audit_rotate():
    for i in range(AUDIT_ROTATE_KEEP, 0, -1):
        src = f'{AUDIT_FILE}.{i - 1}' if i > 1 else AUDIT_FILE
        dst = f'{AUDIT_FILE}.{i}'
        if os.path.exists(src):
            os.replace(src, dst)
            try:
                os.chmod(dst, 0o600)
            except OSError:
                pass


def audit(user, ip, action, detail=''):
    """Append-only rotating audit trail (JSON lines, 0600)."""
    rec = {'ts': round(time.time(), 3),
           'user': (user or {}).get('login') or '-',
           'ip': ip or '',
           'action': action,
           'detail': detail}
    data = (json.dumps(rec, ensure_ascii=False) + '\n').encode('utf-8')
    with _audit_lock:
        try:
            try:
                size = os.path.getsize(AUDIT_FILE)
            except OSError:
                size = 0
            if size and size + len(data) > AUDIT_MAX_BYTES:
                _audit_rotate()
            fd = os.open(AUDIT_FILE,
                         os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.fchmod(fd, 0o600)
                view = memoryview(data)
                sent = 0
                while sent < len(data):
                    sent += os.write(fd, view[sent:])
            finally:
                os.close(fd)
        except Exception:
            pass


def _tail_file_lines(path, n):
    if n <= 0:
        return []
    try:
        with open(path, 'rb') as f:
            f.seek(0, os.SEEK_END)
            pos = f.tell()
            buf = b''
            while pos > 0 and buf.count(b'\n') <= n:
                step = min(8192, pos)
                pos -= step
                f.seek(pos)
                buf = f.read(step) + buf
        if pos > 0 and b'\n' in buf:
            buf = buf.split(b'\n', 1)[1]
        return buf.decode('utf-8', 'replace').splitlines()[-n:]
    except OSError:
        return []


def audit_tail(n=200):
    if n <= 0:
        return ''
    lines = _tail_file_lines(AUDIT_FILE, n)
    if len(lines) < n:
        for i in range(1, AUDIT_ROTATE_KEEP + 1):
            older = _tail_file_lines(f'{AUDIT_FILE}.{i}', n - len(lines))
            if older:
                lines = older + lines
            if len(lines) >= n:
                break
    lines = lines[-n:]
    return ''.join(line + '\n' for line in lines)


def _audit_detail(data):
    keys = ('id', 'login', 'name', 'title', 'role', 'enabled', 'disabled',
            'on')
    return json.dumps({k: data.get(k) for k in keys if k in data},
                      ensure_ascii=False)


def sh(*args):
    try:
        return subprocess.run(args, capture_output=True, text=True,
                              timeout=12).stdout.strip()
    except Exception:
        return ''


def read_secret():
    try:
        return open(L.SECRET_FILE, encoding='utf-8').read().strip()
    except Exception:
        return ''


def clash(path, method='GET', body=None, timeout=6):
    req = urllib.request.Request(
        CLASH + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={'Authorization': 'Bearer ' + read_secret(),
                 'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read()
        return json.loads(data) if data else None


def active():
    return sh('systemctl', 'is-active', SVC) == 'active'


def load_rtt():
    """Network RTT to each node, refreshed by vpn-rtt.timer every minute."""
    try:
        with open(RTT_FILE, encoding='utf-8') as f:
            data = json.load(f)
        if time.time() - float(data.get('updated_at') or 0) > 600:
            return {}
        rtt = data.get('rtt')
        return rtt if isinstance(rtt, dict) else {}
    except Exception:
        return {}


def ext_ip(force=False):
    now = time.time()
    if not force and _ip_cache['ip'] and now - _ip_cache['ts'] < 40:
        return _ip_cache['ip']
    ip = '—'
    try:
        r = subprocess.run(['curl', '-4', '-sS', '-m', '6',
                            'https://api.ipify.org'],
                           capture_output=True, text=True, timeout=10)
        ip = r.stdout.strip() or '—'
    except Exception:
        pass
    if ip != '—':
        _ip_cache.update(ts=now, ip=ip)
    return ip


def traffic():
    try:
        c = clash('/connections')
    except Exception:
        return None
    now = time.time()
    down, up = c.get('downloadTotal', 0), c.get('uploadTotal', 0)
    with _lock:
        dt = max(now - _traffic['ts'], 0.2) if _traffic['ts'] else 0
        if dt:
            ds = max(down - _traffic['down'], 0) / dt
            us = max(up - _traffic['up'], 0) / dt
        else:
            ds = us = 0
        _traffic.update(ts=now, down=down, up=up)
    return {'down': round(ds), 'up': round(us),
            'down_total': down, 'up_total': up,
            'conns': len(c.get('connections') or [])}


def uptime():
    pid = sh('systemctl', 'show', '-p', 'MainPID', '--value', SVC)
    if not pid or pid == '0':
        return None
    sec = sh('ps', '-o', 'etimes=', '-p', pid)
    try:
        sec = int(sec)
    except (ValueError, TypeError):
        return None
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    out = []
    if d:
        out.append(f'{d} д')
    if h or d:
        out.append(f'{h} ч')
    out.append(f'{m} мин')
    return ' '.join(out)


def _reset_caches():
    _ip_cache.update(ts=0, ip=None)
    with _lock:
        _traffic.update(ts=0.0, down=0, up=0)


def _state():
    subs = L.load_subs()
    st = L.load_cfgstate()
    entries = L.collect(subs, st)
    return subs, st, entries


def _config_state(e, mode, auto_now, on, cfg_tags):
    if not e['supported']:
        return 'unsupported'
    if not e['sub_enabled']:
        return 'suboff'
    if not e['enabled']:
        return 'disabled'
    if not on:
        return 'offline'
    tag = e['tag']
    if (mode == 'auto' and tag == auto_now) or (mode != 'auto' and tag == mode):
        return 'active'
    if tag in cfg_tags:
        return 'ready'
    return 'pending'


def status():
    on = active()
    data = {
        'service': 'active' if on else 'inactive',
        'mode': None, 'auto_now': None, 'configs': [],
        'ip': ext_ip(), 'version': VERSION,
        'uptime': uptime() if on else None,
        'traffic': traffic() if on else None,
        'pending': False, 'applied_at': None,
        'counts': {'subs': 0, 'configs': 0, 'enabled': 0},
    }
    try:
        subs, st, entries = _state()
    except Exception as e:
        data['error'] = str(e)
        return data

    pub = L.public_entries(entries)
    eff = L.effective(entries)
    by_id = {item['id']: item for item in pub}
    data['pending'] = L.pending(entries)
    data['applied_at'] = L.load_applied().get('generated_at')
    data['settings'] = L.load_settings()
    routes = L.load_routes()
    data['routes'] = {'rules': len(routes['rules']),
                      'enabled': len([r for r in routes['rules']
                                      if r.get('enabled', True)]),
                      'default_outbound': routes['default_outbound']}
    data['counts'] = {'subs': len(subs), 'configs': len(entries),
                      'enabled': len(eff)}

    mode, auto_now, proxies, cfg_tags = None, None, {}, set()
    if on:
        try:
            p = clash('/proxies')['proxies']
            sel = p.get('proxy', {})
            mode = sel.get('now')
            auto_now = p.get('auto', {}).get('now')
            proxies = p
        except Exception as e:
            data['error'] = str(e)
        try:
            cfg_tags = set(L.load_applied().get('tags') or [])
        except Exception:
            pass
    data['mode'] = mode
    data['auto_now'] = auto_now
    rtt_map = load_rtt()

    for e in entries:
        item = by_id.get(e['id'])
        if not item:
            continue
        info = proxies.get(e['tag']) or {}
        hist = info.get('history') or []
        item['delay'] = hist[-1]['delay'] if hist else None
        item['rtt'] = rtt_map.get(e['tag'])
        item['state'] = _config_state(e, mode, auto_now, on, cfg_tags)
        item['custom_name'] = e.get('custom_name', False)
        data['configs'].append(item)
    return data


def connections():
    try:
        c = clash('/connections')
    except Exception as e:
        return {'error': str(e), 'items': []}
    items = []
    for x in c.get('connections') or []:
        m = x.get('metadata') or {}
        proc = m.get('processPath') or ''
        short = ''
        low = proc.lower()
        if 'mihomo' in low:
            short = 'mihomo'
        elif 'python' in low:
            short = 'python'
        elif proc:
            short = proc.rsplit('/', 1)[-1].split(' ')[0]
        items.append({
            'host': m.get('host') or m.get('destinationIP') or '—',
            'dest': (m.get('destinationIP') or '') + (
                ':' + str(m.get('destinationPort'))
                if m.get('destinationPort') else ''),
            'net': m.get('network') or '',
            'type': m.get('type') or '',
            'process': proc,
            'proc': short,
            'chains': x.get('chains') or [],
            'rule': x.get('rule') or '',
            'down': x.get('download') or 0,
            'up': x.get('upload') or 0,
            'start': x.get('start') or '',
        })
    items.sort(key=lambda i: i['down'], reverse=True)
    return {'items': items[:80], 'total': len(items),
            'down': c.get('downloadTotal', 0),
            'up': c.get('uploadTotal', 0)}


def system():
    out = {}
    try:
        load = open('/proc/loadavg').read().split()
        out['load'] = [float(x) for x in load[:3]]
        out['cpu'] = sh('nproc') or '?'
    except Exception:
        pass
    try:
        mem = {}
        for line in open('/proc/meminfo'):
            k, v = line.split(':', 1)
            mem[k] = int(v.strip().split()[0]) * 1024
        total, avail = mem.get('MemTotal', 0), mem.get('MemAvailable', 0)
        out['mem'] = {'total': total, 'used': total - avail,
                      'pct': round((total - avail) / total * 100, 1) if total else 0}
    except Exception:
        pass
    try:
        st = os.statvfs('/')
        total = st.f_blocks * st.f_frsize
        used = (st.f_blocks - st.f_bfree) * st.f_frsize
        free = st.f_bavail * st.f_frsize
        out['disk'] = {'total': total, 'used': used, 'free': free,
                       'pct': round(used / total * 100, 1) if total else 0}
    except Exception:
        pass
    try:
        sec = int(float(open('/proc/uptime').read().split()[0]))
        d, rem = divmod(sec, 86400)
        h, rem = divmod(rem, 3600)
        out['uptime'] = (f'{d} д ' if d else '') + f'{h} ч {rem // 60} мин'
    except Exception:
        pass
    out['host'] = sh('hostname')
    out['kernel'] = sh('uname', '-r')
    out['services'] = []
    for name in (SVC, 'vpn-tun-web'):
        out['services'].append({
            'name': name,
            'state': sh('systemctl', 'is-active', name) or 'unknown',
            'enabled': sh('systemctl', 'is-enabled', name) or 'unknown',
        })
    try:
        subs, _, entries = _state()
        out['counts'] = {'subs': len(subs), 'configs': len(entries),
                         'enabled': len(L.effective(entries)),
                         'users': len(load_users()['users'])}
    except Exception:
        pass
    return out


def logs(n=140):
    return sh('journalctl', '-u', SVC, '-n', str(n), '--no-pager')


# ---------------------------------------------------------------- users/auth

def _hash_password(password, salt=None, iterations=None):
    """Hash a password with a random salt.

    scrypt is memory-hard and used whenever the local OpenSSL build has it;
    PBKDF2-HMAC-SHA256 (600 000 iterations) is the fallback.  Plain passwords
    are never written to disk.
    """
    salt = salt or os.urandom(16)
    raw = password.encode('utf-8')
    if hasattr(hashlib, 'scrypt'):
        try:
            dk = hashlib.scrypt(raw, salt=salt, n=32768, r=8, p=1,
                                dklen=32, maxmem=64 * 1024 * 1024)
            return 'scrypt$32768$8$1${}${}'.format(
                base64.b64encode(salt).decode(),
                base64.b64encode(dk).decode())
        except (ValueError, OSError):
            pass
    it = int(iterations or 600000)
    dk = hashlib.pbkdf2_hmac('sha256', raw, salt, it)
    return 'pbkdf2_sha256${}${}${}'.format(
        it,
        base64.b64encode(salt).decode(),
        base64.b64encode(dk).decode())


def _verify_password(password, stored):
    try:
        raw = password.encode('utf-8')
        if stored.startswith('scrypt$'):
            _, n, r, p, salt_b64, digest_b64 = stored.split('$')
            salt = base64.b64decode(salt_b64)
            want = base64.b64decode(digest_b64)
            got = hashlib.scrypt(raw, salt=salt, n=int(n), r=int(r),
                                 p=int(p), dklen=len(want),
                                 maxmem=64 * 1024 * 1024)
            return hmac.compare_digest(got, want)
        algo, it, salt_b64, digest_b64 = stored.split('$', 3)
        if algo != 'pbkdf2_sha256':
            return False
        iterations = int(it)
        if iterations < 1 or iterations > 5000000:
            return False
        salt = base64.b64decode(salt_b64)
        want = base64.b64decode(digest_b64)
        got = hashlib.pbkdf2_hmac('sha256', raw, salt, iterations)
        return hmac.compare_digest(got, want)
    except Exception:
        return False


_DUMMY_PW_HASH = _hash_password(secrets.token_urlsafe(32))


def _new_user(login, password, name='', role='viewer'):
    return {
        'id': 'u-' + secrets.token_hex(4),
        'login': login,
        'name': name or login,
        'role': role if role in ('admin', 'viewer') else 'viewer',
        'disabled': False,
        'password': _hash_password(password),
        'created': time.time(),
        'last_login': 0,
        'last_ip': '',
    }


def load_users():
    try:
        mt = os.stat(USERS_FILE).st_mtime_ns
    except OSError:
        mt = 0
    with _lock:
        if _users_cache['data'] is not None and _users_cache['mtime'] == mt:
            return _users_cache['data']
    data = L.read_json(USERS_FILE, None)
    if not data or not data.get('users'):
        pw = os.environ.get('VPN_TUN_ADMIN_PASSWORD')
        if pw and valid_password(pw):
            u = _new_user('admin', pw, 'Администратор', 'admin')
            data = {'version': 1, 'users': [u]}
            L.write_json(USERS_FILE, data)
            try:
                os.chmod(USERS_FILE, 0o600)
            except Exception:
                pass
        else:
            # No generated fallback password and no plaintext password file:
            # the administrator must be created explicitly (install.sh asks
            # for the password; manual installs run `webui.py --init-admin`).
            global _no_admin_warned
            if not _no_admin_warned:
                sys.stderr.write('users.json: нет пользователей — создайте '
                                 'администратора: webui.py --init-admin\n')
                _no_admin_warned = True
            data = {'version': 1, 'users': []}
    data.setdefault('version', 1)
    if not data.get('users'):
        return data
    try:
        mt = os.stat(USERS_FILE).st_mtime_ns
    except OSError:
        mt = 0
    with _lock:
        _users_cache.update(mtime=mt, data=data)
    return data


def save_users(data):
    L.write_json(USERS_FILE, data)
    try:
        os.chmod(USERS_FILE, 0o600)
    except Exception:
        pass
    with _lock:
        _users_cache['data'] = None
        _users_cache['mtime'] = 0


def user_by_id(uid):
    for u in load_users()['users']:
        if u['id'] == uid and not u.get('disabled'):
            return u
    return None


def authenticate(login, password):
    login = (login or '').strip().lower()
    password = password or ''
    cand = None
    if login:
        for u in load_users()['users']:
            if u['login'].lower() == login and not u.get('disabled'):
                cand = u
                break
    stored = cand['password'] if cand else _DUMMY_PW_HASH
    ok = _verify_password(password, stored)
    return cand if (cand and ok) else None


def public_user(u):
    return {k: u.get(k) for k in
            ('id', 'login', 'name', 'role', 'disabled', 'created',
             'last_login')}


def active_admins(data):
    return [u for u in data['users']
            if u.get('role') == 'admin' and not u.get('disabled')]


def valid_login(login):
    return bool(re.fullmatch(r'[A-Za-z0-9_.-]{3,32}', login or ''))


def valid_password(password):
    return isinstance(password, str) and 8 <= len(password) <= 200


def init_admin_cli():
    """Create the first administrator, asking for the password interactively.

    Only a salted scrypt/PBKDF2 hash is written to users.json; no plaintext
    password and no initial-password file are produced.
    """
    existing = L.read_json(USERS_FILE, None)
    if existing and existing.get('users'):
        print('Пользователи уже настроены — пароль не изменяется.')
        return 0
    pw = os.environ.get('VPN_TUN_ADMIN_PASSWORD')
    if pw is None:
        import getpass
        for _ in range(3):
            try:
                first = getpass.getpass(
                    'Пароль администратора admin (от 8 символов): ')
            except (EOFError, KeyboardInterrupt):
                sys.stderr.write('\nОтменено.\n')
                return 1
            if not valid_password(first):
                sys.stderr.write('Пароль должен быть от 8 до 200 символов.\n')
                continue
            try:
                second = getpass.getpass('Повторите пароль: ')
            except (EOFError, KeyboardInterrupt):
                sys.stderr.write('\nОтменено.\n')
                return 1
            if first != second:
                sys.stderr.write('Пароли не совпадают.\n')
                continue
            pw = first
            break
        else:
            sys.stderr.write('Не удалось задать пароль.\n')
            return 1
    elif not valid_password(pw):
        sys.stderr.write(
            'VPN_TUN_ADMIN_PASSWORD должен быть от 8 до 200 символов.\n')
        return 1
    data = {'version': 1,
            'users': [_new_user('admin', pw, 'Администратор', 'admin')]}
    try:
        os.umask(0o077)
    except Exception:
        pass
    L.write_json(USERS_FILE, data)
    try:
        os.chmod(USERS_FILE, 0o600)
    except OSError:
        pass
    print('Администратор admin создан; в users.json сохранён только хеш пароля.')
    return 0


def _prune_sessions():
    now = time.time()
    with _sess_lock:
        for token, s in list(_sessions.items()):
            if s['exp'] < now:
                _sessions.pop(token, None)


def create_session(user, ip=''):
    _prune_sessions()
    token = secrets.token_urlsafe(32)
    with _sess_lock:
        _sessions[token] = {'uid': user['id'], 'ip': ip,
                            'exp': time.time() + SESSION_TTL,
                            'seen': time.time()}
    return token


def get_session(token):
    if not token:
        return None
    now = time.time()
    with _sess_lock:
        s = _sessions.get(token)
        if not s:
            return None
        if s['exp'] < now:
            _sessions.pop(token, None)
            return None
        s['seen'] = now
        if s['exp'] - now < SESSION_TTL / 2:
            s['exp'] = now + SESSION_TTL
        return dict(s)


def drop_sessions(uid, keep=None):
    with _sess_lock:
        for token, s in list(_sessions.items()):
            if s['uid'] == uid and token != keep:
                _sessions.pop(token, None)


def drop_basic(uid):
    with _basic_lock:
        for k, v in list(_basic_cache.items()):
            if v and v[0] == uid:
                _basic_cache.pop(k, None)


def drop_session(token):
    with _sess_lock:
        _sessions.pop(token or '', None)


def rate_blocked(key, limit=LOGIN_ATTEMPTS):
    now = time.time()
    with _fail_lock:
        arr = [t for t in _fails.get(key, []) if now - t < LOGIN_WINDOW]
        if arr:
            _fails[key] = arr
        else:
            _fails.pop(key, None)
        if len(arr) >= limit:
            return max(1, int(LOGIN_WINDOW - (now - arr[0])))
    return 0


def rate_fail(key):
    with _fail_lock:
        _fails.setdefault(key, []).append(time.time())
        if len(_fails) > 4096:
            cutoff = time.time() - LOGIN_WINDOW
            for k in list(_fails):
                arr = [t for t in _fails[k] if t > cutoff]
                if arr:
                    _fails[k] = arr
                else:
                    _fails.pop(k, None)


def rate_ok(key):
    with _fail_lock:
        _fails.pop(key, None)


def _acct_key(login):
    return 'acct:' + (login or '').strip().lower()[:128]


def _rate_wait(ip, login=''):
    waits = [rate_blocked(ip)]
    if (login or '').strip():
        waits.append(rate_blocked(_acct_key(login), ACCOUNT_LOGIN_ATTEMPTS))
    return max(waits)


def _rate_fail_login(ip, login=''):
    rate_fail(ip)
    if (login or '').strip():
        rate_fail(_acct_key(login))


def _rate_ok_login(ip, login=''):
    rate_ok(ip)
    if (login or '').strip():
        rate_ok(_acct_key(login))


def _cookie_value(header, name):
    try:
        jar = http.cookies.SimpleCookie()
        jar.load(header or '')
        morsel = jar.get(name)
        return morsel.value if morsel else None
    except Exception:
        return None


def session_cookie(token, max_age=SESSION_TTL):
    return (f'{COOKIE}={token}; Path=/; Max-Age={max_age}; HttpOnly; '
            'Secure; SameSite=Strict')


def clear_cookie():
    return (f'{COOKIE}=; Path=/; Max-Age=0; HttpOnly; '
            'Secure; SameSite=Strict')


# -------------------------------------------------------- subscriptions API

def _find_sub(subs, sid):
    for s in subs:
        if s.get('id') == sid:
            return s
    return None


def _find_entry(entries, cid):
    for e in entries:
        if e.get('id') == cid:
            return e
    return None


def subscriptions_view(is_admin):
    subs, st, entries = _state()
    pub = L.public_entries(entries, with_uri=is_admin)
    by_sub, manual = {}, []
    for item in pub:
        if item['source'] == 'manual':
            manual.append(item)
        else:
            by_sub.setdefault(item['sub_id'], []).append(item)
    items = []
    for s in subs:
        items.append({
            'id': s['id'],
            'title': s.get('title') or '',
            'url': s.get('url') if is_admin else '',
            'has_url': bool(s.get('url')),
            'enabled': bool(s.get('enabled', True)),
            'last_fetch': s.get('last_fetch') or 0,
            'last_error': s.get('last_error') or '',
            'configs': by_sub.get(s['id'], []),
        })
    return {
        'items': items,
        'manual': manual,
        'pending': L.pending(entries),
        'applied_at': L.load_applied().get('generated_at'),
        'total': len(entries),
        'supported': sorted(L.SUPPORTED),
        'admin': is_admin,
    }


def _merge_sub(sid, src):
    """Persist refreshed fields without clobbering concurrent edits."""
    with _state_lock:
        subs = L.load_subs()
        cur = _find_sub(subs, sid)
        if not cur:
            return False
        for k in ('configs', 'last_fetch', 'last_error'):
            if k in src:
                cur[k] = src[k]
        if src.get('title') and not cur.get('title'):
            cur['title'] = src['title']
        L.save_subs(subs)
        return True


def _refresh_many(targets):
    res = {'updated': 0, 'errors': []}
    for sub in targets:
        try:
            L.refresh_sub(sub)
            res['updated'] += 1
        except Exception as e:
            res['errors'].append({'id': sub.get('id'),
                                  'title': sub.get('title') or
                                  sub.get('url'),
                                  'error': str(e)})
        _merge_sub(sub['id'], sub)
    return res


def sub_add(data):
    url = (data.get('url') or '').strip()
    title = (data.get('title') or '').strip()[:80]
    if not re.match(r'^https?://', url):
        raise ApiError('URL должен начинаться с http:// или https://')
    if len(url) > 2000:
        raise ApiError('URL слишком длинный')
    try:
        L.validate_sub_url(url)
    except ValueError as e:
        raise ApiError('URL подписки: ' + str(e))
    with _state_lock:
        subs = L.load_subs()
        if any(s.get('url') == url for s in subs):
            raise ApiError('Такая подписка уже есть', 409)
        sub = L.new_sub(url, title)
        subs.append(sub)
        L.save_subs(subs)
    try:
        L.refresh_sub(sub)
    except Exception:
        pass
    _merge_sub(sub['id'], sub)
    return {'ok': True, 'id': sub['id'], 'configs': len(sub['configs']),
            'error': sub.get('last_error') or ''}


def sub_save(data):
    sid = data.get('id')
    new_url = data.get('url')
    if new_url is not None:
        new_url = new_url.strip()
        if not re.match(r'^https?://', new_url):
            raise ApiError('URL должен начинаться с http:// или https://')
        if len(new_url) > 2000:
            raise ApiError('URL слишком длинный')
        try:
            L.validate_sub_url(new_url)
        except ValueError as e:
            raise ApiError('URL подписки: ' + str(e))
    with _state_lock:
        subs = L.load_subs()
        sub = _find_sub(subs, sid)
        if not sub:
            raise ApiError('Подписка не найдена', 404)
        if 'title' in data:
            sub['title'] = (data.get('title') or '').strip()[:80]
        if 'enabled' in data:
            sub['enabled'] = _as_bool(data['enabled'])
        changed = False
        if new_url is not None and new_url != sub.get('url'):
            sub['url'] = new_url
            sub['last_fetch'] = 0
            sub['last_error'] = ''
            changed = True
        L.save_subs(subs)
        snapshot = dict(sub)
    if changed:
        # Network I/O must not hold _state_lock: the panel would freeze
        # for up to 25 s and logins would block.
        try:
            L.refresh_sub(snapshot)
        except Exception:
            pass
        _merge_sub(sid, snapshot)
    return {'ok': True, 'last_error': snapshot.get('last_error') or '',
            'configs': len(snapshot.get('configs') or [])}


def sub_delete(data):
    sid = data.get('id')
    with _state_lock:
        subs = L.load_subs()
        if not _find_sub(subs, sid):
            raise ApiError('Подписка не найдена', 404)
        st = L.load_cfgstate()
        ids = set()
        for e in L.collect(subs, st):
            if e.get('sub_id') == sid:
                ids.add(e.get('id'))
                try:
                    ids.add(L.legacy_config_id(sid, e))
                except Exception:
                    pass
        rest = [s for s in subs if s.get('id') != sid]
        for cid in ids:
            st['overrides'].pop(cid, None)
        L.save_subs(rest)
        L.save_cfgstate(st)
    return {'ok': True}


def sub_refresh(data):
    sid = data.get('id') or None
    with _state_lock:
        subs = L.load_subs()
        if sid and not _find_sub(subs, sid):
            raise ApiError('Подписка не найдена', 404)
        targets = [dict(s) for s in subs
                   if s.get('url') and (not sid or s['id'] == sid)]
    res = _refresh_many(targets)
    return {'ok': True, 'updated': res['updated'],
            'errors': res['errors']}


def cfg_save(data):
    cid = data.get('id')
    with _state_lock:
        subs, st, entries = _state()
        e = _find_entry(entries, cid)
        if not e:
            raise ApiError('Конфиг не найден', 404)
        ov = st['overrides'].setdefault(cid, {})
        if 'enabled' in data:
            ov['enabled'] = _as_bool(data['enabled'])
        if 'name' in data:
            name = (data.get('name') or '').strip()[:80]
            if name:
                ov['name'] = name
            else:
                ov.pop('name', None)
        L.save_cfgstate(st)
    entries = L.collect(*L.load_state())
    return {'ok': True, 'pending': L.pending(entries)}


def cfg_add(data):
    uri = (data.get('uri') or '').strip()
    name = (data.get('name') or '').strip()[:80]
    if len(uri) > 4096:
        raise ApiError('Ссылка слишком длинная')
    try:
        L.parse_vless(uri)
    except Exception as e:
        raise ApiError('Некорректный vless:// — ' + str(e))
    cid = L.manual_id(uri)
    with _state_lock:
        _, st, _ = _state()
        if len(st.get('manual') or []) >= 100:
            raise ApiError('Слишком много ручных конфигов')
        if any(m.get('uri') == uri or m.get('id') == cid
               for m in st.get('manual') or []):
            raise ApiError('Такой конфиг уже добавлен', 409)
        st['manual'].append({'id': cid, 'uri': uri, 'name': name,
                             'created': time.time()})
        L.save_cfgstate(st)
    entries = L.collect(*L.load_state())
    return {'ok': True, 'id': cid, 'pending': L.pending(entries)}


def cfg_delete(data):
    cid = data.get('id')
    with _state_lock:
        _, st, _ = _state()
        manual = st.get('manual') or []
        rest = [m for m in manual if m.get('id') != cid]
        if len(rest) == len(manual):
            raise ApiError('Ручной конфиг не найден', 404)
        st['manual'] = rest
        st['overrides'].pop(cid, None)
        L.save_cfgstate(st)
    entries = L.collect(*L.load_state())
    return {'ok': True, 'pending': L.pending(entries)}


def _wait_active(seconds=15):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if active():
            return True
        time.sleep(0.3)
    return active()


def _own_ip():
    """Server public IPv4 (ens160), used to spot traffic leaks."""
    for line in sh('ip', '-4', '-o', 'addr', 'show', 'scope',
                   'global').splitlines():
        m = re.search(r'inet (\d+\.\d+\.\d+\.\d+)/', line)
        if m and not m.group(1).startswith('198.18.'):
            return m.group(1)
    return ''


def _dns_ok():
    """Ask mihomo's local DNS (127.0.0.1:1053) for one RU name."""
    try:
        q = b'\x42\x42\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'
        for part in 'ya.ru'.split('.'):
            q += bytes([len(part)]) + part.encode()
        q += b'\x00\x00\x01\x00\x01'
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(4)
            s.sendto(q, ('127.0.0.1', 1053))
            data, _ = s.recvfrom(2048)
        return len(data) > 12 and (data[3] & 0x0f) == 0
    except Exception:
        return False


def _exit_ip(timeout=8):
    """Fetch the exit IP through tun0: real end-to-end check."""
    try:
        r = subprocess.run(['curl', '-s', '--interface', 'tun0',
                            '--max-time', str(timeout),
                            'https://1.1.1.1/cdn-cgi/trace'],
                           capture_output=True, text=True,
                           timeout=timeout + 5)
        m = re.search(r'^ip=([0-9.]+)$', r.stdout or '', re.M)
        return m.group(1) if m else ''
    except Exception:
        return ''


def _group_ok():
    """Ask mihomo to test all nodes in the auto group."""
    try:
        res = clash('/group/auto/delay?url=' + urllib.parse.quote(
            'https://www.gstatic.com/generate_204', safe='') +
            '&timeout=5000', timeout=25)
    except Exception:
        return False, 'группа auto не отвечает'
    if not isinstance(res, dict) or not res:
        return False, 'группа auto пуста'
    if any(isinstance(v, int) and v > 0 for v in res.values()):
        return True, ''
    return False, 'все узлы недоступны'


def _tunnel_ok(attempts=3, pause=2):
    """End-to-end health check after a config has been applied."""
    own = _own_ip()
    api = tun = False
    deadline = time.time() + 15
    while time.time() < deadline:
        if active():
            try:
                clash('/version', timeout=4)
                api = True
            except Exception:
                api = False
            tun = bool(sh('ip', '-4', '-o', 'addr', 'show', 'dev', 'tun0'))
            if api and tun:
                break
        time.sleep(0.5)
    if not api:
        return False, 'Clash API не отвечает'
    if not tun:
        return False, 'интерфейс tun0 не найден'
    if not _dns_ok():
        return False, 'DNS 127.0.0.1:1053 не отвечает'
    nodes_ok, why = _group_ok()
    if not nodes_ok:
        return False, why
    ip = ''
    for attempt in range(max(1, attempts)):
        ip = _exit_ip(timeout=6)
        if ip and own and ip == own:
            return False, 'трафик идёт напрямую (IP сервера)'
        if ip:
            return True, ''
        if attempt + 1 < attempts:
            time.sleep(pause)
    # Nodes answer, TUN and DNS are up: a single flaky node selection
    # must not roll back a perfectly good config.
    return True, ''


def _restore_config(old_cfg, old_applied):
    """Put the previous config back and restart the service."""
    restored = False
    try:
        if old_cfg is not None:
            L.write_bytes(L.CFG, old_cfg, 0o600)
            restored = True
        if old_applied:
            L.write_json(L.APPLIED_JSON, old_applied)
        subprocess.run(['systemctl', 'restart', SVC], capture_output=True)
        healthy = _wait_active(15) and _tunnel_ok(attempts=2)[0]
        return restored, healthy
    except Exception:
        return restored, False


def apply_changes():
    with _apply_lock:
        old_cfg = None
        try:
            with open(L.CFG, 'rb') as f:
                old_cfg = f.read()
        except OSError:
            pass
        old_applied = L.load_applied()
        env = dict(os.environ)
        env['VPN_TUN_BASE'] = BASE
        try:
            r = subprocess.run([sys.executable, GEN, '--json'],
                               capture_output=True, text=True, timeout=120,
                               env=env)
        except subprocess.TimeoutExpired:
            raise ApiError('Генератор конфига не ответил за 120 секунд', 504)
        out = (r.stdout or '').strip()
        res = None
        try:
            res = json.loads(out.splitlines()[-1]) if out else None
        except Exception:
            res = None
        if r.returncode or not res or not res.get('ok'):
            msg = ((res or {}).get('error') or r.stderr.strip() or out
                   or 'не удалось собрать конфиг')
            raise ApiError('Генератор: ' + msg[:600], 500)
        if not DRY and active():
            subprocess.run(['systemctl', 'restart', SVC],
                           capture_output=True)
            started = _wait_active(15)
            ok, why = ((False, 'сервис не запустился') if not started
                       else _tunnel_ok())
            if not ok:
                detail = sh('journalctl', '-u', SVC, '-n', '8', '--no-pager')
                restored, healthy = _restore_config(old_cfg, old_applied)
                _reset_caches()
                if restored and healthy:
                    note = 'старый конфиг восстановлен, туннель работает'
                elif restored:
                    note = ('старый конфиг восстановлен, но туннель '
                            'не отвечает — нужна ручная проверка')
                else:
                    note = 'старый конфиг восстановить не удалось'
                tail = (' ' + detail[-300:]) if detail else ''
                raise ApiError('Новый конфиг не прошёл проверку (%s): %s.%s'
                               % (note, why or 'провал', tail), 500)
        _reset_caches()
        return {'ok': True, 'result': res,
                'service': 'active' if active() else 'inactive'}


def revert_changes():
    """Discard pending changes: restore the data that config.yaml was built from.

    The tunnel is not restarted: the running service already uses that exact
    config, so only the editable sources (subscriptions.json/configs.json)
    need to be rolled back.
    """
    with _apply_lock:
        applied = L.load_applied()
        snap = applied.get('state') or {}
        subs = snap.get('subscriptions')
        state = snap.get('configs')
        if not isinstance(subs, list) or not isinstance(state, dict):
            raise ApiError('Нет сохранённого состояния для отмены — '
                           'сначала примените изменения', 409)
        entries = L.collect(subs, state)
        if L.fingerprint(entries) != (applied.get('fingerprint') or ''):
            raise ApiError('Сохранённое состояние не совпадает с '
                           'применённым конфигом', 409)
        snap_routes = snap.get('routes')
        if isinstance(snap_routes, dict):
            L.save_routes(snap_routes)
        # Postpone the next subscription fetch: the user has just explicitly
        # reverted, no need to re-download (and auto-apply) right away.
        stamp = time.time()
        for s in subs:
            s['last_fetch'] = stamp
        with _state_lock:
            L.save_subs(subs)
            L.save_cfgstate(state)
        _reset_caches()
        return {'ok': True, 'pending': L.pending(entries),
                'counts': {'subs': len(subs), 'configs': len(entries),
                           'enabled': len(L.effective(entries))}}


def settings_save(data):
    old = L.load_settings()
    cur = dict(old)
    if 'auto_interval' in data:
        try:
            val = int(float(data.get('auto_interval')))
        except (TypeError, ValueError):
            raise ApiError('Интервал должен быть числом')
        if val < 30 or val > 86400:
            raise ApiError('Интервал: от 30 секунд до 24 часов')
        cur['auto_interval'] = val
    if 'auto_tolerance' in data:
        try:
            val = int(float(data.get('auto_tolerance')))
        except (TypeError, ValueError):
            raise ApiError('Порог переключения должен быть числом')
        if val < 0 or val > 5000:
            raise ApiError('Порог переключения: от 0 до 5000 мс')
        cur['auto_tolerance'] = val
    if 'auto_apply' in data:
        cur['auto_apply'] = _as_bool(data.get('auto_apply'))
    L.save_settings(cur)
    # The url-test interval is baked into config.yaml, so a changed value
    # needs a rebuild + restart.  Toggling auto-apply alone does not.
    changed = (cur['auto_interval'] != old['auto_interval'] or
               cur['auto_tolerance'] != old['auto_tolerance'])
    res = apply_changes() if changed else None
    entries = L.collect(*L.load_state())
    return {'ok': True, 'settings': cur,
            'pending': L.pending(entries),
            'service': (res or {}).get('service') or
                       ('active' if active() else 'inactive')}


def _routes_counts(routes):
    return {'rules': len(routes.get('rules') or []),
            'enabled': len([r for r in (routes.get('rules') or [])
                            if r.get('enabled', True)])}


def routes_view():
    routes = L.load_routes()
    return {
        'routes': routes,
        'pending': L.pending(L.collect(*L.load_state())),
        'types': L.RULE_TYPES,
        'actions': list(L.RULE_ACTIONS),
        'ru_suffixes': list(L.RU_DOMAIN_SUFFIXES),
        'defaults': L.default_routes(),
        'counts': _routes_counts(routes),
    }


def routes_save(data):
    raw = data.get('routes')
    if not isinstance(raw, dict):
        raise ApiError('Нет данных маршрутизации')
    try:
        routes = L.validate_routes(raw)
    except ValueError as e:
        raise ApiError(str(e))
    L.save_routes(routes)
    entries = L.collect(*L.load_state())
    return {'ok': True, 'routes': routes,
            'pending': L.pending(entries),
            'counts': _routes_counts(routes)}


def routes_reset():
    routes = L.default_routes()
    L.save_routes(routes)
    entries = L.collect(*L.load_state())
    return {'ok': True, 'routes': routes,
            'pending': L.pending(entries),
            'counts': _routes_counts(routes)}


def route_test(data):
    target = str(data.get('target') or '').strip()
    if not target or len(target) > 255:
        raise ApiError('Укажите домен или IP (до 255 символов)')
    entries = L.collect(*L.load_state())
    servers = [e.get('server') for e in entries if e.get('supported')]
    res = L.match_route(target, L.load_routes(), servers)
    return dict(res, ok=True, target=target)


def select_node(data):
    name = (data.get('name') or '').strip()
    if not active():
        raise ApiError('VPN выключен — сначала включите его')
    if name == 'auto':
        clash('/proxies/proxy', 'PUT', {'name': 'auto'})
        open(L.PIN, 'w').close()
        _reset_caches()
        return {'ok': True, 'mode': 'auto'}
    entries = L.effective(L.collect(*L.load_state()))
    e = next((x for x in entries if x['tag'] == name), None)
    if not e:
        raise ApiError('Узел не найден или выключен', 404)
    old_pin = b''
    try:
        with open(L.PIN, 'rb') as f:
            old_pin = f.read()
    except OSError:
        pass
    # Write the pin first so the generated config uses it as the default,
    # not the previous value.
    with open(L.PIN, 'w', encoding='utf-8') as f:
        f.write(name + '\n')
    try:
        if L.pending(L.collect(*L.load_state())):
            apply_changes()
        clash('/proxies/proxy', 'PUT', {'name': name})
    except Exception:
        try:
            with open(L.PIN, 'wb') as f:
                f.write(old_pin)
        except OSError:
            pass
        raise
    _reset_caches()
    return {'ok': True, 'mode': name}


def legacy_update():
    with _state_lock:
        subs = L.load_subs()
        targets = [dict(s) for s in subs if s.get('url')]
    res = _refresh_many(targets)
    applied = apply_changes()
    return {'ok': True, 'updated': res['updated'],
            'errors': res['errors'], 'nodes': applied['result']['nodes']}


def power(data):
    on = _as_bool(data.get('on'))
    if DRY:
        return {'ok': True, 'on': on, 'dry': True}
    subprocess.run(['systemctl', 'start' if on else 'stop', SVC],
                   capture_output=True)
    if on:
        ok = _wait_active(15)
        _reset_caches()
        if not ok:
            detail = sh('journalctl', '-u', SVC, '-n', '8', '--no-pager')
            raise ApiError('VPN не запустился. ' + detail[-400:], 500)
        return {'ok': True, 'on': True}
    for _ in range(20):
        if not active():
            break
        time.sleep(0.25)
    _reset_caches()
    if active():
        raise ApiError('VPN не остановился', 500)
    return {'ok': True, 'on': False}


def restart_vpn():
    if DRY:
        return {'ok': True, 'dry': True}
    subprocess.run(['systemctl', 'restart', SVC], capture_output=True)
    ok = _wait_active(15)
    _reset_caches()
    if not ok:
        detail = sh('journalctl', '-u', SVC, '-n', '8', '--no-pager')
        raise ApiError('VPN не запустился после перезапуска. ' +
                       detail[-400:], 500)
    return {'ok': True, 'service': 'active'}


# ------------------------------------------------------------- users API

def users_view():
    data = load_users()
    return {'items': [public_user(u) for u in data['users']],
            'roles': ['admin', 'viewer']}


def user_add(data):
    login = (data.get('login') or '').strip()
    password = data.get('password') or ''
    name = (data.get('name') or '').strip()[:80]
    role = data.get('role') or 'viewer'
    if not valid_login(login):
        raise ApiError('Логин: 3–32 символа, латиница, цифры, . _ -')
    if not valid_password(password):
        raise ApiError('Пароль должен быть от 8 до 200 символов')
    if role not in ('admin', 'viewer'):
        raise ApiError('Неизвестная роль')
    with _state_lock:
        d = load_users()
        if any(u['login'].lower() == login.lower() for u in d['users']):
            raise ApiError('Такой логин уже занят', 409)
        u = _new_user(login, password, name, role)
        d['users'].append(u)
        save_users(d)
    return {'ok': True, 'user': public_user(u)}


def user_update(data, current):
    uid = data.get('id')
    with _state_lock:
        d = load_users()
        u = next((x for x in d['users'] if x['id'] == uid), None)
        if not u:
            raise ApiError('Пользователь не найден', 404)
        is_self = u['id'] == current['id']
        new_role = data.get('role')
        target_role = new_role if new_role in ('admin', 'viewer') \
            else u.get('role')
        target_disabled = (_as_bool(data.get('disabled'))
                           if 'disabled' in data
                           else bool(u.get('disabled')))
        # Validate everything before mutating: load_users() returns the
        # cached object, so a failed check must not leave changes behind.
        if is_self and (target_disabled or target_role != 'admin'):
            raise ApiError('Нельзя отключить или снять права с себя')
        if target_disabled or target_role != 'admin':
            others = [x for x in d['users']
                      if x['id'] != u['id'] and x.get('role') == 'admin'
                      and not x.get('disabled')]
            if not others:
                raise ApiError('Это последний администратор — '
                               'нужен хотя бы один')
        if 'name' in data:
            u['name'] = (data.get('name') or '').strip()[:80] or u['login']
        u['role'] = target_role
        u['disabled'] = target_disabled
        save_users(d)
        if target_disabled:
            drop_sessions(u['id'])
            drop_basic(u['id'])
    return {'ok': True, 'user': public_user(u)}


def user_delete(data, current):
    uid = data.get('id')
    if uid == current['id']:
        raise ApiError('Нельзя удалить самого себя')
    with _state_lock:
        d = load_users()
        u = next((x for x in d['users'] if x['id'] == uid), None)
        if not u:
            raise ApiError('Пользователь не найден', 404)
        admins = active_admins(d)
        if u in admins and len(admins) == 1:
            raise ApiError('Это последний администратор — удаление запрещено')
        d['users'] = [x for x in d['users'] if x['id'] != uid]
        save_users(d)
    drop_sessions(uid)
    drop_basic(uid)
    return {'ok': True}


def user_password(data, current, token=None):
    uid = data.get('id') or current['id']
    is_self = uid == current['id']
    if not is_self and current.get('role') != 'admin':
        raise ApiError('Нет прав', 403)
    password = data.get('password') or ''
    if not valid_password(password):
        raise ApiError('Новый пароль: от 8 до 200 символов')
    if is_self:
        if not _verify_password(data.get('current') or '',
                                current['password']):
            raise ApiError('Текущий пароль неверен', 403)
    with _state_lock:
        d = load_users()
        u = next((x for x in d['users'] if x['id'] == uid), None)
        if not u:
            raise ApiError('Пользователь не найден', 404)
        u['password'] = _hash_password(password)
        save_users(d)
    drop_sessions(uid, keep=token if is_self else None)
    drop_basic(uid)
    return {'ok': True}


# ---------------------------------------------------------------- HTTP layer

def _counts():
    try:
        subs, _, entries = _state()
        return {'subs': len(subs), 'configs': len(entries),
                'enabled': len(L.effective(entries))}
    except Exception:
        return {'subs': 0, 'configs': 0, 'enabled': 0}


def me_view(user):
    d = {'user': public_user(user), 'counts': _counts(),
         'version': VERSION, 'hostname': sh('hostname')}
    try:
        subs, _, entries = _state()
        d['pending'] = L.pending(entries)
        d['applied_at'] = L.load_applied().get('generated_at')
    except Exception:
        d['pending'] = False
        d['applied_at'] = None
    if user.get('role') == 'admin':
        d['users_count'] = len(load_users()['users'])
    return d


def _read_template(name):
    try:
        with open(os.path.join(TEMPLATES, name), encoding='utf-8') as f:
            return f.read()
    except Exception:
        return ('<!doctype html><meta charset="utf-8">'
                '<h1>Шаблон не найден</h1><p>' + name + '</p>')


MIME = {
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.ico': 'image/x-icon',
    '.webmanifest': 'application/manifest+json',
    '.woff2': 'font/woff2',
}
CSP = ("default-src 'self'; img-src 'self' data:; font-src 'self'; "
       "style-src 'self' 'unsafe-inline'; script-src 'self'; "
       "connect-src 'self'; base-uri 'none'; form-action 'self'")


class Handler(BaseHTTPRequestHandler):
    server_version = 'panel'
    sys_version = ''
    protocol_version = 'HTTP/1.1'
    timeout = REQUEST_TIMEOUT

    def version_string(self):
        return 'panel'

    def log_message(self, fmt, *a):
        pass

    # --- transport helpers ------------------------------------------------
    def _send(self, code, body, ctype, cookie=None, csp=False):
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Strict-Transport-Security', 'max-age=86400')
        if csp:
            self.send_header('Content-Security-Policy', CSP)
        if cookie:
            self.send_header('Set-Cookie', cookie)
        length = len(body)
        self.send_header('Content-Length', str(length))
        self.end_headers()
        if self.command == 'HEAD':
            return
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _json(self, obj, code=200, cookie=None):
        self._send(code, json.dumps(obj, ensure_ascii=False),
                   'application/json; charset=utf-8', cookie=cookie)

    def _html(self, text, code=200, cookie=None):
        self._send(code, text, 'text/html; charset=utf-8',
                   cookie=cookie, csp=True)

    def _redirect(self, location, cookie=None, status=302):
        self.send_response(status)
        self.send_header('Location', location)
        self.send_header('Cache-Control', 'no-store')
        if cookie:
            self.send_header('Set-Cookie', cookie)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def _body(self):
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            n = 0
        if n > 1_000_000:
            raise ApiError('Слишком большой запрос', 413)
        raw = self.rfile.read(n) if n else b''
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode('utf-8'))
        except Exception:
            raise ApiError('Некорректный JSON', 400)
        if not isinstance(data, dict):
            raise ApiError('Ожидался объект JSON', 400)
        return data

    def _static(self, path):
        try:
            rel = urllib.parse.unquote(path)
            if rel.startswith('/static/'):
                rel = rel[len('/static/'):]
            root = os.path.realpath(STATIC)
            full = os.path.realpath(os.path.join(root, rel))
            if not full.startswith(root + os.sep):
                return self._send(404, 'not found', 'text/plain; charset=utf-8')
            ext = os.path.splitext(full)[1].lower()
            if ext not in MIME or not os.path.isfile(full):
                return self._send(404, 'not found', 'text/plain; charset=utf-8')
            with open(full, 'rb') as f:
                body = f.read()
            self._send(200, body, MIME[ext])
        except (OSError, ValueError):
            self._send(404, 'not found', 'text/plain; charset=utf-8')

    # --- auth -------------------------------------------------------------
    def _auth(self):
        # Never cache auth on the handler instance: http.server reuses the
        # same handler for keep-alive requests, so a cached state would keep
        # a logged-out user authenticated (and hide a fresh login).
        user, token, basic = None, None, False
        tok = _cookie_value(self.headers.get('Cookie'), COOKIE)
        sess = get_session(tok)
        if sess:
            user = user_by_id(sess['uid'])
            if user:
                token = tok
        if not user:
            raw = self.headers.get('Authorization') or ''
            if raw.startswith('Basic '):
                blob = raw[6:].strip()
                ip = self.client_address[0]
                now = time.time()
                with _basic_lock:
                    ent = _basic_cache.get(blob)
                if ent and ent[1] > now:
                    cur = user_by_id(ent[0])
                    if cur and hmac.compare_digest(cur['password'], ent[2]):
                        user = cur
                    else:
                        with _basic_lock:
                            if _basic_cache.get(blob) is ent:
                                _basic_cache.pop(blob, None)
                if not user:
                    login = pw = ''
                    try:
                        dec = base64.b64decode(blob).decode('utf-8')
                        login, pw = dec.split(':', 1)
                    except Exception:
                        pass
                    if _rate_wait(ip, login):
                        user = None
                    else:
                        u = authenticate(login, pw) if login else None
                        if u:
                            _rate_ok_login(ip, login)
                            user = u
                            with _basic_lock:
                                now = time.time()
                                if len(_basic_cache) > 256:
                                    for k, v in list(_basic_cache.items()):
                                        if v[1] <= now:
                                            _basic_cache.pop(k, None)
                                    while len(_basic_cache) > 256:
                                        _basic_cache.pop(
                                            next(iter(_basic_cache)))
                                _basic_cache[blob] = (
                                    u['id'], now + 300, u['password'])
                        else:
                            _rate_fail_login(ip, login)
                            audit(None, ip, 'basic.failed', login[:80])
                basic = bool(user)
        return {'user': user, 'token': token, 'basic': basic}

    def _csrf(self, a):
        origin = self.headers.get('Origin')
        host = self.headers.get('Host') or ''
        allowed = {f'https://{host}', f'http://{host}'}
        if a['basic']:
            # Browsers attach cached Basic credentials to cross-site
            # requests too, so Origin still has to match.  CLI clients
            # normally send no Origin at all.
            return not origin or origin.rstrip('/') in allowed
        if self.headers.get('X-VPN-UI') != '1':
            return False
        return not origin or origin.rstrip('/') in allowed

    def _login_user(self, data):
        ip = self.client_address[0]
        login = (data.get('login') or '').strip()
        password = data.get('password') or ''
        wait = _rate_wait(ip, login)
        if wait:
            raise ApiError(f'Слишком много попыток. Повторите через {wait} с',
                           429)
        if not login or not password:
            raise ApiError('Введите логин и пароль')
        u = authenticate(login, password)
        if not u:
            _rate_fail_login(ip, login)
            audit(None, ip, 'login.failed', login[:80])
            raise ApiError('Неверный логин или пароль', 401)
        _rate_ok_login(ip, login)
        audit(u, ip, 'login')
        with _state_lock:
            d = load_users()
            cur = next((x for x in d['users'] if x['id'] == u['id']), None)
            if cur:
                cur['last_login'] = time.time()
                cur['last_ip'] = ip
                save_users(d)
                u = cur
        return u, create_session(u, ip)

    def _login(self, data):
        u, token = self._login_user(data)
        self._json({'ok': True, 'user': public_user(u)},
                   cookie=session_cookie(token))

    def _form_body(self):
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            n = 0
        if n > 100_000:
            raise ApiError('Слишком большой запрос', 413)
        raw = self.rfile.read(n) if n else b''
        text = raw.decode('utf-8', 'replace')
        ctype = self.headers.get('Content-Type') or ''
        if 'json' in ctype:
            try:
                data = json.loads(text or '{}')
            except Exception:
                return {}
            return data if isinstance(data, dict) else {}
        parsed = urllib.parse.parse_qs(text, keep_blank_values=True)
        return {k: v[-1] if v else '' for k, v in parsed.items()}

    # --- GET --------------------------------------------------------------
    def do_GET(self):
        try:
            u = urllib.parse.urlparse(self.path)
            path = u.path
            q = urllib.parse.parse_qs(u.query)
            a = self._auth()
            user = a['user']

            if path == '/logout':
                tok = _cookie_value(self.headers.get('Cookie'), COOKIE)
                if tok:
                    drop_session(tok)
                return self._html(_read_template('login.html'),
                                  cookie=clear_cookie())
            if path == '/login':
                if user:
                    return self._redirect('/')
                return self._html(_read_template('login.html'))
            if path in ('/', '/index.html'):
                if not user:
                    return self._redirect('/login')
                return self._html(_read_template('panel.html'))
            if path == '/favicon.ico':
                return self._send(204, b'', 'image/x-icon')
            if path.startswith('/static/'):
                return self._static(path)
            if not path.startswith('/api/'):
                return self._send(404, 'not found', 'text/plain; charset=utf-8')

            if not user:
                return self._json({'error': 'Не авторизован'}, 401)

            if path == '/api/me':
                return self._json(me_view(user))
            if path == '/api/status':
                return self._json(status())
            if path == '/api/connections':
                return self._json(connections())
            if path == '/api/system':
                return self._json(system())
            if path == '/api/logs':
                try:
                    n = max(20, min(1000, int(q.get('n', ['140'])[0])))
                except ValueError:
                    n = 140
                return self._json({'log': logs(n)})
            if path == '/api/audit':
                if user.get('role') != 'admin':
                    return self._json({'error': 'Нет прав'}, 403)
                try:
                    n = max(20, min(1000, int(q.get('n', ['200'])[0])))
                except ValueError:
                    n = 200
                return self._json({'log': audit_tail(n)})
            if path == '/api/subscriptions':
                return self._json(subscriptions_view(user.get('role') == 'admin'))
            if path == '/api/routes':
                return self._json(routes_view())
            if path == '/api/users':
                if user.get('role') != 'admin':
                    return self._json({'error': 'Нет прав'}, 403)
                return self._json(users_view())
            return self._json({'error': 'Не найдено'}, 404)
        except ApiError as e:
            self._json({'error': str(e)}, e.code)
        except Exception:
            sys.stderr.write('webui GET %s: %s\n' %
                             (self.path, traceback.format_exc()))
            self._json({'error': 'Внутренняя ошибка сервера'}, 500)

    # --- POST -------------------------------------------------------------
    def do_POST(self):
        try:
            path = urllib.parse.urlparse(self.path).path
            if path == '/login':
                origin = self.headers.get('Origin')
                if origin and origin != 'null':
                    host = self.headers.get('Host') or ''
                    if origin.rstrip('/') not in (f'https://{host}',
                                                  f'http://{host}'):
                        raise ApiError('Запрос отклонён', 403)
                try:
                    _, token = self._login_user(self._form_body())
                except ApiError as e:
                    return self._redirect('/login?e=' +
                                          urllib.parse.quote(str(e)))
                return self._redirect('/', cookie=session_cookie(token),
                                      status=303)
            if path == '/api/login':
                if self.headers.get('X-VPN-UI') != '1':
                    raise ApiError('Запрос отклонён', 403)
                return self._login(self._body())
            a = self._auth()
            user = a['user']
            if not user:
                return self._json({'error': 'Не авторизован'}, 401)
            if not self._csrf(a):
                return self._json({'error': 'CSRF: запрос отклонён'}, 403)
            data = self._body()
            audit(user, self.client_address[0], path, _audit_detail(data))

            if path == '/api/logout':
                drop_session(a['token'])
                return self._json({'ok': True}, cookie=clear_cookie())

            admin = user.get('role') == 'admin'
            if not admin:
                if path == '/api/users/password' and \
                        (data.get('id') in (None, '', user['id'])):
                    return self._json(user_password(data, user, a['token']))
                if path == '/api/routes/test':
                    return self._json(route_test(data))
                return self._json({'error': 'Нет прав'}, 403)

            if path == '/api/subscriptions/add':
                return self._json(sub_add(data))
            if path == '/api/subscriptions/save':
                return self._json(sub_save(data))
            if path == '/api/subscriptions/delete':
                return self._json(sub_delete(data))
            if path == '/api/subscriptions/refresh':
                return self._json(sub_refresh(data))
            if path == '/api/configs/save':
                return self._json(cfg_save(data))
            if path == '/api/configs/add':
                return self._json(cfg_add(data))
            if path == '/api/configs/delete':
                return self._json(cfg_delete(data))
            if path == '/api/routes/save':
                return self._json(routes_save(data))
            if path == '/api/routes/reset':
                return self._json(routes_reset())
            if path == '/api/routes/test':
                return self._json(route_test(data))
            if path == '/api/apply':
                return self._json(apply_changes())
            if path == '/api/revert':
                return self._json(revert_changes())
            if path == '/api/settings':
                return self._json(settings_save(data))
            if path == '/api/select':
                return self._json(select_node(data))
            if path == '/api/auto':
                return self._json(select_node({'name': 'auto'}))
            if path == '/api/power':
                return self._json(power(data))
            if path == '/api/restart':
                return self._json(restart_vpn())
            if path == '/api/update':
                return self._json(legacy_update())
            if path == '/api/users/add':
                return self._json(user_add(data))
            if path == '/api/users/update':
                return self._json(user_update(data, user))
            if path == '/api/users/delete':
                return self._json(user_delete(data, user))
            if path == '/api/users/password':
                return self._json(user_password(data, user, a['token']))
            return self._json({'error': 'Не найдено'}, 404)
        except ApiError as e:
            self._json({'error': str(e)}, e.code)
        except Exception:
            sys.stderr.write('webui POST %s: %s\n' %
                             (self.path, traceback.format_exc()))
            self._json({'error': 'Внутренняя ошибка сервера'}, 500)

    def do_HEAD(self):
        self.do_GET()

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header('Allow', 'GET, HEAD, POST, OPTIONS')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', '0')
        self.end_headers()


def warmup():
    while True:
        try:
            ext_ip(force=True)
        except Exception:
            pass
        time.sleep(60)


def subs_loop():
    time.sleep(6)
    while True:
        changed = False
        try:
            with _state_lock:
                subs = L.load_subs()
                due = [dict(s) for s in subs
                       if s.get('enabled', True) and s.get('url') and
                       (not s.get('last_fetch') or
                        time.time() - s['last_fetch'] > 900)]
            if due:
                res = _refresh_many(due)
                changed = res['updated'] > 0
            # A subscription fetch rotates short ids / SNI, so the cached
            # config differs from the applied one.  Rebuild and restart
            # automatically instead of leaving a permanent "pending"
            # banner in the panel.
            if changed and L.load_settings().get('auto_apply', True):
                try:
                    if L.pending(L.collect(*L.load_state())):
                        apply_changes()
                except Exception as e:
                    sys.stderr.write('subs_loop auto-apply: %s\n' % e)
        except Exception as e:
            sys.stderr.write('subs_loop: %s\n' % e)
        time.sleep(60)


class PanelServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, ssl_ctx, max_threads=MAX_THREADS):
        self.ssl_ctx = ssl_ctx
        self._slots = threading.BoundedSemaphore(max_threads)
        super().__init__(addr, handler)

    def process_request(self, request, client_address):
        if not self._slots.acquire(False):
            # Too many concurrent clients: drop the connection instead of
            # spawning an unbounded number of threads.
            try:
                request.close()
            except OSError:
                pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def finish_request(self, request, client_address):
        # The TLS handshake runs in the worker thread: a stalled client can
        # no longer block accept() for everyone (C1/C2).
        try:
            request.settimeout(HANDSHAKE_TIMEOUT)
            tls = self.ssl_ctx.wrap_socket(request, server_side=True)
        except Exception:
            try:
                request.close()
            except OSError:
                pass
            return
        try:
            super().finish_request(tls, client_address)
        finally:
            try:
                tls.close()
            except OSError:
                pass

    def handle_error(self, request, client_address):
        pass


def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CERT, KEY)
    srv = PanelServer((BIND, PORT), Handler, ctx)
    threading.Thread(target=warmup, daemon=True).start()
    threading.Thread(target=subs_loop, daemon=True).start()
    srv.serve_forever()


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--init-admin':
        sys.exit(init_admin_cli())
    main()
