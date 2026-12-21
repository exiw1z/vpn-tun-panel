/* VPN TUN panel — client */
(function () {
  'use strict';

  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };

  var VIEWS = {
    overview: { title: 'Обзор' },
    connections: { title: 'Соединения' },
    subscriptions: { title: 'Подписки' },
    configs: { title: 'Конфиги' },
    routes: { title: 'Маршруты' },
    users: { title: 'Пользователи' },
    appearance: { title: 'Оформление' },
    system: { title: 'Система' },
    logs: { title: 'Логи' }
  };
  var ROLE = { admin: 'Администратор', viewer: 'Наблюдатель' };

  function isAdmin() {
    return !!(state.me && state.me.user && state.me.user.role === 'admin');
  }

  var state = {
    me: null, status: null, subs: null, users: null, view: 'overview',
    conns: [], connQ: '', cfgQ: '', cfgFilter: 'all',
    routes: null, routesMeta: null,
    statusTimer: null, connTimer: null, sysTimer: null, logTimer: null,
    logs: '', busy: false, modalResolve: null, lastError: 0, autoDirty: false
  };

  /* ------------------------------------------------------------ utils */
  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function icon(name, cls) {
    return '<svg class="ico ' + (cls || '') + '" aria-hidden="true"><use href="#i-' + name + '"/></svg>';
  }
  function ccLabel(cc) {
    return (cc && /^[A-Za-z]{2}$/.test(cc)) ? cc.toUpperCase() : '';
  }
  function flagIcon(cc) {
    var label = ccLabel(cc);
    if (!label) return '<span class="flag-box is-unknown">' + icon('globe') + '</span>';
    return '<span class="flag-box">' +
      '<span class="cc-fallback">' + label + '</span>' +
      '<img class="flag-img" src="/static/flags/' + label.toLowerCase() + '.svg"' +
      ' alt="' + label + '" loading="lazy">' +
      '</span>';
  }
  document.addEventListener('error', function (e) {
    var t = e.target;
    if (t && t.classList && t.classList.contains('flag-img')) t.style.display = 'none';
  }, true);
  function cleanName(v) {
    return String(v == null ? '' : v)
      .replace(/[\u{1F100}-\u{1FAFF}\u{2600}-\u{27BF}\uFE0F]/gu, '')
      .replace(/[\u200B-\u200D\u2060\uFEFF]/g, '')
      .replace(/\s+/g, ' ').trim();
  }
  function displayName(c) {
    return cleanName(c.name) || (c.server + ':' + c.port);
  }
  function shortAddr(server, port) {
    var host = String(server == null ? '' : server);
    if (host.length > 24) {
      host = host.slice(0, 23).replace(/[.\-:]+$/, '') + '…';
    }
    return host + ':' + port;
  }
  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + ' Б';
    var u = ['КБ', 'МБ', 'ГБ', 'ТБ'], i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
    return (n >= 100 ? Math.round(n) : n.toFixed(1).replace('.0', '')) + ' ' + u[i];
  }
  function fmtSpeed(n) {
    n = Number(n) || 0;
    if (n < 1024) return { v: String(Math.round(n)), u: 'Б/с' };
    return { v: (n / 1024 >= 100 ? Math.round(n / 1024) : (n / 1024).toFixed(1).replace('.0', '')), u: 'КБ/с' };
  }
  function fmtTime(ts) {
    if (!ts) return '—';
    var d = new Date(ts * 1000);
    return d.toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
  }
  function ago(ts) {
    if (!ts) return 'никогда';
    var s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
    if (s < 60) return 'только что';
    if (s < 3600) return Math.floor(s / 60) + ' мин назад';
    if (s < 86400) return Math.floor(s / 3600) + ' ч назад';
    return Math.floor(s / 86400) + ' дн назад';
  }
  function pctClass(p) { return p >= 90 ? 'red' : p >= 70 ? 'amber' : 'green'; }
  function failText(e) { return (e && e.message) ? e.message : 'Неизвестная ошибка'; }

  /* ------------------------------------------------------------ api */
  function api(path, body) {
    var opt = { method: 'GET', headers: { 'X-VPN-UI': '1' }, credentials: 'same-origin' };
    if (body !== undefined) {
      opt.method = 'POST';
      opt.headers['Content-Type'] = 'application/json';
      opt.body = JSON.stringify(body);
    }
    return fetch(path, opt).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (data) {
        if (r.status === 401 && path !== '/api/login') {
          location.replace('/login');
          throw new Error('Сессия истекла');
        }
        if (!r.ok || data.error) throw new Error(data.error || ('Ошибка ' + r.status));
        return data;
      });
    });
  }

  /* ------------------------------------------------------------ toast */
  function toast(text, type, title) {
    var wrap = $('#toasts');
    var el = document.createElement('div');
    el.className = 'toast ' + (type || 'ok');
    var ic = type === 'error' ? 'close' : type === 'info' ? 'info' : 'check';
    el.innerHTML = '<span class="t-ico">' + icon(ic) + '</span>' +
      '<div class="t-text">' + (title ? '<b>' + esc(title) + '</b>' : '') + esc(text) + '</div>' +
      '<button class="t-close" aria-label="Закрыть">×</button>';
    wrap.appendChild(el);
    var close = function () {
      if (!el.parentNode) return;
      el.classList.add('out');
      setTimeout(function () { if (el.parentNode) el.remove(); }, 180);
    };
    el.querySelector('.t-close').onclick = close;
    setTimeout(close, type === 'error' ? 9000 : 4800);
  }

  /* ------------------------------------------------------------ modal */
  function closeModal() {
    var w = $('#modalWrap');
    w.classList.remove('show');
    document.body.classList.remove('no-scroll');
    if (state.modalResolve) {
      var r = state.modalResolve;
      state.modalResolve = null;
      r(false);
    }
    setTimeout(function () { if (!w.classList.contains('show')) $('#modalBody').innerHTML = ''; }, 240);
  }
  function openModal(opts) {
    $('#modalTitle').textContent = opts.title || '';
    var sub = $('#modalSub');
    sub.textContent = opts.sub || '';
    sub.hidden = !opts.sub;
    $('#modal').classList.toggle('wide', !!opts.wide);
    $('#modalBody').innerHTML = opts.body || '';
    $('#modalFoot').innerHTML = opts.foot || '';
    $('#modalWrap').classList.add('show');
    document.body.classList.add('no-scroll');
  }
  function confirmAction(opts) {
    return new Promise(function (resolve) {
      state.modalResolve = resolve;
      openModal({
        title: opts.title,
        body: '<p class="confirm-text">' + opts.text + '</p>',
        foot: '<button class="btn" data-x="cancel" type="button">Отмена</button>' +
          '<button class="btn ' + (opts.danger ? 'btn-red' : 'btn-accent') + '" data-x="ok" type="button">' +
          esc(opts.confirm || 'Подтвердить') + '</button>'
      });
      $('#modalFoot [data-x=cancel]').onclick = closeModal;
      $('#modalFoot [data-x=ok]').onclick = function () {
        var r = state.modalResolve;
        state.modalResolve = null;
        closeModal();
        if (r) r(true);
      };
    });
  }
  function openForm(cfg) {
    openModal({
      title: cfg.title, sub: cfg.sub, wide: cfg.wide,
      body: '<form id="mForm" novalidate>' + cfg.body + '<div class="form-error" id="mErr" role="alert"></div></form>',
      foot: '<button class="btn" type="button" id="mCancel">Отмена</button>' +
        '<button class="btn ' + (cfg.danger ? 'btn-red' : 'btn-accent') + '" type="submit" form="mForm" id="mOk">' +
        esc(cfg.ok || 'Сохранить') + '</button>'
    });
    var form = $('#mForm'), err = $('#mErr'), ok = $('#mOk');
    $('#mCancel').onclick = closeModal;
    form.onsubmit = function (e) {
      e.preventDefault();
      err.classList.remove('show');
      ok.disabled = true;
      ok.classList.add('loading');
      Promise.resolve().then(function () {
        return cfg.onSubmit(new FormData(form));
      }).then(function () {
        closeModal();
      }).catch(function (ex) {
        err.textContent = failText(ex);
        err.classList.add('show');
        ok.disabled = false;
        ok.classList.remove('loading');
      });
    };
    if (cfg.onOpen) cfg.onOpen(form);
    var first = form.querySelector('input:not([type=hidden]),textarea,select');
    if (first) setTimeout(function () { first.focus(); }, 60);
  }
  function setBusy(btn, on) {
    if (!btn) return;
    btn.disabled = on;
    btn.classList.toggle('loading', on);
  }

  /* ------------------------------------------------------------ shell */
  function isMobile() { return window.matchMedia('(max-width: 1100px)').matches; }

  function openSide() {
    if (isMobile()) {
      $('#app').classList.add('side-open');
      $('#scrim').classList.add('show');
      $('#burger').setAttribute('aria-expanded', 'true');
      document.body.classList.add('no-scroll');
    } else {
      $('#app').classList.remove('side-collapsed');
      localStorage.setItem('vpn-side', 'open');
    }
  }
  function closeSide() {
    $('#app').classList.remove('side-open');
    $('#scrim').classList.remove('show');
    $('#burger').setAttribute('aria-expanded', 'false');
    if (isMobile()) document.body.classList.remove('no-scroll');
    if (!isMobile()) {
      $('#app').classList.add('side-collapsed');
      localStorage.setItem('vpn-side', 'closed');
    }
  }
  function toggleSide() {
    if (isMobile()) {
      if ($('#app').classList.contains('side-open')) closeSide(); else openSide();
    } else {
      if ($('#app').classList.contains('side-collapsed')) openSide(); else closeSide();
    }
  }

  function applyUser() {
    if (!state.me || !state.me.user) return;
    var u = state.me.user;
    var letter = (u.name || u.login || '?').trim().charAt(0);
    $$('.avatar').forEach(function (a) { if (a.id === 'sideAvatar' || a.id === 'topAvatar') a.textContent = letter; });
    $('#sideName').textContent = u.name || u.login;
    $('#sideRole').textContent = ROLE[u.role] || u.role;
    $('#menuName').textContent = u.name || u.login;
    $('#menuRole').textContent = (ROLE[u.role] || u.role) + ' · ' + u.login;
    $('#navUsers').hidden = u.role !== 'admin';
    ['#subsAddBtn', '#cfgAddBtn', '#ovRefreshBtn', '#applyBtn'].forEach(function (sel) {
      var el = $(sel);
      if (el) el.hidden = u.role !== 'admin';
    });
    var c = state.me.counts || {};
    if (c.subs != null) $('#navSubs').textContent = c.subs;
    if (c.configs != null) $('#navCfgs').textContent = c.configs;
    if (state.me.users_count != null) $('#ovUsers').textContent = state.me.users_count;
  }

  function setView(v, push) {
    if (!VIEWS[v]) v = 'overview';
    state.view = v;
    $$('.view').forEach(function (el) { el.classList.toggle('active', el.id === 'view-' + v); });
    $$('.nav-item').forEach(function (el) { el.classList.toggle('active', el.dataset.view === v); });
    var title = $('#viewTitle');
    title.textContent = VIEWS[v].title;
    title.classList.remove('title-in');
    void title.offsetWidth;
    title.classList.add('title-in');
    document.title = VIEWS[v].title + ' — MiHomo';
    if (push !== false && location.hash !== '#' + v) history.replaceState(null, '', '#' + v);
    if (isMobile()) closeSide();
    stopTimers();
    if (v === 'overview') { refreshStatus(); }
    if (v === 'connections') { loadConnections(); state.connTimer = setInterval(function () { loadConnections(true); }, 5000); }
    if (v === 'subscriptions') { loadSubs(); }
    if (v === 'configs') { loadSubs(); }
    if (v === 'routes') { loadRoutes(); }
    if (v === 'users') { loadUsers(); }
    if (v === 'system') { loadSystem(); state.sysTimer = setInterval(loadSystem, 6000); }
    if (v === 'logs') { loadLogs(); state.logTimer = setInterval(function () { loadLogs(true); }, 10000); }
    window.scrollTo(0, 0);
  }
  function stopTimers() {
    if (state.connTimer) clearInterval(state.connTimer);
    if (state.sysTimer) clearInterval(state.sysTimer);
    if (state.logTimer) clearInterval(state.logTimer);
    state.connTimer = state.sysTimer = state.logTimer = null;
  }

  /* ------------------------------------------------------------ status */
  function pingHtml(ms) {
    if (ms == null || ms <= 0) return '<span class="delay">' + icon('activity') + ' —</span>';
    var cls = ms < 80 ? 'ok' : ms < 200 ? 'mid' : 'bad';
    return '<span class="delay ' + cls + '" title="Сетевая задержка до узла">' + icon('activity') + ' ' + Math.round(ms) + ' мс</span>';
  }

  function refreshStatus(silent) {
    return api('/api/status').then(function (s) {
      state.status = s;
      renderStatus(s);
    }).catch(function (e) {
      if (!silent && Date.now() - state.lastError > 15000) {
        state.lastError = Date.now();
        toast(failText(e), 'error', 'Статус недоступен');
      }
    });
  }

  function renderStatus(s) {
    var on = s.service === 'active';
    var mode = s.mode;
    var modeLabel = !on ? 'выключен' : (!mode ? '—' : mode === 'auto' ? 'Автовыбор' : mode);
    var auto = s.auto_now || '—';
    var counts = s.counts || {};

    // top pill
    var pill = $('#svcPill');
    pill.className = 'svc-pill ' + (on ? 'on' : 'off');
    pill.innerHTML = '<span class="dot ' + (on ? 'green' : 'red') + '"></span><span class="txt">' +
      (on ? 'VPN активен' : 'VPN выключен') + '</span><span class="txt-short">VPN</span>';

    // overview hero
    $('#ovDot').className = 'dot ' + (on ? 'green' : 'red');
    var st = $('#ovState');
    st.textContent = on ? 'VPN активен' : 'VPN выключен';
    st.className = 'state ' + (on ? 'on' : 'off');
    var badge = $('#ovBadge');
    if (!on) { badge.className = 'badge badge-red'; badge.textContent = 'туннель остановлен'; }
    else if (mode === 'auto') { badge.className = 'badge badge-blue'; badge.textContent = 'автовыбор'; }
    else { badge.className = 'badge badge-green'; badge.textContent = 'узел закреплён'; }
    $('#ovIp').textContent = s.ip || '—';
    $('#ovMode').textContent = modeLabel;
    $('#ovAuto').textContent = auto;
    $('#ovUptime').textContent = s.uptime || '—';
    $('#ovVersion').textContent = s.version || '—';

    var tr = s.traffic;
    var ds = fmtSpeed(tr ? tr.down : 0), us = fmtSpeed(tr ? tr.up : 0);
    $('#ovDown').textContent = ds.v; $('#ovDownUnit').textContent = ds.u;
    $('#ovUp').textContent = us.v; $('#ovUpUnit').textContent = us.u;

    $('#ovSubs').textContent = counts.subs != null ? counts.subs : 0;
    $('#ovCfgs').textContent = counts.configs != null ? counts.configs : 0;
    $('#ovEnabled').textContent = counts.enabled != null ? counts.enabled : 0;
    if (state.me && state.me.user.role === 'admin') {
      if (state.me.users_count != null) $('#ovUsers').textContent = state.me.users_count;
      else if (state.users) $('#ovUsers').textContent = state.users.items.length;
    } else $('#ovUsers').textContent = '—';

    if (counts.subs != null) $('#navSubs').textContent = counts.subs;
    if (counts.configs != null) $('#navCfgs').textContent = counts.configs;
    if (s.routes) {
      var rn = $('#navRoutes');
      rn.textContent = s.routes.enabled || 0;
      rn.hidden = !s.routes.enabled;
    }
    if (tr && tr.conns != null) {
      var nb = $('#navConns');
      nb.textContent = tr.conns;
      nb.hidden = state.view === 'connections' || !tr.conns;
    }

    // power button
    var pb = $('#ovPowerBtn');
    pb.innerHTML = icon('power') + (on ? 'Выключить' : 'Включить');
    pb.className = 'btn ' + (on ? '' : 'btn-green');
    $('#ovAutoBtn').disabled = !on || mode === 'auto';
    $('#ovAutoBtn2').disabled = !on || mode === 'auto';

    renderPending(s.pending);
    renderOverviewNodes(s);
    applySettings(s.settings);
  }

  function renderPending(pending) {
    ['#pendingOverview', '#subsPending', '#cfgsPending', '#routesPending'].forEach(function (sel) {
      var el = $(sel);
      if (!el) return;
      if (!pending) { el.innerHTML = ''; return; }
      var canAdmin = isAdmin();
      el.innerHTML = '<div class="banner amber">' + icon('warn', 'banner-ico') +
        '<div class="banner-text"><b>Есть неприменённые изменения</b>' +
        '<span>' + (canAdmin ? 'Изменились узлы или маршруты. Соберите конфиг и перезапустите туннель, чтобы применить.' : 'Изменения применит администратор.') + '</span></div>' +
        (canAdmin ? '<div class="banner-actions">' +
        '<button class="btn btn-sm" data-revert>Отменить</button>' +
        '<button class="btn btn-sm btn-accent" data-apply>Применить</button>' +
        '</div>' : '') + '</div>';
    });
    var btn = $('#applyBtn');
    btn.hidden = !pending || !isAdmin();
    $('#ovApplyBtn').hidden = !pending || !isAdmin();
  }

  function renderOverviewNodes(s) {
    // Overview lists only configs that the core can actually use.
    var list = (s.configs || []).filter(function (c) { return c.supported; });
    $('#ovNodesCount').textContent = list.length;
    var box = $('#overviewNodes');
    if (!list.length) {
      box.innerHTML = '<div class="empty">' +
        '<div class="empty-ico">' + icon('server') + '</div>' +
        '<h3>Нет доступных конфигов</h3><p>Проверьте подписки и добавьте конфиги.</p>' +
        '<button class="btn btn-sm btn-accent" data-goto="configs">Перейти к конфигам</button></div>';
      return;
    }
    box.innerHTML = list.map(function (c) {
      var active = c.state === 'active';
      var off = !c.enabled || !c.sub_enabled;
      var where = [];
      [cleanName(c.sub_title), cleanName(c.city)].forEach(function (x) {
        if (x && where.indexOf(x) < 0) where.push(x);
      });
      return '<div class="ov-row' + (active ? ' is-active' : '') + (off ? ' is-off' : '') + '">' +
        '<div class="ov-main"><span class="ov-flag">' + flagIcon(c.cc) + '</span>' +
        '<div class="ov-name"><div class="n"><span class="ellipsis">' + esc(displayName(c)) + '</span></div>' +
        '<div class="s">' + esc(where.join(' · ')) + '</div></div></div>' +
        '<div class="ov-net"><span class="badge badge-net net-' + esc(c.network) + '">' +
        esc(c.network_label || c.network) + '</span></div>' +
        '<div class="ov-meta"><span class="ov-addr" title="' + esc(c.server + ':' + c.port) + '">' +
        esc(shortAddr(c.server, c.port)) + '</span>' +
        pingHtml(c.rtt) + '</div>' +
        '<div class="ov-act"><button class="btn btn-sm ' + (active ? '' : 'btn-accent') + '"' +
        ' data-select="' + esc(c.tag) + '"' + (active || off ? ' disabled' : '') + '>' +
        (active ? 'Выбран' : 'Выбрать') + '</button></div></div>';
    }).join('');
  }

  function doSelect(tag, btn) {
    if (!tag) return;
    setBusy(btn, true);
    api('/api/select', { name: tag }).then(function () {
      toast('Узел выбран: ' + tag, 'ok');
      return refreshStatus();
    }).catch(function (e) {
      toast(failText(e), 'error', 'Не удалось выбрать узел');
    }).then(function () { setBusy(btn, false); });
  }

  function doAuto(btn) {
    setBusy(btn, true);
    api('/api/auto', {}).then(function () {
      toast('Включён автовыбор узла', 'ok');
      return refreshStatus();
    }).catch(function (e) {
      toast(failText(e), 'error', 'Не удалось включить автовыбор');
    }).then(function () { setBusy(btn, false); });
  }

  function applySettings(s) {
    s = s || {};
    if (!state.autoDirty) {
      var inp = $('#autoInterval');
      if (inp && document.activeElement !== inp) {
        inp.value = Math.max(1, Math.round((Number(s.auto_interval) || 600) / 60));
        syncAutoSteps();
      }
      var chk = $('#autoApply');
      if (chk) chk.checked = s.auto_apply !== false;
    }
    var card = $('.auto-card');
    if (card) card.classList.toggle('readonly', !(state.me && state.me.user.role === 'admin'));
  }

  function syncAutoSteps() {
    var inp = $('#autoInterval');
    if (!inp) return;
    var v = Number(inp.value);
    var m = $('#autoMinus'), p = $('#autoPlus');
    if (m) m.disabled = isFinite(v) && v <= 1;
    if (p) p.disabled = isFinite(v) && v >= 1440;
  }

  function stepAuto(delta) {
    var inp = $('#autoInterval');
    if (!inp) return;
    var v = Math.round(Number(inp.value) || 0) + delta;
    v = Math.max(1, Math.min(1440, v));
    inp.value = v;
    state.autoDirty = true;
    syncAutoSteps();
  }

  function doSaveAuto(btn) {
    var inp = $('#autoInterval');
    var mins = Number(String(inp.value).replace(',', '.'));
    if (!isFinite(mins) || mins < 1 || mins > 1440) {
      toast('Интервал: от 1 до 1440 минут', 'error', 'Автовыбор');
      inp.focus();
      return;
    }
    var prev = (state.status && state.status.settings) || {};
    var intervalChanged = Math.round(mins * 60) !== Number(prev.auto_interval);
    setBusy(btn, true);
    api('/api/settings', {
      auto_interval: Math.round(mins * 60),
      auto_apply: $('#autoApply').checked
    }).then(function (d) {
      state.autoDirty = false;
      applySettings(d.settings);
      toast(intervalChanged
        ? 'Проверка пинга: каждые ' + mins + ' мин. Конфиг применён.'
        : 'Настройки автовыбора сохранены.', 'ok', 'Автовыбор');
      return refreshStatus(true);
    }).catch(function (e) {
      toast(failText(e), 'error', 'Не удалось сохранить');
    }).then(function () { setBusy(btn, false); });
  }

  function doApply(btn) {
    if (state.busy) return Promise.resolve();
    return confirmAction({
      title: 'Применить изменения?',
      text: 'Конфиг VPN будет пересобран, сервис <b>vpn-tun</b> перезапущен.<br>Туннель прервётся на несколько секунд.',
      confirm: 'Применить'
    }).then(function (ok) {
      if (!ok) return;
      state.busy = true;
      setBusy(btn || $('#applyBtn'), true);
      return api('/api/apply', {}).then(function (r) {
        var res = r.result || {};
        toast('Применено. Узлов: ' + (res.nodes || 0) + ', режим: ' + (res.default || '—'), 'ok', 'Конфиг обновлён');
        return refreshStatus();
      }).catch(function (e) {
        toast(failText(e), 'error', 'Не удалось применить');
      }).then(function () {
        state.busy = false;
        setBusy(btn || $('#applyBtn'), false);
        if (state.view === 'subscriptions' || state.view === 'configs') loadSubs();
      });
    });
  }

  function doRevert(btn) {
    if (state.busy) return Promise.resolve();
    return confirmAction({
      title: 'Отменить неприменённые изменения?',
      text: 'Подписки и настройки конфигов будут восстановлены на момент последнего применения. ' +
        'Туннель перезапускать не нужно — он уже работает по применённому конфигу.',
      confirm: 'Отменить изменения',
      danger: true
    }).then(function (ok) {
      if (!ok) return;
      state.busy = true;
      setBusy(btn, true);
      return api('/api/revert', {}).then(function () {
        toast('Неприменённые изменения отменены', 'ok', 'Состояние восстановлено');
        return refreshStatus().then(function () {
          if (state.view === 'subscriptions' || state.view === 'configs') loadSubs();
        });
      }).catch(function (e) {
        toast(failText(e), 'error', 'Не удалось отменить');
      }).then(function () {
        state.busy = false;
        setBusy(btn, false);
      });
    });
  }

  function doPower(btn) {
    var on = !(state.status && state.status.service === 'active');
    var pending = state.status && state.status.pending;
    confirmAction({
      title: on ? 'Включить VPN?' : 'Выключить VPN?',
      text: on ? 'Служба <b>vpn-tun</b> будет запущена, весь трафик пойдёт через туннель.'
        : 'Служба <b>vpn-tun</b> будет остановлена, весь трафик пойдёт напрямую.<br>Доступ по SSH сохранится.',
      confirm: on ? 'Включить' : 'Выключить',
      danger: !on
    }).then(function (ok) {
      if (!ok) return;
      setBusy(btn, true);
      api('/api/power', { on: on }).then(function () {
        toast(on ? 'VPN включён' : 'VPN выключен', 'ok');
        if (on && pending) return api('/api/apply', {});
        return null;
      }).then(function () { return refreshStatus(); })
        .catch(function (e) { toast(failText(e), 'error', 'Не удалось изменить состояние'); })
        .then(function () { setBusy(btn, false); });
    });
  }

  function doUpdateAll(btn) {
    setBusy(btn, true);
    api('/api/subscriptions/refresh', {}).then(function (r) {
      var errs = (r.errors || []).length;
      toast('Обновлено подписок: ' + r.updated + (errs ? ', ошибок: ' + errs : ''), errs ? 'info' : 'ok', 'Подписки');
      return refreshStatus();
    }).catch(function (e) {
      toast(failText(e), 'error', 'Не удалось обновить подписки');
    }).then(function () {
      setBusy(btn, false);
      if (state.view === 'subscriptions' || state.view === 'configs') loadSubs();
    });
  }

  /* ------------------------------------------------------------ subscriptions */
  function subHost(url) {
    try { return new URL(url).hostname; } catch (e) { return ''; }
  }
  function loadSubs() {
    return api('/api/subscriptions').then(function (d) {
      state.subs = d;
      var total = d.total || 0;
      $('#navCfgs').textContent = total;
      $('#subsCount').textContent = d.items.length;
      renderSubs();
      renderConfigs();
    }).catch(function (e) {
      toast(failText(e), 'error', 'Не удалось загрузить подписки');
    });
  }
  function afterSubsChange() {
    return loadSubs().then(refreshStatus);
  }

  function renderSubs() {
    var d = state.subs;
    var box = $('#subList');
    if (!d || !d.items.length) {
      box.innerHTML = '';
      var empty = $('#subsEmpty');
      empty.hidden = false;
      empty.innerHTML = '<div class="empty"><div class="empty-ico">' + icon('link') + '</div>' +
        '<h3>Подписок пока нет</h3><p>Добавьте ссылку на подписку — панель загрузит из неё все vless-конфиги.</p>' +
        '<button class="btn btn-sm btn-accent" id="subsAddEmpty">' + icon('plus') + 'Добавить подписку</button></div>';
      $('#subsAddEmpty').onclick = subAddDialog;
      renderPending(d.pending);
      return;
    }
    $('#subsEmpty').hidden = true;
    box.innerHTML = d.items.map(function (s) {
      var cfgs = s.configs || [];
      var supCount = cfgs.filter(function (c) { return c.supported; }).length;
      var activeCount = cfgs.filter(function (c) { return c.supported && c.enabled; }).length;
      var host = subHost(s.url);
      var chips = cfgs.map(function (c) {
        var eff = c.supported && c.enabled && s.enabled;
        return '<button type="button" class="chip ' + (eff ? '' : 'disabled') + (c.supported ? '' : ' unsupported') +
          '" title="' + esc(displayName(c) + ' — ' + c.server + ':' + c.port) + '" data-cfg-search="' + esc(c.server) + '">' +
          '<span class="dot ' + (eff ? 'green' : c.supported ? 'amber' : '') + '"></span>' +
          esc(c.network_label || c.network) + ' · ' + esc(c.port) + (c.supported ? '' : ' · нет') + '</button>';
      }).join('');
      return '<article class="sub-card ' + (s.enabled ? '' : 'off') + '">' +
        '<div class="sub-top">' +
        '<div class="sub-icon">' + icon('link') + '</div>' +
        '<div class="sub-main"><div class="sub-title"><span class="t">' + esc(s.title || 'Без названия') + '</span>' +
        (s.enabled ? '<span class="badge badge-green">включена</span>' : '<span class="badge badge-gray">выключена</span>') +
        '<span class="badge badge-gray count-badge">' + cfgs.length + ' конфигов</span></div>' +
        (host ? '<div class="sub-url" title="' + esc(s.url) + '">' + esc(s.url) + '</div>' : '') +
        '<div class="sub-meta"><span>рабочих: <b>' + supCount + '</b></span><span>в туннеле: <b>' + activeCount + '</b></span>' +
        '<span>обновлено: <b>' + esc(ago(s.last_fetch)) + '</b></span></div>' +
        (s.last_error ? '<div class="sub-err">' + icon('warn') + '<span>' + esc(s.last_error) + '</span></div>' : '') +
        '</div>' +
        '<div class="sub-actions">' +
        (isAdmin() ? (
        '<label class="switch" title="' + (s.enabled ? 'Выключить подписку' : 'Включить подписку') + '">' +
        '<input type="checkbox" data-sub-toggle="' + esc(s.id) + '"' + (s.enabled ? ' checked' : '') + '><span class="track"></span></label>' +
        '<button class="btn btn-sm" data-sub-refresh="' + esc(s.id) + '" title="Обновить">' + icon('refresh') + '</button>' +
        '<button class="btn btn-sm" data-sub-edit="' + esc(s.id) + '" title="Изменить">' + icon('edit') + '</button>' +
        '<button class="btn btn-sm btn-red" data-sub-delete="' + esc(s.id) + '" title="Удалить">' + icon('trash') + '</button>') : '') +
        '</div></div>' +
        '<div class="sub-chips">' + chips + '</div>' +
        '</article>';
    }).join('');
    renderPending(d.pending);
  }

  function subAddDialog() {
    if (!isAdmin()) return;
    openForm({
      title: 'Добавить подписку',
      sub: 'Панель скачает все vless-конфиги из ссылки.',
      ok: 'Добавить',
      body: '<label class="field"><span>Название</span><input name="title" type="text" maxlength="80" placeholder="Например, Берлин"></label>' +
        '<label class="field"><span>URL подписки</span><input name="url" type="url" required placeholder="https://example.com/sub/...">' +
        '<div class="hint">Поддерживаются http/https. Содержимое — обычный или base64 список vless://.</div></label>',
      onSubmit: function (fd) {
        var url = (fd.get('url') || '').trim();
        var title = (fd.get('title') || '').trim();
        if (!url) throw new Error('Укажите URL подписки');
        return api('/api/subscriptions/add', { url: url, title: title }).then(function (r) {
          if (r.error) toast(r.error, 'info', 'Подписка добавлена с ошибкой');
          else toast('Загружено конфигов: ' + r.configs, 'ok', 'Подписка добавлена');
          return afterSubsChange();
        });
      }
    });
  }

  function subEditDialog(id) {
    var s = findSub(id);
    if (!s) return;
    openForm({
      title: 'Изменить подписку',
      ok: 'Сохранить',
      body: '<label class="field"><span>Название</span><input name="title" type="text" maxlength="80" value="' + esc(s.title) + '"></label>' +
        '<label class="field"><span>URL подписки</span><input name="url" type="url" value="' + esc(s.url) + '" required>' +
        '<div class="hint">При смене URL конфиги будут загружены заново.</div></label>' +
        '<label class="check"><input type="checkbox" name="enabled"' + (s.enabled ? ' checked' : '') + '>' +
        '<span class="check-text"><b>Подписка включена</b><span>Выключенная подписка не участвует в сборке конфига.</span></span></label>',
      onSubmit: function (fd) {
        return api('/api/subscriptions/save', {
          id: id,
          title: (fd.get('title') || '').trim(),
          url: (fd.get('url') || '').trim(),
          enabled: fd.get('enabled') === 'on'
        }).then(function (r) {
          toast(r.last_error || ('Конфигов: ' + r.configs), r.last_error ? 'info' : 'ok', 'Подписка сохранена');
          return afterSubsChange();
        });
      }
    });
  }

  function subDeleteDialog(id) {
    var s = findSub(id);
    if (!s) return;
    confirmAction({
      title: 'Удалить подписку?',
      text: 'Подписка <b>' + esc(s.title || subHost(s.url) || id) + '</b> и её ' + (s.configs || []).length + ' конфигов будут удалены из панели.<br>Текущий туннель продолжит работать до применения изменений.',
      confirm: 'Удалить', danger: true
    }).then(function (ok) {
      if (!ok) return;
      api('/api/subscriptions/delete', { id: id }).then(function () {
        toast('Подписка удалена', 'ok');
        return afterSubsChange();
      }).catch(function (e) { toast(failText(e), 'error', 'Не удалось удалить'); });
    });
  }

  function subRefresh(id, btn) {
    setBusy(btn, true);
    api('/api/subscriptions/refresh', id ? { id: id } : {}).then(function (r) {
      var errs = r.errors || [];
      toast(errs.length ? errs[0].error : 'Конфиги подписки обновлены', errs.length ? 'error' : 'ok', 'Обновление');
      return afterSubsChange();
    }).catch(function (e) {
      toast(failText(e), 'error', 'Не удалось обновить');
    }).then(function () { setBusy(btn, false); });
  }

  function findSub(id) {
    if (!state.subs) return null;
    return state.subs.items.filter(function (s) { return s.id === id; })[0] || null;
  }

  /* ------------------------------------------------------------ configs */
  function flattenConfigs() {
    var out = [];
    if (!state.subs) return out;
    state.subs.items.forEach(function (s) {
      (s.configs || []).forEach(function (c) {
        out.push(Object.assign({}, c, { sub_id: s.id, sub_title: s.title || 'Без названия', sub_enabled: s.enabled }));
      });
    });
    (state.subs.manual || []).forEach(function (c) {
      out.push(Object.assign({}, c, { sub_id: 'manual', sub_title: 'Вручную', sub_enabled: true }));
    });
    return out;
  }

  function cfgMatches(c) {
    var q = state.cfgQ.toLowerCase();
    if (q) {
      var hay = [c.name, c.server, c.tag, c.network, c.sub_title, c.city, c.port, c.security].join(' ').toLowerCase();
      if (hay.indexOf(q) < 0) return false;
    }
    var f = state.cfgFilter;
    if (f === 'supported') return !!c.supported;
    if (f === 'unsupported') return !c.supported;
    if (f === 'off') return !c.enabled || !c.sub_enabled;
    return true;
  }

  function renderConfigs() {
    var box = $('#cfgList');
    if (!state.subs) return;
    var all = flattenConfigs();
    var visible = all.filter(cfgMatches);
    if (!all.length) {
      box.innerHTML = '';
      var e = $('#cfgsEmpty');
      e.hidden = false;
      e.innerHTML = '<div class="empty"><div class="empty-ico">' + icon('sliders') + '</div>' +
        '<h3>Конфигов нет</h3><p>Добавьте подписку или вставьте vless-ссылку вручную.</p>' +
        '<button class="btn btn-sm btn-accent" id="cfgAddEmpty">' + icon('plus') + 'Добавить вручную</button></div>';
      $('#cfgAddEmpty').onclick = cfgAddDialog;
      renderPending(state.subs.pending);
      return;
    }
    $('#cfgsEmpty').hidden = true;
    if (!visible.length) {
      box.innerHTML = '<div class="empty"><div class="empty-ico">' + icon('search') + '</div>' +
        '<h3>Ничего не найдено</h3><p>Измените поиск или фильтр.</p></div>';
      return;
    }
    var groups = [];
    state.subs.items.forEach(function (s) {
      var items = visible.filter(function (c) { return c.source !== 'manual' && c.sub_id === s.id; });
      if (items.length) groups.push({ id: s.id, title: s.title || 'Без названия', sub: s, items: items });
    });
    var manual = visible.filter(function (c) { return c.source === 'manual'; });
    if (manual.length) groups.push({ id: 'manual', title: 'Вручную', manual: true, items: manual });

    box.innerHTML = groups.map(function (g) {
      var head = '<div class="cfg-group-head"><span class="g-title">' + esc(g.title) + '</span>' +
        '<span class="g-count">' + g.items.length + '</span><span class="spacer"></span>' +
        (g.manual && isAdmin()
          ? '<button class="btn btn-sm" data-cfg-add>' + icon('plus') + 'Добавить</button>'
          : (g.sub && g.sub.enabled ? '<span class="badge badge-green">подписка вкл.</span>' : '<span class="badge badge-gray">подписка выкл.</span>')) +
        '</div>';
      return '<div class="card cfg-group">' + head + g.items.map(cfgRow).join('') + '</div>';
    }).join('');
    renderPending(state.subs.pending);
  }

  function cfgRow(c) {
    var unsupported = !c.supported;
    var eff = c.supported && c.enabled && c.sub_enabled;
    var off = !c.enabled || !c.sub_enabled;
    var admin = isAdmin();
    var city = cleanName(c.city);
    var title = cleanName(c.sub_title);
    var parts = [];
    if (title && title !== city) parts.push(esc(title));
    if (city) parts.push(esc(city));
    if (unsupported) parts.push('<span class="amber">не поддерживается ядром</span>');
    else if (c.custom_name) parts.push('<span class="accent">имя изменено</span>');
    var subline = parts.join(' · ');
    return '<div class="cfg-row ' + (unsupported ? 'unsupported ' : '') + (off ? 'off' : '') + '">' +
      '<label class="switch" title="' + (admin ? (unsupported ? 'Транспорт не поддерживается ядром' : 'Включить/выключить конфиг') : 'Только просмотр') + '">' +
      '<input type="checkbox" data-cfg-toggle="' + esc(c.id) + '"' + (c.supported && c.enabled ? ' checked' : '') +
      (unsupported || !admin ? ' disabled' : '') + '><span class="track"></span></label>' +
      '<div class="cfg-name"><div class="n">' + flagIcon(c.cc) + ' <span class="ellipsis">' + esc(displayName(c)) + '</span></div>' +
      '<div class="s">' + subline + '</div></div>' +
      '<div class="cfg-net"><span class="badge badge-net net-' + esc(c.network) + '" title="' + esc(c.security) + '">' +
      esc(c.network_label || c.network) + '</span></div>' +
      '<div class="cfg-addr" title="' + esc(c.server + ':' + c.port) + '">' + esc(shortAddr(c.server, c.port)) + '</div>' +
      '<div class="cfg-tag" title="' + esc(c.tag || '') + '">' + esc(c.tag || '—') + (c.supported ? '' : ' · нет') + '</div>' +
      '<div class="cfg-actions">' +
      (admin ? ((eff ? '<button class="icon-btn" data-cfg-select="' + esc(c.tag) + '" title="Сделать активным">' + icon('zap') + '</button>' : '') +
      '<button class="icon-btn" data-cfg-edit="' + esc(c.id) + '" title="Переименовать">' + icon('edit') + '</button>' +
      (c.source === 'manual' ? '<button class="icon-btn danger" data-cfg-delete="' + esc(c.id) + '" title="Удалить">' + icon('trash') + '</button>' : '')) : '') +
      '</div></div>';
  }

  function cfgToggle(id, enabled) {
    api('/api/configs/save', { id: id, enabled: enabled }).then(function () {
      toast(enabled ? 'Конфиг включён' : 'Конфиг выключен', 'ok');
      return loadSubs().then(refreshStatus);
    }).catch(function (e) {
      toast(failText(e), 'error', 'Не удалось изменить конфиг');
      loadSubs();
    });
  }

  function cfgEditDialog(id) {
    var c = flattenConfigs().filter(function (x) { return x.id === id; })[0];
    if (!c) return;
    openForm({
      title: 'Переименовать конфиг',
      sub: c.network + ' · ' + c.server + ':' + c.port,
      ok: 'Сохранить',
      body: '<label class="field"><span>Отображаемое имя</span><input name="name" type="text" maxlength="80" value="' + esc(displayName(c)) + '">' +
        '<div class="hint">Оставьте пустым, чтобы вернуть исходное имя из подписки. Тег узла не меняется.</div></label>',
      onSubmit: function (fd) {
        return api('/api/configs/save', { id: id, name: (fd.get('name') || '').trim() }).then(function () {
          toast('Имя конфига сохранено', 'ok');
          return loadSubs();
        });
      }
    });
  }

  function cfgAddDialog() {
    if (!isAdmin()) return;
    openForm({
      title: 'Добавить VLESS-конфиг',
      sub: 'Ручной узел, не привязанный к подписке.',
      ok: 'Добавить',
      wide: true,
      body: '<label class="field"><span>Название (необязательно)</span><input name="name" type="text" maxlength="80" placeholder="Мой сервер"></label>' +
        '<label class="field"><span>Ссылка vless://</span><textarea name="uri" required placeholder="vless://uuid@host:443?type=tcp&security=reality&...#name"></textarea>' +
        '<div class="hint">Можно вставить несколько ссылок — каждая с новой строки.</div></label>',
      onSubmit: function (fd) {
        var lines = (fd.get('uri') || '').split(/[\r\n]+/).map(function (x) { return x.trim(); })
          .filter(function (x) { return x.indexOf('vless://') === 0; });
        var name = (fd.get('name') || '').trim();
        if (!lines.length) throw new Error('Вставьте хотя бы одну ссылку vless://');
        var okCount = 0, errors = [];
        return lines.reduce(function (p, uri, i) {
          return p.then(function () {
            return api('/api/configs/add', { uri: uri, name: lines.length === 1 ? name : '' })
              .then(function () { okCount++; })
              .catch(function (e) { errors.push(e.message); });
          });
        }, Promise.resolve()).then(function () {
          if (!okCount) throw new Error(errors[0] || 'Не удалось добавить конфиг');
          toast('Добавлено: ' + okCount + (errors.length ? ', ошибок: ' + errors.length : ''), errors.length ? 'info' : 'ok', 'Ручной конфиг');
          return loadSubs().then(refreshStatus);
        });
      }
    });
  }

  function cfgDeleteDialog(id) {
    var c = flattenConfigs().filter(function (x) { return x.id === id; })[0];
    if (!c) return;
    confirmAction({
      title: 'Удалить ручной конфиг?',
      text: 'Узел <b>' + esc(c.name) + '</b> (' + esc(c.server) + ':' + c.port + ') будет удалён из панели.',
      confirm: 'Удалить', danger: true
    }).then(function (ok) {
      if (!ok) return;
      api('/api/configs/delete', { id: id }).then(function () {
        toast('Конфиг удалён', 'ok');
        return loadSubs().then(refreshStatus);
      }).catch(function (e) { toast(failText(e), 'error', 'Не удалось удалить'); });
    });
  }

  function gotoConfigsSearch(q) {
    state.cfgQ = q || '';
    state.cfgFilter = 'all';
    $$('#cfgFilter button').forEach(function (b) { b.classList.toggle('on', b.dataset.filter === 'all'); });
    var inp = $('#cfgSearch');
    if (inp) inp.value = state.cfgQ;
    setView('configs');
  }

  /* ------------------------------------------------------------ connections */
  function loadConnections(silent) {
    return api('/api/connections').then(function (d) {
      state.conns = d.items || [];
      var q = state.connQ.toLowerCase();
      var items = state.conns.filter(function (x) {
        if (!q) return true;
        return [x.host, x.dest, x.proc, x.process, (x.chains || []).join(' '), x.net].join(' ').toLowerCase().indexOf(q) >= 0;
      });
      $('#connTotal').textContent = d.total != null ? d.total : state.conns.length;
      $('#connDown').textContent = fmtBytes(d.down);
      $('#connUp').textContent = fmtBytes(d.up);
      var body = $('#connBody');
      if (!items.length) {
        body.innerHTML = '<div class="empty" style="border:0;background:transparent;padding:42px 16px">' +
          '<div class="empty-ico">' + icon('activity') + '</div><h3>' +
          (state.conns.length ? 'Ничего не найдено' : 'Активных соединений нет') + '</h3>' +
          '<p>' + (state.conns.length ? 'Измените поисковый запрос.' : 'Трафик появится здесь, когда пойдут запросы через туннель.') + '</p></div>';
        return;
      }
      body.innerHTML = items.map(function (x) {
        var procCls = x.proc === 'mihomo' ? 'sing' : '';
        var chains = (x.chains || []).join(' → ');
        return '<div class="conn-row">' +
          '<div class="conn-proc"><span class="proc ' + procCls + '" title="' + esc(x.process) + '">' + esc(x.proc || '—') + '</span></div>' +
          '<div class="conn-host"><div class="h" title="' + esc(x.host) + '">' + esc(x.host) + '</div>' +
          '<div class="d">' + esc(x.dest || '') + '</div></div>' +
          '<div class="conn-chain" title="' + esc(chains) + '">' + esc(chains || '—') + '</div>' +
          '<div class="conn-net"><span class="badge badge-gray">' + esc(x.net || x.type || '—') + '</span></div>' +
          '<div class="conn-traffic"><span class="down">↓ ' + fmtBytes(x.down) + '</span> <span class="up">↑ ' + fmtBytes(x.up) + '</span></div>' +
          '</div>';
      }).join('');
    }).catch(function (e) {
      if (!silent && Date.now() - state.lastError > 15000) {
        state.lastError = Date.now();
        toast(failText(e), 'error', 'Не удалось получить соединения');
      }
    });
  }

  /* ------------------------------------------------------------ users */
  function loadUsers() {
    if (!state.me || state.me.user.role !== 'admin') return Promise.resolve();
    return api('/api/users').then(function (d) {
      state.users = d;
      renderUsers();
    }).catch(function (e) {
      toast(failText(e), 'error', 'Не удалось загрузить пользователей');
    });
  }

  function renderUsers() {
    var d = state.users;
    var box = $('#userList');
    if (!d) return;
    $('#usersCount').textContent = d.items.length;
    $('#ovUsers').textContent = d.items.length;
    if (!d.items.length) {
      box.innerHTML = '';
      $('#usersEmpty').hidden = false;
      $('#usersEmpty').innerHTML = '<div class="empty"><div class="empty-ico">' + icon('users') + '</div>' +
        '<h3>Пользователей нет</h3><p>Добавьте наблюдателя или второго администратора.</p></div>';
      return;
    }
    $('#usersEmpty').hidden = true;
    var me = state.me.user;
    box.innerHTML = d.items.map(function (u) {
      var self = u.id === me.id;
      var letter = (u.name || u.login || '?').trim().charAt(0);
      return '<article class="user-card ' + (u.disabled ? 'off' : '') + '">' +
        '<div class="user-card-top"><div class="avatar">' + esc(letter) + '</div>' +
        '<div class="nm"><div class="n">' + esc(u.name || u.login) + (self ? ' <span class="you-badge">вы</span>' : '') + '</div>' +
        '<div class="l">' + esc(u.login) + '</div></div>' +
        '<span class="badge badge-' + (u.role === 'admin' ? 'blue' : 'gray') + '">' + esc(ROLE[u.role] || u.role) + '</span></div>' +
        '<div class="meta">' + (u.disabled ? '<span class="badge badge-red">отключён</span>' : '<span class="badge badge-green">активен</span>') +
        '<span class="badge badge-gray">создан ' + esc(fmtTime(u.created)) + '</span></div>' +
        '<div class="last"><span>вход: ' + esc(ago(u.last_login)) + '</span><span class="mono">' + esc(fmtTime(u.last_login)) + '</span></div>' +
        '<div class="acts">' +
        '<button class="btn btn-sm" data-user-edit="' + esc(u.id) + '">' + icon('edit') + 'Изменить</button>' +
        '<button class="btn btn-sm" data-user-pass="' + esc(u.id) + '">' + icon('lock') + 'Пароль</button>' +
        (self ? '' : '<button class="btn btn-sm btn-red" data-user-delete="' + esc(u.id) + '">' + icon('trash') + '</button>') +
        '</div></article>';
    }).join('');
  }

  function userAddDialog() {
    openForm({
      title: 'Новый пользователь',
      sub: 'Отдельный вход в панель.',
      ok: 'Добавить',
      body: '<div class="form-row">' +
        '<label class="field"><span>Логин</span><input name="login" type="text" maxlength="32" required autocomplete="off" placeholder="operator"></label>' +
        '<label class="field"><span>Имя</span><input name="name" type="text" maxlength="80" placeholder="Оператор"></label></div>' +
        '<label class="field"><span>Роль</span><select name="role">' +
        '<option value="viewer">Наблюдатель — только просмотр</option>' +
        '<option value="admin">Администратор — полный доступ</option></select></label>' +
        '<label class="field"><span>Пароль</span><input name="password" type="password" minlength="8" required autocomplete="new-password" placeholder="не менее 8 символов"></label>',
      onSubmit: function (fd) {
        return api('/api/users/add', {
          login: (fd.get('login') || '').trim(),
          name: (fd.get('name') || '').trim(),
          role: fd.get('role') || 'viewer',
          password: fd.get('password') || ''
        }).then(function () {
          toast('Пользователь создан', 'ok');
          return loadUsers();
        });
      }
    });
  }

  function userEditDialog(id) {
    var u = findUser(id);
    if (!u) return;
    openForm({
      title: 'Изменить пользователя',
      sub: '@' + u.login,
      ok: 'Сохранить',
      body: '<label class="field"><span>Имя</span><input name="name" type="text" maxlength="80" value="' + esc(u.name) + '"></label>' +
        '<label class="field"><span>Роль</span><select name="role">' +
        '<option value="viewer"' + (u.role === 'viewer' ? ' selected' : '') + '>Наблюдатель — только просмотр</option>' +
        '<option value="admin"' + (u.role === 'admin' ? ' selected' : '') + '>Администратор — полный доступ</option></select></label>' +
        '<label class="check"><input type="checkbox" name="disabled"' + (u.disabled ? ' checked' : '') + '>' +
        '<span class="check-text"><b>Доступ отключён</b><span>Пользователь не сможет войти, активные сессии будут завершены.</span></span></label>',
      onSubmit: function (fd) {
        return api('/api/users/update', {
          id: id,
          name: (fd.get('name') || '').trim(),
          role: fd.get('role') || u.role,
          disabled: fd.get('disabled') === 'on'
        }).then(function () {
          toast('Пользователь обновлён', 'ok');
          return loadUsers();
        });
      }
    });
  }

  function userPasswordDialog(id) {
    var u = findUser(id);
    if (!u) return;
    var self = state.me && state.me.user.id === u.id;
    openForm({
      title: self ? 'Сменить пароль' : 'Новый пароль',
      sub: self ? 'Ваш пароль для входа в панель' : '@' + u.login,
      ok: 'Сохранить',
      body: (self ? '<label class="field"><span>Текущий пароль</span><input name="current" type="password" required autocomplete="current-password"></label>' : '') +
        '<label class="field"><span>Новый пароль</span><input name="password" type="password" minlength="8" required autocomplete="new-password" placeholder="не менее 8 символов"></label>' +
        '<label class="field"><span>Повторите пароль</span><input name="repeat" type="password" minlength="8" required autocomplete="new-password"></label>' +
        (self ? '<div class="form-note">После смены пароля остальные ваши сессии будут завершены.</div>' : ''),
      onSubmit: function (fd) {
        var pw = fd.get('password') || '';
        if (pw !== (fd.get('repeat') || '')) throw new Error('Пароли не совпадают');
        return api('/api/users/password', {
          id: id, password: pw,
          current: fd.get('current') || ''
        }).then(function () {
          toast('Пароль изменён', 'ok');
          return loadUsers();
        });
      }
    });
  }

  function userDeleteDialog(id) {
    var u = findUser(id);
    if (!u) return;
    confirmAction({
      title: 'Удалить пользователя?',
      text: 'Учётная запись <b>' + esc(u.name || u.login) + '</b> (@' + esc(u.login) + ') будет удалена, сессии завершены.',
      confirm: 'Удалить', danger: true
    }).then(function (ok) {
      if (!ok) return;
      api('/api/users/delete', { id: id }).then(function () {
        toast('Пользователь удалён', 'ok');
        return loadUsers();
      }).catch(function (e) { toast(failText(e), 'error', 'Не удалось удалить'); });
    });
  }

  function findUser(id) {
    if (!state.users) return null;
    return state.users.items.filter(function (u) { return u.id === id; })[0] || null;
  }

  /* ------------------------------------------------------------ system */
  function loadSystem() {
    return api('/api/system').then(function (s) {
      var load = s.load || [0, 0, 0];
      var cpu = Number(s.cpu) || 1;
      var cpuPct = Math.min(100, Math.round(load[0] / cpu * 100));
      var memPct = (s.mem && s.mem.pct) || 0;
      var diskPct = (s.disk && s.disk.pct) || 0;
      var grid = '<div class="card sys-card"><div class="label">' + icon('cpu') + 'Load average</div>' +
        '<div class="big">' + load[0].toFixed(2) + ' <small>/ ' + cpu + ' CPU</small></div>' +
        '<div class="sub">1м ' + load[0].toFixed(2) + ' · 5м ' + load[1].toFixed(2) + ' · 15м ' + load[2].toFixed(2) + '</div>' +
        '<div class="meter ' + pctClass(cpuPct) + '"><span style="width:' + cpuPct + '%"></span></div>' +
        '<div class="meter-labels"><span>загрузка</span><span>' + cpuPct + '%</span></div></div>';
      if (s.mem) {
        grid += '<div class="card sys-card"><div class="label">' + icon('mem') + 'Память</div>' +
          '<div class="big">' + fmtBytes(s.mem.used) + ' <small>из ' + fmtBytes(s.mem.total) + '</small></div>' +
          '<div class="sub">свободно ' + fmtBytes(Math.max(0, s.mem.total - s.mem.used)) + '</div>' +
          '<div class="meter ' + pctClass(memPct) + '"><span style="width:' + memPct + '%"></span></div>' +
          '<div class="meter-labels"><span>занято</span><span>' + memPct + '%</span></div></div>';
      }
      if (s.disk) {
        grid += '<div class="card sys-card"><div class="label">' + icon('disk') + 'Диск /</div>' +
          '<div class="big">' + fmtBytes(s.disk.used) + ' <small>из ' + fmtBytes(s.disk.total) + '</small></div>' +
          '<div class="sub">доступно ' + fmtBytes(s.disk.free) + '</div>' +
          '<div class="meter ' + pctClass(diskPct) + '"><span style="width:' + diskPct + '%"></span></div>' +
          '<div class="meter-labels"><span>занято</span><span>' + diskPct + '%</span></div></div>';
      }
      grid += '<div class="card sys-card"><div class="label">' + icon('clock') + 'Аптайм сервера</div>' +
        '<div class="big">' + esc(s.uptime || '—') + '</div>' +
        '<div class="sub">хост ' + esc(s.host || '—') + ' · ядро ' + esc(s.kernel || '—') + '</div></div>';
      $('#sysGrid').innerHTML = grid;

      var services = s.services || [];
      $('#sysServices').innerHTML = '<div class="services">' + services.map(function (x) {
        var active = x.state === 'active';
        return '<div class="svc-row"><span class="dot ' + (active ? 'green' : 'red') + '"></span>' +
          '<span class="n">' + esc(x.name) + '</span>' +
          '<span class="badge badge-gray">' + esc(x.enabled === 'enabled' ? 'автозапуск' : 'без автозапуска') + '</span>' +
          '<span class="st badge badge-' + (active ? 'green' : 'red') + '">' + esc(active ? 'работает' : x.state === 'inactive' ? 'остановлен' : x.state) + '</span></div>';
      }).join('') + '</div>';

      var c = s.counts || {};
      $('#sysInfo').innerHTML = '<dl class="info-list">' +
        '<dt>Хост</dt><dd>' + esc(s.host || '—') + '</dd>' +
        '<dt>Ядро</dt><dd>' + esc(s.kernel || '—') + '</dd>' +
        '<dt>Версия VPN</dt><dd>' + esc((state.status && state.status.version) || '—') + '</dd>' +
        '<dt>Подписок</dt><dd>' + (c.subs != null ? c.subs : '—') + '</dd>' +
        '<dt>Конфигов</dt><dd>' + (c.configs != null ? c.configs : '—') + '</dd>' +
        '<dt>Активно в туннеле</dt><dd>' + (c.enabled != null ? c.enabled : '—') + '</dd>' +
        '<dt>Пользователей</dt><dd>' + (c.users != null ? c.users : '—') + '</dd></dl>';
    }).catch(function (e) {
      toast(failText(e), 'error', 'Не удалось получить данные системы');
    });
  }

  /* ------------------------------------------------------------ logs */
  function loadLogs(silent) {
    return api('/api/logs?n=250').then(function (d) {
      var view = $('#logView');
      var nearBottom = view.scrollHeight - view.scrollTop - view.clientHeight < 80;
      state.logs = d.log || '';
      view.textContent = state.logs || 'Журнал пуст.';
      if (nearBottom) view.scrollTop = view.scrollHeight;
      $('#logMeta').textContent = 'обновлено ' + new Date().toLocaleTimeString('ru-RU') + ' · vpn-tun';
    }).catch(function (e) {
      if (!silent) toast(failText(e), 'error', 'Не удалось загрузить логи');
    });
  }

  function copyLogs() {
    var text = state.logs || $('#logView').textContent;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        toast('Журнал скопирован', 'ok');
      }).catch(function () { fallbackCopy(text); });
    } else fallbackCopy(text);
  }
  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); toast('Журнал скопирован', 'ok'); }
    catch (e) { toast('Не удалось скопировать', 'error'); }
    ta.remove();
  }
  function downloadLogs() {
    var blob = new Blob([state.logs || ''], { type: 'text/plain;charset=utf-8' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'vpn-tun-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-') + '.log';
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  }

  /* ------------------------------------------------------------ routes */
  var ROUTE_ACTIONS = {
    proxy: { label: 'Через VPN', cls: 'blue' },
    direct: { label: 'Напрямую', cls: 'green' },
    block: { label: 'Блокировать', cls: 'red' }
  };

  var ROUTE_PRESETS = [
    { name: 'Telegram', type: 'geosite', values: ['telegram'], action: 'proxy' },
    { name: 'YouTube', type: 'geosite', values: ['youtube'], action: 'proxy' },
    { name: 'Discord', type: 'geosite', values: ['discord'], action: 'proxy' },
    { name: 'OpenAI / ChatGPT', type: 'geosite', values: ['openai'], action: 'proxy' },
    { name: 'GitHub', type: 'geosite', values: ['github'], action: 'proxy' },
    { name: 'Netflix', type: 'geosite', values: ['netflix'], action: 'proxy' },
    { name: 'Spotify', type: 'geosite', values: ['spotify'], action: 'proxy' },
    { name: 'Twitter / X', type: 'geosite', values: ['twitter'], action: 'proxy' },
    { name: 'Instagram', type: 'geosite', values: ['instagram'], action: 'proxy' },
    { name: 'WhatsApp', type: 'domain_suffix', values: ['whatsapp.com', 'whatsapp.net'], action: 'proxy' },
    { name: 'Реклама и трекеры', type: 'geosite', values: ['category-ads-all'], action: 'block' }
  ];

  function routeActionLabel(a) {
    return (ROUTE_ACTIONS[a] || {}).label || a;
  }
  function routeActionBadge(a) {
    var x = ROUTE_ACTIONS[a] || { label: a, cls: 'gray' };
    return '<span class="badge badge-' + x.cls + '">' + esc(x.label) + '</span>';
  }
  function routeTypeLabel(t) {
    return (state.routesMeta && state.routesMeta.types &&
      state.routesMeta.types[t]) || t;
  }

  function loadRoutes() {
    return api('/api/routes').then(function (d) {
      state.routesMeta = d;
      state.routes = d.routes;
      renderRoutes();
      renderPending(d.pending);
    }).catch(function (e) {
      toast(failText(e), 'error', 'Не удалось загрузить маршруты');
    });
  }

  function renderRoutes() {
    var r = state.routes;
    if (!r) return;
    var admin = isAdmin();
    $$('#routeDefault button').forEach(function (b) {
      b.classList.toggle('on', b.dataset.default === r.default_outbound);
      b.disabled = !admin;
    });
    ['#routePrivate', '#routeRu', '#routeDnsRu'].forEach(function (sel) {
      var el = $(sel);
      if (!el) return;
      el.disabled = !admin;
    });
    $('#routePrivate').checked = r.bypass_private !== false;
    $('#routeRu').checked = r.bypass_ru !== false;
    $('#routeDnsRu').checked = r.dns_ru_local !== false;
    var dl = $('#routeDnsLocal'), dr = $('#routeDnsRemote');
    if (dl && document.activeElement !== dl) dl.value = r.dns_local || '';
    if (dr && document.activeElement !== dr) dr.value = r.dns_remote || '';
    if (dl) dl.disabled = !admin;
    if (dr) dr.disabled = !admin;
    $('#routeSaveGeneral').disabled = !admin;
    $('#routeAddBtn').hidden = !admin;
    $('#routeTemplatesBtn').hidden = !admin;
    var reset = $('#routeReset');
    if (reset) reset.hidden = !admin;

    var rules = r.rules || [];
    $('#rulesCount').textContent = rules.length;
    var enabled = rules.filter(function (x) { return x.enabled !== false; }).length;
    var nav = $('#navRoutes');
    nav.textContent = enabled;
    nav.hidden = !enabled;

    var box = $('#ruleList'), empty = $('#rulesEmpty');
    if (!rules.length) {
      box.innerHTML = '';
      empty.hidden = false;
      empty.innerHTML = '<div class="empty"><div class="empty-ico">' + icon('route') + '</div>' +
        '<h3>Правил пока нет</h3><p>Добавьте правило вручную или выберите готовый шаблон: Telegram, YouTube, реклама и другие.</p>' +
        (admin ? '<button class="btn btn-sm btn-accent" data-rule-add>' + icon('plus') + 'Добавить правило</button>' : '') +
        '</div>';
      return;
    }
    empty.hidden = true;
    box.innerHTML = rules.map(function (rule, i) {
      var off = rule.enabled === false;
      return '<div class="rule-row' + (off ? ' off' : '') + '" data-rule-id="' + esc(rule.id) + '">' +
        '<div class="rule-order">' +
        '<button class="icon-btn" data-rule-up="' + esc(rule.id) + '" title="Выше"' + (i === 0 || !admin ? ' disabled' : '') + '>' + icon('up') + '</button>' +
        '<span class="rule-idx">' + (i + 1) + '</span>' +
        '<button class="icon-btn" data-rule-down="' + esc(rule.id) + '" title="Ниже"' + (i === rules.length - 1 || !admin ? ' disabled' : '') + '>' + icon('down') + '</button>' +
        '</div>' +
        '<label class="switch" title="Включить правило"><input type="checkbox" data-rule-toggle="' + esc(rule.id) + '"' + (off ? '' : ' checked') + (admin ? '' : ' disabled') + '><span class="track"></span></label>' +
        '<div class="rule-main"><div class="rule-name"><span class="ellipsis">' + esc(rule.name) + '</span>' + routeActionBadge(rule.action) +
        '<span class="badge badge-gray">' + esc(routeTypeLabel(rule.type)) + '</span></div>' +
        '<div class="rule-vals" title="' + esc(rule.values.join(', ')) + '">' + esc(rule.values.join(' · ')) + '</div></div>' +
        '<div class="rule-actions">' +
        (admin ? '<button class="icon-btn" data-rule-edit="' + esc(rule.id) + '" title="Изменить">' + icon('edit') + '</button>' +
          '<button class="icon-btn danger" data-rule-delete="' + esc(rule.id) + '" title="Удалить">' + icon('trash') + '</button>' : '') +
        '</div></div>';
    }).join('');
  }

  function findRule(id) {
    if (!state.routes) return null;
    return (state.routes.rules || []).filter(function (r) { return r.id === id; })[0] || null;
  }

  function persistRoutes(opts) {
    opts = opts || {};
    var btn = opts.btn;
    if (!isAdmin() || !state.routes) return Promise.resolve();
    if (btn) setBusy(btn, true);
    return api('/api/routes/save', { routes: state.routes }).then(function (d) {
      state.routes = d.routes;
      renderRoutes();
      renderPending(d.pending);
      if (!opts.silent) {
        toast(opts.message || ('Правил: ' + d.counts.rules + ', включено: ' + d.counts.enabled),
          'ok', 'Маршруты сохранены');
      }
      return refreshStatus(true);
    }).catch(function (e) {
      toast(failText(e), 'error', 'Не удалось сохранить маршруты');
      return loadRoutes().then(function () {
        if (opts.rethrow) throw e;
      });
    }).then(function () {
      if (btn) setBusy(btn, false);
    });
  }

  function saveRouteGeneral(btn) {
    if (!state.routes) return;
    var local = $('#routeDnsLocal').value.trim();
    var remote = $('#routeDnsRemote').value.trim();
    if (!local || !remote) {
      toast('Укажите оба DNS-сервера', 'error', 'DNS');
      return;
    }
    state.routes.dns_local = local;
    state.routes.dns_remote = remote;
    persistRoutes({
      btn: btn,
      message: 'Настройки сохранены. Нажмите «Применить», чтобы перезапустить туннель.'
    });
  }

  function setRouteFlag(key, value) {
    if (!state.routes) return;
    state.routes[key] = value;
    renderRoutes();
    persistRoutes({
      silent: false,
      message: 'Настройка сохранена. Нажмите «Применить», чтобы перезапустить туннель.'
    });
  }

  function routeTypeHint(t) {
    var hints = {
      domain: 'Точные домены, по одному в строке: <code>example.com</code>',
      domain_suffix: 'Суффикс: <code>example.com</code> поймает и <code>sub.example.com</code>; <code>.ru</code> — все .ru',
      domain_keyword: 'Подстрока в домене: <code>google</code> поймает google.com и googleapis.com',
      domain_regex: 'Регэксп домена (RE2), например <code>^ads\\.</code>',
      ip_cidr: 'IP или подсеть: <code>1.2.3.4</code>, <code>10.0.0.0/8</code>',
      geosite: 'Категории MetaCubeX: <code>telegram</code>, <code>youtube</code>, <code>category-ads-all</code>…',
      geoip: 'Код страны: <code>ru</code>, <code>cn</code>, <code>us</code>…',
      port: 'Порт назначения: <code>443</code>',
      port_range: 'Диапазон портов: <code>1000:2000</code>',
      process_name: 'Имя процесса: <code>telegram-desktop</code>',
      process_path: 'Полный путь: <code>/usr/bin/telegram-desktop</code>'
    };
    return hints[t] || 'Укажите значения, по одному в строке.';
  }

  function routeRuleDialog(id) {
    if (!isAdmin() || !state.routes) return;
    var rule = id ? findRule(id) : null;
    var types = (state.routesMeta && state.routesMeta.types) || {};
    var initialType = rule ? rule.type : 'domain_suffix';
    var typeOpts = Object.keys(types).map(function (t) {
      return '<option value="' + esc(t) + '"' +
        (t === initialType ? ' selected' : '') + '>' + esc(types[t]) + '</option>';
    }).join('');
    var actions = [['proxy', 'Через VPN'], ['direct', 'Напрямую'], ['block', 'Блокировать']];
    var actOpts = actions.map(function (a) {
      return '<option value="' + a[0] + '"' +
        (rule && rule.action === a[0] ? ' selected' : '') + '>' + a[1] + '</option>';
    }).join('');
    openForm({
      title: rule ? 'Изменить правило' : 'Новое правило',
      sub: 'Правила проверяются сверху вниз, первое совпадение важнее.',
      wide: true,
      ok: rule ? 'Сохранить' : 'Добавить',
      body: '<label class="field"><span>Название</span>' +
        '<input name="name" type="text" maxlength="80" value="' + esc(rule ? rule.name : '') + '" placeholder="Например, Telegram"></label>' +
        '<div class="form-row">' +
        '<label class="field"><span>Тип</span><select name="type" id="ruleType">' + typeOpts + '</select></label>' +
        '<label class="field"><span>Действие</span><select name="action">' + actOpts + '</select></label>' +
        '</div>' +
        '<label class="field"><span>Значения</span>' +
        '<textarea name="values" rows="5" spellcheck="false" placeholder="По одному значению на строку">' +
        esc(rule ? rule.values.join('\n') : '') + '</textarea>' +
        '<div class="hint" id="ruleHint">' + routeTypeHint(initialType) + '</div></label>' +
        '<label class="check"><input type="checkbox" name="enabled"' +
        (!rule || rule.enabled !== false ? ' checked' : '') + '>' +
        '<span class="check-text"><b>Правило включено</b>' +
        '<span>Выключенное правило остаётся в списке, но не участвует в сборке.</span></span></label>',
      onOpen: function () {
        var sel = $('#ruleType');
        if (sel) sel.onchange = function () {
          $('#ruleHint').innerHTML = routeTypeHint(sel.value);
        };
      },
      onSubmit: function (fd) {
        var values = String(fd.get('values') || '').split(/\r?\n/)
          .map(function (v) { return v.trim(); })
          .filter(Boolean);
        if (!values.length) throw new Error('Укажите хотя бы одно значение');
        var item = {
          id: rule ? rule.id : '',
          name: (fd.get('name') || '').trim(),
          type: fd.get('type'),
          action: fd.get('action'),
          values: values,
          enabled: fd.get('enabled') === 'on'
        };
        var list = state.routes.rules || (state.routes.rules = []);
        if (rule) {
          var idx = list.findIndex(function (x) { return x.id === rule.id; });
          if (idx >= 0) list[idx] = item;
        } else {
          list.push(item);
        }
        return persistRoutes({
          rethrow: true,
          message: rule ? 'Правило обновлено. Не забудьте нажать «Применить».'
                        : 'Правило добавлено. Не забудьте нажать «Применить».'
        });
      }
    });
  }

  function routeRuleDelete(id) {
    var rule = findRule(id);
    if (!rule) return;
    confirmAction({
      title: 'Удалить правило?',
      text: 'Правило <b>' + esc(rule.name) + '</b> (' +
        esc(rule.values.join(', ').slice(0, 140)) +
        ') будет удалено из маршрутизации.',
      confirm: 'Удалить',
      danger: true
    }).then(function (ok) {
      if (!ok) return;
      state.routes.rules = state.routes.rules.filter(function (r) { return r.id !== id; });
      renderRoutes();
      return persistRoutes({ message: 'Правило удалено. Не забудьте нажать «Применить».' });
    });
  }

  function routeRuleMove(id, dir) {
    if (!state.routes) return;
    var list = state.routes.rules || [];
    var i = list.findIndex(function (r) { return r.id === id; });
    var j = i + dir;
    if (i < 0 || j < 0 || j >= list.length) return;
    var tmp = list[i];
    list[i] = list[j];
    list[j] = tmp;
    renderRoutes();
    persistRoutes({ silent: true });
  }

  function routeRuleToggle(id, on) {
    var rule = findRule(id);
    if (!rule) return;
    rule.enabled = on;
    renderRoutes();
    persistRoutes({ silent: true });
  }

  function routeTemplatesDialog() {
    if (!isAdmin()) return;
    var items = ROUTE_PRESETS.map(function (p, i) {
      return '<button type="button" class="tpl-row" data-tpl="' + i + '">' +
        '<span class="tpl-add">' + icon('plus') + '</span>' +
        '<span class="tpl-name">' + esc(p.name) + '</span>' +
        '<span class="tpl-meta">' + esc(routeTypeLabel(p.type)) + ' · ' +
        esc(routeActionLabel(p.action)) + '</span></button>';
    }).join('');
    openModal({
      title: 'Шаблоны правил',
      wide: true,
      sub: 'Правило добавится в конец списка, порядок можно изменить стрелками.',
      body: '<div class="tpl-list">' + items + '</div>',
      foot: '<button class="btn" type="button" id="tplClose">Закрыть</button>'
    });
    $('#tplClose').onclick = closeModal;
    $$('#modalBody [data-tpl]').forEach(function (b) {
      b.onclick = function () {
        addRoutePreset(ROUTE_PRESETS[Number(b.dataset.tpl)], b);
      };
    });
  }

  function addRoutePreset(p, btn) {
    if (!state.routes || !p) return;
    var list = state.routes.rules || (state.routes.rules = []);
    var exists = list.some(function (r) {
      return r.type === p.type && r.action === p.action &&
        r.values.join('|') === p.values.join('|');
    });
    if (exists) {
      toast('Такое правило уже есть', 'info', p.name);
      return;
    }
    if (btn) setBusy(btn, true);
    list.push({
      name: p.name, type: p.type, values: p.values.slice(),
      action: p.action, enabled: true
    });
    persistRoutes({
      message: 'Добавлено: ' + p.name + ' (' + routeActionLabel(p.action) +
        '). Не забудьте нажать «Применить».'
    }).then(function () { setBusy(btn, false); });
  }

  function routeTest(btn) {
    var target = $('#routeTestInput').value.trim();
    var out = $('#routeTestOut');
    if (!target) {
      out.innerHTML = '<span class="muted">Введите домен или IP.</span>';
      return;
    }
    setBusy(btn, true);
    api('/api/routes/test', { target: target }).then(function (d) {
      var cls = d.action === 'direct' ? 'green' : d.action === 'block' ? 'red' : 'blue';
      out.innerHTML = '<div class="rt-result"><span class="badge badge-' + cls + '">' +
        esc(routeActionLabel(d.action)) + '</span><b>' + esc(d.target) + '</b> → ' +
        esc(d.rule) +
        (d.note ? '<div class="muted small">' + esc(d.note) + '</div>' : '') +
        '</div>';
    }).catch(function (e) {
      toast(failText(e), 'error', 'Проверка не удалась');
    }).then(function () { setBusy(btn, false); });
  }

  function routeResetDialog() {
    if (!isAdmin()) return;
    confirmAction({
      title: 'Сбросить маршрутизацию?',
      text: 'Все пользовательские правила будут удалены, DNS и переключатели вернутся к значениям по умолчанию. Туннель продолжит работать до применения.',
      confirm: 'Сбросить',
      danger: true
    }).then(function (ok) {
      if (!ok) return;
      api('/api/routes/reset', {}).then(function (d) {
        state.routes = d.routes;
        renderRoutes();
        renderPending(d.pending);
        toast('Маршрутизация сброшена. Нажмите «Применить», чтобы перезапустить туннель.', 'ok');
        return refreshStatus(true);
      }).catch(function (e) {
        toast(failText(e), 'error', 'Не удалось сбросить');
      });
    });
  }

  /* ------------------------------------------------------------ auth */
  function logout() {
    // Navigate instead of fetch: the /logout response clears the session
    // cookie and renders the login screen in the same navigation, so there
    // is no race between Set-Cookie and location.replace().
    location.replace('/logout');
  }

  /* ------------------------------------------------------------ events */
  function bind() {
    $('#burger').onclick = toggleSide;
    $('#sideClose').onclick = closeSide;
    $('#scrim').onclick = closeSide;
    $$('.nav-item').forEach(function (b) {
      b.onclick = function () { setView(b.dataset.view); };
    });
    window.addEventListener('hashchange', function () {
      var v = (location.hash || '').replace('#', '');
      if (VIEWS[v] && v !== state.view) setView(v, false);
    });

    var menu = $('#profileMenu');
    $('#profileBtn').onclick = function (e) {
      e.stopPropagation();
      menu.classList.toggle('show');
    };
    document.addEventListener('click', function (e) {
      if (!menu.contains(e.target) && !$('#profileBtn').contains(e.target)) menu.classList.remove('show');
    });
    $('#menuPass').onclick = function () {
      menu.classList.remove('show');
      if (state.me) userPasswordDialog(state.me.user.id);
    };
    $('#menuLogout').onclick = logout;
    $('#sideLogout').onclick = logout;

    $('#applyBtn').onclick = function () { doApply(this); };
    $('#ovApplyBtn').onclick = function () { doApply(this); };
    $('#ovPowerBtn').onclick = function () { doPower(this); };
    $('#ovAutoBtn').onclick = function () { doAuto(this); };
    $('#ovAutoBtn2').onclick = function () { doAuto(this); };
    var autoSaveBtn = $('#autoSave');
    if (autoSaveBtn) autoSaveBtn.onclick = function () { doSaveAuto(this); };
    var autoIntervalInput = $('#autoInterval');
    if (autoIntervalInput) {
      autoIntervalInput.oninput = function () { state.autoDirty = true; syncAutoSteps(); };
      autoIntervalInput.onkeydown = function (e) {
        if (e.key === 'Enter') { e.preventDefault(); doSaveAuto($('#autoSave')); }
      };
      syncAutoSteps();
    }
    var autoMinus = $('#autoMinus');
    if (autoMinus) autoMinus.onclick = function () { stepAuto(-1); };
    var autoPlus = $('#autoPlus');
    if (autoPlus) autoPlus.onclick = function () { stepAuto(1); };
    var autoApplyChk = $('#autoApply');
    if (autoApplyChk) autoApplyChk.onchange = function () { state.autoDirty = true; };
    $('#ovRefreshBtn').onclick = function () { doUpdateAll(this); };
    $('#subsRefreshAll').onclick = function () { doUpdateAll(this); };
    $('#subsAddBtn').onclick = subAddDialog;
    $('#cfgAddBtn').onclick = cfgAddDialog;
    $('#usersAddBtn').onclick = userAddDialog;

    $('#routeAddBtn').onclick = function () { routeRuleDialog(null); };
    $('#routeTemplatesBtn').onclick = routeTemplatesDialog;
    $('#routeSaveGeneral').onclick = function () { saveRouteGeneral(this); };
    var routeReset = $('#routeReset');
    if (routeReset) routeReset.onclick = routeResetDialog;
    $$('#routeDefault button').forEach(function (b) {
      b.onclick = function () {
        if (!isAdmin() || !state.routes ||
            state.routes.default_outbound === b.dataset.default) return;
        setRouteFlag('default_outbound', b.dataset.default);
      };
    });
    $('#routePrivate').onchange = function () {
      setRouteFlag('bypass_private', this.checked);
    };
    $('#routeRu').onchange = function () {
      setRouteFlag('bypass_ru', this.checked);
    };
    $('#routeDnsRu').onchange = function () {
      setRouteFlag('dns_ru_local', this.checked);
    };
    $('#routeTestBtn').onclick = function () { routeTest(this); };
    $('#routeTestInput').onkeydown = function (e) {
      if (e.key === 'Enter') { e.preventDefault(); routeTest($('#routeTestBtn')); }
    };

    $('#connRefresh').onclick = function () { loadConnections(); };
    $('#connSearch').oninput = function (e) {
      state.connQ = e.target.value.trim();
      loadConnections(true);
    };

    $('#cfgSearch').oninput = function (e) {
      state.cfgQ = e.target.value.trim();
      renderConfigs();
    };
    $$('#cfgFilter button').forEach(function (b) {
      b.onclick = function () {
        state.cfgFilter = b.dataset.filter;
        $$('#cfgFilter button').forEach(function (x) { x.classList.toggle('on', x === b); });
        renderConfigs();
      };
    });

    $('#logRefresh').onclick = function () { loadLogs(); };
    $('#logCopy').onclick = copyLogs;
    $('#logDownload').onclick = downloadLogs;

    $('#modalClose').onclick = closeModal;
    $('#modalWrap').onclick = function (e) { if (e.target === $('#modalWrap')) closeModal(); };
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') {
        if ($('#modalWrap').classList.contains('show')) closeModal();
        else if ($('#profileMenu').classList.contains('show')) $('#profileMenu').classList.remove('show');
        else if ($('#app').classList.contains('side-open')) closeSide();
      }
    });

    document.addEventListener('click', function (e) {
      var t = e.target.closest('button, [data-apply], [data-goto]');
      if (!t) return;
      if (t.hasAttribute('data-revert')) { doRevert(t); return; }
      if (t.hasAttribute('data-apply')) { doApply(t); return; }
      if (t.hasAttribute('data-goto')) { setView(t.dataset.goto); return; }
      if (t.hasAttribute('data-select')) { doSelect(t.dataset.select, t); return; }
      if (t.hasAttribute('data-cfg-search')) { gotoConfigsSearch(t.dataset.cfgSearch); return; }
      if (t.hasAttribute('data-sub-refresh')) { subRefresh(t.dataset.subRefresh, t); return; }
      if (t.hasAttribute('data-sub-edit')) { subEditDialog(t.dataset.subEdit); return; }
      if (t.hasAttribute('data-sub-delete')) { subDeleteDialog(t.dataset.subDelete); return; }
      if (t.hasAttribute('data-cfg-add')) { cfgAddDialog(); return; }
      if (t.hasAttribute('data-cfg-edit')) { cfgEditDialog(t.dataset.cfgEdit); return; }
      if (t.hasAttribute('data-cfg-delete')) { cfgDeleteDialog(t.dataset.cfgDelete); return; }
      if (t.hasAttribute('data-cfg-select')) { doSelect(t.dataset.cfgSelect, t); return; }
      if (t.hasAttribute('data-user-edit')) { userEditDialog(t.dataset.userEdit); return; }
      if (t.hasAttribute('data-user-pass')) { userPasswordDialog(t.dataset.userPass); return; }
      if (t.hasAttribute('data-user-delete')) { userDeleteDialog(t.dataset.userDelete); return; }
      if (t.hasAttribute('data-rule-add')) { routeRuleDialog(null); return; }
      if (t.hasAttribute('data-rule-edit')) { routeRuleDialog(t.dataset.ruleEdit); return; }
      if (t.hasAttribute('data-rule-delete')) { routeRuleDelete(t.dataset.ruleDelete); return; }
      if (t.hasAttribute('data-rule-up')) { routeRuleMove(t.dataset.ruleUp, -1); return; }
      if (t.hasAttribute('data-rule-down')) { routeRuleMove(t.dataset.ruleDown, 1); return; }
      if (t.classList.contains('pass-eye')) {
        var input = t.parentNode.querySelector('input');
        if (input) {
          input.type = input.type === 'password' ? 'text' : 'password';
          t.classList.toggle('on', input.type === 'text');
        }
      }
    });

    document.addEventListener('change', function (e) {
      var t = e.target;
      if (t.hasAttribute('data-sub-toggle')) {
        var sub = findSub(t.dataset.subToggle);
        var on = t.checked;
        api('/api/subscriptions/save', { id: t.dataset.subToggle, enabled: on }).then(function () {
          toast('Подписка ' + (on ? 'включена' : 'выключена'), 'ok');
          return afterSubsChange();
        }).catch(function (ex) {
          toast(failText(ex), 'error', 'Не удалось изменить подписку');
          loadSubs();
        });
      }
      if (t.hasAttribute('data-cfg-toggle')) {
        cfgToggle(t.dataset.cfgToggle, t.checked);
      }
      if (t.hasAttribute('data-rule-toggle')) {
        routeRuleToggle(t.dataset.ruleToggle, t.checked);
      }
    });

    window.addEventListener('resize', function () {
      if (!isMobile()) {
        $('#app').classList.remove('side-open');
        $('#scrim').classList.remove('show');
        if (localStorage.getItem('vpn-side') === 'closed') $('#app').classList.add('side-collapsed');
      } else {
        $('#app').classList.remove('side-collapsed');
      }
    });
  }

  function init() {
    if (!isMobile() && localStorage.getItem('vpn-side') === 'closed') {
      $('#app').classList.add('side-collapsed');
    }
    api('/api/me').then(function (me) {
      state.me = me;
      applyUser();
      bind();
      var v = (location.hash || '').replace('#', '');
      setView(VIEWS[v] ? v : 'overview', false);
      state.statusTimer = setInterval(function () {
        if (!document.hidden) refreshStatus(true);
      }, 5000);
      refreshStatus();
      if (state.me.user.role === 'admin') loadUsers();
    }).catch(function (e) {
      toast(failText(e), 'error', 'Не удалось загрузить панель');
    });
  }

  init();
})();
