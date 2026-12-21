/* Appearance engine: theme, palette, accent, font, scale, density.
   Loaded from <head> so the saved look is applied before first paint. */
(function () {
  'use strict';

  var KEY = 'vpn-appearance';
  var LEGACY_KEY = 'vpn-theme';
  var root = document.documentElement;
  var mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: light)') : null;
  var motion = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;

  var DEFAULTS = {
    mode: 'system',
    palette: 'graphite',
    accent: '#10b981',
    font: 'inter',
    scale: 100,
    density: 'normal',
    snow: false
  };
  var MODES = { dark: 1, light: 1, system: 1 };
  var PALETTES = { graphite: 1, slate: 1, warm: 1, contrast: 1 };
  var FONTS = { inter: 1, manrope: 1, plex: 1, system: 1 };
  var SCALES = { 92: 1, 100: 1, 108: 1 };
  var DENSITIES = { normal: 1, compact: 1 };

  var current = null;
  var busy = false;
  var fadeTimer = 0;
  var pulseTimer = 0;

  /* ------------------------------------------------------------ storage */
  function normalize(raw) {
    raw = raw && typeof raw === 'object' ? raw : {};
    var a = {};
    a.mode = MODES[raw.mode] ? raw.mode : DEFAULTS.mode;
    a.palette = PALETTES[raw.palette] ? raw.palette : DEFAULTS.palette;
    a.accent = /^#[0-9a-f]{6}$/i.test(raw.accent || '') ? String(raw.accent).toLowerCase() : DEFAULTS.accent;
    a.font = FONTS[raw.font] ? raw.font : DEFAULTS.font;
    a.scale = SCALES[Number(raw.scale)] ? Number(raw.scale) : DEFAULTS.scale;
    a.density = DENSITIES[raw.density] ? raw.density : DEFAULTS.density;
    a.snow = raw.snow === true;
    return a;
  }

  function read() {
    var raw = null;
    try { raw = JSON.parse(localStorage.getItem(KEY) || 'null'); } catch (e) {}
    if (!raw) {
      try {
        var legacy = localStorage.getItem(LEGACY_KEY);
        if (legacy === 'light' || legacy === 'dark') raw = { mode: legacy };
      } catch (e) {}
    }
    return normalize(raw);
  }

  function persist(a) {
    try { localStorage.setItem(KEY, JSON.stringify(a)); } catch (e) {}
  }

  function clone(a) {
    return {
      mode: a.mode, palette: a.palette, accent: a.accent,
      font: a.font, scale: a.scale, density: a.density, snow: a.snow
    };
  }

  function merge(base, patch) {
    var out = clone(base);
    if (patch && typeof patch === 'object') {
      Object.keys(patch).forEach(function (k) { out[k] = patch[k]; });
    }
    return out;
  }

  /* ------------------------------------------------------------ color math */
  function parseHex(hex) {
    var h = String(hex || '').replace('#', '');
    if (h.length === 3) h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
    var n = parseInt(h, 16);
    if (!/^[0-9a-f]{6}$/i.test(h) || isNaN(n)) return [16, 185, 129];
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  }

  function toHex(c) {
    return '#' + [c[0], c[1], c[2]].map(function (v) {
      v = Math.max(0, Math.min(255, Math.round(v)));
      return (v < 16 ? '0' : '') + v.toString(16);
    }).join('');
  }

  function mix(a, b, t) {
    var x = typeof a === 'string' ? parseHex(a) : a;
    var y = typeof b === 'string' ? parseHex(b) : b;
    return [
      x[0] + (y[0] - x[0]) * t,
      x[1] + (y[1] - x[1]) * t,
      x[2] + (y[2] - x[2]) * t
    ];
  }

  function luminance(c) {
    var v = [c[0], c[1], c[2]].map(function (x) {
      x /= 255;
      return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2];
  }

  function contrast(a, b) {
    var la = luminance(a), lb = luminance(b);
    var hi = Math.max(la, lb), lo = Math.min(la, lb);
    return (hi + 0.05) / (lo + 0.05);
  }

  /* Smallest move towards white/black that reaches the target contrast. */
  function adjustForContrast(hex, againstHex, min) {
    var base = parseHex(hex);
    var bg = parseHex(againstHex);
    if (contrast(base, bg) >= min) return base;
    var target = luminance(bg) < 0.35 ? [255, 255, 255] : [0, 0, 0];
    var lo = 0, hi = 1, best = target;
    for (var i = 0; i < 24; i++) {
      var mid = (lo + hi) / 2;
      var c = mix(base, target, mid);
      if (contrast(c, bg) >= min) { best = c; hi = mid; }
      else lo = mid;
    }
    /* Rounding to 8-bit channels can drop a hair below the target; step in. */
    function rounded(c) { return [Math.round(c[0]), Math.round(c[1]), Math.round(c[2])]; }
    var out = rounded(best);
    if (contrast(out, bg) < min) {
      for (var j = 1; j <= 24; j++) {
        var cand = rounded(mix(best, target, j * 0.01));
        if (contrast(cand, bg) >= min) { out = cand; break; }
        if (j === 24) out = rounded(target);
      }
    }
    return out;
  }

  function applyAccent(hex, theme) {
    /* Light: against white panels. Dark: against the lightest dark panel (#1c2836). */
    var accent = adjustForContrast(hex, theme === 'light' ? '#ffffff' : '#1c2836', 4.5);
    var inkWhite = contrast(accent, [255, 255, 255]);
    var inkDark = contrast(accent, [5, 19, 14]);
    var ink = inkWhite >= inkDark ? [255, 255, 255] : [5, 19, 14];
    var hover = theme === 'light' ? mix(accent, [0, 0, 0], 0.12) : mix(accent, [255, 255, 255], 0.14);
    var active = theme === 'light' ? mix(accent, [0, 0, 0], 0.26) : mix(accent, [0, 0, 0], 0.10);
    var accent2 = theme === 'light' ? mix(accent, [0, 0, 0], 0.10) : mix(accent, [255, 255, 255], 0.16);
    var r = Math.round(accent[0]), g = Math.round(accent[1]), b = Math.round(accent[2]);

    root.style.setProperty('--accent', toHex(accent));
    root.style.setProperty('--accent-rgb', r + ' ' + g + ' ' + b);
    root.style.setProperty('--accent-2', toHex(accent2));
    root.style.setProperty('--accent-soft', 'rgb(' + r + ' ' + g + ' ' + b + ' / .10)');
    root.style.setProperty('--accent-ink', toHex(ink));
    root.style.setProperty('--accent-hover', toHex(hover));
    root.style.setProperty('--accent-active', toHex(active));
  }

  /* ------------------------------------------------------------ apply */
  function resolved(a) {
    if (a.mode === 'system') return mq && mq.matches ? 'light' : 'dark';
    return a.mode;
  }

  function updateMeta(theme) {
    var meta = document.querySelector('meta[name="theme-color"]');
    if (!meta) return;
    var bg = '';
    try { bg = getComputedStyle(root).getPropertyValue('--bg').trim(); } catch (e) {}
    if (!/^#[0-9a-f]{3,8}$/i.test(bg)) bg = theme === 'light' ? '#f3f5f8' : '#0e1013';
    if (meta.getAttribute('content') !== bg) meta.setAttribute('content', bg);
  }

  function syncButtons(theme) {
    var btns = document.querySelectorAll('[data-theme-toggle]');
    var label = theme === 'light' ? 'Включить тёмную тему' : 'Включить светлую тему';
    for (var i = 0; i < btns.length; i++) {
      btns[i].setAttribute('aria-pressed', theme === 'light' ? 'true' : 'false');
      btns[i].setAttribute('title', label);
      btns[i].setAttribute('aria-label', label);
    }
  }

  function apply(a) {
    var theme = resolved(a);
    root.setAttribute('data-theme', theme);
    root.setAttribute('data-palette', a.palette);
    root.setAttribute('data-font', a.font);
    root.setAttribute('data-density', a.density);
    root.setAttribute('data-snow', a.snow ? 'on' : 'off');
    root.style.setProperty('--fs', String(a.scale / 100));
    applyAccent(a.accent, theme);
    updateMeta(theme);
    syncButtons(theme);
  }

  function notify(prev, changed) {
    try {
      document.dispatchEvent(new CustomEvent('appearancechange', {
        detail: {
          appearance: clone(current),
          previous: prev ? clone(prev) : null,
          theme: resolved(current),
          changed: !!changed
        }
      }));
    } catch (e) {}
  }

  /* ------------------------------------------------------------ motion */
  function reducedMotion() {
    return !!(motion && motion.matches);
  }

  function pulseIcon() {
    var btns = document.querySelectorAll('[data-theme-toggle]');
    for (var i = 0; i < btns.length; i++) btns[i].classList.add('theme-swapped');
    window.clearTimeout(pulseTimer);
    pulseTimer = window.setTimeout(function () {
      for (var j = 0; j < btns.length; j++) btns[j].classList.remove('theme-swapped');
    }, 460);
  }

  function withFade(commit) {
    root.classList.add('theme-fade');
    commit();
    window.clearTimeout(fadeTimer);
    fadeTimer = window.setTimeout(function () {
      root.classList.remove('theme-fade');
    }, 440);
  }

  function withReveal(commit, origin) {
    if (busy) { commit(); return; }
    var x = origin ? origin.x : window.innerWidth / 2;
    var y = origin ? origin.y : window.innerHeight / 2;
    var radius = Math.hypot(
      Math.max(x, window.innerWidth - x),
      Math.max(y, window.innerHeight - y)
    );
    root.style.setProperty('--theme-x', Math.round(x) + 'px');
    root.style.setProperty('--theme-y', Math.round(y) + 'px');
    root.style.setProperty('--theme-r', Math.ceil(radius) + 'px');

    busy = true;
    var vt;
    try {
      vt = document.startViewTransition(commit);
    } catch (e) {
      busy = false;
      commit();
      return;
    }
    function done() {
      busy = false;
      pulseIcon();
    }
    vt.finished.then(done, done);
  }

  /* ------------------------------------------------------------ api */
  function update(patch, opts) {
    opts = opts || {};
    var prev = current;
    var next = normalize(merge(current, patch));
    var prevTheme = resolved(prev);
    var nextTheme = resolved(next);
    var themeChanged = prevTheme !== nextTheme || prev.palette !== next.palette;
    var accentChanged = prev.accent !== next.accent;
    var changed = JSON.stringify(prev) !== JSON.stringify(next);

    function commit() {
      current = next;
      persist(next);
      apply(next);
      notify(prev, changed);
    }

    if (!changed || opts.animate === false || reducedMotion()) {
      commit();
      return clone(next);
    }
    if (themeChanged) {
      if (opts.animate !== 'fade' && document.startViewTransition) {
        withReveal(commit, opts.origin || null);
        return clone(next);
      }
      withFade(commit);
      return clone(next);
    }
    if (accentChanged) {
      withFade(commit);
      return clone(next);
    }
    commit();
    return clone(next);
  }

  function toggle(ev, el) {
    var nextMode = resolved(current) === 'light' ? 'dark' : 'light';
    var origin = null;
    if (ev && typeof ev.clientX === 'number' && (ev.clientX || ev.clientY)) {
      origin = { x: ev.clientX, y: ev.clientY };
    } else if (el) {
      var r = el.getBoundingClientRect();
      origin = { x: r.left + r.width / 2, y: r.top + r.height / 2 };
    }
    update({ mode: nextMode }, { origin: origin, animate: 'reveal' });
    return nextMode;
  }

  function setTheme(mode, opts) {
    if (!MODES[mode]) return;
    opts = opts || {};
    update({ mode: mode }, { origin: opts.origin || null, animate: opts.animate === false ? false : (opts.animate || 'reveal') });
  }

  function reset(opts) {
    return update(clone(DEFAULTS), opts || {});
  }

  function clear() {
    try {
      localStorage.removeItem(KEY);
      localStorage.removeItem(LEGACY_KEY);
    } catch (e) {}
    var prev = current;
    current = normalize(null);
    apply(current);
    notify(prev, true);
  }

  function onSystemChange() {
    if (!current || current.mode !== 'system') return;
    var was = root.getAttribute('data-theme');
    var now = resolved(current);
    if (was === now) return;

    function commit() {
      apply(current);
      notify(current, true);
    }
    if (reducedMotion()) { commit(); return; }
    if (document.startViewTransition) withReveal(commit, null);
    else withFade(commit);
  }

  current = read();
  apply(current);

  window.VPNTheme = {
    get: function () { return resolved(current); },
    getAppearance: function () { return clone(current); },
    update: update,
    set: function (mode) { if (mode === 'light' || mode === 'dark') setTheme(mode, { animate: false }); },
    setTheme: setTheme,
    toggle: function (ev, el) {
      if (!el) el = document.querySelector('[data-theme-toggle]');
      return toggle(ev, el);
    },
    reset: reset,
    clear: clear
  };

  function bind() {
    var btns = document.querySelectorAll('[data-theme-toggle]');
    for (var i = 0; i < btns.length; i++) {
      btns[i].addEventListener('click', function (e) {
        e.preventDefault();
        toggle(e, this);
      });
    }
    apply(current);

    if (mq) {
      if (mq.addEventListener) mq.addEventListener('change', onSystemChange);
      else if (mq.addListener) mq.addListener(onSystemChange);
    }
    window.addEventListener('storage', function (e) {
      if (e.key !== KEY && e.key !== LEGACY_KEY) return;
      var prev = current;
      current = read();
      apply(current);
      notify(prev, true);
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bind);
  } else {
    bind();
  }
})();
