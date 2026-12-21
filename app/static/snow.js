/* Snowfall overlay: toggled in Appearance, off by default. */
(function () {
  'use strict';

  var root = document.documentElement;
  var motion = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
  var canvas = null;
  var ctx = null;
  var flakes = [];
  var width = 0;
  var height = 0;
  var dpr = 1;
  var raf = 0;
  var last = 0;
  var running = false;
  var stopTimer = 0;
  var colorCsv = '226,232,240';
  var alphaScale = 1;

  function reduced() {
    return !!(motion && motion.matches);
  }

  function enabled() {
    try {
      var a = window.VPNTheme && window.VPNTheme.getAppearance();
      if (a && typeof a.snow === 'boolean') return a.snow;
    } catch (e) {}
    return root.getAttribute('data-snow') === 'on';
  }

  function refreshPalette() {
    var rgb = '';
    try { rgb = window.getComputedStyle(root).getPropertyValue('--tint-rgb').trim(); } catch (e) {}
    if (/^\d+\s+\d+\s+\d+$/.test(rgb)) colorCsv = rgb.replace(/\s+/g, ',');
    var theme = root.getAttribute('data-theme');
    try { if (window.VPNTheme) theme = window.VPNTheme.get(); } catch (e) {}
    alphaScale = theme === 'light' ? 0.42 : 1;
  }

  function targetCount() {
    var area = width * height;
    if (!area) return 0;
    var compact = width < 640;
    var min = compact ? 16 : 28;
    var max = compact ? 32 : 72;
    return Math.max(min, Math.min(max, Math.round(area / (compact ? 16000 : 19000))));
  }

  function makeFlake(initial) {
    var r = 0.8 + Math.random() * 1.9;
    if (Math.random() < 0.08) r += 0.8;
    return {
      x: Math.random() * (width || 1),
      y: initial ? Math.random() * (height || 1) : -r - Math.random() * 24,
      r: r,
      vy: 14 + r * 8 + Math.random() * 18,
      vx: -5 + Math.random() * 10,
      sway: 6 + Math.random() * 14,
      phase: Math.random() * Math.PI * 2,
      speed: 0.35 + Math.random() * 0.75,
      a: 0.22 + Math.random() * 0.42
    };
  }

  function fillFlakes() {
    var count = targetCount();
    if (flakes.length > count) flakes.length = count;
    while (flakes.length < count) flakes.push(makeFlake(true));
  }

  function resize() {
    if (!canvas || !ctx) return;
    width = window.innerWidth;
    height = window.innerHeight;
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.max(1, Math.round(width * dpr));
    canvas.height = Math.max(1, Math.round(height * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    fillFlakes();
  }

  function step(ts) {
    if (!running || !ctx) return;
    if (!last) last = ts;
    var dt = Math.min((ts - last) / 1000, 0.05);
    last = ts;

    ctx.clearRect(0, 0, width, height);
    for (var i = 0; i < flakes.length; i++) {
      var f = flakes[i];
      f.phase += f.speed * dt;
      f.x += f.vx * dt;
      f.y += f.vy * dt;
      if (f.y > height + f.r + 10) {
        f.x = Math.random() * width;
        f.y = -f.r - Math.random() * 24;
      }
      if (f.x < -30) f.x = width + 30;
      else if (f.x > width + 30) f.x = -30;

      var x = f.x + Math.sin(f.phase) * f.sway;
      ctx.fillStyle = 'rgba(' + colorCsv + ',' + (f.a * alphaScale).toFixed(3) + ')';
      ctx.beginPath();
      ctx.arc(x, f.y, f.r, 0, Math.PI * 2);
      ctx.fill();
    }
    raf = window.requestAnimationFrame(step);
  }

  function start() {
    if (running || !canvas || !ctx) return;
    window.clearTimeout(stopTimer);
    stopTimer = 0;
    resize();
    running = true;
    last = 0;
    raf = window.requestAnimationFrame(step);
  }

  function stop() {
    if (running) {
      running = false;
      window.cancelAnimationFrame(raf);
      raf = 0;
    }
    window.clearTimeout(stopTimer);
    stopTimer = window.setTimeout(function () {
      stopTimer = 0;
      if (!running && ctx) ctx.clearRect(0, 0, width, height);
    }, 420);
  }

  function sync() {
    if (!canvas) return;
    refreshPalette();
    if (enabled() && !reduced()) start();
    else stop();
  }

  function init() {
    if (canvas || !document.body) return;
    canvas = document.createElement('canvas');
    canvas.className = 'snow-canvas';
    canvas.setAttribute('aria-hidden', 'true');
    document.body.appendChild(canvas);
    ctx = canvas.getContext ? canvas.getContext('2d') : null;
    if (!ctx) {
      canvas.remove();
      canvas = null;
      return;
    }
    window.addEventListener('resize', function () {
      if (running) resize();
    });
    if (motion) {
      if (motion.addEventListener) motion.addEventListener('change', sync);
      else if (motion.addListener) motion.addListener(sync);
    }
    document.addEventListener('appearancechange', sync);
    sync();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
