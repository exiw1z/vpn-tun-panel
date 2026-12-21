/* Appearance view: theme, palette, accent, typography, density, snow. */
(function () {
  'use strict';

  var T = window.VPNTheme;
  if (!T) return;

  var PALETTES = [
    { id: 'graphite', name: 'Графит', dark: ['#0e1013', '#16191d', '#e7eaee'], light: ['#f3f5f8', '#ffffff', '#101828'] },
    { id: 'slate', name: 'Полночь', dark: ['#0b1017', '#121a24', '#e6edf6'], light: ['#eef3f9', '#ffffff', '#0f1b2a'] },
    { id: 'warm', name: 'Тёплая', dark: ['#12100e', '#1b1714', '#f0eae3'], light: ['#f7f4ef', '#fffdf9', '#211c17'] },
    { id: 'contrast', name: 'Контраст', dark: ['#000000', '#0d0d0d', '#fafafa'], light: ['#f2f2f2', '#ffffff', '#000000'] }
  ];
  var ACCENTS = [
    { name: 'Изумруд', hex: '#10b981' },
    { name: 'Синий', hex: '#3b82f6' },
    { name: 'Фиолетовый', hex: '#8b5cf6' },
    { name: 'Розовый', hex: '#f43f5e' },
    { name: 'Янтарный', hex: '#f59e0b' },
    { name: 'Бирюзовый', hex: '#14b8a6' }
  ];
  var FONTS = [
    { id: 'inter', name: 'Inter' },
    { id: 'manrope', name: 'Manrope' },
    { id: 'plex', name: 'IBM Plex Sans' },
    { id: 'system', name: 'Системный' }
  ];

  function $(s, r) { return (r || document).querySelector(s); }
  function $$(s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); }

  function paletteById(id) {
    for (var i = 0; i < PALETTES.length; i++) if (PALETTES[i].id === id) return PALETTES[i];
    return null;
  }

  function paletteMini(p, theme) {
    var c = p[theme] || p.dark;
    return '<span class="palette-mini" style="background:' + c[0] + '">' +
      '<span class="palette-mini-card" style="background:' + c[1] + '">' +
      '<i style="background:' + c[2] + '"></i><i style="background:' + c[2] + '"></i>' +
      '</span></span>';
  }

  function originFrom(ev, el) {
    if (ev && (ev.clientX || ev.clientY)) return { x: ev.clientX, y: ev.clientY };
    var r = el.getBoundingClientRect();
    return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
  }

  function build() {
    var pal = $('#apPalettes');
    if (pal) {
      pal.innerHTML = PALETTES.map(function (p) {
        return '<button type="button" class="palette-opt" data-palette="' + p.id + '" aria-pressed="false">' +
          paletteMini(p, T.get()) +
          '<span class="palette-name">' + p.name + '</span></button>';
      }).join('');
    }

    var acc = $('#apAccents');
    if (acc) {
      acc.innerHTML = ACCENTS.map(function (a) {
        return '<button type="button" class="swatch" data-accent="' + a.hex + '" style="background:' + a.hex +
          '" title="' + a.name + '" aria-label="' + a.name + ' акцент" aria-pressed="false"></button>';
      }).join('') +
        '<label class="swatch swatch-pick" title="Свой цвет">' +
          '<input type="color" id="apColorInput" value="#10b981" aria-label="Свой акцентный цвет">' +
        '</label><span class="ap-hex" id="apHex"></span>';
    }

    var fonts = $('#apFonts');
    if (fonts) {
      fonts.innerHTML = FONTS.map(function (f) {
        return '<button type="button" class="font-opt" data-font-opt="' + f.id + '" aria-pressed="false">' +
          '<span class="font-aa">Aa</span><span class="font-name">' + f.name + '</span></button>';
      }).join('');
    }
  }

  function sync() {
    var a = T.getAppearance();
    var theme = T.get();

    $$('#apMode button').forEach(function (b) {
      var on = b.dataset.mode === a.mode;
      b.classList.toggle('on', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    var hint = $('#apModeHint');
    if (hint) {
      if (a.mode === 'system') {
        hint.hidden = false;
        hint.textContent = 'Сейчас ' + (theme === 'light' ? 'светлая' : 'тёмная') + ' — по настройке системы.';
      } else {
        hint.hidden = true;
      }
    }

    $$('.palette-opt').forEach(function (b) {
      var p = paletteById(b.dataset.palette);
      if (!p) return;
      var on = a.palette === p.id;
      b.classList.toggle('is-on', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
      b.innerHTML = paletteMini(p, theme) + '<span class="palette-name">' + p.name + '</span>';
    });

    var custom = true;
    $$('.swatch[data-accent]').forEach(function (b) {
      var on = b.dataset.accent.toLowerCase() === a.accent.toLowerCase();
      b.classList.toggle('is-on', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
      if (on) custom = false;
    });
    var pick = $('.swatch-pick');
    if (pick) {
      pick.classList.toggle('is-on', custom);
      if (custom) pick.style.background = a.accent;
      else pick.style.background = '';
    }
    var ci = $('#apColorInput');
    if (ci && ci.value.toLowerCase() !== a.accent.toLowerCase()) ci.value = a.accent;
    var hex = $('#apHex');
    if (hex) hex.textContent = a.accent.toUpperCase();

    $$('.font-opt').forEach(function (b) {
      var on = b.dataset.fontOpt === a.font;
      b.classList.toggle('is-on', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });

    $$('#apScale button').forEach(function (b) {
      var on = Number(b.dataset.scale) === a.scale;
      b.classList.toggle('on', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });

    $$('#apDensity button').forEach(function (b) {
      var on = b.dataset.density === a.density;
      b.classList.toggle('on', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });

    var snow = $('#apSnow');
    if (snow) snow.checked = !!a.snow;
  }

  function bind() {
    var mode = $('#apMode');
    if (mode) {
      mode.addEventListener('click', function (e) {
        var b = e.target.closest('button[data-mode]');
        if (!b) return;
        T.update({ mode: b.dataset.mode }, { origin: originFrom(e, b), animate: 'reveal' });
      });
    }

    var pal = $('#apPalettes');
    if (pal) {
      pal.addEventListener('click', function (e) {
        var b = e.target.closest('.palette-opt');
        if (!b) return;
        T.update({ palette: b.dataset.palette }, { origin: originFrom(e, b), animate: 'reveal' });
      });
    }

    var acc = $('#apAccents');
    if (acc) {
      acc.addEventListener('click', function (e) {
        var b = e.target.closest('.swatch[data-accent]');
        if (!b) return;
        T.update({ accent: b.dataset.accent }, { animate: 'fade' });
      });
    }

    var colorInput = $('#apColorInput');
    var colorTimer = 0;
    if (colorInput) {
      colorInput.addEventListener('input', function () {
        var val = colorInput.value;
        window.clearTimeout(colorTimer);
        colorTimer = window.setTimeout(function () {
          T.update({ accent: val }, { animate: 'fade' });
        }, 70);
      });
      colorInput.addEventListener('change', function () {
        window.clearTimeout(colorTimer);
        T.update({ accent: colorInput.value }, { animate: 'fade' });
      });
    }

    var fonts = $('#apFonts');
    if (fonts) {
      fonts.addEventListener('click', function (e) {
        var b = e.target.closest('.font-opt');
        if (!b) return;
        T.update({ font: b.dataset.fontOpt }, { animate: false });
      });
    }

    var scale = $('#apScale');
    if (scale) {
      scale.addEventListener('click', function (e) {
        var b = e.target.closest('button[data-scale]');
        if (!b) return;
        T.update({ scale: Number(b.dataset.scale) }, { animate: false });
      });
    }

    var density = $('#apDensity');
    if (density) {
      density.addEventListener('click', function (e) {
        var b = e.target.closest('button[data-density]');
        if (!b) return;
        T.update({ density: b.dataset.density }, { animate: false });
      });
    }

    var snow = $('#apSnow');
    if (snow) {
      snow.addEventListener('change', function () {
        T.update({ snow: snow.checked }, { animate: false });
      });
    }

    var reset = $('#apReset');
    if (reset) {
      reset.addEventListener('click', function () {
        T.reset({ animate: 'fade' });
      });
    }
  }

  var initDone = false;
  function init() {
    if (initDone) return;
    initDone = true;
    if (!$('#view-appearance')) return;
    build();
    bind();
    sync();
    document.addEventListener('appearancechange', sync);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
