/* Login screen */
(function () {
  'use strict';
  var form = document.getElementById('loginForm');
  var err = document.getElementById('loginError');
  var btn = document.getElementById('loginBtn');
  var eye = document.getElementById('passEye');
  var pass = document.getElementById('password');

  // The logout page is rendered at /logout for a race-free cookie clear;
  // show the canonical /login URL in the address bar.
  if (location.pathname === '/logout') {
    try { history.replaceState(null, '', '/login'); } catch (e) {}
  }

  var qerr = new URLSearchParams(location.search).get('e');
  if (qerr) { err.textContent = qerr; err.classList.add('show'); }

  eye.addEventListener('click', function () {
    var show = pass.type === 'password';
    pass.type = show ? 'text' : 'password';
    eye.classList.toggle('on', show);
    pass.focus();
  });

  function fail(text) {
    err.textContent = text || '';
    err.classList.toggle('show', !!text);
    document.querySelector('.login-card').classList.remove('shake');
    void document.querySelector('.login-card').offsetWidth;
    if (text) document.querySelector('.login-card').classList.add('shake');
  }

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    fail('');
    var login = document.getElementById('login').value.trim();
    var password = pass.value;
    if (!login || !password) return fail('Введите логин и пароль');
    btn.disabled = true;
    btn.classList.add('loading');
    fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-VPN-UI': '1' },
      body: JSON.stringify({ login: login, password: password })
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (data) {
        if (!r.ok) throw new Error(data.error || ('Ошибка ' + r.status));
        return data;
      });
    }).then(function () {
      // Wait until the browser actually sends the new session cookie.
      var tries = 0;
      (function go() {
        fetch('/api/me', { headers: { 'X-VPN-UI': '1' }, credentials: 'same-origin' })
          .then(function (r) {
            if (r.ok) return location.replace('/');
            throw new Error('session not ready');
          })
          .catch(function () {
            if (++tries < 30) setTimeout(go, 100);
            else form.submit();
          });
      })();
    }).catch(function (e) {
      btn.disabled = false;
      btn.classList.remove('loading');
      fail(e.message);
      pass.select();
    });
  });
})();
