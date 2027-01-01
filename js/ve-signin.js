/**
 * VE sign-in: callsign and PIN open the encrypted VE pages, the VE Portal and the
 * volunteer's own team profile (owner, 2027-01-01).
 *
 * The form posts to PARC's Worker (worker/parc-reviews.js, /ve/signin), which
 * checks the PIN with the VE Portal and answers with two things: the portal
 * sign-in, kept under the name the portal itself uses (vp-token), and the key of
 * the published build on screen. js/ve-lock.js and js/ve-file.js use the key
 * exactly as they use one worked out from the passphrase.
 *
 * A VE who is already signed in is not asked again: the sign-in is exchanged for
 * the page key. That also covers a new build, whose key is a different one.
 *
 * Used only when the page says it was locked for sign-in ("w" in its payload).
 * Older builds never load this file and keep their passphrase form.
 */
(function () {
  'use strict';

  var TOKEN = 'vp-token', VIEW = 'vp-viewas', OUT = 'vp-signed-out', FRESH = 'vp-signed-in';
  var form = document.getElementById('ve-signin');
  var opened = false;

  function areas() {
    var out = [];
    try { out.push(window.sessionStorage); } catch (e) {}
    try { out.push(window.localStorage); } catch (e) {}
    return out;
  }
  /* The portal stores every value as JSON. */
  function token() {
    var a = areas();
    for (var i = 0; i < a.length; i++) {
      try { var v = JSON.parse(a[i].getItem(TOKEN) || 'null'); if (v) return String(v); } catch (e) {}
    }
    return '';
  }
  function each(fn) { areas().forEach(function (a) { try { fn(a); } catch (e) {} }); }
  function dropToken() { each(function (a) { a.removeItem(TOKEN); }); }

  /** End it everywhere on this device: the sign-in, and the keys to the pages. */
  function forget() {
    each(function (a) {
      a.removeItem(TOKEN); a.removeItem(VIEW);
      Object.keys(a).forEach(function (k) { if (k.indexOf('ve-key:') === 0) a.removeItem(k); });
    });
  }
  function signOut() {
    forget();
    // The other open VE pages hear this and lock themselves.
    try { window.localStorage.setItem(OUT, String(Date.now())); } catch (e) {}
    location.reload();
  }
  window.addEventListener('storage', function (e) {
    if (e.key !== OUT || !e.newValue || !opened) return;
    forget();
    location.reload();
  });

  function post(path, body) {
    return fetch(form.getAttribute('data-endpoint').replace(/\/+$/, '') + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    }).then(function (r) { return r.json(); }, function () {
      return { code: 'down', error: 'The sign-in service could not be reached. Check the internet connection, or use the VE passphrase.' };
    }).catch(function () {
      return { code: 'down', error: 'The sign-in service did not answer. Try again in a minute, or use the VE passphrase.' };
    });
  }

  /* ---- the human check --------------------------------------------------- */
  var SITEKEY = form ? (form.getAttribute('data-turnstile-sitekey') || '').trim() : '';
  var check = document.getElementById('ve-check'), widget = null, checkState = '';
  function startCheck() {
    if (checkState || !SITEKEY || !check) return;
    checkState = 'loading';
    window.parcVeCheckReady = function () {
      if (!window.turnstile) return;
      checkState = 'ready';
      widget = window.turnstile.render(check, {
        sitekey: SITEKEY, action: 've-signin', theme: 'auto', size: 'flexible',
        // Nothing is shown unless Cloudflare needs the person to do something.
        appearance: 'interaction-only', 'refresh-expired': 'auto',
        'error-callback': function () { checkState = 'failed'; }
      });
    };
    var s = document.createElement('script');
    s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=parcVeCheckReady';
    s.async = true;
    s.onerror = function () { checkState = 'failed'; };
    document.head.appendChild(s);
  }
  function checkToken() {
    try { return window.turnstile && widget !== null ? window.turnstile.getResponse(widget) || '' : ''; } catch (e) { return ''; }
  }
  function resetCheck() {
    try { if (window.turnstile && widget !== null) { window.turnstile.reset(widget); checkState = 'ready'; } } catch (e) {}
  }
  function whenChecked(then) {
    var t0 = Date.now();
    (function poll() {
      var t = checkToken();
      // A check the person has to complete may take a while; one that failed will not come.
      if (t || checkState === 'failed' || Date.now() - t0 > 60000) { then(t); return; }
      setTimeout(poll, 200);
    })();
  }

  /**
   * opts.salt   the build's salt
   * opts.open   (key as base64, keep on this device) -> Promise; rejects when the
   *             key does not open the page
   */
  function start(opts) {
    if (!form) return;
    var call = document.getElementById('ve-call'), pin = document.getElementById('ve-pin');
    var keep = document.getElementById('ve-keep'), btn = document.getElementById('ve-signin-btn');
    var status = document.getElementById('ve-signin-status'), backup = document.getElementById('ve-backup');
    var label = btn.textContent, busy = false;

    function say(msg, isError) {
      status.textContent = msg || '';
      status.className = 've-lock__status' + (isError ? ' is-error' : '');
    }
    function work(on, text) {
      busy = on; btn.disabled = on; btn.textContent = on ? text : label;
    }
    function open(key, persist) {
      return opts.open(key, persist).then(function () { opened = true; });
    }
    /* The service is down or out of step with the page. The passphrase still opens it. */
    function offerBackup() { if (backup) backup.open = true; }

    form.addEventListener('submit', function (e) {
      e.preventDefault();
      if (busy) return;
      var c = call.value.trim().toUpperCase(), p = pin.value.trim();
      [call, pin].forEach(function (el) { el.removeAttribute('aria-invalid'); });
      var bad = !/^[A-Z0-9]{3,10}$/.test(c) ? [call, 'Enter your callsign.']
        : !/^\d{4,12}$/.test(p) ? [pin, 'Enter your PIN: 4 to 12 digits.'] : null;
      if (bad) { bad[0].setAttribute('aria-invalid', 'true'); say(bad[1], true); bad[0].focus(); return; }
      startCheck();
      work(true, 'Signing In…');
      say(checkToken() ? 'Signing in…' : 'Completing the security check…');
      whenChecked(function (t) {
        if (!t) {
          work(false); offerBackup();
          say('The security check could not be completed. If a content blocker is in use, allow challenges.cloudflare.com and reload the page, or use the VE passphrase.', true);
          return;
        }
        say('Signing in…');
        post('/ve/signin', { call: c, pin: p, salt: opts.salt, turnstile: t }).then(function (res) {
          if (!res.ok || !res.token || !res.key) {
            resetCheck(); work(false);
            say(res.error || 'The sign-in could not be completed. Try again, or use the VE passphrase.', true);
            if (res.code === 'refused') { pin.value = ''; pin.setAttribute('aria-invalid', 'true'); pin.focus(); }
            else offerBackup();
            return;
          }
          var persist = keep.checked, v = JSON.stringify(res.token);
          dropToken();
          each(function (a) { a.removeItem(VIEW); });
          try { window.sessionStorage.setItem(TOKEN, v); } catch (err) {}
          if (persist) { try { window.localStorage.setItem(TOKEN, v); } catch (err) {} }
          // The portal applies its sign-in defaults the next time it opens.
          try { window.localStorage.setItem(FRESH, String(Date.now())); } catch (err) {}
          pin.value = '';
          return open(res.key, persist).catch(function () {
            resetCheck(); work(false); offerBackup();
            say('You are signed in, but this page could not be opened. Reload the page, or use the VE passphrase.', true);
          });
        });
      });
    });

    /* Already signed in: exchange the sign-in for this build's key. */
    var t = token();
    if (!t) { startCheck(); return; }
    var kept = false;
    try { kept = !!window.localStorage.getItem(TOKEN); } catch (e) {}
    work(true, 'Opening…');
    say('You are signed in. Opening the page…');
    post('/ve/key', { token: t, salt: opts.salt }).then(function (res) {
      if (res.ok && res.key) return open(res.key, kept).catch(function () { res = {}; throw res; });
      throw res;
    }).catch(function (res) {
      work(false); startCheck();
      if (res && res.code === 'auth') { dropToken(); say('Your sign-in has ended. Please sign in again.'); }
      else { offerBackup(); say((res && res.error) || 'This page could not be opened with your sign-in. Reload the page, or use the VE passphrase.', true); }
    });
  }

  window.PARCSignIn = {
    start: start,
    signOut: signOut,
    signedIn: function () { return !!token(); },
    /** The page is open, however it was opened: lock it when another tab signs out. */
    opened: function () { opened = true; }
  };
})();
