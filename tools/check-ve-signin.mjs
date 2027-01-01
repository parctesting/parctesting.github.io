#!/usr/bin/env node
/**
 * Checks VE sign-in without touching anything live: the Worker's sign-in and
 * profile routes against a stand-in portal, and that the key the Worker hands out
 * opens what tools/parc-lock.mjs locks.
 *
 *   node tools/check-ve-signin.mjs
 *
 * It locks a made-up page in a temporary folder with a made-up passphrase. It
 * never reads _ve-source/ and makes no network request.
 */
import { mkdtempSync, mkdirSync, cpSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDecipheriv, pbkdf2Sync } from 'node:crypto';
import worker from '../worker/parc-reviews.js';
import { withForms, signInForm } from './ve-forms.mjs';
import { VE_PAGES } from './site-data.mjs';

const ROOT = new URL('..', import.meta.url).pathname.replace(/\/$/, '');
let pass = 0, fail = 0;
const ok = (c, what) => { if (c) pass++; else { fail++; console.log('  FAIL  ' + what); } };

/* ---- stand-ins: storage, Cloudflare's human check, and the portal's script ---- */
const store = new Map();
const REVIEWS = {
  async get(k, t) { const v = store.get(k); return v == null ? null : t === 'json' ? JSON.parse(v) : v; },
  async put(k, v) { store.set(k, v); },
  async delete(k) { store.delete(k); },
  async list({ prefix }) { return { keys: [...store.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name })), list_complete: true }; },
};
const SECRET = 'a made-up secret that is long enough to use', API = 'https://portal.invalid/exec';
const PINS = { K1VE: '246813', K2VE: '975310' };
const TOKENS = { K1VE: 'token-for-K1VE-0001', K2VE: 'token-for-K2VE-0002' };
const portal = { mode: 'up', calls: [] }, human = { mode: 'up' };
const answer = (o) => new Response(JSON.stringify(o));
globalThis.fetch = async (url, init) => {
  if (String(url).includes('siteverify')) {
    if (human.mode === 'down') throw new Error('unreachable');
    return answer({ success: init.body.get('response') === 'human' });
  }
  if (url !== API) throw new Error('unexpected request to ' + url);
  const b = JSON.parse(init.body); portal.calls.push(b);
  if (portal.mode === 'down') throw new Error('timeout');
  if (portal.mode === 'html') return new Response('<html>Sorry, unable to open the file</html>');
  if (portal.mode === 'busy') return answer({ ok: false, code: 'error', error: 'Service invoked too many times for one day.' });
  if (portal.mode === 'locked') return answer({ ok: false, code: 'error', error: 'Too many tries. Wait 15 minutes, or ask an Admin.' });
  if (b.action === 'signin') {
    return PINS[b.call] && PINS[b.call] === b.pin
      ? answer({ ok: true, token: TOKENS[b.call], user: { call: b.call, name: 'A Volunteer', role: 'VE', tz: 'x' } })
      : answer({ ok: false, code: 'error', error: 'Callsign or PIN not recognized.' });
  }
  const call = Object.keys(TOKENS).find((c) => TOKENS[c] === b.token);
  return call ? answer({ ok: true, user: { call, name: 'A Volunteer', role: 'VE' } })
    : answer({ ok: false, code: 'auth', error: 'Please sign in again.' });
};
const ENV = { REVIEWS, TURNSTILE_SECRET: 'x', PORTAL_API: API, VE_PAGE_SECRET: SECRET, ADMIN_KEY: 'x' };
const SALT = Buffer.alloc(16, 7).toString('base64');
async function ask(path, body, { env = ENV, ip = '198.51.100.7', origin = 'https://parcradio.net', method = 'POST' } = {}) {
  const r = await worker.fetch(new Request('https://w.invalid' + path, { method, headers: { Origin: origin, 'CF-Connecting-IP': ip, 'Content-Type': 'application/json' },
    body: method === 'GET' ? undefined : typeof body === 'string' ? body : JSON.stringify(body) }), env);
  const t = await r.text(); let d = {}; try { d = JSON.parse(t); } catch { /* not JSON */ }
  return { status: r.status, d, text: t, h: r.headers };
}
const signin = (over = {}, opts) => ask('/ve/signin', { call: 'K1VE', pin: PINS.K1VE, salt: SALT, turnstile: 'human', ...over }, opts);
const reset = () => { store.clear(); portal.calls = []; portal.mode = 'up'; human.mode = 'up'; };

/* ---- signing in ---- */
let r = await signin();
ok(r.status === 200 && r.d.token === TOKENS.K1VE && r.d.user.call === 'K1VE', 'the right callsign and PIN sign in');
ok(Buffer.from(r.d.key || '', 'base64').length === 32, 'the page key is 32 bytes');
ok(r.h.get('cache-control') === 'no-store', 'the answer is never cached');
ok(!r.text.includes(SECRET) && !r.text.includes(API) && !r.text.includes(PINS.K1VE), 'the answer names no secret, script address or PIN');
ok(![...store.values()].join().includes(PINS.K1VE) && ![...store.values()].join().includes(TOKENS.K1VE), 'no PIN or sign-in is stored');
const key1 = r.d.key;
ok((await signin({ call: ' k1ve ' })).status === 200, 'a callsign in small letters works');
ok((await signin({ salt: Buffer.alloc(16, 8).toString('base64') })).d.key !== key1, 'another build has another key');

r = await signin({ pin: '000000' });
ok(r.status === 403 && !r.d.key && !r.d.token && r.d.code === 'refused', 'a wrong PIN gets nothing');
const wrong = r.d.error;
ok((await signin({ call: 'N0NE' })).d.error === wrong, 'an unknown callsign reads the same as a wrong PIN');

/* ---- what never reaches the portal ---- */
portal.calls = [];
ok((await signin({ turnstile: 'robot' })).status === 400, 'a failed human check is refused');
ok((await signin({ turnstile: '' })).status === 400, 'a missing human check is refused');
human.mode = 'down'; r = await signin(); human.mode = 'up';
ok(r.status === 503 && r.d.code === 'down', 'no sign-in while the human check cannot be verified');
ok((await signin({}, { env: { ...ENV, TURNSTILE_SECRET: undefined } })).status === 503, 'no sign-in without the human check set up');
ok((await signin({}, { origin: 'https://evil.example' })).status === 403, 'another site is refused');
ok((await signin({}, { origin: 'https://someone.github.io' })).status === 403, 'github.io is refused');
ok((await signin({}, { origin: 'https://parcradio.net.evil.example' })).status === 403, 'a look-alike address is refused');
ok((await signin({ pin: '12a4' })).status === 400 && (await signin({ pin: 246813 })).status === 400 && (await signin({ call: { a: 1 } })).status === 400, 'malformed fields are refused');
ok((await signin({ salt: 'x' })).status === 400 && (await ask('/ve/signin', 'not json')).status === 400, 'a malformed request is refused');
ok((await signin({}, { env: { ...ENV, VE_PAGE_SECRET: undefined } })).status === 503 && (await signin({}, { env: { ...ENV, PORTAL_API: undefined } })).status === 503, 'without its secrets the service says it is not available');
ok(portal.calls.length === 0, 'none of those reached the portal');

/* ---- guessing ---- */
reset();
for (let i = 0; i < 20; i++) await signin({ pin: String(100000 + i) });
portal.calls = [];
r = await signin();
ok(r.status === 429 && !r.d.key && portal.calls.length === 0, 'after 20 wrong PINs a connection is stopped for the day, even with the right PIN');
ok((await signin({}, { ip: '203.0.113.50' })).status === 200, 'another connection still signs in');
reset();
for (let i = 0; i < 20; i++) await signin({ pin: '111111' }, { ip: `2001:db8:5:6::${i + 1}` });
ok((await signin({}, { ip: '2001:db8:5:6:aaaa:bbbb:cccc:dddd' })).status === 429, 'one IPv6 network counts as one connection');
ok((await signin({}, { ip: '2001:db8:5:7::1' })).status === 200, 'the next IPv6 network is another one');
reset();
let left = 2; const SIGNIN_LIMIT = { async limit() { return { success: left-- > 0 }; } };
await signin({}, { env: { ...ENV, SIGNIN_LIMIT } }); await ask('/ve/key', { token: TOKENS.K1VE, salt: SALT }, { env: { ...ENV, SIGNIN_LIMIT } });
portal.calls = [];
ok((await signin({}, { env: { ...ENV, SIGNIN_LIMIT } })).status === 429 && (await ask('/team/mine', { token: 'made-up-token' }, { env: { ...ENV, SIGNIN_LIMIT } })).status === 429 && portal.calls.length === 0, 'a burst is stopped before the portal, on every route that asks it');

/* ---- the portal is down ---- */
reset();
for (const mode of ['down', 'html', 'busy']) {
  portal.mode = mode;
  r = await signin(); ok(r.status === 503 && r.d.code === 'down' && !/invoked|html/i.test(r.d.error), `portal ${mode}: "not available", without its own words`);
  r = await ask('/ve/key', { token: TOKENS.K1VE, salt: SALT }); ok(r.status === 503 && r.d.code === 'down' && !r.d.key, `portal ${mode}: a sign-in is not called ended`);
}
ok(store.size === 0, 'a fault uses up no tries');
portal.mode = 'locked'; r = await signin(); ok(r.status === 429 && r.d.code === 'locked' && /Wait 15 minutes/.test(r.d.error), 'the portal\'s own lock is passed on');

/* ---- the key for a newer build ---- */
reset();
r = await ask('/ve/key', { token: TOKENS.K1VE, salt: SALT });
ok(r.status === 200 && r.d.key === key1, 'a sign-in gets the same key again');
for (const token of ['made-up-token-000', '', undefined, null, 'x'.repeat(500), { a: 1 }]) {
  r = await ask('/ve/key', { token, salt: SALT }); ok(r.status === 401 && !r.d.key, 'no key for ' + JSON.stringify(token)?.slice(0, 30));
}

/* ---- the profile ---- */
reset();
const P = { name: 'First Volunteer', role: 'VE', bio: 'Licensed since 1990 and glad to help.' };
r = await ask('/team', {}, { method: 'GET' }); ok(r.d.signIn === true, 'the team list says sign-in is on');
r = await ask('/team', {}, { method: 'GET', env: { ...ENV, PORTAL_API: undefined } }); ok(r.d.signIn === false, 'and says so when it is not');
r = await ask('/team/mine', { token: TOKENS.K1VE }); ok(r.status === 200 && r.d.call === 'K1VE' && r.d.member === null, 'no profile yet');
r = await ask('/team', { ...P, callsign: 'K2VE', token: TOKENS.K1VE });
ok(r.status === 200 && r.d.member.callsign === 'K1VE' && !r.d.editCode, 'a new profile goes under the sign-in\'s callsign, whatever the form says');
r = await ask('/team', { ...P, token: TOKENS.K1VE }); ok(r.status === 409, 'a second one is refused');
await ask('/team', { ...P, name: 'Second Volunteer', token: TOKENS.K2VE }, { ip: '203.0.113.9' });
r = await ask('/team/mine', { token: TOKENS.K1VE }); ok(r.d.member && r.d.member.name === 'First Volunteer', 'the volunteer\'s own profile is returned');
r = await ask('/team/update', { ...P, bio: 'A new description of myself.', callsign: 'K2VE', token: TOKENS.K1VE });
ok(r.status === 200 && r.d.member.callsign === 'K1VE' && r.d.member.bio === 'A new description of myself.', 'a change lands on their own profile and keeps its callsign');
r = await ask('/team/mine', { token: TOKENS.K2VE }); ok(r.d.member.bio === P.bio && r.d.member.name === 'Second Volunteer', 'nobody else\'s profile changed');
const before = JSON.stringify([...store]);
for (const [path, body] of [['/team/update', { ...P, token: 'made-up-token-000' }], ['/team/update', { ...P, token: '' }], ['/team', { ...P, token: null }], ['/team/mine', {}], ['/team/mine', { turnstile: 'human' }]]) {
  r = await ask(path, body); ok(r.status >= 400, `${path} refuses ${JSON.stringify(body.token)}`);
}
ok(JSON.stringify([...store]) === before, 'and nothing was saved');
/* The edit-code way still works for someone who used the passphrase. */
r = await ask('/team', { ...P, name: 'Third Volunteer', callsign: 'K3VE', turnstile: 'human' }, { ip: '203.0.113.10' });
ok(r.status === 200 && /^[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$/.test(r.d.editCode), 'without a sign-in an edit code is issued as before');
r = await ask('/team/update', { ...P, name: 'Third Volunteer', callsign: 'K3VE', bio: 'Changed with the edit code.', editCode: r.d.editCode, turnstile: 'human' });
ok(r.status === 200 && r.d.member.bio === 'Changed with the edit code.', 'and an edit code still changes a profile');
ok((await ask('/team/update', { ...P, editCode: 'AAAA-AAAA-AAAA', turnstile: 'human' })).status === 403, 'a wrong edit code does not');
ok((await ask('/team/update', { ...P, editCode: 'AAAA-AAAA-AAAA' })).status === 400, 'nor does one without the human check');

/* ---- locking, with and without sign-in ---- */
const PHRASE = 'made up words for a test', TEXT = '<!doctype html><title>t</title><main>made-up page</main>';
const tmp = mkdtempSync(join(tmpdir(), 've-signin-'));
const open = (k, { iv, ct }) => { const c = Buffer.from(ct, 'base64'), d = createDecipheriv('aes-256-gcm', k, Buffer.from(iv, 'base64')); d.setAuthTag(c.subarray(-16)); return Buffer.concat([d.update(c.subarray(0, -16)), d.final()]); };
const opens = (k, b) => { try { return open(k, b).toString(); } catch { return null; } };
try {
  for (const d of ['tools', 'js', 'pages', '_ve-source/documents']) mkdirSync(join(tmp, d), { recursive: true });
  cpSync(join(ROOT, 'tools'), join(tmp, 'tools'), { recursive: true });
  cpSync(join(ROOT, 'CNAME'), join(tmp, 'CNAME'));
  writeFileSync(join(tmp, '_ve-source', 'script.html'), TEXT); writeFileSync(join(tmp, '_ve-source', 'documents', 'a.pdf'), 'made-up document');
  const lock = (env) => { execFileSync('node', ['tools/parc-lock.mjs'], { cwd: tmp, stdio: 'pipe', env: { ...process.env, PARC_PASSCODE: PHRASE, PARC_PAGE_SECRET: '', ...env } });
    const html = readFileSync(join(tmp, 'pages', 'script.html'), 'utf8');
    return { html, P: JSON.parse(/id="ve-payload">([\s\S]*?)<\/script>/.exec(html)[1]), M: JSON.parse(readFileSync(join(tmp, 'js', 've-manifest.json'), 'utf8')), doc: JSON.parse(readFileSync(join(tmp, 've', 'files', 'a.enc'), 'utf8')) }; };
  const phraseKey = (b) => pbkdf2Sync(PHRASE, Buffer.from(b.salt, 'base64'), b.it, 32, 'sha256');

  const two = lock({ PARC_PAGE_SECRET: SECRET });
  const key = Buffer.from((await ask('/ve/key', { token: TOKENS.K1VE, salt: two.P.salt })).d.key, 'base64');
  ok(opens(key, two.P) === TEXT && opens(key, two.doc) === 'made-up document' && opens(key, two.M.verify) === 'parc-ve-ok', 'the key from a sign-in opens the page, the document and the check');
  const unwrapped = open(phraseKey(two.P), two.P.w);
  ok(opens(unwrapped, two.P) === TEXT && open(phraseKey(two.M), two.M.w).equals(unwrapped), 'the passphrase opens the same build');
  ok(opens(phraseKey(two.P), two.P) === null, 'the passphrase alone is not the page key');
  ok(!two.html.includes('made-up page') && !two.html.includes(SECRET) && !/script\.google/.test(two.html), 'the published page holds no text, secret or script address');
  ok(two.html.includes('id="ve-signin"') && two.html.indexOf('ve-signin.js') < two.html.indexOf('ve-lock.js'), 'the page carries the sign-in form and its script, in order');
  const again = lock({ PARC_PAGE_SECRET: SECRET });
  ok(opens(key, again.P) === null, 'the key of one build does not open the next');

  const one = lock({});
  ok(one.P.v === 1 && !one.P.w && opens(phraseKey(one.P), one.P) === TEXT, 'without the secret: the passphrase opens it, as before');
  ok(!/ve-signin|ve-call/.test(one.html) && one.html.includes('id="ve-form"'), 'and the page shows the passphrase form only');
  let refused = false; try { lock({ PARC_PAGE_SECRET: 'short' }); } catch { refused = true; } ok(refused, 'a short secret is refused');
} finally { rmSync(tmp, { recursive: true, force: true }); }

/* ---- the pages in this repository ---- */
const vf = readFileSync(join(ROOT, 'pages', 've-file.html'), 'utf8');
ok(withForms(vf) === vf, 'pages/ve-file.html carries the current forms (run node tools/ve-forms.mjs)');
ok(!/<input[^>]*\sname=/.test(signInForm()), 'no field of the forms has a name: it could end up in the page address');
for (const f of [...VE_PAGES, 'pages/ve-file.html', 'js/ve-signin.js', 'js/team.js', 'tools/site-data.mjs']) {
  ok(!/script\.google(usercontent)?\.com|PARC_PAGE_SECRET=\S/.test(readFileSync(join(ROOT, f), 'utf8')), `${f} names no script address or secret`);
}

console.log(`VE sign-in: ${pass} checks passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
