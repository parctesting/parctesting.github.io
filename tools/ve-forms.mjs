/**
 * The forms that open VE material: sign-in with callsign and PIN, and the VE
 * passphrase as the backup. Used by tools/parc-lock.mjs for the encrypted pages.
 * pages/ve-file.html (training documents) is a static page that carries the same
 * markup; `node tools/ve-forms.mjs` writes it there, and tools/check-ve-signin.mjs
 * stops a build in which the two differ.
 *
 * The fields have no name, on purpose. Were a page's script to fail to load, the
 * browser would submit the form by itself and put every named field in the page
 * address, where a PIN or the passphrase would be kept in histories and logs.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { VE_SIGNIN, SITE } from './site-data.mjs';

/** The passphrase form, as it has been since the pages were first encrypted. */
export const passphraseForm = (button = 'Unlock') => `    <form class="ve-lock__form" id="ve-form" autocomplete="off">
      <label class="ve-lock__label" for="ve-pass">Passphrase</label>
      <input class="ve-lock__input" id="ve-pass" type="password"
             autocomplete="current-password" autocapitalize="off" spellcheck="false" required>
      <label class="ve-lock__remember">
        <input type="checkbox" id="ve-remember"> Remember on this device for 12 hours
      </label>
      <button class="btn btn--primary" type="submit" id="ve-submit">${button}</button>
      <p class="ve-lock__status" id="ve-status" role="status" aria-live="polite"></p>
    </form>`;

/** Callsign and PIN, with the passphrase form folded away below. */
export const signInForm = (button = 'Unlock') => `    <p class="ve-lock__hint">Sign in with your callsign and VE Portal PIN. One sign-in opens the VE pages, the VE Portal and your team profile.</p>
    <form class="ve-lock__form" id="ve-signin" novalidate
          data-endpoint="${VE_SIGNIN.endpoint}"
          data-turnstile-sitekey="${VE_SIGNIN.sitekey}">
      <label class="ve-lock__label" for="ve-call">Callsign</label>
      <input class="ve-lock__input" id="ve-call" type="text" maxlength="10"
             autocomplete="username" autocapitalize="characters" spellcheck="false" required>
      <label class="ve-lock__label" for="ve-pin">PIN</label>
      <input class="ve-lock__input" id="ve-pin" type="password" maxlength="12"
             inputmode="numeric" autocomplete="current-password" required>
      <label class="ve-lock__remember">
        <input type="checkbox" id="ve-keep" checked> Keep me signed in on this device
      </label>
      <div class="ve-lock__check" id="ve-check"></div>
      <button class="btn btn--primary" type="submit" id="ve-signin-btn">Sign In</button>
      <p class="ve-lock__status" id="ve-signin-status" role="status" aria-live="polite"></p>
    </form>
    <p class="ve-lock__note">To receive a PIN or replace a lost one, send /pin to the PARC bot on Telegram, or email
      <a href="mailto:${SITE.veEmail}">${SITE.veEmail}</a>.</p>
    <details class="ve-lock__backup" id="ve-backup">
      <summary>Use the VE Passphrase</summary>
      <p class="ve-lock__note">The passphrase opens the scripts and documents only. The VE Portal and your team profile require your PIN.</p>
${passphraseForm(button)}
    </details>`;

const START = '<!-- ve-forms:start (written by tools/ve-forms.mjs) -->', END = '<!-- ve-forms:end -->';
const FILE = new URL('../pages/ve-file.html', import.meta.url);
export const veFileForms = () => `${START}\n${signInForm('Open File')}\n    ${END}`;
/** pages/ve-file.html as it should be: its text with the current forms in it. */
export function withForms(html) {
  const a = html.indexOf(START), b = html.indexOf(END);
  if (a < 0 || b < a) throw new Error('pages/ve-file.html has lost its ve-forms markers');
  return html.slice(0, a) + veFileForms() + html.slice(b + END.length);
}
if (process.argv[1] && import.meta.url.endsWith('/' + process.argv[1].split('/').pop())) {
  writeFileSync(FILE, withForms(readFileSync(FILE, 'utf8')));
  console.log('pages/ve-file.html carries the current forms');
}
