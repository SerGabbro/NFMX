// SPDX-License-Identifier: GPL-3.0-or-later
// Requests to the machine, and signing in and out.
import { $, alertLine, button, h, put, soft, store } from './ui.js';

const KEY = 'nfmx-token', area = () => sessionStorage;
let token = store(area, KEY);
let onSignOut = () => {};

export const signedIn = () => !!token;
export const whenSignedOut = f => { onSignOut = f; };
export function setToken(value) {
  token = value;
  store(area, KEY, value);
}

async function request(path, body) {
  const headers = token ? { Authorization: 'Bearer ' + token } : {};
  const options = body === undefined ? { headers }
    : { method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
  try {
    return await (await fetch('/api/' + path, options)).json();
  } catch {
    throw new Error('The machine is not answering. Check that the SSH tunnel is still open.');
  }
}

export async function api(path, body) {
  let answer = await request(path, body);
  if (answer.code === 'reauth' && path !== 'reauth') {
    if (!await askPassword()) throw new Error('Nothing was changed.');
    answer = await request(path, body);
  }
  if (answer.ok) return answer.data;
  if (answer.code === 'auth' && path !== 'login' && path !== 'reauth') onSignOut(answer.error);
  throw new Error(answer.error);
}

function askPassword() {
  return new Promise(done => {
    const dialog = $('pwd'), err = alertLine();
    const input = h('input', { type: 'password', autocomplete: 'current-password', 'aria-label': 'Password' });
    let good = false;
    const submit = async event => {
      event.preventDefault();
      try {
        await api('reauth', { password: input.value });
        good = true;
        dialog.close();
      } catch (e) {
        err.textContent = e.message;
        input.value = '';
        input.focus();
      }
    };
    put(dialog, h('form', { onsubmit: submit }, h('h2', {}, 'Confirm it is you'), soft('Enter your password to change the firewall.'), input, err,
      h('div', { cls: 'acts' }, h('button', { cls: 'primary' }, 'Confirm'), button('Cancel', () => dialog.close()))));
    dialog.addEventListener('close', () => { put(dialog); done(good); }, { once: true });
    dialog.showModal();
    input.focus();
  });
}
