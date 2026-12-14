// SPDX-License-Identifier: GPL-3.0-or-later
// Starts the page: sign-in, polling, menu, trial bar.
import { $, ask, button, clone, closeDialog, complain, dot, h, icon, note, openDialog, plural, put, soft } from './ui.js';
import { api, setToken, signedIn, whenSignedOut } from './api.js';
import { app, changes, dirty, minutes, setDraft } from './state.js';
import { fall, pageRules } from './rules.js';
import { forget, pageMonitor, search } from './monitor.js';
import { pageAll, pageAnalysis, pageHelp, pageHistory, pageTest } from './pages.js';
import { pageSettings } from './settings.js';
import { prefs, themeControl } from './prefs.js';

const PAGES = {                        // label, page, icon; null leaves a gap in the menu
  rules: ['Rules', pageRules, 'M6 3v18M6 7h13M6 12h9M6 17h13'],
  monitor: ['Monitor', pageMonitor, 'M3 12h4l3-8 4 16 3-8h4'],
  gap1: null,
  test: ['Test a packet', pageTest, 'M4 12h11M11 7l5 5-5 5M20 4v16'],
  analysis: ['Analysis', pageAnalysis, 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM16 16l5 5'],
  all: ['All rules', pageAll, 'M12 3 3 8l9 5 9-5-9-5zM3 12.5l9 5 9-5M3 17l9 5 9-5'],
  gap2: null,
  history: ['History', pageHistory, 'M4 12a8 8 0 1 0 2.5-5.8M4 4v4h4M12 8v4l3 2'],
  settings: ['Settings', () => pageSettings(section), 'M4 7h9M19 7h1M4 17h1M11 17h9M16 4.5v5M8 14.5v5'],
  help: ['Help', pageHelp, 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .8-1 1.7M12 16.5v.2'],
};
let section = '';
let timer = null, last = 0, touched = 0;

// ------------------------------------------------------------ sign in, out
function signOut(message) {
  clearTimeout(timer);
  setToken('');
  forget();
  Object.assign(app, { server: null, draft: null, test: null });
  last = 0;
  for (const id of ['dlg', 'pwd']) if ($(id).open) $(id).close();
  for (const id of ['app', 'bar', 'outBtn']) $(id).hidden = true;
  put($('status'));
  delete $('status').dataset.text;
  $('login').hidden = false;
  $('loginErr').textContent = message || '';
  $('lu').focus();
}
whenSignedOut(signOut);

$('login').addEventListener('submit', async event => {
  event.preventDefault();
  const submit = event.submitter;
  if (submit) submit.disabled = true;
  $('loginErr').textContent = '';
  try {
    setToken((await api('login', { user: $('lu').value, password: $('lp').value })).token);
    poll();
  } catch (e) { $('loginErr').textContent = e.message; }
  $('lp').value = '';
  if (submit) submit.disabled = false;
});

$('outBtn').addEventListener('click', async () => {
  if (app.server && dirty() && !await ask('Sign out?', ['Your draft has changes that are not applied. They will be lost.'], 'Sign out')) return;
  try { await api('logout', {}); } catch { /* already out */ }
  signOut();
});

for (const kind of ['pointerdown', 'keydown']) addEventListener(kind, () => {      // using the page keeps the session alive
  if (!signedIn() || !app.server || Date.now() - touched < 60000) return;
  touched = Date.now();
  api('touch', {}).catch(() => {});
});
addEventListener('beforeunload', event => { if (app.server && dirty()) event.preventDefault(); });

// ------------------------------------------------------------------- state
async function poll() {
  clearTimeout(timer);
  if (!signedIn()) return signOut();
  try {
    const now = await api('state?after=' + last), before = app.server;
    const changed = !before || before.rev !== now.rev || !!before.pending !== !!now.pending || before.active !== now.active;
    const untouched = !before || !dirty();
    app.server = now;
    if (changed && untouched) app.draft = clone(now.ruleset);
    if (now.events.length) last = now.events[now.events.length - 1].id;
    $('login').hidden = true;
    $('app').hidden = $('outBtn').hidden = false;
    $('outBtn').title = 'Signed in as ' + now.user;
    $('host').textContent = now.host;
    document.title = now.host + ', NFMX';
    if (changed && !$('dlg').open) draw();
    else {
      drawStatus();
      if (!changed) fall(before.counters);
      if (app.page === 'monitor' && now.events.length) search();
    }
    note(now.notice || '');
  } catch (e) {
    if (!signedIn()) return;
    note(e.message);
  }
  timer = setTimeout(poll, app.page === 'rules' ? 1000 : 1500);
}

function draw() {
  drawStatus();
  put($('nav'), Object.entries(PAGES).map(([key, page]) => page ? h('a', { href: '#' + key, 'aria-current': key === app.page ? 'page' : null }, icon(page[2]), page[0]) : h('span', { cls: 'gap' })));
  put($('page'));
  PAGES[app.page][1]();
}

function go() {
  const key = location.hash.slice(1), help = key.startsWith('h-'), [name, part] = key.split('-');
  app.page = help ? 'help' : name === 'setup' ? 'settings' : PAGES[name] ? name : prefs.start in PAGES ? prefs.start : 'rules';
  section = part || '';
  if (!app.server) return;
  draw();
  if (help) $(key)?.scrollIntoView();
  else scrollTo(0, 0);
}
addEventListener('hashchange', go);

// --------------------------------------------------------------- trial bar
function drawStatus() {
  const { pending, active, loaded, left } = app.server;
  const [kind, label] = pending ? ['reject', 'On trial'] : !active ? ['', 'Off'] : loaded ? ['accept', 'On'] : ['drop', 'Not loaded'];
  if ($('status').dataset.text !== label) {          // redrawn only on change: it is read aloud
    $('status').dataset.text = label;
    put($('status'), dot(kind), label);
  }
  const n = changes().length;
  $('bar').hidden = !pending && !n && active;
  if (pending) put($('bar'), h('span', { cls: 'clock' }, Math.floor(left / 60) + ':' + String(left % 60).padStart(2, '0')),
    h('p', {}, 'Open a new SSH session and check your services. Without confirmation the previous rules come back.'),
    button('Keep', keep, { cls: 'primary' }), button('Go back', () => act('revert')));
  else put($('bar'), h('p', {}, n ? plural(n, 'change is', 'changes are') + ' not applied yet.' : 'The firewall is off. A trial is safe: it ends by itself.'),
    button(n ? 'Review' : 'Show nftables rules', review), n ? button('Discard', () => setDraft(clone(app.server.ruleset))) : null,
    button('Try for ' + minutes(), tryIt, { cls: 'primary' }));
}

async function act(op) {
  try {
    app.server = await api(op, {});
    if (op !== 'revert') app.draft = clone(app.server.ruleset);
    draw();
  } catch (e) { complain(e); }
  poll();
}

async function keep() {
  const seconds = app.server.try_seconds - app.server.left;
  const warning = 'This trial started ' + plural(seconds, 'second') + ' ago. Open a new SSH session and check your services first: after Keep nothing goes back by itself.';
  if (seconds < 20 && !await ask('Keep without testing?', [warning], 'Keep anyway')) return;
  if (app.server.pending) act('keep');
  else note('No trial is running: the time ran out.');
}

async function tryIt() {
  try {
    const found = await api('analyze', { ruleset: app.draft }), problems = found.findings.filter(f => f.level === 'error').map(f => f.text);
    if (found.suggestions.length) problems.push('These listening ports would not answer anyone: '
      + found.suggestions.map(r => r.dports[0] + ' ' + r.proto + ' (' + r.name + ')').join(', ') + '. Analysis can add rules for them.');
    if (problems.length && !await ask('Before you try', problems, 'Try anyway')) return;
    app.server = await api('try', { ruleset: app.draft, rev: app.server.rev });
    app.test = null;
    draw();
    poll();
  } catch (e) { complain(e); }
}

async function review() {
  try {
    const { nft } = await api('check', { ruleset: app.draft }), list = changes();
    openDialog(h('h2', {}, list.length ? 'Review' : 'nftables rules'), list.length ? h('ul', {}, list.map(t => h('li', {}, t))) : null,
      soft('nftables accepts these rules:'), h('pre', {}, nft), h('div', { cls: 'acts' }, button('Close', () => closeDialog())));
  } catch (e) { complain(e); }
}

Object.assign(app, { draw, drawStatus, act, review });
themeControl($('theme'));
go();
poll();
