// SPDX-License-Identifier: GPL-3.0-or-later
// The page without a browser: a tiny DOM, a fake machine, every page and dialog.
//   node tests/page.mjs        (Node 22.7 or newer)
import { readFileSync } from 'node:fs';
let bad = 0;
const ok = (name, good, extra = '') => { bad += !good; console.log(good ? 'ok  ' : 'FAIL', name, good ? '' : extra); };
const root = new URL('..', import.meta.url);
const read = path => readFileSync(new URL(path, root), 'utf8');

// ---------------------------------------------------------------- tiny DOM
const REFLECT = new Set(['checked', 'disabled', 'hidden', 'draggable', 'open', 'max', 'value', 'type']);
class El extends EventTarget {
  constructor(tag) {
    super();
    Object.assign(this, { tag, attrs: {}, kids: [], parent: null, style: {}, own: '', hidden: false, checked: false, disabled: false, draggable: false, open: false, max: 0, value: '', type: '', files: [] });
    this.dataset = new Proxy({}, { get: (_, k) => this.attrs['data-' + k], set: (_, k, v) => { this.attrs['data-' + k] = String(v); return true; }, deleteProperty: (_, k) => delete this.attrs['data-' + k] });
    const list = () => new Set((this.attrs.class || '').split(/\s+/).filter(Boolean)), save = s => { this.attrs.class = [...s].join(' '); };
    this.classList = { add: c => { const s = list(); s.add(c); save(s); }, remove: c => { const s = list(); s.delete(c); save(s); }, toggle: (c, on) => { const s = list(); if (on) s.add(c); else s.delete(c); save(s); } };
    this.offsetTop = 0; this.offsetHeight = 40; this.isConnected = true;
  }
  get id() { return this.attrs.id || ''; }
  set className(v) { this.attrs.class = v; }
  get className() { return this.attrs.class || ''; }
  get children() { return this.kids.filter(k => k instanceof El); }
  setAttribute(k, v) { if (REFLECT.has(k)) this[k] = v; this.attrs[k] = String(v); }
  append(...kids) { for (const k of kids) { if (k instanceof El) k.parent = this; this.kids.push(k); } }
  replaceChildren(...kids) { this.kids = []; this.own = ''; this.append(...kids); }
  remove() { if (this.parent) this.parent.kids = this.parent.kids.filter(k => k !== this); }
  set textContent(v) { this.kids = []; this.own = String(v); }
  get textContent() { return this.own + this.kids.map(k => k instanceof El ? k.textContent : String(k)).join(''); }
  all() { return this.children.flatMap(k => [k, ...k.all()]); }
  matches(one) {
    const [, tag, id, cls, attr, value] = /^([a-z0-9]*)(?:#([\w-]+))?(?:\.([\w-]+))?(?:\[([\w-]+)(?:="([^"]*)")?\])?$/.exec(one);
    return (!tag || this.tag === tag) && (!id || this.id === id) && (!cls || this.className.split(/\s+/).includes(cls)) && (!attr || (attr in this.attrs && (value === undefined || this.attrs[attr] === value)));
  }
  querySelectorAll(text) { const [first, ...rest] = text.split(' '); const hit = this.all().filter(e => e.matches(first)); return rest.length ? hit.flatMap(e => e.querySelectorAll(rest.join(' '))) : hit; }
  querySelector(text) { return this.querySelectorAll(text)[0] || null; }
  closest(text) { return this.matches(text) ? this : this.parent ? this.parent.closest(text) : null; }
  showModal() { this.open = true; }
  close() { this.open = false; queueMicrotask(() => this.dispatchEvent(new Event('close'))); }
  click() { if (!this.disabled) this.dispatchEvent(Object.assign(new Event('click'), { shiftKey: false })); }
  focus() {} scrollIntoView() {} getBoundingClientRect() { return {}; }
  cloneNode() { return this; }
}
const body = new El('body');
for (const id of ['login', 'lu', 'lp', 'loginErr', 'app', 'nav', 'status', 'theme', 'outBtn', 'host', 'notice', 'page', 'bar', 'dlg', 'pwd', 'help']) { const e = new El('div'); e.attrs.id = id; body.append(e); }
const $ = id => body.all().find(e => e.id === id) || null;
const help = new El('div'), section = new El('section'), heading = new El('h2');
section.attrs.id = 'h-start'; heading.textContent = 'Getting started'; section.append(heading); help.append(section); $('help').content = help;
const html = read('nfmx/static/index.html');
for (const e of body.children) ok('index.html has #' + e.id, html.includes('id="' + e.id + '"'));

const storage = { 'nfmx-token': 'tok' }, area = { getItem: k => storage[k] ?? null, setItem: (k, v) => { storage[k] = v; }, removeItem: k => { delete storage[k]; } };
const timers = [];
Object.assign(globalThis, {
  document: { getElementById: $, createElement: t => new El(t), createElementNS: (_, t) => new El(t), documentElement: new El('html'), body, hidden: false, querySelectorAll: q => body.querySelectorAll(q) },
  sessionStorage: area, localStorage: area, location: { hash: '' }, innerWidth: 1200, scrollTo() {}, matchMedia: () => ({ matches: false }), CSS: { escape: x => x },
  addEventListener(kind, f) { if (kind === 'hashchange') globalThis.hashchange = f; }, setTimeout: (f, ms, ...a) => timers.push([f.name, ...a]), clearTimeout() {},
});

// ------------------------------------------------------------ fake machine
const PRESETS = [['lo', 'input', 'Traffic inside this machine', 'accept', false, 'x', 'on lo'], ['est', 'input', 'Replies', 'accept', false, 'answers stop', 'open ones'],
  ['ping', 'input', 'Ping', 'accept', true, 'no ping', 'ping requests'], ['admin', 'input', 'Admin access', 'accept', true, 'only rescue', 'admin ports'], ['rescue', 'input', 'SSH rescue', 'accept', true, 'locked out', 'private SSH'],
  ['fwdest', 'forward', 'Replies', 'accept', false, 'x', 'open ones'], ['outlo', 'output', 'Traffic inside', 'accept', false, 'x', 'on lo']];
const config = JSON.parse(read('tests/config.json'));
const blank = { enabled: true, iif: 'any', oif: 'any', family: 'any', src: [], dst: [], proto: 'any', sports: [], dports: [], published: false, log: false };
const presetRules = PRESETS.map(p => ({ id: p[0], preset: p[0], name: p[2], enabled: true, chain: p[1], action: p[3], log: p[0] === 'rescue', src: [] }));
const ruleset = { log_rate: 60, ...config, version: 2, rules: [...presetRules, ...config.rules.map(r => ({ ...blank, ...r }))] };
let state = { rev: 1, active: true, loaded: true, start: 'early', ruleset, pending: null, left: null, counters: {}, notice: null, try_seconds: 180, presets: PRESETS, ssh_presets: ['admin', 'rescue'], user: 'me', host: 'box', events: [],
  counted: 1796070000, counted_one: {}, tags: [{ id: 'camera', name: 'Cameras', color: 'blue', filter: 'udp.dstport == 5000', rules: [] }, { id: 'web', name: 'Web', color: 'teal', filter: 'tcp.dstport == 80', rules: [] }], tag_errors: {},
  tag_colors: ['blue', 'teal', 'pink'], settings: { try_seconds: 180, idle_seconds: 900, keep_days: 14, keep_events: 50000 }, names: { reverse: true, custom: {} } };
let n = 50;
const packet = (src, dst, dport, proto = 'udp', action = 'drop', rule = 'default') => ({ id: n--, ts: 1796070000 + n, rule, action, hook: 'input', iif: 'eth0', oif: '', fam: 4, src, dst, proto, sport: 1, dport, tag: dport === 3702 ? 'camera' : null });
const log = [packet('10.1.1.9', '239.255.255.250', 3702), packet('10.1.1.9', '239.255.255.250', 3702), packet('10.1.1.8', '10.1.1.255', 5001), packet('10.1.1.7', '10.1.1.88', 22, 'tcp'), packet('10.1.1.7', '10.1.1.88', null, 'icmp')];
const sent = [], fail = {};
globalThis.fetch = async (url, options) => {
  const op = url.replace('/api/', '').replace(/\?.*/, ''), body = options.body && JSON.parse(options.body);
  sent.push([op, body]);
  if (fail[op]) { const answer = fail[op].shift(); if (!fail[op].length) delete fail[op]; return { json: async () => answer }; }
  const nft = 'table inet nfmx {\n chain input {\n  ip saddr { 10.1.1.0/24 } th dport { 53 } counter accept comment "r:dns"\n }\n chain forward {\n  counter accept comment "r:dns"\n }\n}';
  if (op === 'tags' && body.tags) state = { ...state, tags: body.tags };
  if (op === 'settings') state = { ...state, settings: { ...state.settings, ...body.values } };
  if (op === 'reset') state = { ...state, counters: {}, counted: 1796079999 };
  if (op === 'names') state = { ...state, names: { reverse: body.reverse ?? state.names.reverse, custom: body.custom ?? state.names.custom } };
  const answers = { state, labels: { rules: { default: [['camera', 7, 1796070000], [null, 2, 1796070000], ['gone', 1, 1796070000]] } }, events: { hosts: { 'a.example': ['10.0.0.1'] }, names: { '10.1.1.9': 'cam.home' }, names_pending: 0, events: log, stats: { total: 5, day: true, tags: [['camera', 2, 1796070000], [null, 3, 1796070000]], sources: [['10.1.1.9', 2, 1796070000]], targets: [['10.1.1.88', 2]], ports: [['udp 3702', 2], ['icmp', 1]], rules: [['default', 5]] } },
    check: { nft, ruleset: body?.ruleset }, analyze: { findings: [{ level: 'error', text: 'Danger' }], suggestions: [{ ...blank, id: 'sh80', name: 'web', chain: 'input', action: 'accept', proto: 'tcp', dports: ['80'] }], exposure: [{ port: 22, proto: 'tcp', process: 'ssh', local: { action: 'accept', name: 'x' }, inet4: { action: 'drop', name: 'y' }, inet6: null }] },
    simulate: { packet: { chain: 'input', src: '1.2.3.4' }, steps: [{ id: 'dns', why: 'different port' }], rule: 'default', name: 'No rule matched', action: 'drop' }, all: { legacy: [], chains: [{ family: 'inet', table: 'nfmx', name: 'input', hook: 'input', prio: 10, policy: 'drop', rules: ['a', 'jump other'] }, { family: 'inet', table: 'nfmx', name: 'other', hook: null, prio: 0, policy: '', rules: ['b'] }] },
    history: { audit: [{ ts: 1, who: 'me', what: 'signed in', detail: '' }], revisions: [{ rev: 1, ts: 1, who: 'me' }, { rev: 0, ts: 1, who: 'me' }] }, revision: { ruleset }, clear: { removed: 5 }, touch: {}, logout: {}, reauth: {}, login: { token: 'new' } };
  return { json: async () => ({ ok: true, data: structuredClone(answers[op] ?? state) }) };
};
const settle = async () => { for (let i = 0; i < 30; i++) await new Promise(r => setImmediate(r)); };
const press = async (label, within = body) => { const b = within.all().find(e => e.tag === 'button' && e.textContent === label); if (!b) throw new Error('no button ' + label); b.click(); await settle(); };
const submit = async form => { form.dispatchEvent(Object.assign(new Event('submit'), { submitter: null })); await settle(); };
const page = async key => { app.page = key; app.draw(); await settle(); return $('page').textContent; };

await import(new URL('nfmx/static/main.js', root));
const { app } = await import(new URL('nfmx/static/state.js', root));
const { fall } = await import(new URL('nfmx/static/rules.js', root));
await settle();

// ------------------------------------------------------------------- pages
const own = ruleset.rules.length, inputs = ruleset.rules.filter(r => r.chain === 'input');
ok('signed in, status shown', $('status').textContent === 'On' && !$('app').hidden && $('login').hidden);
const roads = () => [$('page').querySelectorAll('.rule').length, $('page').querySelectorAll('.preset').length], ofChain = c => ruleset.rules.filter(r => r.chain === c).length;
ok('opens on To this machine, without All', roads()[0] === inputs.length && !$('page').all().some(e => e.tag === 'button' && e.textContent === 'All') && $('page').querySelectorAll('.road').length === 1, roads());
ok('ready-made rules are rules, marked as such', roads()[1] === 5 && $('page').querySelector('[data-rule="est"]').textContent.includes('ready-made') && !$('page').textContent.includes('Essential'));
ok('nothing offered when the ready-made rules are there', !$('page').textContent.includes('Start with the ready-made rules'));
let seenRules = roads()[0], seenFixed = roads()[1];
for (const name of ['Through it', 'From it']) { await press(name, $('page')); seenRules += roads()[0]; seenFixed += roads()[1]; ok('direction: ' + name, $('page').querySelectorAll('.road').length === 1 && roads()[0] === ofChain(name === 'From it' ? 'output' : 'forward'), roads()); }
ok('every rule is in one of the three', seenRules === own && seenFixed === PRESETS.length, [seenRules, seenFixed]);
await press('To this machine', $('page'));
ok('start status', $('page').textContent.includes('no gap'));
ok('nothing to apply: no bar', $('bar').hidden);
for (const key of ['monitor', 'test', 'analysis', 'all', 'history', 'settings', 'help', 'rules']) ok('page ' + key, (await page(key)).length > 30);

// ------------------------------------------------------------------- rules
await press('i', $('page').querySelector('[data-id="dns"]'));
ok('code of a rule, only its direction', $('dlg').querySelector('pre').textContent.startsWith('ip saddr') && !$('dlg').querySelector('pre').textContent.includes('\n') && $('dlg').textContent.includes('the port it wants to reach'));
await press('Close', $('dlg'));
const order = () => app.draft.rules.filter(r => r.chain === 'input').map(r => r.id).join();
const before = order();
await press('↓', $('page').querySelector('[data-rule="' + inputs[0].id + '"]'));
ok('move down', order() !== before && !$('bar').hidden && $('bar').textContent.includes('1 change is not applied'), order());
await press('Discard', $('bar'));
ok('discard', order() === before && $('bar').hidden);
await press('Add rule', $('page'));
const field = label => $('dlg').all().find(e => e.tag === 'label' && e.children[0]?.textContent === label).children[1];
field('Name').value = 'New one'; field('Ports').value = '80, 443';
await submit($('dlg').querySelector('form'));
ok('add rule', app.draft.rules.some(r => r.name === 'New one' && r.dports.join() === '80,443' && r.chain === 'input') && !$('dlg').open);
ok('a new rule goes below the ready-made ones', app.draft.rules.findIndex(r => r.name === 'New one') === app.draft.rules.findIndex(r => r.id === 'dns') - 1 && app.draft.rules.findIndex(r => r.id === 'dns') > 5, app.draft.rules.map(r => r.id).join());
await press('Edit', $('page').querySelector('[data-rule="' + app.draft.rules.find(r => r.name === 'New one').id + '"]'));
await press('Delete', $('dlg'));
ok('delete rule', app.draft.rules.length === own);
fail.check = [{ ok: false, code: 'invalid', error: 'Not a port' }];
await press('Add rule', $('page')); await submit($('dlg').querySelector('form'));
ok('a refused rule stays open with the reason', $('dlg').open && $('dlg').textContent.includes('Not a port') && app.draft.rules.length === own);
await press('Cancel', $('dlg'));

const editFixed = id => press('Edit', $('page').querySelector('[data-rule="' + id + '"]')), preset = id => app.draft.rules.find(r => r.id === id);
await editFixed('est'); $('dlg').all().find(e => e.type === 'checkbox').checked = false;
await submit($('dlg').querySelector('form'));
ok('turning off a ready-made rule asks first', $('dlg').open && $('dlg').textContent.includes('answers stop') && preset('est').enabled);
await press('Cancel', $('dlg')); ok('refused: still on', preset('est').enabled);
await editFixed('est'); $('dlg').all().find(e => e.type === 'checkbox').checked = false; await submit($('dlg').querySelector('form')); await press('Turn it off', $('dlg'));
ok('accepted: off', preset('est').enabled === false && $('page').textContent.includes('Turned off:'));
await press('Discard', $('bar'));
await editFixed('rescue'); await press('Delete', $('dlg')); ok('deleting asks first', $('dlg').open && $('dlg').textContent.includes('locked out') && preset('rescue')); await press('Delete', $('dlg'));
ok('a ready-made rule can be deleted', !preset('rescue') && !$('page').querySelector('[data-rule="rescue"]'));
await press('Restore ready-made rules', $('page')); ok('restore says what it adds', $('dlg').open && $('dlg').textContent.includes('SSH rescue')); await press('Restore', $('dlg'));
ok('restored where it stood: nothing left to apply', app.draft.rules.findIndex(r => r.id === 'rescue') === 4 && preset('rescue').log === true && $('bar').hidden, app.draft.rules.map(r => r.id).join());
await editFixed('ping'); $('dlg').all().filter(e => e.tag === 'input' && e.type !== 'checkbox')[1].value = 'lan'; $('dlg').all().filter(e => e.type === 'checkbox')[1].checked = true; await submit($('dlg').querySelector('form'));
ok('ping from lan, logged', preset('ping').src.join() === 'lan' && preset('ping').log === true); await press('Discard', $('bar'));
await editFixed('ping'); $('dlg').all().find(e => e.tag === 'input').value = 'Echo'; await submit($('dlg').querySelector('form'));
ok('a ready-made rule can be renamed', preset('ping').name === 'Echo' && $('page').textContent.includes('Echo')); await press('Discard', $('bar'));
app.draft.rules = app.draft.rules.filter(r => !r.preset || ['admin', 'rescue'].includes(r.id)); app.draw(); await settle();
ok('a new installation is offered the ready-made rules', $('page').textContent.includes('Start with the ready-made rules'));
await press('Add ready-made rules', $('page')); ok('added at once, in their usual order', app.draft.rules.filter(r => r.preset).map(r => r.id).join() === PRESETS.map(p => p[0]).join() && !$('dlg').open, app.draft.rules.map(r => r.id).join());
await press('Discard', $('bar'));

timers.length = 0; app.server.counters = { dns: 5, est: 90, admin: 1, gone: 3 }; fall({ dns: 4, est: 10, admin: 1 });
ok('a dot for a new packet, none for busy rules', JSON.stringify(timers.filter(t => t[0] === 'run')) === '[["run","dns"]]', JSON.stringify(timers));
timers.length = 0; document.hidden = true; app.server.counters = { dns: 9 }; fall({ dns: 5 }); document.hidden = false;
ok('no dots in a hidden tab, number updated', !timers.length && $('page').querySelector('[data-hits="dns"]').textContent === '9');

// ------------------------------------------------------------------- trial
app.draft.rules[0].name = 'Renamed'; app.drawStatus(); await press('Try for 3 minutes', $('bar'));
ok('try warns first', $('dlg').open && $('dlg').textContent.includes('Danger') && !sent.some(s => s[0] === 'try'));
state = { ...state, pending: app.draft, left: 178 };
await press('Try anyway', $('dlg')); ok('trial started', sent.some(s => s[0] === 'try' && s[1].rev === 1) && $('status').textContent === 'On trial' && $('bar').textContent.includes('2:58'));
ok('rules are locked during a trial', $('page').all().filter(e => e.tag === 'button' && e.textContent === 'Edit').every(e => e.disabled) && !$('page').textContent.includes('Start with'));
await press('Keep', $('bar')); ok('keep too early asks', $('dlg').open && $('dlg').textContent.includes('2 seconds ago') && !sent.some(s => s[0] === 'keep'));
await press('Cancel', $('dlg')); state = { ...state, left: 100 }; app.server.left = 100; app.drawStatus(); await press('Keep', $('bar')); ok('keep after testing does not ask', sent.some(s => s[0] === 'keep'));
state = { ...state, pending: null, left: null }; app.server = structuredClone(state); app.draft = structuredClone(state.ruleset);

// ----------------------------------------------------------------- monitor
await page('monitor');
const query = () => sent.filter(s => s[0] === 'events').at(-1)[1].query, rows = () => $('events').querySelectorAll('li');
const tick = async (label, on) => { const i = $('quick').all().find(e => e.tag === 'label' && e.textContent === label).children[0]; i.checked = on; i.dispatchEvent(new Event('change')); await settle(); };
ok('packets listed one by one', rows().length === 5 && rows()[0].textContent.includes('WS-Discovery') && !rows()[2].querySelector('.use') && rows()[2].textContent.includes('everyone on the network') && rows()[3].textContent.includes('this machine'));
ok('names shown instead of addresses', rows()[0].textContent.startsWith('cam.home to') && !rows()[0].textContent.includes('10.1.1.9'), rows()[0].textContent);
await press('cam.home', $('events')); ok('a click on a name filters by the name', query() === 'ip.src_host == cam.home'); await press('Clear', $('views'));
await tick('Names', false); ok('names off: addresses', rows()[0].textContent.startsWith('10.1.1.9 to'));
await press('10.1.1.9', $('events')); ok('click filters', query() === 'ip.src == 10.1.1.9' && $('q').className === 'good');
await press('Blocked', $('quick')); ok('quick filter adds', query() === 'ip.src == 10.1.1.9 and policy in {drop, reject}');
await press('Allowed', $('quick')); ok('and replaces', query() === 'ip.src == 10.1.1.9 and policy.accept'); await press('All', $('quick')); ok('and goes away', query() === 'ip.src == 10.1.1.9');
await tick('Hide announcements', true); ok('announcements hidden', query().includes('!(ip.dst in {224.0.0.0/4, ff00::/8, 255.255.255.255, 10.1.1.255')); await tick('Hide announcements', false); ok('and back', query() === 'ip.src == 10.1.1.9');
await tick('Group repeats', true); ok('repeats grouped', rows().length === 4 && rows()[0].textContent.includes('2 times')); await tick('Group repeats', false);
$('q').value = 'tcp or ip.ds'; $('q').dispatchEvent(new Event('input')); ok('completion', $('hints').textContent === 'ip.dstip.dst_host'); await press('ip.dst', $('hints')); ok('completed', $('q').value === 'tcp or ip.dst == ');
$('q').value = ''; await press('tcp.dstport in {22, 80, 443}', $('views')); await press('Save filter'); ok('filter saved', JSON.parse(storage['nfmx-views'])[0] === 'tcp.dstport in {22, 80, 443}'); await press('×', $('views')); ok('filter forgotten', storage['nfmx-views'] === '[]');
fail.events = [{ ok: false, code: 'invalid', error: 'Not a port' }]; await press('Blocked', $('quick')); ok('a wrong filter turns red', $('q').className === 'bad' && $('qinfo').textContent === 'Not a port');
await press('Clear log'); await press('Clear log', $('dlg')); ok('log cleared', sent.some(s => s[0] === 'clear') && $('qinfo').textContent === '5 packets deleted.');

// ------------------------------------------------------ tags and counters
ok('tag shown on its packets', rows()[0].querySelector('.tag').textContent === 'Cameras' && !rows()[3].querySelector('.tag'));
ok('share of each tag', $('share').querySelectorAll('.share span').length === 2 && $('share').textContent.includes('No tag3'));
const unfold = async el => { el.open = true; el.dispatchEvent(new Event('toggle')); await settle(); };
await unfold(rows()[3].querySelector('details')); ok('a packet opens', rows()[3].textContent.includes('To this machine') && rows()[3].textContent.includes('10.1.1.88, port 22'));
await press('Name a device', rows()[3]); $('dlg').all().find(e => e.tag === 'input').value = 'Server'; await submit($('dlg').querySelector('form'));
ok('a device named from a packet', JSON.stringify(state.names.custom) === '{"10.1.1.7":"Server"}' && !$('dlg').open, JSON.stringify(state.names));
await press('Tag packets like this', rows()[3]); const inputs2 = () => $('dlg').all().filter(e => e.tag === 'input');
ok('tag proposed from the packet', inputs2()[1].value === 'tcp.dstport == 22' && inputs2()[0].value === 'SSH' && $('dlg').textContent.includes('5 packets match'));
inputs2()[0].value = 'Camerà 2'; await submit($('dlg').querySelector('form'));
ok('tag added first, with a readable id', state.tags[0].id === 'camera2' && state.tags[0].color === 'pink' && state.tags.length === 3 && !$('dlg').open, JSON.stringify(state.tags[0]));
fail.tags = [{ ok: false, code: 'invalid', error: 'Bad tag' }]; await unfold(rows()[4].querySelector('details')); await press('Tag packets like this', rows()[4]); await submit($('dlg').querySelector('form')); ok('a refused tag stays open with the reason', $('dlg').open && $('dlg').textContent.includes('Bad tag')); await press('Cancel', $('dlg'));
await press('All', $('quick')); $('q').value = 'tag == ca'; $('q').dispatchEvent(new Event('input')); ok('names of tags completed', $('hints').textContent === 'camera2camera'); $('q').value = '';
await press('By tag', $('quick')); const panels = () => $('events').querySelectorAll('.branch');
ok('one panel for each tag', panels().length === 2 && panels()[0].textContent.includes('Cameras') && JSON.parse(storage['nfmx-prefs']).view === 'tags');
await unfold(panels()[0]); ok('a tag opens its devices', sent.at(-1)[1].query.endsWith('tag == camera') && panels()[0].querySelector('.branch').textContent.includes('10.1.1.9'));
await unfold(panels()[0].querySelector('.branch')); ok('a device opens its packets', sent.at(-1)[1].query.endsWith('tag == camera and ip.src == 10.1.1.9') && sent.at(-1)[1].stats === false && panels()[0].querySelector('.branch').querySelectorAll('.packet').length > 0);
await press('List', $('quick'));
location.hash = '#rules'; await page('rules');
ok('tags of every rule', $('page').querySelector('[data-tags="default"]').textContent === 'Cameras7A deleted tag1', $('page').querySelector('[data-tags="default"]').textContent);
$('toggle-default').click(); await settle(); ok('a rule opens its panels', !$('panel-default').hidden && $('panel-default').querySelectorAll('.branch').length === 2 && sent.at(-1)[1].query === 'rule == default');
$('toggle-dns').click(); await settle(); ok('a rule without log says how', $('panel-dns').textContent.includes('only counts'));
const ruleTags = () => $('panel-dns').querySelector('.ruletags'), dlgInput = i => $('dlg').all().filter(e => e.tag === 'input')[i];
ok('a rule invites to divide its packets', ruleTags().textContent.includes('Divide the packets of this rule'));
await press('Add tag', ruleTags()); ok('tag dialog of the rule, with suggestions from its packets', $('dlg').open && $('dlg').querySelector('.ideas').textContent.includes('UDP') && $('dlg').textContent.includes('udp port 3702') && $('dlg').textContent.includes('cam.home'), $('dlg').textContent);
ok('its packets are counted within the rule', sent.filter(x => x[0] === 'events').at(-1)[1].query === 'rule in {dns}');
await press('UDP', $('dlg').querySelector('.ideas')); ok('a suggestion fills filter and name', dlgInput(1).value === 'udp' && dlgInput(0).value === 'UDP' && sent.filter(x => x[0] === 'events').at(-1)[1].query === 'rule in {dns} and (udp)');
await press('udp port 3702', $('dlg').querySelector('.ideas')); ok('the next one replaces a suggested name', dlgInput(1).value === 'udp.dstport == 3702' && dlgInput(0).value === 'UDP 3702');
await submit($('dlg').querySelector('form')); ok('a tag of the rule: its packets only', state.tags[0].rules.join() === 'dns' && state.tags[0].filter === 'udp.dstport == 3702' && $('bar').hidden, JSON.stringify(state.tags[0]));
await press('Add tag', ruleTags()); await press('UDP', $('dlg').querySelector('.ideas')); await submit($('dlg').querySelector('form'));
ok('listed under the rule, newest first', ruleTags().querySelectorAll('li').length === 2 && ruleTags().querySelectorAll('li')[0].textContent.startsWith('UDP') && $('page').querySelector('[data-tags="dns"]').textContent.includes('UDP'));
await press('↓', ruleTags().querySelectorAll('li')[0]); ok('reordered within the rule', ruleTags().querySelectorAll('li')[0].textContent.startsWith('UDP 3702') && state.tags.filter(t => t.rules.includes('dns')).map(t => t.name).join() === 'UDP 3702,UDP');
await press('Edit', ruleTags().querySelectorAll('li')[1]); await press('Delete', $('dlg')); await press('Edit', ruleTags().querySelectorAll('li')[0]); await press('Delete', $('dlg'));
ok('and deleted', !ruleTags().querySelectorAll('li').length && !state.tags.some(t => t.rules.length));
app.server.counters = { default: 4 }; app.draw(); await settle(); ok('panels stay open', !$('panel-default').hidden);
await press('Reset this counter', $('panel-default')); ok('one counter reset, without asking', sent.some(s => s[0] === 'reset' && s[1].rule === 'default') && !$('dlg').open);
await press('Reset counters', $('page')); ok('all counters: asks', $('dlg').open && !sent.some(s => s[0] === 'reset' && !s[1].rule)); await press('Reset counters', $('dlg')); ok('all counters reset', sent.some(s => s[0] === 'reset' && !s[1].rule));
// ---------------------------------------------------------------- settings
const go = async name => { location.hash = '#settings-' + name; hashchange(); await settle(); }, choose = async (label, value) => { const e = $('page').all().find(x => x.attrs['aria-label'] === label); e.value = value; e.dispatchEvent(new Event('change')); await settle(); };
for (const name of ['network', 'tags', 'names', 'service', 'look', 'file']) { await go(name); ok('settings: ' + name, $('page').textContent.length > 100); }
await go('names'); await press('Add name', $('page')); { const [ip, nm] = $('page').querySelectorAll('.zone')[1].children; ip.value = '192.0.2.4'; nm.value = 'TV'; } await submit($('page').querySelectorAll('form')[0]);
ok('names saved', state.names.custom['192.0.2.4'] === 'TV' && state.names.custom['10.1.1.7'] === 'Server', JSON.stringify(state.names));
{ const sw = $('page').all().find(e => e.attrs['aria-label'] === 'Reverse DNS'); sw.checked = false; sw.dispatchEvent(new Event('change')); await settle(); } ok('reverse DNS can be turned off', state.names.reverse === false);
await go('tags'); await press('↓', $('page').querySelector('.tagline')); ok('tags reordered', state.tags.map(t => t.id).join() === 'camera,camera2,web');
ok('no list of tags is offered', !$('page').textContent.includes('suggested'));
await press('Edit', $('page').querySelector('.tagline')); await press('Delete', $('dlg')); ok('tag deleted', state.tags.map(t => t.id).join() === 'camera2,web');
for (const e of [1, 2]) { await press('Edit', $('page').querySelector('.tagline')); await press('Delete', $('dlg')); }
ok('without tags the page says how to start', !state.tags.length && $('page').textContent.includes('No tags yet') && $('page').textContent.includes('Add tag'));
await go('service'); await choose('Length of a trial', '300'); ok('trial length saved', JSON.stringify(sent.findLast(s => s[0] === 'settings')[1]) === '{"values":{"try_seconds":300}}');
await choose('Keep packets for', '3'); ok('keeping less asks first', $('dlg').open && state.settings.keep_days === 14); await press('Keep fewer', $('dlg')); ok('then saves', state.settings.keep_days === 3);
await choose('Packets logged per minute', '300'); ok('log pace goes to the draft', app.draft.log_rate === 300 && $('bar').textContent.includes('1 change')); await press('Discard', $('bar'));
await go('look'); await press('Compact', $('page')); ok('density kept', document.documentElement.dataset.density === 'compact' && JSON.parse(storage['nfmx-prefs']).density === 'compact');
location.hash = '#setup'; hashchange(); await settle(); ok('the old address still works', app.page === 'settings');
location.hash = '#rules'; hashchange(); await settle();

// ------------------------------------------------------------- other pages
await page('test'); await submit($('page').querySelector('form')); ok('packet tester', $('page').textContent.includes('Drop because no rule matched') && $('page').textContent.includes('different port'));
await page('analysis'); await press('Add', $('page')); ok('suggestion added before the walls', app.draft.rules.some(r => r.id === 'sh80') && app.draft.rules.findIndex(r => r.id === 'sh80') < app.draft.rules.findIndex(r => r.chain === 'input' && !r.preset && r.action !== 'accept' && r.action !== 'watch') && app.draft.rules.findIndex(r => r.id === 'sh80') > 4, JSON.stringify(app.draft.rules.map(r => r.id)));
await page('history'); await press('Load as draft', $('page').all().find(e => e.tag === 'li' && e.textContent.startsWith('Version 0'))); ok('old version loaded', sent.some(s => s[0] === 'revision' && s[1].rev === 0));
await page('settings'); await press('Add zone', $('page')); await submit($('page').querySelector('form')); ok('setup saves what is written', '' in app.draft.zones && app.draft.zones.admin.join() === config.zones.admin.join());
await go('file');
const pick = $('page').all().find(e => e.type === 'file'), importing = async text => { await go('file'); const p = $('page').all().find(e => e.type === 'file'); p.files = [{ name: 'x.json', size: text.length, text: async () => text }]; p.dispatchEvent(new Event('change')); await settle(); };
ok('import exists', !!pick);
await importing('{"format":"other"}'); ok('import refuses other files', $('page').textContent.includes('not an NFMX configuration'));
await importing('nonsense'); ok('import refuses nonsense', $('page').textContent.includes('not a JSON file'));
app.draft = structuredClone(app.server.ruleset); await importing(JSON.stringify({ ...ruleset, log_rate: 300, tags: [{ id: 'mine', name: 'Mine', color: 'blue', filter: 'tcp', rules: [] }], names: { '10.1.1.5': 'Printer' } }));
ok('import asks before replacing the tags', $('dlg').open && $('dlg').textContent.includes('Mine')); await press('Use them', $('dlg')); ok('tags imported', state.tags.map(t => t.id).join() === 'mine');
ok('then the names', $('dlg').open && $('dlg').textContent.includes('1 address')); await press('Use them', $('dlg')); ok('names imported', state.names.custom['10.1.1.5'] === 'Printer');
ok('import fills the draft and shows the review', app.draft.log_rate === 300 && $('dlg').open); await press('Close', $('dlg'));

// ---------------------------------------------------------------- sign-in
fail.off = [{ ok: false, code: 'reauth', error: 'again' }]; location.hash = '#rules'; await page('rules'); await press('Turn the firewall off'); await press('Turn off', $('dlg'));
ok('password asked again', $('pwd').open); fail.reauth = [{ ok: false, code: 'auth', error: 'Wrong' }]; await submit($('pwd').querySelector('form')); ok('wrong password: stays signed in', $('pwd').open && !$('app').hidden && $('pwd').textContent.includes('Wrong'));
await submit($('pwd').querySelector('form')); ok('right password: done', !$('pwd').open && sent.filter(s => s[0] === 'off').length === 2);
fail.check = [{ ok: false, code: 'auth', error: 'Your session has ended.' }]; await press('i', $('page').querySelector('[data-id="dns"]'));
ok('ended session: sign-in again, token forgotten', $('app').hidden && !$('login').hidden && $('loginErr').textContent.includes('ended') && !('nfmx-token' in storage));
$('lu').value = 'me'; $('lp').value = 'pw'; await submit($('login')); ok('signed in again, password cleared', !$('app').hidden && storage['nfmx-token'] === 'new' && $('lp').value === '');
await press(''.concat($('theme').all().filter(e => e.tag === 'button')[2].textContent), $('theme')); ok('theme buttons', $('theme').all().filter(e => e.tag === 'button').length === 3);
console.log('failed:', bad);
process.exit(bad ? 1 : 0);
