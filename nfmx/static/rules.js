// SPDX-License-Identifier: GPL-3.0-or-later
// The Rules page: the line a packet walks down, with every rule on it. Every rule opens.
import { $, ask, button, clone, complain, dot, h, icon, note, openDialog, put, same, segments, soft, title } from './ui.js';
import { api } from './api.js';
import { app, CHAINS, dirty, END, locked, missingPresets, presetOf, setDraft, shown, VERB, withPresets } from './state.js';
import { editPreset, editRule } from './editor.js';
import { prefs, setPref } from './prefs.js';
import { clock, full } from './packets.js';
import { editTag, saveTags, tagLabel, tagName, tree } from './tags.js';

const LEAD = {
  input: 'If no rule matches, the packet is dropped and logged',
  forward: 'Containers, virtual machines and VPNs. If no rule matches, the packet passes.',
  output: 'Connections this machine opens. If no rule matches, they pass.',
};
const STARTS = {
  early: ['accept', 'Last start: rules loaded before the network, no gap'],
  kept: ['accept', 'Last start: the rules were already in the kernel, no gap'],
  late: ['reject', 'Last start: the network was already up when the rules were loaded. Normal the first time you turn the firewall on; after a reboot it means a short gap.'],
  failed: ['drop', 'Last start: the rules could not be loaded'],
};
const BUSY = ['lo', 'est', 'fwdest', 'outlo', 'outest'];      // they count, but no dot falls for every packet
const TERMS = [
  [/\biifname\b/, 'iifname', 'the network card the packet arrives on'],
  [/\boifname\b/, 'oifname', 'the network card it leaves through'],
  [/\bip6? saddr\b/, 'saddr', 'the address it comes from'],
  [/\bip6? daddr\b/, 'daddr', 'the address it goes to'],
  [/\bl4proto\b|\bip protocol\b/, 'l4proto, protocol', 'TCP, UDP or another protocol'],
  [/\bnfproto\b/, 'nfproto', 'IPv4 or IPv6'],
  [/\bdport\b/, 'dport', 'the port it wants to reach'],
  [/\bsport\b/, 'sport', 'the port it comes from'],
  [/\bicmp(v6)? type\b/, 'icmp type', 'ping and network messages'],
  [/ct state established/, 'ct state established,related', 'part of a connection that is already open, or tied to one'],
  [/ct state invalid/, 'ct state invalid', 'belongs to no known connection'],
  [/ct status dnat/, 'ct status dnat', 'was redirected, like published container ports'],
  [/\bhoplimit\b/, 'ip6 hoplimit 255', 'sent by a neighbour, not routed from far away'],
  [/\blimit rate\b/, 'limit rate', 'stops copying to the log beyond this pace'],
  [/\blog group\b/, 'log group', 'sends a copy to Monitor; it does not decide'],
  [/\bcounter\b/, 'counter', 'counts the packets: the number beside the rule'],
  [/\baccept\b/, 'accept', 'lets it pass'],
  [/\bdrop\b/, 'drop', 'discards it in silence'],
  [/\breject\b/, 'reject', 'discards it and answers “no”'],
  [/\bcomment\b/, 'comment', 'a label NFMX uses to recognise the rule'],
];
const testedIn = chain => app.test && app.test.packet.chain === chain;

export function sentence(r) {
  const out = [r.proto === 'any' ? 'everything' : r.proto.toUpperCase().replace('+', ' and ')];
  if (r.dports.length) out.push((r.dports.length > 1 || r.dports[0].includes('-') ? 'ports ' : 'port ') + r.dports.join(', '));
  if (r.family !== 'any') out.push('over ' + (r.family === 'ipv4' ? 'IPv4' : 'IPv6'));
  const anyone = r.chain === 'output' ? 'this machine' : r.iif !== 'any' ? 'anyone on ' + r.iif : 'anyone';
  out.push('from ' + (r.src.length ? r.src.join(', ') : anyone));
  if (r.sports.length) out.push('with source port ' + r.sports.join(', '));
  if (r.dst.length) out.push('to ' + r.dst.join(', '));
  else if (r.oif !== 'any') out.push('to ' + r.oif);
  return ' ' + out.join(' ') + (r.log && r.action !== 'watch' ? ', logged' : '');
}

// ----------------------------------------------------------- code of a rule
function codeOf(nft, chain, id) {      // the lines of one rule, in its own direction
  const out = [];
  let at = '';
  for (const line of nft.split('\n')) {
    const start = /^\s*chain (\w+) \{/.exec(line);
    if (start) at = start[1];
    else if (at === chain && line.includes('"r:' + id + '"')) out.push(line.trim());
  }
  return out.join('\n');
}

function codeState(id, rule, off) {
  const { server } = app;
  if (off) return 'This rule is turned off: the code below is not loaded.';
  if (server.pending) return 'This is being tried now.';
  const saved = server.ruleset.rules.find(r => r.id === id);
  const moved = ['zones', 'interfaces'].some(key => !same(app.draft[key], server.ruleset[key]));
  if (dirty() && (!rule || !same(rule, saved) || moved)) return 'This is your draft: try it and keep it to make it active.';
  return server.active ? 'This is the code of the confirmed rule.' : 'The firewall is off: this code is not loaded.';
}

async function showCode(chain, id, name) {
  const ruleset = clone(shown()), rule = ruleset.rules.find(r => r.id === id), off = !!rule && !rule.enabled;
  const state = codeState(id, rule, off);
  if (off) rule.enabled = true;                  // to show what it would load
  try {
    const code = codeOf((await api('check', { ruleset })).nft, chain, id);
    openDialog(h('h2', {}, name), soft(state), h('pre', {}, code || 'No code for this rule.'),
      h('dl', { cls: 'terms' }, TERMS.filter(([pattern]) => pattern.test(code)).map(([, term, meaning]) => [h('dt', {}, term), h('dd', {}, meaning)])),
      h('div', { cls: 'acts' }, button('Close', () => $('dlg').close())));
  } catch (e) { complain(e); }
}
const info = (chain, id, name) => button('i', () => showCode(chain, id, name), { cls: 'info', title: 'Show the code', 'aria-label': 'Show the code of ' + name });

// ------------------------------------------------------------------- rows
const hits = ids => h('div', { cls: 'hits', 'data-hits': ids, title: 'Packets counted by the kernel' });
const since = id => app.server.counted_one?.[id] || app.server.counted;
const moment = ts => Date.now() / 1000 - ts < 86400 ? clock(ts) : full(ts);

async function reset(id, name) {
  if (!id && !await ask('Reset every counter?', ['The numbers beside the rules start again from zero. Rules, packet log and History are not touched.'], 'Reset counters')) return;
  try {
    app.server = await api('reset', id ? { rule: id } : {});
    drawCounted();
    drawHits();
    if (id) drawPanel(id, name);
  } catch (e) { complain(e); }
}

function drawCounted() {
  const { counted, loaded } = app.server;
  if (!$('counted')) return;
  put($('counted'), loaded && counted ? h('span', { cls: 'soft', title: full(counted) }, 'Counting since ' + moment(counted)) : null,
    button('Reset counters', () => reset(), { disabled: !loaded }));
}

// ------------------------------------------------- the panel below a rule
const open = new Map();                // rule id: the tree inside its panel, when it has one
const SLOW = 4000;
let labels = {}, asked = 0;

const logs = id => id === 'default' || !!shown().rules.find(r => r.id === id)?.log;

function drawPanel(id, name) {
  const panel = $('panel-' + id), toggle = $('toggle-' + id);
  if (!panel) return;
  panel.hidden = !open.has(id);
  toggle.setAttribute('aria-expanded', String(open.has(id)));
  if (panel.hidden) return put(panel);
  const n = app.server.counters[id], from = since(id), log = logs(id), inside = log ? tree('rule == ' + id) : null;
  open.set(id, inside);
  put(panel, h('div', { cls: 'counted' },
    h('span', { cls: 'soft' }, n == null || !from ? 'Not loaded, so not counted.' : 'Counted since ' + moment(from)),
    button('Reset this counter', () => reset(id, name), { disabled: n == null, 'aria-label': 'Reset the counter of ' + name })),
    ruleTags(id, name),
    inside ? inside.el : soft(Object.values(END).includes(id) ? 'These packets pass without being logged. To see them, add a Watch rule.'
      : 'This rule only counts. Turn on “Log matching packets” in Edit to see its packets here, by tag.'));
  inside?.load();
}

// the tags of a rule divide its packets: by protocol, port, address. They change at once, without a trial
const tagsOn = id => app.server.tags.filter(t => t.rules.includes(id));
function swapTags(a, b) {
  const list = [...app.server.tags], i = list.indexOf(a), j = list.indexOf(b);
  [list[i], list[j]] = [list[j], list[i]];
  saveTags(list).catch(complain);
}
function ruleTags(id, name) {
  const own = tagsOn(id);
  const line = (t, i) => h('li', { cls: 'tagline' }, tagLabel(t.id),
    h('div', {}, t.filter ? h('code', {}, t.filter) : h('span', { cls: 'soft' }, 'every other packet of this rule'),
      app.server.tag_errors[t.id] ? h('div', { cls: 'err' }, 'Not used now: ' + app.server.tag_errors[t.id]) : null), h('b'),
    h('div', { cls: 'tools' }, button('↑', () => swapTags(t, own[i - 1]), { cls: 'quiet', disabled: i === 0, title: 'Move up', 'aria-label': 'Move up ' + t.name }),
      button('↓', () => swapTags(t, own[i + 1]), { cls: 'quiet', disabled: i === own.length - 1, title: 'Move down', 'aria-label': 'Move down ' + t.name }),
      button('Edit', () => editTag(t), { cls: 'quiet', 'aria-label': 'Edit ' + t.name })));
  return h('div', { cls: 'ruletags' },
    h('div', { cls: 'counted' }, h('span', { cls: 'soft' }, own.length ? 'Tags of this rule. A packet takes the first that matches.'
      : 'Divide the packets of this rule with tags: by protocol, port or address.'),
    button('Add tag', () => editTag(null, { rules: [id] }), { 'aria-label': 'Add a tag to ' + name })),
    own.length ? h('ul', { cls: 'list' }, own.map(line)) : null);
}

const expander = (id, name) => button(icon('M9 6l6 6-6 6'), () => turn(id, name), { cls: 'expand', id: 'toggle-' + id, 'aria-expanded': 'false', 'aria-label': 'Open ' + name });
function turn(id, name) {
  if (open.has(id)) open.delete(id); else open.set(id, null);
  drawPanel(id, name);
}
function withPanel(row, id, name) {    // the row, its tags and what is inside
  const body = row.querySelector('.body');
  body.append(h('div', { cls: 'tags', 'data-tags': id, title: 'From the packet log, last 24 hours' }));
  body.addEventListener('click', event => { if (!event.target.closest?.('button') && !globalThis.getSelection?.()?.toString()) turn(id, name); });
  if (open.has(id)) queueMicrotask(() => drawPanel(id, name));
  return [row, h('div', { cls: 'panel', id: 'panel-' + id, hidden: true })];
}

function drawLabels() {                // under every rule its own tags, then those of what it caught in the last day
  for (const el of document.querySelectorAll('[data-tags]')) {
    const rule = el.dataset.tags, counted = new Map((labels[rule] || []).filter(([id]) => id != null).map(([id, n]) => [id, n]));
    const own = tagsOn(rule).map(t => [t.id, counted.get(t.id) ?? null]), found = [...own, ...[...counted].filter(([id]) => !own.some(o => o[0] === id))];
    const key = JSON.stringify([found.slice(0, 5), app.server.tags]);
    if (el.dataset.shown === key) continue;
    el.dataset.shown = key;
    put(el, found.slice(0, 4).map(([id, n]) => tagLabel(id, n)),
      found.length > 4 ? h('span', { cls: 'tag t-none', title: found.slice(4).map(([id]) => tagName(id)).join(', ') }, '+' + (found.length - 4)) : null);
  }
}

async function refreshLabels(now) {
  if (app.page !== 'rules' || (!now && Date.now() - asked < SLOW)) return;
  asked = Date.now();
  try {
    labels = (await api('labels', {})).rules;
    drawLabels();
    for (const inside of open.values()) if (inside?.el.isConnected) inside.load();
  } catch { /* next time */ }
}
const verb = (action, label) => h('span', { cls: 'verb ' + action }, label);
const quiet = (label, name, onclick, disabled, title) => button(label, onclick, { cls: 'quiet', 'aria-label': name, title, disabled });

function presetText(r) {               // what a ready-made rule matches
  const rs = shown(), p = presetOf(r.id);
  if (r.id === 'admin') return ' TCP ' + (rs.admin_ports.length > 1 ? 'ports ' : 'port ') + rs.admin_ports.join(', ') + ' from admin: ' + rs.zones.admin.join(', ');
  if (r.id === 'ping') return ' ping from ' + (r.src.length ? r.src.join(', ') : 'anyone');
  return ' ' + p.what;
}

function ruleRow(rules, i, why) {
  const r = rules[i], action = r.enabled ? r.action : '', reason = why[r.id], hit = testedIn(r.chain) && app.test.rule === r.id;
  const row = h('div', { cls: ['row rule', i === 0 ? 'first' : '', r.preset ? 'preset' : '', r.enabled ? '' : 'off', reason ? 'passed' : '', hit ? 'hit' : ''].join(' '),
    'data-id': BUSY.includes(r.id) ? null : r.id, 'data-rule': r.id, draggable: !locked() }, dot(action),
    h('div', { cls: 'body' }, h('div', { cls: 'name' }, r.name, r.preset ? h('span', { cls: 'count', title: 'Ready-made: you can move, turn off or delete it' }, 'ready-made') : null),
      h('div', { cls: 'what' }, verb(action, r.enabled ? VERB[r.action] : 'Turned off:'), r.preset ? [presetText(r), r.log ? ', logged' : ''] : sentence(r)),
      reason ? h('div', { cls: 'why' }, (reason.startsWith('watched') ? '' : 'No match: ') + reason) : null),
    hits(r.id),
    h('div', { cls: 'tools' }, info(r.chain, r.id, r.name),
      quiet('↑', 'Move up ' + r.name, () => move(r.id, rules[i - 1].id), locked() || i === 0, 'Move up'),
      quiet('↓', 'Move down ' + r.name, () => move(rules[i + 1].id, r.id), locked() || i === rules.length - 1, 'Move down'),
      quiet('Edit', 'Edit ' + r.name, () => (r.preset ? editPreset : editRule)(r), locked()), expander(r.id, r.name)));
  row.addEventListener('dragstart', e => e.dataTransfer.setData('text/plain', r.id));
  row.addEventListener('dragover', e => { e.preventDefault(); row.classList.add('over'); });
  row.addEventListener('dragleave', () => row.classList.remove('over'));
  row.addEventListener('drop', e => { e.preventDefault(); row.classList.remove('over'); move(e.dataTransfer.getData('text/plain'), r.id); });
  return withPanel(row, r.id, r.name);
}

function road(chain) {                 // one direction, in the order packets meet the rules
  const rules = shown().rules.filter(r => r.chain === chain), drop = chain === 'input', last = drop ? 'drop' : 'accept';
  const why = testedIn(chain) ? Object.fromEntries(app.test.steps.map(s => [s.id, s.why])) : {};
  return h('div', { cls: 'road' },
    rules.length ? rules.map((_, i) => ruleRow(rules, i, why)) : h('div', { cls: 'row first' }, dot(),
      h('div', { cls: 'body soft' }, 'No rules yet.' + (drop ? ' Analysis can suggest them from the programs that are listening.' : ''))),
    withPanel(h('div', { cls: 'row last', 'data-id': END[chain] }, dot(last),
      h('div', { cls: 'body' }, h('div', {}, verb(last, VERB[last]), drop ? ' everything else, logged' : ' everything else')),
      hits(END[chain]), h('div', { cls: 'tools' }, info(chain, END[chain], 'Everything else'), expander(END[chain], 'Everything else'))), END[chain], 'Everything else'));
}

// ---------------------------------------------------------- ready-made rules
const usual = () => app.server.presets.map(p => p[0]).filter(id => !app.server.ssh_presets.includes(id));
const fresh = () => usual().every(id => missingPresets().includes(id));

function offer() {                     // a new installation has only the SSH rules: the others are one click away
  if (!fresh() || prefs.noOffer || locked()) return null;
  return h('section', { cls: 'card offer' }, h('h2', {}, 'Start with the ready-made rules?'),
    soft('Replies to open connections, traffic inside this machine, ping, IPv6 neighbours, DHCP and broken packets. Most machines need them: without replies, updates and DNS stop working. They become ordinary rules that you can move, change or delete.'),
    h('div', { cls: 'acts' }, button('Add ready-made rules', () => restore(true), { cls: 'primary' }), button('Not now', () => { setPref('noOffer', true); app.draw(); })));
}

async function restore(quiet) {        // adds what is missing and turns on what is off
  const ids = app.server.presets.map(p => p[0]), missing = missingPresets(), off = app.draft.rules.filter(r => r.preset && !r.enabled);
  if (!missing.length && !off.length) return note('The ready-made rules are all there, and all on.');
  const lines = [missing.length ? 'Added, each where it usually stands: ' + missing.map(id => presetOf(id).name).join(', ') + '.' : null,
    off.length ? 'Turned on: ' + off.map(r => r.name).join(', ') + '.' : null, 'Your own rules do not change. Nothing is applied until you try it.'].filter(Boolean);
  if (!quiet && !await ask('Restore the ready-made rules?', lines, 'Restore')) return;
  const rules = withPresets(app.draft.rules, ids).map(r => r.preset && !r.enabled ? { ...r, enabled: true } : r);
  try { setDraft((await api('check', { ruleset: { ...app.draft, rules } })).ruleset); } catch (e) { complain(e); }
}

function move(id, before) {            // put rule `id` just before rule `before`
  const { rules } = app.draft, from = rules.findIndex(r => r.id === id), target = rules.find(r => r.id === before);
  if (id === before || locked() || from < 0 || !target || target.chain !== rules[from].chain) return;
  const [rule] = rules.splice(from, 1);
  rules.splice(rules.indexOf(target), 0, rule);
  app.test = null;
  $('tested')?.remove();
  app.drawStatus();
  drawPath();
}

// -------------------------------------------------------------------- page
function drawPath() {
  const chain = app.view;
  put($('path'), h('div', { cls: 'head' }, h('h2', {}, CHAINS[chain]), button('Add rule', () => editRule(null, chain), { disabled: locked() })),
    h('p', { cls: 'lead' }, LEAD[chain]), road(chain));
  drawHits();
  drawLabels();
}

async function turnOff() {
  if (await ask('Turn the firewall off?', ['Every port of this machine becomes reachable as before, until you turn it on again.'], 'Turn off')) app.act('off');
}

export function pageRules() {
  const { server } = app, start = server.active && STARTS[server.start];
  put($('page'), title('Rules', 'Read from top to bottom: the first rule that matches decides. A wide Drop can cut off containers or updates, so test before you press Keep.'),
    start ? h('p', { cls: 'startline' }, dot(start[0]), start[1]) : null,
    h('div', { cls: 'top' }, segments(CHAINS, app.view, view => { app.view = view; app.draw(); }, 'Direction'), h('div', { id: 'counted', cls: 'counted' })),
    testedIn(app.view) ? h('p', { id: 'tested' }, 'Showing the packet you tested, from ' + app.test.packet.src + '. ',
      button('Clear', () => { app.test = null; app.draw(); }, { cls: 'quiet' })) : null,
    offer(),
    h('div', { id: 'path' }),
    h('p', { cls: 'acts' }, button('Restore ready-made rules', () => restore(), { cls: 'quiet', disabled: locked() }),
      button('Turn the firewall off', turnOff, { cls: 'quiet', disabled: !server.active && !server.pending })));
  drawCounted();
  drawPath();
  refreshLabels(true);
}

// ------------------------------------------------------ counters and dots
const still = () => document.hidden || !prefs.dots || matchMedia('(prefers-reduced-motion: reduce)').matches;

function drawHits() {
  for (const el of document.querySelectorAll('[data-hits]')) {
    const ids = el.dataset.hits.split(' ').filter(id => app.server.counters[id] != null);
    const n = ids.length ? ids.reduce((sum, id) => sum + app.server.counters[id], 0) : null, now = n == null ? '' : n.toLocaleString('en'), before = el.textContent;
    if (now === before) continue;
    el.textContent = now;
    el.classList.toggle('zero', n === 0);
    if (before && n && !still()) {
      el.classList.add('tick');
      setTimeout(() => el.classList.remove('tick'), 200);
    }
  }
}

export function fall(before) {         // one dot for each new packet, at most three per rule; then the number
  if (app.page === 'rules' && before && Object.keys(app.server.counters).some(id => app.server.counters[id] !== before[id])) refreshLabels();
  if (app.page !== 'rules' || !before || still()) return drawHits();
  let wait = 0, any = false;
  for (const el of document.querySelectorAll('#path [data-id]')) {
    const { id } = el.dataset, fresh = id in before ? (app.server.counters[id] || 0) - before[id] : 0;
    for (let i = 0; i < Math.min(fresh, 3); i++) {
      any = true;
      setTimeout(run, wait, id);
      wait = Math.min(wait + 110, 700);
    }
  }
  if (any) setTimeout(drawHits, 620); else drawHits();
}

export function run(id) {              // a dot travels down the line to the rule that decided
  const path = $('path'), own = path?.querySelector('[data-id="' + CSS.escape(id) + '"]'), group = own?.closest('details');
  const row = group && !group.open ? group.querySelector('summary') : own;       // a closed group stands for its rules
  if (!row || still() || path.querySelectorAll('.pulse').length > 24) return;
  const pulse = h('span', { cls: 'pulse' });
  row.closest('.road').append(pulse);
  pulse.getBoundingClientRect();       // places it at the top before it moves
  pulse.style.transform = 'translateY(' + (row.offsetTop + row.offsetHeight / 2 - 21) + 'px)';
  setTimeout(() => { row.classList.add('hit'); pulse.style.opacity = 0; }, 660);
  setTimeout(() => { pulse.remove(); if (app.test?.rule !== id) row.classList.remove('hit'); }, 1200);
}
