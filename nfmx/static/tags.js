// SPDX-License-Identifier: GPL-3.0-or-later
// Tags: names for packets. The label, the dialog that edits one, and the tree of panels
// that open one inside the other: tag, device, packets.
import { $, alertLine, box, button, field, h, openDialog, plural, put, soft } from './ui.js';
import { api } from './api.js';
import { app, CHAINS, END, learn, names, shown } from './state.js';
import { both, broadcasts, bundle, clock, full, label, packetRow, tagTerm } from './packets.js';

export const tagOf = id => app.server.tags.find(t => t.id === id);
export const tagName = id => id == null ? 'No tag' : tagOf(id)?.name || 'A deleted tag';
export const tagClass = id => 'tag t-' + (tagOf(id)?.color || 'none');
export const tagLabel = (id, n) => h('span', { cls: tagClass(id) }, tagName(id), n == null ? null : h('b', {}, n.toLocaleString('en')));
export const tagChip = (id, chip) => chip(tagName(id), tagTerm(id), tagClass(id));

// ------------------------------------------------------------------ saving
export async function saveTags(tags) {
  app.server = await api('tags', { tags });
  app.draw();
}

export function editTag(tag, start = {}) {
  const t = tag || { id: '', name: start.name || '', color: freeColor(), filter: start.filter || '', rules: start.rules || [] };
  const name = h('input', { value: t.name, maxlength: '30', placeholder: 'What these packets are', required: true });
  const filter = h('input', { value: t.filter, spellcheck: 'false', autocomplete: 'off', cls: 'mono', placeholder: t.rules.length ? 'udp, tcp.dstport == 3333, ip.src == 192.0.2.7' : 'udp.dstport in {5000, 5001}' });
  const rules = rulePicker(t.rules), ideas = h('div', { cls: 'chips ideas' });
  let suggested = '';                  // a name filled in by a suggestion can be replaced by the next one
  const count = h('p', { cls: 'soft', role: 'status' }), err = alertLine(), colors = h('div', { cls: 'swatches', role: 'group', 'aria-label': 'Colour' });
  let color = t.color, timer = null, checks = 0;

  const drawColors = () => put(colors, app.server.tag_colors.map(c => button('', () => { color = c; drawColors(); },
    { cls: 'swatch t-' + c, title: c, 'aria-label': c, 'aria-pressed': String(c === color) })));
  const test = async () => {           // how many packets of the last day it would take
    const number = ++checks, query = filter.value.trim();
    const scope = rules.read(), whole = scope.length ? 'rule in {' + scope.join(', ') + '}' + (query ? ' and (' + query + ')' : '') : query;
    let message = 'Use the same words as the filter in Monitor: ports, addresses, zones.', bad = false;
    if (whole) {
      try {
        message = plural((await api('events', { query: whole })).stats.total, 'packet matches', 'packets match') + ' in the last 24 hours'
          + (scope.length ? ', in ' + (scope.length > 1 ? 'these rules' : 'this rule') + (query ? '' : ': every one') : '') + '.';
      } catch (e) { [message, bad] = [e.message, true]; }
    }
    if (number !== checks) return;
    count.className = bad ? 'err' : 'soft';
    count.textContent = message;
  };
  filter.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(test, 350); });
  rules.el.addEventListener('change', test);
  const idea = (label, text, title) => button(label, () => {
    filter.value = text;
    if (!name.value || name.value === suggested) name.value = suggested = title;
    test();
  }, { cls: 'link', title: text });
  const suggest = async () => {        // from what the rule caught in the last day: its protocols, ports and devices
    if (!t.rules.length) return;
    let stats;
    try {
      const found = await api('events', { query: 'rule in {' + t.rules.join(', ') + '}' });
      learn(found.names);
      ({ stats } = found);
    } catch { return; }
    const ports = stats.ports.filter(([key]) => key.includes(' ')), protos = [...new Set(stats.ports.map(([key]) => key.split(' ')[0]))];
    const choices = [...protos.map(p => [p.toUpperCase(), p, p.toUpperCase()]),
      ...ports.slice(0, 6).map(([key]) => { const [p, port] = key.split(' '); return [key.replace(' ', ' port '), p + '.dstport == ' + port, p.toUpperCase() + ' ' + port]; }),
      ...stats.sources.slice(0, 6).map(([ip]) => [names[ip] || ip, 'ip.src == ' + ip, names[ip] || ip])];
    if (choices.length > 1) put(ideas, h('span', { cls: 'soft' }, 'From its packets:'), choices.map(c => idea(...c)));
  };

  const others = () => app.server.tags.filter(x => x.id !== t.id);
  const send = async tags => {
    try {
      app.server = await api('tags', { tags });
      $('dlg').close();
      app.draw();
    } catch (e) { err.textContent = e.message; }
  };
  const save = event => {
    event.preventDefault();
    const edited = { id: t.id || freeId(name.value), name: name.value, color, filter: filter.value, rules: rules.read() };
    const at = app.server.tags.findIndex(x => x.id === t.id);
    // a new tag goes first: it is usually more precise than those already there
    return send(at < 0 ? [edited, ...app.server.tags] : app.server.tags.map(x => x.id === t.id ? edited : x));
  };
  drawColors();
  suggest();
  openDialog(h('form', { onsubmit: save }, h('h2', {}, tag ? 'Edit tag' : 'New tag'),
    h('div', { cls: 'form' }, field('Name', name, null, 'wide'), field('Packets that match', filter, null, 'wide')), ideas, count,
    h('div', { cls: 'field' }, h('span', {}, 'Only in these rules'), rules.el,
      h('small', {}, 'None chosen: a general tag, for packets of any rule. Rules chosen: it divides only their packets, and comes before the general tags. Empty filter: every packet of those rules.')),
    h('div', { cls: 'field' }, h('span', {}, 'Colour'), colors), soft('A tag only gives a name. It never allows or blocks anything.'), err,
    h('div', { cls: 'acts' }, h('button', { cls: 'primary' }, tag ? 'Save' : 'Add tag'), button('Cancel', () => $('dlg').close()),
      tag ? button('Delete', () => send(others()), { cls: 'danger end' }) : null)));
  test();
}

function rulePicker(chosen) {           // every rule, by direction, with a box each; rules that are gone are kept
  const boxes = new Map(), known = new Set();
  const line = (id, label) => {
    known.add(id);
    const input = box(chosen.includes(id));
    boxes.set(id, input);
    return h('label', { cls: 'check' }, input, label);
  };
  const el = h('div', { cls: 'rulepick' }, Object.entries(CHAINS).map(([chain, heading]) => {
    const rules = shown().rules.filter(r => r.chain === chain);
    return h('fieldset', {}, h('legend', {}, heading), rules.map(r => line(r.id, r.name)), line(END[chain], 'Everything else'));
  }));
  return { el, read: () => [...chosen.filter(id => !known.has(id)), ...[...boxes].filter(([, input]) => input.checked).map(([id]) => id)] };
}

function freeColor() {                 // the colour used least
  const used = c => app.server.tags.filter(t => t.color === c).length;
  return [...app.server.tag_colors].sort((a, b) => used(a) - used(b))[0];
}
function freeId(name) {                // short and readable, because it is typed in filters
  const base = name.toLowerCase().normalize('NFD').replace(/[^a-z0-9]/g, '').slice(0, 10).padEnd(3, 'x'), taken = new Set(['none', ...app.server.tags.map(t => t.id)]);
  let id = base;
  for (let i = 2; taken.has(id); i++) id = base + i;
  return id;
}

// -------------------------------------------------------------------- tree
const opened = new Set();              // the panels that are open, so that a new packet does not close them
const DEEPEST = 2;

// What lies inside `query`, one panel for each tag (0), then for each device (1), then the packets (2)
export function tree(query, depth = 0) {
  const body = h('div', { cls: 'level' }, soft('Looking…')), items = new Map();
  let number = 0, order = null;

  const panel = key => {
    const inside = both(query, depth ? 'ip.src == ' + key : tagTerm(key)), id = depth + ' ' + inside, below = tree(inside, depth + 1);
    const bar = h('progress'), n = h('b'), last = h('time');
    const el = h('details', { cls: 'branch', open: opened.has(id) },
      h('summary', {}, depth ? h('span', { cls: names[key] && label(key) !== key ? '' : 'mono', title: key }, label(key)) : tagLabel(key), bar, n, last), below.el);
    el.addEventListener('toggle', () => {
      if (el.open) opened.add(id); else opened.delete(id);
      if (el.open) below.load();
    });
    const update = (count, total, ts) => {
      bar.max = total;
      bar.setAttribute('value', String(count));
      n.textContent = count.toLocaleString('en');
      last.textContent = clock(ts);
      last.setAttribute('title', 'Last seen ' + full(ts));
      if (el.open) below.load();
    };
    return { el, update };
  };

  async function load() {
    const mine = ++number;
    let found;
    try {
      found = await api('events', { query, stats: depth < DEEPEST });
    } catch (e) {
      if (mine === number) put(body, h('p', { cls: 'err' }, e.message));
      return;
    }
    learn(found.names);
    if (mine !== number || !body.isConnected) return;
    if (depth === DEEPEST) {
      const everyone = broadcasts();
      put(body, h('ul', { cls: 'list' }, bundle(found.events).map(row => packetRow(row, everyone, { tag: false, where: query }))),
        found.events.length === 100 ? soft('The last 100. ', button('See them all in Monitor', () => app.showOnly(query), { cls: 'link' })) : null);
      return;
    }
    const { total, tags, sources } = found.stats, rows = depth ? sources : tags, rest = total - rows.reduce((sum, r) => sum + r[1], 0);
    for (const [key, count, ts] of rows) {
      if (!items.has(key)) items.set(key, panel(key));
      items.get(key).update(count, total, ts);
    }
    const now = JSON.stringify([rows.map(r => r[0]), rest > 0]);
    if (now === order) return;         // same panels: nothing moves, the focus stays
    order = now;
    put(body, rows.length ? rows.map(r => items.get(r[0]).el) : soft('Nothing logged in the last 24 hours.'),
      rest > 0 ? soft(plural(rest, 'more packet') + ' from other devices. ', button('See them in Monitor', () => app.showOnly(query), { cls: 'link' })) : null);
  }
  return { el: body, load };
}
