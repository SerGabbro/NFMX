// SPDX-License-Identifier: GPL-3.0-or-later
// The Monitor page: logged packets, the filter, the tags.
import { $, ask, box, button, complain, h, plural, put, segments, soft, store, title } from './ui.js';
import { api } from './api.js';
import { app, learn, ruleName } from './state.js';
import { prefs, setPref } from './prefs.js';
import { both, broadcasts, bundle, chip, packetRow, portTerm, single, tagTerm, who } from './packets.js';
import { tagClass, tagLabel, tagName, tree } from './tags.js';

const VIEWS = 'nfmx-views', area = () => localStorage;
const EXAMPLES = ['ip.addr == lan', 'tcp.dstport in {22, 80, 443}', 'policy.drop and age < 1h', 'tag == none', 'ip.host contains "tv"'];
const QUICK = { '': 'All', 'policy in {drop, reject}': 'Blocked', 'policy.accept': 'Allowed', 'policy.watch': 'Watched' };
const FIELDS = {                       // what can be typed, and what usually follows
  'ip.src': ' == ', 'ip.dst': ' == ', 'ip.addr': ' == ', 'ip.host': ' == ', 'ip.src_host': ' == ', 'ip.dst_host': ' == ', 'ip.version': ' == ', 'ip.proto': ' == ',
  'tcp.port': ' == ', 'tcp.dstport': ' == ', 'tcp.srcport': ' == ', 'udp.port': ' == ', 'udp.dstport': ' == ', 'udp.srcport': ' == ', port: ' == ',
  'policy.accept': '', 'policy.drop': '', 'policy.reject': '', 'policy.watch': '', tag: ' == ',
  rule: ' contains ', 'if.in': ' == ', 'if.out': ' == ', chain: ' == ', age: ' < ',
};
const SLOW = 4000;                     // the open panels are asked again at most this often
let filter = '', events = [], typing = null, searches = 0, saved = [], panels = null, panelsFor = '', refreshed = 0;
try { saved = JSON.parse(store(area, VIEWS) || '[]').filter(v => typeof v === 'string').slice(0, 20); } catch { /* none saved */ }

export const forget = () => { events = []; panels = null; };

// ------------------------------------------------------- writing filters
const clauses = () => filter.split(' and ').filter(Boolean);

function setFilter(value) {
  filter = value.trim();
  if ($('q')) $('q').value = filter;
  search();
  drawTools();
}
app.showOnly = value => {              // from any page
  if (app.page === 'monitor') return setFilter(value);
  filter = value.trim();
  setPref('view', 'list');
  location.hash = 'monitor';
};
app.filterBy = term => app.page === 'monitor' ? setFilter(both(filter, term)) : app.showOnly(term);

const announcements = () => '!(ip.dst in {' + ['224.0.0.0/4', 'ff00::/8', ...[...broadcasts()].slice(0, 8)].join(', ') + '})';

// ------------------------------------------------------------------ list
function emptyText() {
  if (/policy\.accept|\ballowed\b/.test(filter)) return 'No allowed packets here. Only rules with Log on are listed: edit an Allow rule, turn Log on, then try and keep it.';
  if (filter) return 'Nothing matches this filter.';
  return app.server.loaded ? 'Nothing yet. Packets appear here as soon as a rule with logging catches one.' : 'The firewall is off, so nothing is logged. Start a trial below.';
}

function drawEvents(more) {
  const everyone = broadcasts(), rows = prefs.grouped ? bundle(events) : single(events);
  panels = null;
  put($('events'), rows.length ? h('ul', { cls: 'list' }, rows.map(row => packetRow(row, everyone))) : soft(emptyText()),
    more ? button('Show older', () => search(true)) : null);
}

function drawPanels() {                // one panel for each tag; they open one inside the other
  if (!panels || panelsFor !== filter || !panels.el.isConnected) {
    [panels, panelsFor, refreshed] = [tree(filter), filter, 0];
    put($('events'), panels.el);
  }
  if (Date.now() - refreshed < SLOW) return;
  refreshed = Date.now();
  panels.load();
}

function drawShare({ total, tags }) {  // what the packets are: one bar, one piece for each tag
  if (!total) return put($('share'));
  const bar = h('div', { cls: 'share', 'aria-hidden': 'true' }, tags.map(([id, n]) => {
    const piece = h('span', { cls: tagClass(id), title: tagName(id) + ': ' + n.toLocaleString('en') });
    piece.style.flexGrow = n;
    return piece;
  }));
  put($('share'), bar, h('div', { cls: 'legend' }, tags.map(([id, n]) => button(tagLabel(id, n), e => app.filterBy(e.shiftKey ? '!(' + tagTerm(id) + ')' : tagTerm(id)),
    { cls: 'bare', title: 'Click: only these\nShift+click: exclude them' })), button('Manage tags', () => { location.hash = 'settings-tags'; }, { cls: 'link' })));
}

function bars(heading, rows, link) {
  return h('div', {}, h('h2', {}, heading), h('div', { cls: 'bars' }, rows.slice(0, 4).map(([key, count]) =>
    [h('span', {}, link(key)), h('b', {}, count.toLocaleString('en')), h('progress', { max: rows[0][1], value: count })])));
}

function drawStats(stats) {
  const before = $('stats').querySelector('details'), open = before ? before.open : false;
  drawShare(stats);
  put($('stats'), stats.total ? h('details', { open, cls: 'summary' },
    h('summary', {}, stats.total.toLocaleString('en') + ' logged ' + (stats.day ? 'in the last 24 hours' : 'in this period'), h('span', { cls: 'soft' }, 'Sources, targets, ports, rules')),
    h('div', { cls: 'cols' }, bars('Top sources', stats.sources, key => who(key, 'src')), bars('Top targets', stats.targets, key => who(key, 'dst')),
      bars('Top ports', stats.ports, key => chip(key, portTerm(...key.split(' ')))), bars('Top rules', stats.rules, key => chip(ruleName(key), 'rule == ' + key)))) : null);
}

function say(message, bad) {           // under the filter; the box turns green when it works and red when it does not
  const line = $('qinfo'), q = $('q');
  if (!line) return;
  line.className = bad ? 'err' : 'soft';
  line.textContent = message;
  line.hidden = !message;
  q.className = bad ? 'bad' : filter ? 'good' : '';
  q.setAttribute('aria-invalid', String(!!bad));
}

const hostLine = ([name, ips]) => !ips.length ? name + ' has no address, so nothing can match it'
  : name + ' is now ' + ips.slice(0, 4).join(', ') + (ips.length > 4 ? ' and ' + (ips.length - 4) + ' more' : '');

let naming = null;
export async function search(older) {
  const number = ++searches, before = older && events.length ? events[events.length - 1].id : 0;
  let found;
  try {
    found = await api('events', { query: filter, before });
  } catch (e) {
    if (number === searches) say(e.message, true);
    return;
  }
  learn(found.names);
  if (number !== searches || !$('events')) return;
  clearTimeout(naming);                // names still being looked up: ask once more in a moment
  if (found.names_pending && prefs.names && !older) naming = setTimeout(() => { if (app.page === 'monitor' && number === searches) search(); }, 2000);
  events = older ? events.concat(found.events) : found.events;
  say(Object.entries(found.hosts).map(hostLine).join('. '));
  if (prefs.view === 'tags') drawPanels(); else drawEvents(found.events.length === 100);
  if (!older) drawStats(found.stats);
}

export async function clearLog() {
  if (!await ask('Clear the packet log?', ['Every logged packet is deleted for good. Rules, counters, tags and History stay.'], 'Clear log')) return;
  try {
    const { removed } = await api('clear', {});
    forget();
    if ($('events')) await search();
    say(plural(removed, 'packet') + ' deleted.');
  } catch (e) { complain(e); }
}

// ----------------------------------------------------------------- tools
function drawHints() {                 // completes the word being typed
  const q = $('q'), typed = /(?:^|[\s(!])([a-z][a-z.]*)$/i.exec(q.value)?.[1] || '', word = typed.toLowerCase();
  const named = /\btag (?:==|!=) ([a-z0-9]*)$/.exec(q.value);       // then the names of the tags
  const list = named ? [...app.server.tags.map(t => t.id), 'none'].filter(id => id.startsWith(named[1]) && id !== named[1])
    : word ? Object.keys(FIELDS).filter(key => key.startsWith(word) && key !== word).slice(0, 8) : [];
  const complete = key => {
    q.value = q.value.slice(0, q.value.length - (named ? named[1] : typed).length) + key + (named ? '' : FIELDS[key]);
    q.focus();
    if (!named && FIELDS[key]) drawHints(); else setFilter(q.value);
  };
  put($('hints'), list.map(key => button(key, () => complete(key), { cls: 'link' })));
  $('hints').hidden = !list.length;
}

function drawQuick() {
  const terms = clauses(), hide = announcements(), current = Object.keys(QUICK).find(key => key && terms.includes(key)) || '';
  const swap = (out, term) => setFilter(both(terms.filter(t => !out.includes(t)).join(' and '), term));
  const toggle = (label, checked, onchange) => {
    const input = box(checked);
    input.addEventListener('change', () => onchange(input.checked));
    return h('label', {}, input, label);
  };
  put($('quick'), segments(QUICK, current, key => swap(Object.keys(QUICK), key), 'Decision'),
    segments({ list: 'List', tags: 'By tag' }, prefs.view, view => { setPref('view', view); panels = null; drawTools(); search(); }, 'View'),
    toggle('Hide announcements', terms.includes(hide), on => swap([hide], on ? hide : '')),
    prefs.view === 'list' ? toggle('Group repeats', prefs.grouped, on => { setPref('grouped', on); search(); }) : null,
    toggle('Names', prefs.names, on => { setPref('names', on); panels = null; search(); }));
}

function keep(list) {
  saved = list.slice(0, 20);
  store(area, VIEWS, JSON.stringify(saved));
  drawTools();
}

function drawTools() {
  if (!$('quick')) return;
  drawQuick();
  drawHints();
  put($('views'), h('div', { cls: 'chips' },
    saved.length ? saved.map(view => h('span', { cls: 'chip' }, button(view, () => setFilter(view), { 'aria-pressed': String(view === filter) }),
      button('×', () => keep(saved.filter(v => v !== view)), { 'aria-label': 'Forget ' + view, title: 'Forget' })))
      : [h('span', { cls: 'soft' }, 'For example:'), EXAMPLES.map(text => button(text, () => setFilter(text), { cls: 'link' }))],
    filter ? button('Clear', () => setFilter(''), { cls: 'link' }) : null));
}

export function pageMonitor() {
  const later = () => {
    drawHints();
    clearTimeout(typing);
    typing = setTimeout(() => { filter = q.value.trim(); search(); drawTools(); }, 350);
  };
  const q = h('input', { id: 'q', type: 'search', value: filter, placeholder: 'ip.src == 192.0.2.7 and policy.drop', 'aria-label': 'Filter',
    spellcheck: 'false', autocomplete: 'off', oninput: later });
  panels = null;
  put($('page'), title('Monitor', 'Packets caught by rules with logging, newest first'),
    h('div', { cls: 'top' }, h('div', { cls: 'search' }, q),
      button('Save filter', () => { if (filter && !saved.includes(filter)) keep([filter, ...saved]); }), button('Clear log', clearLog, { cls: 'danger' })),
    h('div', { id: 'hints', cls: 'chips' }), h('div', { id: 'quick', cls: 'quick' }), h('div', { id: 'views' }),
    h('p', { id: 'qinfo', cls: 'soft', role: 'status' }), h('div', { id: 'share' }), h('div', { id: 'stats' }), h('div', { id: 'events' }));
  drawTools();
  search();
}
