// SPDX-License-Identifier: GPL-3.0-or-later
// The Settings page, one section at a time. Network and log pace are part of the rules, so they go
// to the draft; tags and the service change at once; the appearance stays in this browser.
import { $, alertLine, ask, box, button, complain, h, note, plural, put, same, segments, select, soft, title, words } from './ui.js';
import { api } from './api.js';
import { app, dirty, locked, names as known, ruleName, setDraft } from './state.js';
import { prefs, setPref, themeControl } from './prefs.js';
import { editTag, saveTags, tagLabel } from './tags.js';
import { clearLog } from './monitor.js';

const SECTIONS = { network: 'Network', tags: 'Tags', names: 'Names', service: 'Service and log', look: 'Appearance', file: 'Configuration file' };
const card = (heading, lead, ...kids) => h('section', { cls: 'card' }, h('h2', {}, heading), lead ? soft(lead) : null, kids);
const row = (label, help, control) => h('div', { cls: 'set' }, h('div', {}, h('div', {}, label), help ? h('small', {}, help) : null), control);

// ----------------------------------------------------------------- network
function groupList(key, required, label) {    // the editable list of zones or interfaces
  const rows = h('div');
  const add = (name, entries) => {
    const fixed = locked() || name === required;
    const input = (value, label, disabled) => h('input', { value, 'aria-label': label, disabled, spellcheck: 'false' });
    const row = h('div', { cls: 'zone' }, input(name, 'Name', fixed), input(entries.join(', '), 'Entries', locked()),
      button('Remove', () => row.remove(), { cls: 'quiet', disabled: fixed }));
    rows.append(row);
  };
  for (const [name, entries] of Object.entries(app.draft[key])) add(name, entries);
  const read = () => {
    const out = {};
    for (const { children: [name, entries] } of rows.children) {
      const label = name.value.trim();
      if (label in out) throw new Error('“' + label + '” is used twice.');
      out[label] = words(entries.value);
    }
    return out;
  };
  return { read, parts: [rows, button(label, () => add('', []), { disabled: locked() })] };
}

function network() {
  const disabled = locked(), err = alertLine();
  const zones = groupList('zones', 'admin', 'Add zone'), interfaces = groupList('interfaces', 'uplink', 'Add group');
  const ports = h('input', { value: app.draft.admin_ports.join(', '), disabled, 'aria-label': 'Admin ports' });
  const save = async event => {
    event.preventDefault();
    err.textContent = '';
    try {
      const ruleset = { ...app.draft, zones: zones.read(), interfaces: interfaces.read(), admin_ports: words(ports.value) };
      setDraft((await api('check', { ruleset })).ruleset);
    } catch (e) { err.textContent = e.message; }
  };
  return h('form', { onsubmit: save },
    card('Zones', 'Named groups of addresses and networks. The admin zone decides who can administer this machine.', zones.parts),
    card('Interfaces', 'Named groups of network interfaces. A trailing * matches any ending. Uplink is the network card of this machine.', interfaces.parts),
    card('Admin ports', 'TCP ports always open to the admin zone, usually SSH.', ports), err,
    h('div', { cls: 'acts' }, h('button', { cls: 'primary', disabled }, 'Save to draft'), soft('Nothing is applied until you try it.')));
}

// -------------------------------------------------------------------- tags
function tags() {
  const list = app.server.tags, counts = {};
  const swap = (i, j) => {
    const next = [...list];
    [next[i], next[j]] = [next[j], next[i]];
    saveTags(next).catch(complain);
  };
  const line = (tag, i) => {
    const error = app.server.tag_errors[tag.id];
    counts[tag.id] = h('b', {}, '');
    const on = tag.rules.length ? h('div', { cls: 'soft' }, 'Only in ' + tag.rules.map(id => '“' + ruleName(id) + '”').join(', ')) : null;
    return h('li', { cls: 'tagline' }, tagLabel(tag.id), h('div', {}, tag.filter ? h('code', {}, tag.filter) : null, on, error ? h('div', { cls: 'err' }, 'Not used now: ' + error) : null), counts[tag.id],
      h('div', { cls: 'tools' }, button('↑', () => swap(i, i - 1), { cls: 'quiet', disabled: i === 0, title: 'Move up', 'aria-label': 'Move up ' + tag.name }),
        button('↓', () => swap(i, i + 1), { cls: 'quiet', disabled: i === list.length - 1, title: 'Move down', 'aria-label': 'Move down ' + tag.name }),
        button('Edit', () => editTag(tag), { cls: 'quiet', 'aria-label': 'Edit ' + tag.name })));
  };
  const body = card('Tags', 'Names for packets, so that you do not need a rule to recognise them. A tag of a rule divides only that rule’s packets, by protocol, port or address, and comes first; the others are general. A packet takes the first tag that matches. Old packets follow changes too.',
    list.length ? h('ul', { cls: 'list' }, list.map(line)) : soft('No tags yet. Add one here, open a rule in Rules and add tags to divide its packets, or open a packet in Monitor and press “Tag packets like this”.'),
    h('div', { cls: 'acts' }, button('Add tag', () => editTag(), { cls: 'primary' })));
  api('labels', {}).then(({ rules }) => {        // how many in the last day
    const sum = {};
    for (const [id, n] of Object.values(rules).flat()) sum[id] = (sum[id] || 0) + n;
    for (const [id, el] of Object.entries(counts)) put(el, (sum[id] || 0).toLocaleString('en'), h('small', {}, ' in 24 hours'));
  }).catch(() => { /* only the numbers are missing */ });
  return body;
}

// ------------------------------------------------------------------- names
function namesCard() {
  const { reverse, custom } = app.server.names, err = alertLine(), rows = h('div');
  const send = async body => {
    err.textContent = '';
    try {
      app.server = await api('names', body);
      app.draw();
    } catch (e) { err.textContent = e.message; }
  };
  const lookups = box(reverse);
  lookups.setAttribute('aria-label', 'Reverse DNS');
  lookups.addEventListener('change', () => {
    if (!lookups.checked) for (const ip of Object.keys(known)) if (!(ip in custom)) delete known[ip];
    send({ reverse: lookups.checked });
  });
  const add = (ip, name) => {
    const row = h('div', { cls: 'zone' }, h('input', { value: ip, 'aria-label': 'Address', spellcheck: 'false', placeholder: '192.0.2.10' }),
      h('input', { value: name, 'aria-label': 'Name', maxlength: '60', placeholder: 'Printer' }), button('Remove', () => row.remove(), { cls: 'quiet' }));
    rows.append(row);
  };
  for (const [ip, name] of Object.entries(custom)) add(ip, name);
  const save = event => {
    event.preventDefault();
    const out = {};
    for (const { children: [ip, name] } of rows.children) if (ip.value.trim() || name.value.trim()) out[ip.value.trim()] = name.value;
    for (const ip of Object.keys(custom)) if (!(ip in out)) delete known[ip];
    send({ custom: out });
  };
  return [card('Reverse DNS', null, row('Look up the names of addresses', 'Asks the DNS for the name of each address in the log (a PTR lookup), so Monitor can show “printer.home” instead of 192.0.2.10. Turn it off to send no lookups: then only the names below are shown.',
    h('label', { cls: 'switch' }, lookups))),
  h('form', { onsubmit: save }, card('Names of your own', 'A name for one address. It wins over reverse DNS and works in filters: ip.host == printer, or name:printer. Useful for devices the DNS does not know.',
    rows, button('Add name', () => add('', ''))), err,
    h('div', { cls: 'acts' }, h('button', { cls: 'primary' }, 'Save names'), soft('Names change at once. They never change a rule.')))];
}

// ----------------------------------------------------------------- service
const CHOICES = {
  try_seconds: [60, 120, 180, 300, 600, 900], idle_seconds: [300, 900, 1800, 3600], keep_days: [1, 3, 7, 14, 30, 90], keep_events: [10000, 50000, 100000, 200000],
};
const RATES = [10, 30, 60, 120, 300, 600];
const count = n => n.toLocaleString('en');
const SHOW = { try_seconds: n => n % 60 ? plural(n, 'second') : plural(n / 60, 'minute'), keep_days: n => plural(n, 'day'), keep_events: n => count(n) + ' packets' };
SHOW.idle_seconds = SHOW.try_seconds;

function choose(values, current, show, pick, disabled, label) {
  const el = select(Object.fromEntries([...new Set([...values, current])].sort((a, b) => a - b).map(n => [n, show(n)])), String(current));
  el.disabled = disabled;
  el.setAttribute('aria-label', label);
  el.addEventListener('change', () => pick(Number(el.value)));
  return el;
}

function service() {
  const setting = (key, label, help) => row(label, help, choose(CHOICES[key], app.server.settings[key], SHOW[key], async value => {
    const before = app.server.settings[key], names = { keep_days: 1, keep_events: 1 };
    try {
      if (key in names && value < before && !await ask('Keep fewer packets?', ['Packets beyond the new limit are deleted now.'], 'Keep fewer')) return app.draw();
      app.server = await api('settings', { values: { [key]: value } });
      note('');
    } catch (e) { complain(e); }
    app.draw();
  }, false, label));
  const rate = row('Packets logged per minute', 'For each rule. Raise it if noisy devices hide the others. Part of the rules, so it goes to the draft.',
    choose(RATES, app.draft.log_rate, n => 'Up to ' + n, async log_rate => {
      try { setDraft((await api('check', { ruleset: { ...app.draft, log_rate } })).ruleset); } catch (e) { complain(e); app.draw(); }
    }, locked(), 'Packets logged per minute'));
  return [
    card('Safety', null, setting('try_seconds', 'Length of a trial', 'How long new rules stay without confirmation. A trial that is running does not change.'),
      setting('idle_seconds', 'Sign out when idle', 'For every session of this machine.')),
    card('Packet log', null, setting('keep_days', 'Keep packets for', 'Older ones are deleted every hour.'), setting('keep_events', 'At most', 'Fewer packets are kinder to an SD card.'), rate,
      row('Clear the log', 'Deletes every logged packet. Rules, counters, tags and History stay.', button('Clear log', clearLog, { cls: 'danger' })))];
}

// -------------------------------------------------------------- appearance
function look() {
  const dots = box(prefs.dots);
  dots.setAttribute('aria-label', 'Moving dots');
  dots.addEventListener('change', () => setPref('dots', dots.checked));
  const first = select({ rules: 'Rules', monitor: 'Monitor' }, prefs.start);
  first.setAttribute('aria-label', 'First page');
  first.addEventListener('change', () => setPref('start', first.value));
  return card('Appearance', 'Kept in this browser.', row('Theme', null, themeControl(undefined, true)),
    row('Density', 'Compact shows more rules and packets at once.', segments({ roomy: 'Roomy', compact: 'Compact' }, prefs.density, value => { setPref('density', value); app.draw(); }, 'Density')),
    row('First page', null, first), row('Moving dots', 'A dot falls on the rule that decided.', h('label', { cls: 'switch' }, dots)));
}

// -------------------------------------------------------------------- file
function exportFile() {
  const url = URL.createObjectURL(new Blob([JSON.stringify({ ...app.draft, tags: app.server.tags, names: app.server.names.custom }, null, 2) + '\n'], { type: 'application/json' }));
  const link = h('a', { href: url, download: 'nfmx-' + app.server.host + '.json' });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

async function readFile(file) {
  if (file.size > 200000) throw new Error('This file is too large to be a configuration.');
  let content;
  try { content = JSON.parse(await file.text()); } catch { throw new Error('“' + file.name + '” is not a JSON file.'); }
  if (content?.format !== 'nfmx') throw new Error('“' + file.name + '” is not an NFMX configuration.');
  return content;
}

async function importFile(file, err) {
  err.textContent = '';
  try {
    const content = await readFile(file), clean = (await api('check', { ruleset: content })).ruleset, tags = Array.isArray(content.tags) ? content.tags : [];
    if (dirty() && !await ask('Replace the draft?', ['Your changes that are not applied will be lost.'], 'Replace')) return;
    const other = tags.length && !same(tags, app.server.tags);
    if (other && await ask('Use the tags of this file?', ['It contains ' + plural(tags.length, 'tag') + ': ' + tags.map(t => t.name).join(', ') + '. They would replace yours at once. The rules only fill the draft.'], 'Use them')) {
      app.server = await api('tags', { tags });
    }
    const named = content.names && typeof content.names === 'object' ? content.names : {};
    if (Object.keys(named).length && !same(named, app.server.names.custom)
      && await ask('Use the names of this file?', ['It names ' + plural(Object.keys(named).length, 'address', 'addresses') + '. They would replace yours at once.'], 'Use them')) {
      app.server = await api('names', { custom: named });
    }
    location.hash = 'rules';
    setDraft(clean);
    app.review();
  } catch (e) {
    err.textContent = e.message;
    err.scrollIntoView({ block: 'center' });
  }
}

function file() {
  const err = alertLine(), pick = h('input', { type: 'file', accept: '.json,application/json', hidden: true });
  pick.addEventListener('change', () => {
    const [chosen] = pick.files;
    if (chosen) importFile(chosen, err);
    pick.value = '';
  });
  return card('Configuration file', 'Rules, zones, interfaces, tags and names in one readable file, without passwords or packets.',
    row('Export', dirty() ? 'Includes your draft.' : 'A copy to keep away from this machine.', button(dirty() ? 'Export draft' : 'Export', exportFile)),
    row('Import', 'Only fills the draft. Nothing is applied until you try it.', button('Import', () => pick.click(), { disabled: locked() })), pick, err);
}

const DRAW = { network, tags, names: namesCard, service, look, file };
export function pageSettings(section) {
  const now = section in DRAW ? section : 'network';
  put($('page'), title('Settings'),
    h('div', { cls: 'top' }, segments(SECTIONS, now, key => { location.hash = 'settings-' + key; }, 'Section')), DRAW[now]());
}
