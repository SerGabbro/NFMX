// SPDX-License-Identifier: GPL-3.0-or-later
// What the page knows, and the few questions every part asks about it.
import { same } from './ui.js';

export const app = {
  server: null,       // last answer of the machine
  draft: null,        // rules being edited
  view: 'input',      // direction shown in Rules
  page: 'rules',
  test: null,         // result of the packet tester
  draw() {}, drawStatus() {}, act() {}, review() {},      // filled in by main.js
  filterBy() {}, showOnly() {},                           // filled in by monitor.js
};

export const CHAINS = { input: 'To this machine', forward: 'Through it', output: 'From it' };
export const END = { input: 'default', forward: 'fwdend', output: 'outend' };
export const VERB = { accept: 'Allow', drop: 'Drop', reject: 'Reject', watch: 'Watch' };
export const DONE = { accept: 'allowed', drop: 'dropped', reject: 'rejected', watch: 'watched' };

export const dirty = () => !same(app.draft, app.server.ruleset);
export const shown = () => app.server.pending || app.draft;
export const locked = () => !!app.server.pending;
export const minutes = () => {
  const s = app.server.try_seconds;
  return s < 120 ? s + ' seconds' : Math.round(s / 60) + ' minutes';
};
export const decidedBy = (id, name) => Object.values(END).includes(id) ? 'because no rule matched' : 'by “' + name + '”';

export function ruleName(id) {
  if (Object.values(END).includes(id)) return 'No rule matched';
  const rule = [...shown().rules, ...app.server.ruleset.rules].find(r => r.id === id);
  return rule ? rule.name : presetOf(id)?.name || 'a deleted rule';
}

// ready-made rules: [id, direction, name, decision, can be logged, what happens without it, what it matches]
export function presetOf(id) {
  const p = app.server.presets.find(x => x[0] === id);
  return p && { id: p[0], chain: p[1], name: p[2], action: p[3], loggable: p[4], risk: p[5], what: p[6] };
}
const presetRule = id => {
  const p = presetOf(id);
  return { id, preset: id, name: p.name, enabled: true, chain: p.chain, action: p.action, log: id === 'rescue', src: [] };
};
export const missingPresets = (rules = app.draft.rules) => app.server.presets.map(p => p[0]).filter(id => !rules.some(r => r.id === id));

// a new rule of yours goes below the ready-made rules at the top of its direction
export function placeFor(rules, chain) {
  let at = -1;
  for (let i = 0; i < rules.length; i++) {
    if (rules[i].chain !== chain) continue;
    if (!rules[i].preset) return i;
    at = i + 1;
  }
  return at < 0 ? rules.length : at;
}

// names of addresses, given by hand or found with reverse DNS, as the machine last told them
export const names = {};
export const learn = found => Object.assign(names, found || {});

const PARTS = { zones: 'zones', interfaces: 'interfaces', admin_ports: 'admin ports', log_rate: 'log pace' };
export function changes() {
  const before = app.server.ruleset, after = app.draft, out = [];
  const old = new Map(before.rules.map(r => [r.id, r])), now = new Map(after.rules.map(r => [r.id, r]));
  for (const r of after.rules) {
    if (!old.has(r.id)) out.push('Added “' + r.name + '”');
    else if (!same(old.get(r.id), r)) out.push('Changed “' + r.name + '”');
  }
  for (const r of before.rules) if (!now.has(r.id)) out.push('Deleted “' + r.name + '”');
  const order = (rules, other) => rules.filter(r => other.has(r.id)).map(r => r.id);
  if (!same(order(before.rules, now), order(after.rules, old))) out.push('Reordered rules');
  for (const [key, label] of Object.entries(PARTS)) if (!same(before[key], after[key])) out.push('Changed ' + label);
  return out;
}

export function setDraft(draft) {
  app.draft = draft;
  app.test = null;
  app.draw();
}

// adds the ready-made rules `ids` that are missing, each where it usually stands: after the one before it, or at the top
export function withPresets(rules, ids) {
  const order = app.server.presets.map(p => p[0]), out = [...rules];
  for (const id of order) {
    if (!ids.includes(id) || out.some(r => r.id === id)) continue;
    const rule = presetRule(id), before = order.slice(0, order.indexOf(id)).reverse().find(x => out.some(r => r.id === x && r.chain === rule.chain));
    const top = out.findIndex(r => r.chain === rule.chain);
    out.splice(before ? out.findIndex(r => r.id === before) + 1 : top < 0 ? out.length : top, 0, rule);
  }
  return out;
}
