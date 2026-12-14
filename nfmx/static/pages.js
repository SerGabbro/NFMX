// SPDX-License-Identifier: GPL-3.0-or-later
// The other pages: packet tester, analysis, every rule, history, help.
import { $, box, button, check, clone, complain, dot, field, h, plural, put, select, soft, text, title } from './ui.js';
import { api } from './api.js';
import { app, CHAINS, decidedBy, DONE, locked, ruleName, setDraft, shown, VERB } from './state.js';
import { newId } from './editor.js';
import { run, sentence } from './rules.js';

async function load(heading, lead, request) {        // a page that asks the machine first
  const here = app.page, body = h('div', {}, soft('Checking…'));
  put($('page'), title(heading, lead), body);
  try {
    const data = await request();
    return app.page === here && body.isConnected ? [data, body] : [];
  } catch (e) {
    put(body, h('p', { cls: 'err' }, e.message));
    return [];
  }
}

// ---------------------------------------------------------- packet tester
let packet = { chain: 'input', iif: 'uplink', oif: '', src: '198.51.100.7', dst: '192.0.2.1', proto: 'tcp', dport: '443', published: false };

export function pageTest() {
  const groups = { '': 'Other', ...Object.fromEntries(Object.keys(shown().interfaces).map(k => [k, k])) };
  const f = { chain: select(CHAINS, packet.chain), iif: select(groups, packet.iif), oif: select(groups, packet.oif),
    proto: select({ tcp: 'TCP', udp: 'UDP', icmp: 'Ping' }, packet.proto), src: text(packet.src), dst: text(packet.dst),
    dport: h('input', { value: packet.dport, inputmode: 'numeric' }) };
  const published = box(packet.published), out = h('div', { 'aria-live': 'polite' });

  const show = () => {
    const { rule, name, action, steps, packet: tested } = app.test;
    put(out, h('p', { cls: 'verdict' }, h('span', { cls: 'verb ' + action }, VERB[action]), ' ' + decidedBy(rule, name)),
      steps.length ? [soft('Rules passed on the way:'), h('ol', { cls: 'steps' }, steps.map(s => h('li', {}, h('b', {}, ruleName(s.id)), ': ' + s.why)))]
        : soft('The first rule decided.'),
      button('Show on the line', () => { app.view = tested.chain; location.hash = 'rules'; setTimeout(run, 250, rule); }));
  };
  const send = async event => {
    event.preventDefault();
    packet = { ...Object.fromEntries(Object.entries(f).map(([key, input]) => [key, input.value])), published: published.checked };
    try {
      app.test = await api('simulate', { ruleset: shown(), packet });
      show();
    } catch (e) {
      app.test = null;
      put(out, h('p', { cls: 'err' }, e.message));
    }
  };
  put($('page'), title('Test a packet', 'Describe a new connection and see which rule decides, in your draft too. Nothing is sent on the network.'),
    h('div', { cls: 'split' }, h('form', { onsubmit: send },
      h('div', { cls: 'form' }, field('Direction', f.chain, null, 'wide'), field('From address', f.src, null, 'wide'), field('To address', f.dst, null, 'wide'),
        field('Protocol', f.proto), field('Port', f.dport), field('Arrives on', f.iif), field('Leaves through', f.oif), check(published, 'Redirected port')),
      h('div', { cls: 'acts' }, h('button', { cls: 'primary' }, 'Test'))), out));
  if (app.test) show();
}

// --------------------------------------------------------------- analysis
async function addRules(list) {        // before any final drop of the same direction, so that they can match
  const ruleset = clone(app.draft);
  for (const rule of list) {
    const taken = ruleset.rules.some(r => r.id === rule.id) || rule.id.length > 12;
    const wall = ruleset.rules.findIndex(r => r.chain === rule.chain && !r.preset && ['drop', 'reject'].includes(r.action));
    ruleset.rules.splice(wall < 0 ? ruleset.rules.length : wall, 0, { ...rule, id: taken ? newId() : rule.id });
  }
  try { setDraft((await api('check', { ruleset })).ruleset); } catch (e) { complain(e); }
}

function exposureCell(answer, internet) {
  if (!answer) return h('td', {}, h('span', { cls: 'no' }, 'not listening'));
  const open = answer.action === 'accept';
  return h('td', {}, h('span', { cls: open ? (internet ? 'open' : 'yes') : 'no', title: 'Decided by: ' + answer.name }, DONE[answer.action]));
}

const LEVEL = { error: 'drop', warn: 'reject', info: '' };
export async function pageAnalysis() {
  const [found, body] = await load('Analysis', 'Problems in the rules, and who could reach each program that is listening now.', () => api('analyze', { ruleset: shown() }));
  if (!found) return;
  const add = (label, rules) => button(label, () => addRules(rules), { disabled: locked() });
  put(body, h('h2', {}, 'Findings'),
    found.findings.length ? h('ul', { cls: 'list find' }, found.findings.map(f => h('li', {}, dot(LEVEL[f.level]), h('div', {}, f.text)))) : soft('No problems found in these rules.'),
    found.suggestions.length ? [h('h2', {}, 'Suggested rules'), soft('Programs that are listening but would not answer. Add only those that other devices need.'),
      h('ul', { cls: 'list' }, found.suggestions.map(r => h('li', {}, dot(), h('div', {}, r.name, h('div', { cls: 'soft' }, 'Allow' + sentence(r))), add('Add', [r])))),
      h('p', {}, add('Add all', found.suggestions))] : null,
    h('h2', {}, 'Who can get in'),
    h('div', { cls: 'scroll' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Port', 'Program', 'Local network', 'Internet, IPv4', 'Internet, IPv6'].map(t => h('th', {}, t)))),
      h('tbody', {}, found.exposure.map(r => h('tr', {}, h('td', {}, r.port + ' ' + r.proto), h('td', {}, r.process),
        exposureCell(r.local), exposureCell(r.inet4, true), exposureCell(r.inet6, true)))))),
    soft('The internet columns assume the router lets the traffic in.'), button('Check again', pageAnalysis));
}

// -------------------------------------------------------------- every rule
const HOOKS = { ingress: 'On the network card', prerouting: 'On arrival', input: 'To this machine', forward: 'Through this machine',
  output: 'From this machine', postrouting: 'Before leaving', egress: 'Leaving the network card' };

export async function pageAll() {
  const [all, body] = await load('All rules', 'Every rule in the kernel, from any program, in the order packets meet them. Read only.', () => api('all', {}));
  if (!all) return;
  const table = c => c.family + ' ' + c.table, path = c => table(c) + ' ' + c.name, byPath = new Map(all.chains.map(c => [path(c), c]));

  const lines = (chain, seen) => chain.rules.length ? h('ol', { cls: 'raw' }, chain.rules.map(rule => {
    const name = /\b(?:jump|goto) ([^\s"]+)(?: comment .*)?$/.exec(rule)?.[1], key = table(chain) + ' ' + name, target = name && byPath.get(key);
    return h('li', {}, rule, target && !seen.includes(key)
      ? h('details', {}, h('summary', {}, name + ' (' + target.rules.length + ')'), lines(target, [...seen, key])) : null);
  })) : soft('No rules.');
  const block = chain => {
    const ours = chain.table === 'nfmx';
    return h('details', { cls: 'chain' + (ours ? ' ours' : '') }, h('summary', {}, h('b', {}, ours ? 'NFMX' : path(chain)),
      h('span', { cls: 'soft' }, ', ' + plural(chain.rules.length, 'rule') + ', priority ' + chain.prio + (chain.policy ? ', otherwise ' + chain.policy : ''))),
    lines(chain, [path(chain)]));
  };
  const used = Object.keys(HOOKS).filter(hook => all.chains.some(c => c.hook === hook));
  put(body,
    all.legacy.length ? h('p', { cls: 'err' }, 'Old-style iptables tables also exist and cannot be shown here: ' + all.legacy.join(', ') + '. Use iptables-legacy-save.') : null,
    used.length ? used.map(hook => [h('h2', {}, HOOKS[hook]), all.chains.filter(c => c.hook === hook).sort((a, b) => a.prio - b.prio).map(block)])
      : soft('There are no rules on this system.'));
}

// ----------------------------------------------------------------- history
export async function pageHistory() {
  const [history, body] = await load('History', 'Who changed what, and the versions you can go back to.', () => api('history', {}));
  if (!history) return;
  const when = ts => h('time', {}, new Date(ts * 1000).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' }));
  const restore = async rev => {
    try {
      const { ruleset } = await api('revision', { rev });
      location.hash = 'rules';
      setDraft(ruleset);
    } catch (e) { complain(e); }
  };
  const version = ({ rev, who, ts }) => {
    const current = rev === app.server.rev;
    return h('li', {}, dot(current ? 'accept' : ''), h('div', {}, 'Version ' + rev + (current ? ', current' : ''), h('div', { cls: 'soft' }, 'by ' + who + ', ', when(ts))),
      button('Load as draft', () => restore(rev), { disabled: locked() || current }));
  };
  put(body, h('h2', {}, 'Confirmed versions'),
    history.revisions.length ? h('ul', { cls: 'list' }, history.revisions.slice(0, 12).map(version)) : soft('None yet. Keep a trial to store the first one.'),
    h('h2', {}, 'Activity'),
    h('ul', { cls: 'list' }, history.audit.map(a => h('li', {}, dot(), h('div', {}, a.who + ': ' + a.what, a.detail ? h('div', { cls: 'soft' }, a.detail) : null), when(a.ts)))));
}

// -------------------------------------------------------------------- help
export function pageHelp() {
  const body = h('div', { cls: 'help' });
  body.append($('help').content.cloneNode(true));
  const sections = [...body.querySelectorAll('section')], none = h('p', { cls: 'soft', hidden: true }, 'Nothing found. Try a shorter word.');
  const look = () => {
    const word = q.value.trim().toLowerCase();
    for (const s of sections) s.hidden = word !== '' && !s.textContent.toLowerCase().includes(word);
    none.hidden = sections.some(s => !s.hidden);
  };
  const q = h('input', { type: 'search', placeholder: 'Search help', 'aria-label': 'Search help', oninput: look });
  put($('page'), title('Help'), h('div', { cls: 'help' }, h('p', {}, q),
    h('div', { cls: 'toc' }, sections.map(s => h('a', { href: '#' + s.id }, s.querySelector('h2').textContent)))), none, body);
}
