// SPDX-License-Identifier: GPL-3.0-or-later
// The dialogs that edit a rule.
import { $, alertLine, ask, box, button, check, clone, closeDialog, field, h, openDialog, select, soft, text, words } from './ui.js';
import { api } from './api.js';
import { app, minutes, placeFor, presetOf, setDraft } from './state.js';

const ACTIONS = { accept: 'Allow', drop: 'Drop: ignore silently', reject: 'Reject: answer no', watch: 'Watch: log and go on' };
const FAMILIES = { any: 'IPv4 and IPv6', ipv4: 'IPv4 only', ipv6: 'IPv6 only' };
const PROTOCOLS = { any: 'Any', tcp: 'TCP', udp: 'UDP', 'tcp+udp': 'TCP and UDP' };
const BLANK = { id: '', name: '', enabled: true, iif: 'any', oif: 'any', family: 'any', src: [], dst: [], proto: 'tcp', sports: [], dports: [],
  published: false, action: 'drop', log: true };

export const newId = () => 'u' + crypto.getRandomValues(new Uint32Array(1))[0].toString(36).padStart(4, '0');
const zonesHelp = () => 'Addresses or zones: ' + Object.keys(app.draft.zones).join(', ');
const close = () => $('dlg').close();
const list = (values, placeholder) => text(values.join(', '), placeholder);

export function editRule(rule, chain) {
  const isNew = !rule, r = rule || { ...BLANK, chain, iif: chain === 'input' ? 'uplink' : 'any' };
  const groups = { any: 'Anything', ...Object.fromEntries(Object.keys(app.draft.interfaces).map(k => [k, k])) };
  const f = {
    name: h('input', { value: r.name, maxlength: '60', placeholder: 'What this rule is for' }),
    action: select(ACTIONS, r.action), family: select(FAMILIES, r.family), proto: select(PROTOCOLS, r.proto),
    iif: select(groups, r.iif), oif: select(groups, r.oif),
  };
  const lists = { dports: list(r.dports, 'All'), src: list(r.src, 'Anyone'), dst: list(r.dst, 'Anywhere'), sports: list(r.sports, 'Usually empty') };
  const boxes = { log: box(r.log), published: box(r.published), enabled: box(r.enabled) };
  const err = alertLine();

  const save = async event => {
    event.preventDefault();
    const edited = { ...r, id: r.id || newId() };
    for (const key in f) edited[key] = f[key].value;
    for (const key in lists) edited[key] = words(lists[key].value);
    for (const key in boxes) edited[key] = boxes[key].checked;
    const ruleset = clone(app.draft), at = ruleset.rules.findIndex(x => x.id === edited.id);
    if (at >= 0) ruleset.rules[at] = edited;
    else ruleset.rules.splice(placeFor(ruleset.rules, edited.chain), 0, edited);
    try {
      const clean = (await api('check', { ruleset })).ruleset;
      close();
      setDraft(clean);
    } catch (e) { err.textContent = e.message; }
  };
  const remove = () => {
    close();
    setDraft({ ...app.draft, rules: app.draft.rules.filter(x => x.id !== r.id) });
  };

  openDialog(h('form', { onsubmit: save }, h('h2', {}, isNew ? 'Add rule' : 'Edit rule'),
    h('div', { cls: 'form' }, field('Name', f.name, null, 'wide'), field('Action', f.action), field('IP version', f.family),
      field('Protocol', f.proto), field('Ports', lists.dports, '443 or 8000-8010'), field('From', lists.src, zonesHelp()), field('To', lists.dst),
      r.chain !== 'output' ? field('Arrives on', f.iif) : null, r.chain !== 'input' ? field('Leaves through', f.oif) : null,
      field('Source ports', lists.sports), check(boxes.log, 'Log matching packets'),
      r.chain === 'forward' ? check(boxes.published, 'Only redirected ports, such as published container ports') : null, check(boxes.enabled, 'Rule is on')),
    isNew ? soft('The new rule goes first on the line, below the ready-made rules at the top. Move it if you need to.') : null, err,
    h('div', { cls: 'acts' }, h('button', { cls: 'primary' }, isNew ? 'Add rule' : 'Save'), button('Cancel', close),
      isNew ? null : button('Delete', remove, { cls: 'danger end' }))));
}

// A ready-made rule: what it matches is fixed, the rest is yours. Turning it off or deleting it asks first.
export function editPreset(rule) {
  const p = presetOf(rule.id), on = box(rule.enabled), log = box(rule.log), err = alertLine();
  const name = h('input', { value: rule.name, maxlength: '60', placeholder: p.name }), src = list(rule.src || [], 'Anyone');

  const apply = async (rules, losing) => {
    try {
      const clean = (await api('check', { ruleset: { ...app.draft, rules } })).ruleset;
      await closeDialog();             // the same dialog asks again below
      const risk = ['Without “' + p.name + '”, ' + p.risk + '.', 'The trial undoes itself after ' + minutes() + ', but some problems show up later.'];
      if (!losing || await ask(losing, risk, losing.startsWith('Delete') ? 'Delete' : 'Turn it off')) setDraft(clean);
    } catch (e) { err.textContent = e.message; }
  };
  const save = event => {
    event.preventDefault();
    const edited = { ...rule, name: name.value, enabled: on.checked, log: p.loggable && log.checked, src: rule.id === 'ping' ? words(src.value) : [] };
    apply(app.draft.rules.map(r => r.id === rule.id ? edited : r), rule.enabled && !on.checked ? 'Turn off a ready-made rule?' : '');
  };
  const remove = () => apply(app.draft.rules.filter(r => r.id !== rule.id), 'Delete “' + rule.name + '”?');

  openDialog(h('form', { onsubmit: save }, h('h2', {}, rule.name),
    h('p', { cls: 'attn' }, h('b', {}, 'Ready-made rule: '), 'it matches ' + p.what + '. Without it, ' + p.risk + '. You can bring it back from the bottom of Rules.'),
    h('div', { cls: 'form' }, field('Name', name, null, 'wide'), rule.id === 'ping' ? field('From', src, zonesHelp(), 'wide') : null, check(on, 'Rule is on'),
      p.loggable ? check(log, 'Log matching packets') : null),
    rule.id === 'admin' ? soft('Who can enter and on which ports is in ', h('a', { href: '#settings', onclick: close }, 'Settings'), '.') : null, err,
    h('div', { cls: 'acts' }, h('button', { cls: 'primary' }, 'Save'), button('Cancel', close), button('Delete', remove, { cls: 'danger end' }))));
}
