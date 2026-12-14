// SPDX-License-Identifier: GPL-3.0-or-later
// How a logged packet is shown, in Monitor and inside every panel that lists packets.
import { $, alertLine, button, field, h, openDialog, select } from './ui.js';
import { api } from './api.js';
import { app, CHAINS, DONE, names, ruleName, shown, VERB } from './state.js';
import { prefs } from './prefs.js';
import { editTag, tagChip, tagOf } from './tags.js';

const USES = {                         // standard protocols only, no products: a hint, not proof. Everything else is for tags
  'tcp 21': 'FTP', 'tcp 22': 'SSH', 'tcp 23': 'Telnet', 'tcp 25': 'mail (SMTP)', 'tcp 53': 'DNS', 'tcp 80': 'web', 'tcp 139': 'file sharing (SMB)',
  'tcp 443': 'web', 'tcp 445': 'file sharing (SMB)', 'tcp 853': 'encrypted DNS', 'tcp 1883': 'MQTT', 'tcp 3389': 'remote desktop', 'tcp 5900': 'remote desktop (VNC)',
  'udp 53': 'DNS', 'udp 67': 'asking for an address (DHCP)', 'udp 123': 'clock (NTP)', 'udp 137': 'names (NetBIOS)', 'udp 138': 'announcements (NetBIOS)',
  'udp 161': 'SNMP', 'udp 443': 'web (QUIC)', 'udp 547': 'asking for an address (DHCPv6)', 'udp 853': 'encrypted DNS', 'udp 1900': 'device discovery (SSDP)',
  'udp 3702': 'device discovery (WS-Discovery)', 'udp 5353': 'device discovery (mDNS)', 'udp 5355': 'local names (LLMNR)',
};
const useOf = e => USES[e.proto + ' ' + e.dport];
export const clock = ts => new Date(ts * 1000).toLocaleTimeString('en-GB');
export const full = ts => new Date(ts * 1000).toLocaleString('en-GB');

const hasOr = text => /(^|[\s)])(or|\|\|)([\s(]|$)/i.test(text);
export function both(left, right) {
  if (!left || !right || left.split(' and ').includes(right)) return left || right;
  return (hasOr(left) ? '(' + left + ')' : left) + ' and ' + right;
}
const protocolTerm = p => ['tcp', 'udp', 'icmp', 'igmp'].includes(p) ? p : 'ip.proto == ' + p;
export const portTerm = (proto, port) => ['tcp', 'udp'].includes(proto) && port != null ? proto + '.dstport == ' + port : protocolTerm(proto);
export const tagTerm = id => 'tag == ' + (id ?? 'none');
// an address, or its name when names are shown: then a click filters by the name, which follows the device to a new address
const quoted = text => /^[\w.-]+$/.test(text) ? text : '"' + text.replace(/"/g, '') + '"';
export function who(ip, side) {
  const name = prefs.names && names[ip], [byIp, byName] = { src: ['ip.src', 'ip.src_host'], dst: ['ip.dst', 'ip.dst_host'] }[side] || ['ip.addr', 'ip.host'];
  if (!name) return chip(ip, byIp + ' == ' + ip);
  const term = byName + ' == ' + quoted(name);
  return button(name, e => app.filterBy(e.shiftKey ? '!(' + term + ')' : term), { cls: 'link', title: ip + '\nClick: ' + term + '\nShift+click: exclude it' });
}
export const label = ip => prefs.names && names[ip] ? names[ip] : ip;

export const chip = (label, term, cls = 'link') => button(label, e => app.filterBy(e.shiftKey ? '!(' + term + ')' : term),
  { cls, title: 'Click: ' + term + '\nShift+click: exclude it' });

export function broadcasts() {         // the last address of each IPv4 network in the zones
  const out = new Set(['255.255.255.255']);
  for (const net of Object.values(shown().zones).flat()) {
    const [, address, bits] = /^([\d.]+)\/(\d+)$/.exec(net) || [];
    if (!address || bits < 16 || bits > 30) continue;
    const number = address.split('.').reduce((n, byte) => n * 256 + Number(byte), 0);
    const last = number - number % 2 ** (32 - bits) + 2 ** (32 - bits) - 1;
    out.add([24, 16, 8, 0].map(shift => last >>> shift & 255).join('.'));
  }
  return out;
}
function hearers(e, everyone) {
  if (everyone.has(e.dst)) return 'everyone on the network';
  if (/^(22[4-9]|23\d)\.|^ff/.test(e.dst)) return 'any device listening';
  return e.hook === 'input' ? 'this machine' : '';
}

export function bundle(list) {         // the same packet again and again becomes one line
  const groups = new Map();
  for (const e of list) {
    const key = [e.action, e.rule, e.hook, e.iif, e.oif, e.proto, e.src, e.dst, e.dport].join(' '), group = groups.get(key);
    if (group) { group.n++; group.from = e.ts; } else groups.set(key, { e, n: 1, from: e.ts, key });
  }
  return [...groups.values()];
}
export const single = list => list.map(e => ({ e, n: 1, from: e.ts, key: e.id }));

function likeThis(e, inRule) {         // a tag for packets of this kind; inside a rule, a tag of that rule
  return { name: useOf(e) || '', filter: e.dport == null ? protocolTerm(e.proto) : e.proto + '.dstport == ' + e.dport, rules: inRule ? [e.rule] : [] };
}

function nameDevice(ips) {       // a name of your own for an address; it wins over reverse DNS
  const custom = { ...app.server.names.custom }, err = alertLine();
  const address = select(Object.fromEntries(ips.map(ip => [ip, ip])), ips[0]);
  const name = h('input', { value: custom[ips[0]] || names[ips[0]] || '', maxlength: '60', placeholder: 'Printer, Living room TV…' });
  address.addEventListener('change', () => { name.value = custom[address.value] || names[address.value] || ''; });
  const save = async (event, remove) => {
    event?.preventDefault();
    const next = { ...custom };
    if (remove) delete next[address.value]; else next[address.value] = name.value;
    try {
      app.server = await api('names', { custom: next });
      if (remove) delete names[address.value]; else names[address.value] = name.value.trim();
      $('dlg').close();
      app.draw();
    } catch (e) { err.textContent = e.message; }
  };
  openDialog(h('form', { onsubmit: save }, h('h2', {}, 'Name a device'),
    h('div', { cls: 'form' }, field('Address', address, null, 'wide'), field('Name', name, 'Shown instead of the address, and used in filters such as ip.host == name.', 'wide')), err,
    h('div', { cls: 'acts' }, h('button', { cls: 'primary' }, 'Save'), button('Cancel', () => $('dlg').close()),
      button('Remove the name', event => save(event, true), { cls: 'danger end', disabled: !ips.some(ip => ip in custom) }))));
}

function details({ e, n, from }, inRule) {
  const at = (ip, port) => (names[ip] ? ip + ' (' + names[ip] + ')' : ip) + (port == null ? '' : ', port ' + port), tag = tagOf(e.tag);
  const lines = { Time: n > 1 ? full(from) + ' to ' + full(e.ts) : full(e.ts), From: at(e.src, e.sport), To: at(e.dst, e.dport),
    Protocol: e.proto.toUpperCase() + ' over IPv' + e.fam, Interface: [e.iif, e.oif].filter(Boolean).join(' to ') || 'unknown', Direction: CHAINS[e.hook] || e.hook,
    Rule: ruleName(e.rule) };
  return h('div', { cls: 'inside' },
    h('dl', { cls: 'facts' }, Object.entries(lines).map(([term, value]) => [h('dt', {}, term), h('dd', {}, value)])),
    h('div', { cls: 'acts' }, tag ? button('Edit tag', () => editTag(tag)) : button('Tag packets like this', () => editTag(null, likeThis(e, inRule))),
      button('Name a device', () => nameDevice([e.src, e.dst].filter(ip => !/^(22[4-9]|23\d)\.|^ff|^255\./.test(ip))))));
}

const opened = new Set();
export function packetRow(row, everyone = broadcasts(), { tag = true, where = '' } = {}) {
  const { e, n, from } = row, audience = hearers(e, everyone), use = useOf(e), key = where + row.key;
  const box = h('details', { cls: 'packet', open: opened.has(key) },
    h('summary', {}, h('span', { cls: 'dot ' + e.action, title: VERB[e.action] || e.action }),
      h('div', { cls: 'line' }, who(e.src, 'src'), ' to ', who(e.dst, 'dst'), audience ? h('span', { cls: 'soft' }, ' (' + audience + ')') : null,
        e.dport == null ? null : [', port ', chip(String(e.dport), portTerm(e.proto, e.dport))], use ? [' ', h('span', { cls: 'use' }, use)] : null,
        h('div', { cls: 'soft' }, chip(e.proto.toUpperCase(), protocolTerm(e.proto)), ' over ', chip('IPv' + e.fam, 'ip.version == ' + e.fam), ', ',
          [e.iif, e.oif].filter(Boolean).join(' to ') || 'unknown interface', ', ' + (DONE[e.action] || e.action) + ' ',
          e.rule === 'default' ? chip('because no rule matched', 'rule == default') : ['by ', chip('“' + ruleName(e.rule) + '”', 'rule == ' + e.rule)])),
      tag && e.tag ? tagChip(e.tag, chip) : h('span'),
      h('div', { cls: 'when' }, n > 1 ? h('b', {}, n + ' times') : null, h('time', { title: full(from) + (n > 1 ? ' to ' + full(e.ts) : '') }, clock(e.ts)))));
  const fill = () => { if (box.open && box.children.length < 2) box.append(details(row, where.startsWith('rule == '))); };
  box.addEventListener('toggle', () => {
    if (box.open) opened.add(key); else opened.delete(key);
    fill();
  });
  fill();
  return h('li', {}, box);
}
