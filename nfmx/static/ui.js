// SPDX-License-Identifier: GPL-3.0-or-later
// Small helpers to build the page. Text always goes in as text, never as HTML.
export const $ = id => document.getElementById(id);

export function put(el, ...kids) {
  el.replaceChildren(...kids.flat(9).filter(k => k != null && k !== false));
}

export function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
    else if (key in el && typeof value !== 'string') el[key] = value;
    else if (value !== false && value != null) el.setAttribute(key === 'cls' ? 'class' : key, value);
  }
  put(el, kids);
  return el;
}

const SVG = 'http://www.w3.org/2000/svg';
export function icon(path) {
  const set = (el, attrs) => { for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v); return el; };
  const svg = set(document.createElementNS(SVG, 'svg'), { viewBox: '0 0 24 24', 'aria-hidden': 'true' });
  svg.append(set(document.createElementNS(SVG, 'path'), {
    d: path, fill: 'none', stroke: 'currentColor', 'stroke-width': '1.6', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));
  return svg;
}

export const clone = value => JSON.parse(JSON.stringify(value));
export const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
export const words = text => text.split(/[\s,;]+/).filter(Boolean);
export const plural = (n, one, many = one + 's') => n.toLocaleString('en') + ' ' + (n === 1 ? one : many);

export function store(area, key, value) {       // value undefined: read. Storage can be blocked: then nothing is remembered
  try {
    if (value === undefined) return area().getItem(key) || '';
    if (value) area().setItem(key, value); else area().removeItem(key);
  } catch { /* not remembered */ }
  return '';
}

// ---------------------------------------------------------------- pieces
export const button = (label, onclick, attrs) => h('button', { type: 'button', onclick, ...attrs }, label);
export const title = (text, lead) => [h('h1', {}, text), lead ? h('p', { cls: 'lead' }, lead) : null];
export const soft = (...kids) => h('p', { cls: 'soft' }, ...kids);
export const alertLine = () => h('p', { cls: 'err', role: 'alert' });
export const dot = kind => h('span', { cls: 'dot ' + (kind || '') });

export function segments(items, current, pick, label) {
  return h('div', { cls: 'seg', role: 'group', 'aria-label': label },
    Object.entries(items).map(([key, text]) => button(text, () => pick(key), { 'aria-pressed': String(key === current) })));
}

export const field = (label, input, help, cls) => h('label', { cls: cls || '' }, h('span', {}, label), input, help ? h('small', {}, help) : null);
export const text = (value, placeholder) => h('input', { value, placeholder: placeholder || '', spellcheck: 'false' });
export const box = checked => h('input', { type: 'checkbox', checked });
export const check = (input, label) => h('label', { cls: 'check wide' }, input, label);
export function select(options, current) {
  const el = h('select', {}, Object.entries(options).map(([value, label]) => h('option', { value }, label)));
  el.value = current;
  return el;
}

// --------------------------------------------------------------- dialogs
export function openDialog(...kids) {
  put($('dlg'), kids);
  $('dlg').showModal();
}

export const closeDialog = (id = 'dlg') => new Promise(done => {
  $(id).addEventListener('close', done, { once: true });
  $(id).close();
});

export function ask(heading, lines, yes) {
  return new Promise(done => {
    let answer = false;
    $('dlg').addEventListener('close', () => done(answer), { once: true });
    openDialog(h('h2', {}, heading), lines.map(line => h('p', {}, line)), h('div', { cls: 'acts' },
      button(yes, () => { answer = true; $('dlg').close(); }, { cls: 'danger' }), button('Cancel', () => $('dlg').close())));
  });
}

export function note(message) {
  if ($('notice').textContent !== message) $('notice').textContent = message;
  $('notice').hidden = !message;
}

export function complain(error) {
  note(error.message);
  scrollTo(0, 0);
}
