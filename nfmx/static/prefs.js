// SPDX-License-Identifier: GPL-3.0-or-later
// What this browser remembers: theme, density and how the pages were left.
import { button, h, icon, put, store } from './ui.js';

const KEY = 'nfmx-prefs', THEME = 'nfmx-theme', area = () => localStorage;
export const prefs = { density: 'roomy', dots: true, start: 'rules', grouped: false, view: 'list', names: true, noOffer: false };
try { Object.assign(prefs, JSON.parse(store(area, KEY) || '{}')); } catch { /* the defaults */ }

const apply = () => { document.documentElement.dataset.density = prefs.density; };
export function setPref(key, value) {
  prefs[key] = value;
  store(area, KEY, JSON.stringify(prefs));
  apply();
}
apply();

const THEMES = {
  system: ['System theme', 'M3 5h18v11H3zM9 20h6M12 16v4'],
  light: ['Light theme', 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.4 1.4M17.6 17.6 19 19M5 19l1.4-1.4M17.6 6.4 19 5'],
  dark: ['Dark theme', 'M20 14.5A8.5 8.5 0 1 1 9.5 4a7 7 0 0 0 10.5 10.5z'],
};
const controls = new Set();
function drawThemes() {
  const root = document.documentElement, current = root.dataset.theme || 'system';
  const pick = key => {
    if (key === 'system') delete root.dataset.theme;
    else root.dataset.theme = key;
    store(area, THEME, key === 'system' ? '' : key);
    drawThemes();
  };
  for (const entry of controls) {
    const [el, words] = entry;
    if (!el.isConnected) { controls.delete(entry); continue; }
    put(el, Object.entries(THEMES).map(([key, [label, path]]) =>
      button(words ? label.split(' ')[0] : icon(path), () => pick(key), { title: label, 'aria-label': label, 'aria-pressed': String(key === current) })));
  }
}
export function themeControl(el = h('div', { cls: 'seg', role: 'group', 'aria-label': 'Theme' }), words = false) {
  controls.add([el, words]);
  queueMicrotask(drawThemes);
  return el;
}
