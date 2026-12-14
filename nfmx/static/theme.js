// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';   // runs before the page is drawn, so the chosen theme and density never flash
(() => {
  const root = document.documentElement.dataset;
  try {
    const t = localStorage.getItem('nfmx-theme');
    if (t === 'light' || t === 'dark') root.theme = t;
    root.density = JSON.parse(localStorage.getItem('nfmx-prefs') || '{}').density || 'roomy';
  } catch (_) { /* storage blocked */ }
})();
