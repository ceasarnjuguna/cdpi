// Automated accessibility checks (axe-core) on every main screen, plus a
// WCAG contrast check of the design tokens (jsdom cannot compute contrast).
import { cleanup, render, screen } from '@testing-library/react';
import axe from 'axe-core';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import { DATASET } from '../lib/dataset';
import { baseKey } from '../lib/store';
import { completeSession } from './server/helpers';
import { installMockApi } from './mockApi';

const KEY = baseKey(DATASET, 'RV-TEST-A');
beforeEach(() => {
  localStorage.clear();
  window.scrollTo = () => {};
  installMockApi('RV-TEST-A');
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

async function violations() {
  const r = await axe.run(document.body, { rules: { 'color-contrast': { enabled: false } }, resultTypes: ['violations'] });
  return r.violations.map((v) => `${v.id}: ${v.nodes.length} node(s) – ${v.help}`);
}

const SCREENS: [string, object][] = [
  ['welcome', { name: 'intro' }],
  ['about you', { name: 'identity' }],
  ['essentials', { name: 'guide' }],
  ['practice', { name: 'practice', index: 1 }],
  ['case', { name: 'case', index: 4 }],
  ['review', { name: 'review' }],
];

describe('axe-core (WCAG 2.x A/AA rules, excluding contrast)', () => {
  for (const [label, scr] of SCREENS) {
    it(`no violations on ${label}`, async () => {
      localStorage.setItem(KEY, JSON.stringify({ ...completeSession('RV-TEST-A'), screen: scr }));
      render(<App />);
      await screen.findByRole('heading', { level: 1 });
      expect(await violations()).toEqual([]);
    });
  }
});

// ---------------------------------------------------------------- contrast
function tokens(block: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of block.matchAll(/--([a-z0-9-]+):\s*(#[0-9a-f]{6})\s*;/gi)) out[m[1]] = m[2];
  return out;
}
function lum(hex: string): number {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
function ratio(a: string, b: string): number {
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
}

describe('token contrast (WCAG AA)', () => {
  const css = readFileSync(join(__dirname, '..', 'styles.css'), 'utf8');
  const light = tokens(css.slice(css.indexOf(":root[data-theme='light']"), css.indexOf(":root[data-theme='dark']")));
  const dark = tokens(css.slice(css.indexOf(":root[data-theme='dark']"), css.indexOf('@media (prefers-color-scheme: dark)')));
  const PAIRS: [string, string, number][] = [
    ['text', 'bg', 4.5], ['text', 'surface', 4.5], ['muted', 'surface', 4.5], ['muted', 'bg', 4.5], ['muted', 'surface-2', 4.5],
    ['accent', 'surface', 4.5], ['accent-ink', 'accent', 4.5], ['accent', 'accent-soft', 4.5],
    ['onprem', 'onprem-soft', 4.5], ['cloud', 'cloud-soft', 4.5], ['ok', 'ok-soft', 4.5], ['warn', 'warn-soft', 4.5],
    ['danger', 'surface', 4.5], ['tok-addr', 'code-bg', 4.5], ['tok-port', 'code-bg', 4.5], ['tok-mask', 'code-bg', 4.5],
    ['text', 'sel', 4.5], ['tok-addr', 'sel', 4.5],
  ];
  for (const [theme, t] of [['light', light], ['dark', dark]] as const) {
    it(`${theme} theme meets 4.5:1 for every text/background pair`, () => {
      const fails = PAIRS.filter(([f, b, min]) => ratio(t[f], t[b]) < min).map(([f, b]) => `${f} on ${b}: ${ratio(t[f], t[b]).toFixed(2)}`);
      expect(fails).toEqual([]);
    });
  }
});
