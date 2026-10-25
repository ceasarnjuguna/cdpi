// Smoke tests: boot, integrity, server-bound identity, offline fallback, gating.
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import { DATASET } from '../lib/dataset';
import { baseKey, LAST_REVIEWER_KEY } from '../lib/store';
import { installMockApi } from './mockApi';

beforeEach(() => {
  localStorage.clear();
  window.scrollTo = () => {};
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('App', () => {
  it('boots to a warm welcome after the integrity check', async () => {
    installMockApi();
    render(<App />);
    expect(await screen.findByRole('heading', { level: 1, name: /Thank you for helping with this research/i })).toBeTruthy();
    expect(screen.getByText(/Nothing is sent until you press Submit/)).toBeTruthy();
    expect(screen.getByText(/About 2–3 hours/)).toBeTruthy();
    expect(screen.getByText(/not a scored test/)).toBeTruthy();
    expect(screen.getByText(/across several sittings/)).toBeTruthy();
    expect(screen.queryByText(/no right answers/)).toBeNull();
    expect(screen.queryByText(/Most people/)).toBeNull();
    expect(screen.getAllByText(/RUBRIC-v1.0/).length).toBeGreaterThan(0);
  });

  it('shows the server-configured deadline, and nothing when none is configured', async () => {
    const api = installMockApi();
    api.deadline = '2026-12-01T23:59:00Z';
    render(<App />);
    expect(await screen.findByText(/Please submit by .*2026/)).toBeTruthy();
    cleanup();
    installMockApi();
    render(<App />);
    await screen.findByRole('heading', { level: 1, name: /Thank you for helping/ });
    expect(screen.queryByText(/Please submit by/)).toBeNull();
  });

  it('uses the server-bound pseudonym for storage and display', async () => {
    installMockApi('RV-TEST-B');
    render(<App />);
    await screen.findByRole('heading', { level: 1 });
    expect(screen.getByText(/Reviewer RV-TEST-B/)).toBeTruthy();
    expect(localStorage.getItem(baseKey(DATASET, 'RV-TEST-B'))).toBeTruthy();
    expect(JSON.parse(localStorage.getItem(baseKey(DATASET, 'RV-TEST-B'))!).reviewer_code).toBe('RV-TEST-B');
  });

  it('keeps working offline with the last identity if the server is unreachable', async () => {
    localStorage.setItem(LAST_REVIEWER_KEY, 'RV-TEST-A');
    vi.stubGlobal('fetch', vi.fn(async () => Promise.reject(new TypeError('offline'))));
    render(<App />);
    expect(await screen.findByRole('heading', { level: 1, name: /Thank you for helping/ })).toBeTruthy();
    expect(screen.getByText('Offline')).toBeTruthy();
  });

  it('does not open research cases before declarations and practice', async () => {
    installMockApi();
    localStorage.setItem(baseKey(DATASET, 'RV-TEST-A'), JSON.stringify({ ...JSON.parse('{}') }));
    localStorage.clear();
    render(<App />);
    await screen.findByRole('heading', { level: 1 });
    const key = baseKey(DATASET, 'RV-TEST-A');
    const s = JSON.parse(localStorage.getItem(key)!);
    s.screen = { name: 'case', index: 0 };
    localStorage.setItem(key, JSON.stringify(s));
    cleanup();
    render(<App />);
    expect(await screen.findByRole('heading', { level: 1, name: /Finish getting started first/i })).toBeTruthy();
  });
});
