// End-to-end UI walkthrough in jsdom with a mocked same-origin API.
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import { CONSENT_VERSION } from '../content/consent';
import { DATASET } from '../lib/dataset';
import { baseKey } from '../lib/store';
import { completeSession } from './server/helpers';
import { installMockApi, type MockApi } from './mockApi';

let api: MockApi;
const KEY = baseKey(DATASET, 'RV-TEST-A');
beforeEach(() => {
  localStorage.clear();
  window.scrollTo = () => {};
  api = installMockApi('RV-TEST-A');
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const click = (name: RegExp | string) => fireEvent.click(screen.getByRole('button', { name }));
const answersForm = () => screen.getByRole('form');

function fillForm(primary: RegExp, opts: { o1?: 'Yes' | 'No'; mechanism?: RegExp; aclRule?: string } = {}) {
  const form = answersForm();
  const group = (legend: RegExp) => within(form).getByRole('group', { name: legend });
  fireEvent.click(within(group(/^O1\./)).getByLabelText(opts.o1 ?? 'No'));
  if (opts.mechanism) fireEvent.click(within(group(/^How does Cisco block/)).getByLabelText(opts.mechanism));
  fireEvent.click(within(group(/^O2\./)).getByLabelText('No'));
  fireEvent.click(within(group(/^O3\./)).getByLabelText('No'));
  fireEvent.click(within(group(/^O4\./)).getByLabelText('No'));
  if (opts.aclRule) fireEvent.click(within(group(/O5\. Relevant Cisco lines/)).getByLabelText(new RegExp(`^${opts.aclRule}:`)));
  fireEvent.click(within(group(/^Primary category/)).getByLabelText(primary));
  fireEvent.click(within(group(/^How confident/)).getByLabelText(/3 Moderate/));
  fireEvent.change(within(form).getByLabelText('Your reasoning'), { target: { value: 'Explanation written by the reviewer for testing.' } });
}

async function startTo(screenName: 'identity') {
  render(<App />);
  fireEvent.click(await screen.findByRole('button', { name: /^Start/ }));
  expect(screenName).toBe('identity');
}

function agreeAll() {
  for (const cb of screen.getAllByRole('checkbox')) if (!(cb as HTMLInputElement).checked) fireEvent.click(cb);
}

describe('onboarding, practice and cases', () => {
  it('walks from welcome through practice to a research case', async () => {
    await startTo('identity');
    expect(screen.getByText('RV-TEST-A')).toBeTruthy(); // pseudonym bound by the server, not typed
    click(/Continue to the essentials/);
    expect(screen.getByRole('alert').textContent).toMatch(/tick every declaration and the consent/);
    agreeAll();
    click(/Continue to the essentials/);
    expect(screen.getByRole('heading', { level: 1, name: /essentials/i })).toBeTruthy();
    click(/Try the practice examples/);

    // Practice 1: categories locked until observations; implicit rules labelled.
    expect(screen.getByText(/Training · not part of the study/)).toBeTruthy();
    const primaryA = within(screen.getByRole('group', { name: /^Primary category/ })).getByLabelText(/^A: No B, C or D/);
    expect(primaryA.matches(':disabled')).toBe(true);
    expect(screen.getAllByText('Not written in configuration').length).toBeGreaterThan(0);
    expect(screen.getAllByText('Not a written rule').length).toBeGreaterThan(0);
    click(/Check my practice answer/);
    expect(screen.queryByText(/Worked explanation/)).toBeNull();
    fillForm(/^B: Explicit/, { o1: 'Yes', mechanism: /written deny line/, aclRule: 'R2' });
    click(/Check my practice answer/);
    expect(screen.getByRole('heading', { name: /Worked explanation/ })).toBeTruthy();
    click(/Next practice example/);
    fillForm(/^D: Cloud-permitted/, { o1: 'Yes', mechanism: /No line matches/, aclRule: 'R1' });
    click(/Check my practice answer/);
    click(/Begin the research cases/);

    // Research case: no feedback; incomplete warning; rule selection from policy lines.
    expect(screen.getByRole('heading', { level: 1, name: 'CASE-001' })).toBeTruthy();
    expect(screen.queryByText(/Worked explanation/)).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /^R3 \(.*\): mark as relevant/ }));
    expect((within(answersForm()).getByLabelText(/^R3:/) as HTMLInputElement).checked).toBe(true);
    expect(JSON.parse(localStorage.getItem(KEY)!).responses['CASE-001'].acl_rules).toEqual(['R3']);
    fireEvent.click(screen.getByRole('button', { name: /^R3 \(.*\): marked as relevant/ }));
    expect(JSON.parse(localStorage.getItem(KEY)!).responses['CASE-001'].acl_rules).toEqual([]);
    click(/Next case/);
    expect(screen.getByText(/This case isn’t complete yet/)).toBeTruthy();
    click(/Continue anyway/);
    expect(screen.getByRole('heading', { level: 1, name: 'CASE-002' })).toBeTruthy();
    click(/Previous/);
    fillForm(/^A: No B, C or D/);
    expect(screen.getAllByText('Complete').length).toBeGreaterThan(0);
  });

  it('persists the last keystroke synchronously (no timers involved)', async () => {
    await startTo('identity');
    agreeAll();
    click(/Continue to the essentials/);
    click(/Try the practice examples/);
    const box = within(answersForm()).getByLabelText('Your reasoning');
    fireEvent.change(box, { target: { value: 'typed just before closing' } });
    const saved = JSON.parse(localStorage.getItem(KEY)!);
    expect(saved.practice['PRACTICE-1'].explanation).toBe('typed just before closing');
    cleanup();
    render(<App />);
    expect(((await screen.findByLabelText('Your reasoning')) as HTMLTextAreaElement).value).toBe('typed just before closing');
  });
});

async function seedComplete(withConsent: boolean, screenState: object = { name: 'review' }) {
  const s = completeSession('RV-TEST-A');
  localStorage.setItem(KEY, JSON.stringify({ ...s, screen: screenState }));
  if (withConsent) {
    const { CONSENT_VERSION, consentText } = await import('../content/consent');
    const { sha256Hex } = await import('../lib/canonical');
    localStorage.setItem(
      `${KEY}:consent`,
      JSON.stringify({ version: CONSENT_VERSION, text_sha256: await sha256Hex(consentText()), accepted_at: '2026-10-21T09:00:00.000Z' }),
    );
  }
}

describe('review & submit', () => {
  it('requires consent, recorded separately from the response export', async () => {
    await seedComplete(false, { name: 'identity' });
    render(<App />);
    fireEvent.click(await screen.findByLabelText(/I take part voluntarily, and I agree that my completed annotations/));
    const consent = JSON.parse(localStorage.getItem(`${KEY}:consent`)!);
    expect(consent.version).toBe(CONSENT_VERSION);
    expect(consent.text_sha256).toMatch(/^[0-9a-f]{64}$/);
    const session = JSON.parse(localStorage.getItem(KEY)!);
    expect(Object.keys(session.attestation).sort()).toEqual(['attested_at', 'independent', 'local_only_understood', 'no_ai', 'no_tool_outputs']);
    fireEvent.click(screen.getByLabelText(/I take part voluntarily, and I agree that my completed annotations/));
    expect(localStorage.getItem(`${KEY}:consent`)).toBeNull();
    cleanup();
    await seedComplete(false);
    render(<App />);
    expect(((await screen.findByRole('button', { name: /Submit responses/ })) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText(/Agree to how your answers are handled/)).toBeTruthy();
  });

  it('puts a "Ready to submit" section above the case table once every case is complete', async () => {
    await seedComplete(true);
    render(<App />);
    const heading = await screen.findByRole('heading', { level: 2, name: /Ready to submit/ });
    const submitBtn = screen.getByRole('button', { name: /Submit responses/ });
    const table = screen.getByRole('region', { name: 'Your answers by case' });
    // Submit section (and its button) precede the table, which stays available for revising.
    expect(heading.compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(submitBtn.compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(submitBtn.className).toMatch(/\bprimary\b/);
    expect(within(table).getAllByRole('button', { name: /^Open/ })).toHaveLength(20);
    // "Save a backup" never competes as a primary button on this page.
    for (const b of screen.getAllByRole('button', { name: /Save a backup/ })) expect(b.className).not.toMatch(/\bprimary\b/);
  });

  it('submits exactly the stored final bytes, shows a receipt and survives a reload', async () => {
    await seedComplete(true);
    render(<App />);
    const submitBtn = await screen.findByRole('button', { name: /Submit responses/ });
    await act(async () => {
      fireEvent.click(submitBtn);
    });
    expect(await screen.findByRole('heading', { level: 1, name: /Thank you. Your review has been received/ })).toBeTruthy();
    expect(api.submitCalls).toBe(1);
    const sent = JSON.parse(api.lastSubmitBody!);
    expect(sent.consent.version).toBe(CONSENT_VERSION);
    const snapshot = JSON.parse(localStorage.getItem(`${KEY}:final`)!);
    expect(sent.export_json).toBe(snapshot.json);
    expect(JSON.parse(sent.export_json).export_type).toBe('final');
    expect(JSON.parse(sent.export_json)).not.toHaveProperty('consent'); // schema unchanged
    cleanup();
    render(<App />);
    expect(await screen.findByRole('heading', { level: 1, name: /Thank you/ })).toBeTruthy();
    expect(JSON.parse(localStorage.getItem(`${KEY}:final`)!).json).toBe(snapshot.json);
  });

  it('a failed submission keeps every answer, explains, and succeeds on retry with identical bytes', async () => {
    await seedComplete(true);
    api.submitStatus = [503, 0];
    render(<App />);
    const submitBtn = await screen.findByRole('button', { name: /Submit responses/ });
    await act(async () => {
      fireEvent.click(submitBtn);
    });
    expect(await screen.findByText(/Not submitted\./)).toBeTruthy();
    expect(screen.getAllByText(/still saved in this browser/).length).toBeGreaterThan(0);
    const firstBody = api.lastSubmitBody;
    expect(Object.keys(JSON.parse(localStorage.getItem(KEY)!).responses)).toHaveLength(20);
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Try submitting again/ }));
    });
    expect(await screen.findByText(/Could not reach the server/)).toBeTruthy();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Try submitting again/ }));
    });
    expect(await screen.findByRole('heading', { level: 1, name: /Thank you/ })).toBeTruthy();
    expect(api.lastSubmitBody).toBe(firstBody);
    expect(api.submitCalls).toBe(3);
  });

  it('locks answers once final files exist; reopening editing invalidates them', async () => {
    await seedComplete(true, { name: 'case', index: 0 });
    localStorage.setItem(
      `${KEY}:final`,
      JSON.stringify({ created_at: '2026-10-21T12:00:00.000Z', sha256: 'a'.repeat(64), json: '{}', csv: '', json_filename: 'a.json', csv_filename: 'a.csv', downloaded: {} }),
    );
    render(<App />);
    await screen.findByRole('heading', { level: 1, name: 'CASE-001' });
    expect(screen.getByText(/answers are locked/)).toBeTruthy();
    expect(within(answersForm()).getByLabelText('Your reasoning').matches(':disabled')).toBe(true);
    fireEvent.click(screen.getAllByRole('button', { name: /^Review & submit$/ })[0]);
    click(/Reopen editing to change an answer/);
    click(/^Reopen editing$/);
    expect(localStorage.getItem(`${KEY}:final`)).toBeNull();
  });

  it('redirects to sign-in when the session is missing', async () => {
    api.meStatus = 401;
    const replace = vi.fn();
    vi.stubGlobal('location', { ...window.location, replace });
    render(<App />);
    await screen.findByText(/Opening the sign-in page/);
    expect(replace).toHaveBeenCalledWith('/login/');
  });
});
