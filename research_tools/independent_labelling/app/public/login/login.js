// Public sign-in page. Contains no research data. Sends the access code to
// /api/session, which sets an HttpOnly session cookie on success.
const form = document.getElementById('form');
const input = document.getElementById('code');
const statusEl = document.getElementById('status');
const button = document.getElementById('submit');
document.getElementById('show').addEventListener('change', (e) => {
  input.type = e.target.checked ? 'text' : 'password';
});
form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const code = input.value.trim();
  if (!code) {
    statusEl.textContent = 'Please enter your access code.';
    statusEl.className = 'status error';
    input.focus();
    return;
  }
  button.disabled = true;
  statusEl.className = 'status';
  statusEl.textContent = 'Checking…';
  try {
    const res = await fetch('/api/session', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({ code }),
    });
    if (res.ok) {
      statusEl.textContent = 'Signed in. Opening your workspace…';
      window.location.replace('/');
      return;
    }
    const msg =
      res.status === 429
        ? 'Too many attempts. Please wait a few minutes and try again.'
        : res.status === 401
          ? 'That access code was not recognised. Check it and try again.'
          : 'The service is not available right now. Please try again later.';
    statusEl.textContent = msg;
    statusEl.className = 'status error';
  } catch {
    statusEl.textContent = 'Could not reach the server. Check your connection and try again.';
    statusEl.className = 'status error';
  } finally {
    button.disabled = false;
    input.select();
  }
});
