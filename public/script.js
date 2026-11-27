'use strict';

const els = {
  input: document.getElementById('password'),
  toggle: document.getElementById('toggle'),
  meter: document.getElementById('meter'),
  label: document.getElementById('label'),
  score: document.getElementById('score'),
  length: document.getElementById('stat-length'),
  bits: document.getElementById('stat-bits'),
  crack: document.getElementById('stat-crack'),
  checks: document.getElementById('checks'),
  suggestions: document.getElementById('suggestions'),
  error: document.getElementById('error'),
  generate: document.getElementById('generate'),
};

let debounceTimer;
let latestRequest = 0;

// ---------- Talking to the Node.js server ----------

async function checkPassword(password) {
  const requestId = ++latestRequest;
  try {
    const res = await fetch('/api/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Something went wrong.');
    if (requestId !== latestRequest) return; // a newer keystroke is already in flight
    hideError();
    render(data);
  } catch (err) {
    if (requestId !== latestRequest) return;
    showError(
      err instanceof TypeError
        ? 'Cannot reach the server. Start it with "npm start" and open http://localhost:3000.'
        : err.message
    );
  }
}

async function generatePassword() {
  try {
    const res = await fetch('/api/generate');
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Something went wrong.');
    els.input.value = data.password;
    setVisible(true);
    checkPassword(data.password);
  } catch (err) {
    showError(
      err instanceof TypeError
        ? 'Cannot reach the server. Start it with "npm start" and open http://localhost:3000.'
        : err.message
    );
  }
}

// ---------- Rendering ----------

function render(data) {
  els.meter.className = 'meter ' + (data.level === -1 ? 'lvl-none' : 'lvl-' + data.level);
  els.label.textContent = data.label;
  els.score.textContent = data.level === -1 ? '' : data.score + ' / 100';
  els.length.textContent = data.length;
  els.bits.textContent = data.bits + ' bits';
  els.crack.textContent = data.crackTime || '-';

  els.checks.replaceChildren(
    ...data.checks.map((check) => {
      const li = document.createElement('li');
      li.className = check.met ? 'met' : '';

      const icon = document.createElement('span');
      icon.className = 'icon';
      icon.setAttribute('aria-hidden', 'true');
      icon.textContent = check.met ? '\u2713' : '';

      const text = document.createElement('span');
      text.textContent = check.label;

      const state = document.createElement('span');
      state.className = 'sr-only';
      state.textContent = check.met ? ' (met)' : ' (not met)';

      li.append(icon, text, state);
      return li;
    })
  );

  const items = data.suggestions.length ? data.suggestions : ['Start typing to get suggestions.'];
  els.suggestions.replaceChildren(
    ...items.map((message) => {
      const li = document.createElement('li');
      if (!data.suggestions.length) li.className = 'empty';
      li.textContent = message;
      return li;
    })
  );
}

function showError(message) {
  els.error.textContent = message;
  els.error.hidden = false;
}

function hideError() {
  els.error.hidden = true;
}

function setVisible(visible) {
  els.input.type = visible ? 'text' : 'password';
  els.toggle.textContent = visible ? 'Hide' : 'Show';
  els.toggle.setAttribute('aria-pressed', String(visible));
}

// ---------- Events ----------

els.input.addEventListener('input', () => {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => checkPassword(els.input.value), 150);
});

els.toggle.addEventListener('click', () => {
  setVisible(els.input.type === 'password');
  els.input.focus();
});

els.generate.addEventListener('click', generatePassword);

// Load the empty state (requirements list) on page load.
checkPassword('');
