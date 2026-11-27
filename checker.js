'use strict';

const crypto = require('crypto');

// ---------- Data ----------

const COMMON_PASSWORDS = new Set([
  '123456', '1234567', '12345678', '123456789', '1234567890', '654321',
  '111111', '000000', '123123', '666666', '121212', '112233', '654321',
  'password', 'passw0rd', 'qwerty', 'qwertyuiop', 'qazwsx', 'abc123',
  'letmein', 'welcome', 'admin', 'login', 'iloveyou', 'monkey', 'dragon',
  'football', 'baseball', 'master', 'sunshine', 'princess', 'shadow',
  'superman', 'batman', 'freedom', 'whatever', 'trustno', 'hello',
  'internet', 'computer', 'michael', 'jordan', 'summer', 'winter',
]);

// Letter rows only; digit runs are caught by the sequence check.
const KEYBOARD_ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
const KEYBOARD_ALL = KEYBOARD_ROWS.concat(
  KEYBOARD_ROWS.map((row) => [...row].reverse().join(''))
);

const LEET = { '@': 'a', '4': 'a', '0': 'o', '3': 'e', '$': 's', '5': 's', '7': 't', '!': 'i' };

const LEVELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'];
const LEVEL_THRESHOLDS = [28, 45, 60, 80]; // bits of entropy
const GUESSES_PER_SECOND = 1e10; // fast offline attack on a quick hash
const MAX_LENGTH = 128;

// ---------- Helpers ----------

// Same-length variants of the lowercase password with common character swaps
// undone (p@ssw0rd -> password).
function normalizedVariants(lower) {
  const swap = (map) => [...lower].map((c) => map[c] || c).join('');
  return [
    lower,
    swap(LEET),
    swap({ ...LEET, '1': 'i' }),
    swap({ ...LEET, '1': 'l' }),
  ];
}

function isCommon(password) {
  const variants = new Set(normalizedVariants(password.toLowerCase()));
  for (const v of [...variants]) variants.add(v.replace(/[^a-z]+$/, ''));
  return [...variants].some((v) => COMMON_PASSWORDS.has(v));
}

// Finds repeats, sequences, keyboard runs and common words.
// Characters that follow a predictable pattern are "flagged" and add no strength.
function findPatterns(password) {
  const lower = password.toLowerCase();
  const n = lower.length;
  const flagged = new Array(n).fill(false);
  const found = { repeat: false, sequence: false, keyboard: false, word: null };
  const mark = (from, to) => {
    for (let i = from; i < to; i++) flagged[i] = true;
  };

  // 1. Repeats: aaa, 1111
  for (let i = 0; i < n; ) {
    let j = i;
    while (j + 1 < n && lower[j + 1] === lower[i]) j++;
    if (j - i >= 2) {
      mark(i + 1, j + 1);
      found.repeat = true;
    }
    i = j + 1;
  }

  // 2. Sequences: abc, 321
  const kind = (c) => (c >= '0' && c <= '9' ? 'd' : c >= 'a' && c <= 'z' ? 'l' : '');
  for (const step of [1, -1]) {
    let start = 0;
    for (let k = 1; k <= n; k++) {
      const continues =
        k < n &&
        kind(lower[k]) !== '' &&
        kind(lower[k]) === kind(lower[k - 1]) &&
        lower.charCodeAt(k) - lower.charCodeAt(k - 1) === step;
      if (!continues) {
        if (k - start >= 3) {
          mark(start + 1, k);
          found.sequence = true;
        }
        start = k;
      }
    }
  }

  // 3. Keyboard runs: qwerty, asdf
  const inRows = (s) => KEYBOARD_ALL.some((row) => row.includes(s));
  for (let k = 0; k <= n - 4; ) {
    if (inRows(lower.slice(k, k + 4))) {
      let end = k + 4;
      while (end < n && inRows(lower.slice(end - 3, end + 1))) end++;
      mark(k + 1, end);
      found.keyboard = true;
      k = end;
    } else {
      k++;
    }
  }

  // 4. Common words (5+ letters) hidden inside the password
  const variants = normalizedVariants(lower);
  for (const word of COMMON_PASSWORDS) {
    if (word.length < 5 || !/^[a-z]+$/.test(word)) continue;
    for (const v of variants) {
      const at = v.indexOf(word);
      if (at !== -1) {
        mark(at, at + word.length);
        found.word = found.word || word;
        break;
      }
    }
  }

  return { found, flaggedCount: flagged.filter(Boolean).length };
}

function plural(n, word) {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

function formatDuration(seconds) {
  const MIN = 60, HOUR = 3600, DAY = 86400, YEAR = 31557600;
  if (seconds < 1) return 'instantly';
  if (seconds < MIN) return plural(Math.round(seconds), 'second');
  if (seconds < HOUR) return plural(Math.round(seconds / MIN), 'minute');
  if (seconds < DAY) return plural(Math.round(seconds / HOUR), 'hour');
  if (seconds < YEAR) return plural(Math.round(seconds / DAY), 'day');
  const years = seconds / YEAR;
  if (years < 1000) return plural(Math.round(years), 'year');
  if (years < 1e6) return `${Math.round(years / 1e3)} thousand years`;
  if (years < 1e9) return `${Math.round(years / 1e6)} million years`;
  if (years < 1e12) return `${Math.round(years / 1e9)} billion years`;
  return 'trillions of years';
}

// ---------- Main API ----------

function checkPassword(password) {
  const length = password.length;
  const has = {
    lower: /[a-z]/.test(password),
    upper: /[A-Z]/.test(password),
    digit: /[0-9]/.test(password),
    symbol: /[^A-Za-z0-9]/.test(password),
  };

  const common = length > 0 && isCommon(password);
  const { found, flaggedCount } = findPatterns(password);
  const hasPattern = found.repeat || found.sequence || found.keyboard || Boolean(found.word);

  // Entropy estimate: usable length x bits per character of the character pool.
  let pool = 0;
  if (has.lower) pool += 26;
  if (has.upper) pool += 26;
  if (has.digit) pool += 10;
  if (has.symbol) pool += 33;
  const effectiveLength = Math.max(0, length - flaggedCount);
  let bits = pool ? effectiveLength * Math.log2(pool) : 0;
  if (common) bits = Math.min(bits, 10);
  bits = Math.round(bits * 10) / 10;

  let level = -1;
  if (length > 0) {
    level = LEVEL_THRESHOLDS.filter((limit) => bits >= limit).length;
  }

  const checks = [
    { id: 'length8', label: 'At least 8 characters', met: length >= 8 },
    { id: 'length12', label: 'At least 12 characters', met: length >= 12 },
    { id: 'lower', label: 'A lowercase letter (a-z)', met: has.lower },
    { id: 'upper', label: 'An uppercase letter (A-Z)', met: has.upper },
    { id: 'digit', label: 'A number (0-9)', met: has.digit },
    { id: 'symbol', label: 'A symbol (such as ! @ # ?)', met: has.symbol },
    { id: 'pattern', label: 'No common word, repeat or pattern', met: length > 0 && !common && !hasPattern },
  ];

  const suggestions = [];
  if (length > 0) {
    if (common) suggestions.push('This is one of the most commonly used passwords. Choose something unique.');
    if (found.word && !common) {
      suggestions.push(`Avoid common words like "${found.word}". Combine unrelated words or use random characters.`);
    }
    if (found.repeat) suggestions.push('Avoid repeating the same character, like "aaa".');
    if (found.sequence) suggestions.push('Avoid sequences such as "abc" or "321".');
    if (found.keyboard) suggestions.push('Avoid keyboard patterns such as "qwerty".');
    if (length < 8) suggestions.push('Use at least 8 characters. 12 or more is better.');
    else if (length < 12) suggestions.push('Make it 12 characters or longer. Length matters most.');
    if (!has.upper) suggestions.push('Add an uppercase letter.');
    if (!has.lower) suggestions.push('Add a lowercase letter.');
    if (!has.digit) suggestions.push('Add a number.');
    if (!has.symbol) suggestions.push('Add a symbol such as ! @ # ?');
    if (suggestions.length === 0) {
      suggestions.push(
        level >= 3
          ? 'Looks good. Use a different password for every account.'
          : 'Add a few more characters to make it stronger.'
      );
    }
  }

  const crackTime = length > 0
    ? formatDuration(Math.pow(2, Math.max(bits - 1, 0)) / GUESSES_PER_SECOND)
    : null;

  return {
    length,
    level,
    label: level === -1 ? 'No password yet' : LEVELS[level],
    score: Math.round((Math.min(bits, 80) / 80) * 100),
    bits,
    crackTime,
    checks,
    suggestions,
  };
}

function generatePassword(length = 16) {
  const sets = [
    'abcdefghijklmnopqrstuvwxyz',
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    '0123456789',
    '!@#$%^&*()-_=+?',
  ];
  const all = sets.join('');
  const pick = (chars) => chars[crypto.randomInt(chars.length)];

  const build = () => {
    const out = sets.map(pick); // one from each set
    while (out.length < length) out.push(pick(all));
    for (let i = out.length - 1; i > 0; i--) {
      const j = crypto.randomInt(i + 1);
      [out[i], out[j]] = [out[j], out[i]];
    }
    return out.join('');
  };

  // Retry in the rare case the random result contains a pattern.
  let candidate = build();
  for (let i = 0; i < 20; i++) {
    const r = checkPassword(candidate);
    if (r.level === 4 && r.checks.every((c) => c.met)) break;
    candidate = build();
  }
  return candidate;
}

module.exports = { checkPassword, generatePassword, MAX_LENGTH };
