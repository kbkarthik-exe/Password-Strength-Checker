'use strict';

// Quick sanity tests: run with "npm test"
const assert = require('assert');
const { checkPassword, generatePassword } = require('./checker');

const cases = [
  ['',                  -1],
  ['123456',             0],
  ['password',           0],
  ['P@ssw0rd',           0],
  ['abcdefgh',           0],
  ['qwerty123',          0],
  ['summer',             0],
  ['hellothere',         0],
  ['Sunshine2024!',      0],
  ['Tr0ub4dor&3',       3],
  ['kT7#mQ9$vL2@pW5!',   4],
];

for (const [password, expectedLevel] of cases) {
  const result = checkPassword(password);
  console.log(
    `${JSON.stringify(password).padEnd(22)} ${result.label.padEnd(14)} ${String(result.bits).padStart(6)} bits  crack: ${result.crackTime}`
  );
  assert.strictEqual(result.level, expectedLevel, `Unexpected level for "${password}"`);
}

const generated = generatePassword(16);
assert.strictEqual(generated.length, 16);
assert.strictEqual(checkPassword(generated).level, 4);

console.log('\nAll tests passed.');
