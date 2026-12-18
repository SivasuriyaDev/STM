import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isValidPinFormat,
  timingSafeEqualHex,
  createAppLockConfig,
  verifyPinAgainstConfig,
  recordFailedAttempt,
  getRemainingLockoutSeconds,
  clearFailedAttempts,
  sanitizeStoredAppLockConfig,
  MAX_FREE_ATTEMPTS,
} from '../utils/appLock.ts';

test('isValidPinFormat accepts 4 or 6 numeric digits only', () => {
  assert.equal(isValidPinFormat('1234'), true);
  assert.equal(isValidPinFormat('007912'), true);
  assert.equal(isValidPinFormat('1234', 4), true);
  assert.equal(isValidPinFormat('1234', 6), false);
  assert.equal(isValidPinFormat('123'), false);
  assert.equal(isValidPinFormat('12345'), false);
  assert.equal(isValidPinFormat('12ab'), false);
  assert.equal(isValidPinFormat(''), false);
});

test('timingSafeEqualHex compares hex digests safely', () => {
  assert.equal(timingSafeEqualHex('a1b2c3', 'a1b2c3'), true);
  assert.equal(timingSafeEqualHex('A1B2C3', 'a1b2c3'), true);
  assert.equal(timingSafeEqualHex('a1b2c3', 'a1b2c4'), false);
  assert.equal(timingSafeEqualHex('a1b2', 'a1b2c3'), false);
  assert.equal(timingSafeEqualHex('', ''), false);
});

test('createAppLockConfig hashes PIN with PBKDF2 random salt without storing plaintext', async () => {
  const cfg1 = await createAppLockConfig('4829', { autoLockMinutes: 5, lockOnBackground: true });
  const cfg2 = await createAppLockConfig('4829', { autoLockMinutes: 5, lockOnBackground: true });

  assert.equal(cfg1.enabled, true);
  assert.equal(cfg1.pinLength, 4);
  assert.notEqual(cfg1.saltHex, cfg2.saltHex);
  assert.notEqual(cfg1.hashHex, cfg2.hashHex);
  assert.equal(JSON.stringify(cfg1).includes('4829'), false);

  assert.equal(await verifyPinAgainstConfig('4829', cfg1), true);
  assert.equal(await verifyPinAgainstConfig('4828', cfg1), false);
  assert.equal(await verifyPinAgainstConfig('482900', cfg1), false);
});

test('6-digit PIN verification and brute-force exponential cooldown work accurately', async () => {
  let cfg = await createAppLockConfig('901256');
  assert.equal(cfg.pinLength, 6);
  assert.equal(await verifyPinAgainstConfig('901256', cfg), true);

  const t0 = 1_700_000_000_000;
  for (let i = 0; i < MAX_FREE_ATTEMPTS - 1; i++) {
    cfg = recordFailedAttempt(cfg, t0);
    assert.equal(getRemainingLockoutSeconds(cfg, t0), 0);
  }

  // 5th failed attempt triggers 30s lockout
  cfg = recordFailedAttempt(cfg, t0);
  assert.equal(getRemainingLockoutSeconds(cfg, t0), 30);
  assert.equal(getRemainingLockoutSeconds(cfg, t0 + 10_000), 20);
  assert.equal(getRemainingLockoutSeconds(cfg, t0 + 30_000), 0);

  // 6th failed attempt escalates to 60s lockout
  cfg = recordFailedAttempt(cfg, t0 + 31_000);
  assert.equal(getRemainingLockoutSeconds(cfg, t0 + 31_000), 60);

  const cleared = clearFailedAttempts(cfg);
  assert.equal(cleared.failedAttempts, 0);
  assert.equal(cleared.lockoutUntil, null);
});

test('sanitizeStoredAppLockConfig rejects corrupted or tampered localStorage values', async () => {
  const valid = await createAppLockConfig('2580');
  const sanitized = sanitizeStoredAppLockConfig(valid);
  assert.ok(sanitized);
  assert.equal(sanitized.hashHex, valid.hashHex);

  assert.equal(sanitizeStoredAppLockConfig(null), null);
  assert.equal(sanitizeStoredAppLockConfig({ enabled: false }), null);
  assert.equal(sanitizeStoredAppLockConfig({ ...valid, pinLength: 8 }), null);
  assert.equal(sanitizeStoredAppLockConfig({ ...valid, hashHex: 'not-hex' }), null);
  assert.equal(sanitizeStoredAppLockConfig({ ...valid, saltHex: '1234' }), null);
});
