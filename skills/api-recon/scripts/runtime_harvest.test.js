'use strict';
// Secure-default tests for runtime_harvest.js. Run: node --test runtime_harvest.test.js
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

// Pretend non-root so --no-sandbox is purely opt-in under test.
const realGetuid = process.getuid;
process.getuid = () => 1000;

const { loadCfg, launchArgsFor, securityPosture } = require('./runtime_harvest.js');

function cfgWith(extra) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'harvest-cfg-'));
  const p = path.join(dir, 'config.json');
  fs.writeFileSync(p, JSON.stringify({ baseUrl: 'https://target/', ...extra }));
  return loadCfg(p);
}

test.after(() => { process.getuid = realGetuid; });

test('defaults verify TLS and keep the Chromium sandbox', () => {
  delete process.env.HARVEST_INSECURE_TLS;
  delete process.env.HARVEST_NO_SANDBOX;
  const cfg = cfgWith({});
  assert.strictEqual(cfg.insecureTls, false);
  assert.strictEqual(cfg.noSandbox, false);
  const args = launchArgsFor(cfg);
  assert.ok(!args.includes('--ignore-certificate-errors'), args.join(' '));
  assert.ok(!args.includes('--no-sandbox'), args.join(' '));
  assert.deepStrictEqual(securityPosture(cfg).warnings, []);
  assert.notStrictEqual(process.env.NODE_TLS_REJECT_UNAUTHORIZED, '0');
});

test('insecure TLS is explicit opt-in and never silent', () => {
  const cfg = cfgWith({ insecureTls: true });
  assert.ok(launchArgsFor(cfg).includes('--ignore-certificate-errors'));
  const posture = securityPosture(cfg);
  assert.strictEqual(posture.insecureTls, true);
  assert.ok(posture.warnings.some(w => /TLS/.test(w)), posture.warnings.join('; '));
});

test('insecure TLS via env opt-in', () => {
  process.env.HARVEST_INSECURE_TLS = '1';
  try {
    assert.strictEqual(cfgWith({}).insecureTls, true);
  } finally {
    delete process.env.HARVEST_INSECURE_TLS;
  }
});

test('no-sandbox is explicit opt-in and never silent', () => {
  const cfg = cfgWith({ noSandbox: true });
  assert.ok(launchArgsFor(cfg).includes('--no-sandbox'));
  assert.ok(securityPosture(cfg).warnings.some(w => /sandbox/.test(w)));
  assert.ok(!launchArgsFor(cfg).includes('--ignore-certificate-errors'));
});

test('root gets --no-sandbox only with a recorded warning', () => {
  process.getuid = () => 0;
  try {
    const cfg = cfgWith({});
    assert.ok(launchArgsFor(cfg).includes('--no-sandbox'));
    assert.ok(securityPosture(cfg).warnings.some(w => /root/.test(w)));
    assert.ok(!launchArgsFor(cfg).includes('--ignore-certificate-errors'));
  } finally {
    process.getuid = () => 1000;
  }
});
