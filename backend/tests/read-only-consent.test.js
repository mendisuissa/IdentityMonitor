'use strict';
// Decision #198 (29.11.2026): sign-in asks for read permissions only. Conditional Access is
// read, never changed, and alert mail leaves from our own tenant, never the customer's.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const src = (p) => fs.readFileSync(path.join(__dirname, '..', 'src', p), 'utf8');

test('sign-in and token refresh never ask for CA write or Mail.Send', () => {
  for (const file of ['routes/auth.js', 'routes/identity.js']) {
    const code = src(file);
    assert.ok(!/graph\.microsoft\.com\/Mail\.Send/.test(code), `${file} still asks for Mail.Send`);
    assert.ok(!/graph\.microsoft\.com\/Policy\.ReadWrite\.ConditionalAccess/.test(code), `${file} still asks for CA write`);
    assert.ok(/graph\.microsoft\.com\/Policy\.Read\.ConditionalAccess/.test(code), `${file} lost CA read`);
  }
});

function findHandler(router, method, routePath) {
  const layer = router.stack.find(l => l.route && l.route.path === routePath && l.route.methods[method]);
  assert.ok(layer, `${method.toUpperCase()} ${routePath} is mounted`);
  const stack = layer.route.stack;
  return stack[stack.length - 1].handle;
}

function fakeRes() {
  return {
    statusCode: 200, body: null,
    status(c) { this.statusCode = c; return this; },
    json(b) { this.body = b; return this; },
  };
}

test('every former CA write route answers 410 with the steps, and never calls Graph', async () => {
  const caService = require('../src/services/conditionalAccessService');
  const writes = ['toggleCaPolicy', 'deleteCaPolicy', 'blockIpAddress', 'removeIpBlock', 'requireMfaForUser', 'blockUserSignIn'];
  const called = [];
  const saved = {};
  for (const w of writes) { saved[w] = caService[w]; caService[w] = async () => { called.push(w); return {}; }; }
  try {
    const router = require('../src/routes/identity');
    const cases = [
      ['patch', '/ca-policies/:id', 'toggle'],
      ['delete', '/ca-policies/:id', 'delete'],
      ['post', '/block-ip', 'block-ip'],
      ['delete', '/block-ip', 'unblock-ip'],
      ['post', '/require-mfa', 'require-mfa'],
      ['post', '/block-user', 'block-user'],
    ];
    for (const [method, p, action] of cases) {
      const res = fakeRes();
      await findHandler(router, method, p)({ session: { tenant: { tenantId: 't1' } }, body: { ipAddress: '1.2.3.4', userId: 'u1', state: 'enabled' }, params: { id: 'p1' } }, res);
      assert.strictEqual(res.statusCode, 410, `${method} ${p}`);
      assert.strictEqual(res.body.code, 'CA_READ_ONLY');
      assert.strictEqual(res.body.action, action);
      assert.ok(Array.isArray(res.body.steps) && res.body.steps.length >= 2, `${action} has steps`);
      assert.match(res.body.portalUrl, /^https:\/\/entra\.microsoft\.com\//);
    }
    // Without a session the route still refuses to say anything about the tenant.
    const res = fakeRes();
    await findHandler(router, 'post', '/block-ip')({ session: {}, body: {} }, res);
    assert.strictEqual(res.statusCode, 401);
    assert.deepStrictEqual(called, [], 'no CA write reached Graph');
  } finally {
    for (const w of writes) caService[w] = saved[w];
  }
});

test('alert mail is sent from our own tenant, never from the customer tenant', async () => {
  const graphService = require('../src/services/graphService');
  const keys = ['ALERT_SENDER_TENANT_ID', 'TENANT_ID', 'ALERT_SENDER_EMAIL'];
  const saved = Object.fromEntries(keys.map(k => [k, process.env[k]]));
  try {
    for (const k of keys) delete process.env[k];
    await assert.rejects(
      graphService.sendAlertEmail('customer-tenant', { to: 'a@b.c', subject: 's', body: 'b' }),
      (err) => err.code === 'ALERT_EMAIL_NOT_CONFIGURED'
    );
    const code = src('services/graphService.js');
    const fn = code.slice(code.indexOf('async function sendAlertEmail'), code.indexOf('async function revokeUserSessions'));
    assert.ok(/getClientForTenant\(senderTenant\)/.test(fn), 'sends with a client for OUR tenant');
    assert.ok(!/getClientForTenant\(tenantId\)/.test(fn), 'never with a client for the customer tenant');
  } finally {
    for (const k of keys) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  }
});
