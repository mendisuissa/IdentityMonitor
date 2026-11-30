'use strict';
// Decision #198, step 2: a fix needs an admin's approval for that exact fix, goes only to the
// customer's pilot group, never to every device, and never through an unsigned script.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const src = (p) => fs.readFileSync(path.join(__dirname, '..', 'src', p), 'utf8');

function fakeRes() {
  return {
    statusCode: 200, body: null,
    status(c) { this.statusCode = c; return this; },
    json(b) { this.body = b; return this; },
  };
}

// Runs every handler of a route in order, the way Express would, until one responds.
async function runRoute(router, method, routePath, req) {
  const layer = router.stack.find(l => l.route && l.route.path === routePath && l.route.methods[method]);
  assert.ok(layer, `${method.toUpperCase()} ${routePath} is mounted`);
  const res = fakeRes();
  for (const { handle } of layer.route.stack) {
    let nextCalled = false;
    await handle(req, res, () => { nextCalled = true; });
    if (!nextCalled) break;
  }
  return res;
}

function stubSettings({ admins = [], pilotGroupId = null } = {}) {
  const settingsService = require('../src/services/settingsService');
  const saved = { getAdmins: settingsService.getAdmins, getSettingsAsync: settingsService.getSettingsAsync };
  settingsService.getAdmins = () => admins;
  settingsService.getSettingsAsync = async () => ({ remediation: pilotGroupId ? { pilotGroupId } : {} });
  return () => Object.assign(settingsService, saved);
}

function stubExecutors() {
  const webapp = require('../src/services/webappExecutionClient');
  const native = require('../src/services/nativeRemediationExecutor');
  const calls = [];
  const saved = {
    app: webapp.executeApplicationRemediation,
    nat: native.executeNativeRemediation,
    now: native.executeImmediateWindowsUpdate,
  };
  webapp.executeApplicationRemediation = async (p) => { calls.push(['app', p]); return { ok: true }; };
  native.executeNativeRemediation = async (p) => { calls.push(['native', p]); return { ok: true }; };
  native.executeImmediateWindowsUpdate = async (...a) => { calls.push(['now', a]); return { ok: true }; };
  return {
    calls,
    restore() {
      webapp.executeApplicationRemediation = saved.app;
      native.executeNativeRemediation = saved.nat;
      native.executeImmediateWindowsUpdate = saved.now;
    },
  };
}

// The route destructures its executors on require, so load it fresh after stubbing.
function loadRouter() {
  delete require.cache[require.resolve('../src/routes/remediation')];
  return require('../src/routes/remediation');
}

const session = (email = 'admin@contoso.com') => ({ tenant: { tenantId: 't1', userEmail: email } });

test('execute refuses a viewer, a request without confirmation, and an all-devices request', async () => {
  const restoreSettings = stubSettings({ admins: [{ email: 'boss@contoso.com', role: 'owner' }], pilotGroupId: '11111111-2222-3333-4444-555555555555' });
  const ex = stubExecutors();
  try {
    const router = loadRouter();
    const body = { finding: { cveId: 'CVE-2026-0001' }, plan: { executor: 'native' }, options: { deviceIds: ['d1'] } };

    let res = await runRoute(router, 'post', '/execute', { session: session('viewer@contoso.com'), body: { ...body, confirm: true } });
    assert.strictEqual(res.statusCode, 403, 'a viewer cannot run a fix');

    res = await runRoute(router, 'post', '/execute', { session: session('boss@contoso.com'), body });
    assert.strictEqual(res.statusCode, 428);
    assert.strictEqual(res.body.code, 'CONFIRM_REQUIRED');

    res = await runRoute(router, 'post', '/execute', { session: session('boss@contoso.com'), body: { ...body, confirm: true, options: { deployToAllDevices: true } } });
    assert.strictEqual(res.statusCode, 409);
    assert.strictEqual(res.body.code, 'ALL_DEVICES_BLOCKED');

    assert.deepStrictEqual(ex.calls, [], 'nothing reached a device');
  } finally { ex.restore(); restoreSettings(); }
});

test('an application fix needs a pilot group and is sent with it', async () => {
  const body = { confirm: true, finding: { cveId: 'CVE-2026-0002', productName: 'Contoso App' }, plan: { executor: 'webapp' }, options: {} };

  let restoreSettings = stubSettings({ admins: [], pilotGroupId: null });
  let ex = stubExecutors();
  try {
    const router = loadRouter();
    const res = await runRoute(router, 'post', '/execute', { session: session(), body });
    assert.strictEqual(res.statusCode, 409);
    assert.strictEqual(res.body.code, 'PILOT_GROUP_REQUIRED');
    assert.deepStrictEqual(ex.calls, []);
  } finally { ex.restore(); restoreSettings(); }

  const pilot = '11111111-2222-3333-4444-555555555555';
  restoreSettings = stubSettings({ admins: [], pilotGroupId: pilot });
  ex = stubExecutors();
  try {
    const router = loadRouter();
    const res = await runRoute(router, 'post', '/execute', { session: session(), body });
    assert.strictEqual(res.statusCode, 200);
    await new Promise(r => setImmediate(r));
    assert.strictEqual(ex.calls.length, 1);
    assert.strictEqual(ex.calls[0][0], 'app');
    assert.strictEqual(ex.calls[0][1].pilotGroupId, pilot);
  } finally { ex.restore(); restoreSettings(); }
});

test('the auto-remediation trigger needs an approver role', async () => {
  const restoreSettings = stubSettings({ admins: [{ email: 'boss@contoso.com', role: 'owner' }] });
  try {
    const router = loadRouter();
    const res = await runRoute(router, 'post', '/auto-remediation/trigger', { session: session('analyst@contoso.com'), body: {} });
    assert.strictEqual(res.statusCode, 403);
  } finally { restoreSettings(); }
});

test('IdentityMonitor never uploads its own unsigned script or targets All Devices', async () => {
  const native = src('services/nativeRemediationExecutor.js');
  const winget = src('services/wingetService.js');
  assert.ok(!/enforceSignatureCheck:\s*false/.test(native), 'no unsigned script upload');
  assert.ok(!/allDevicesAssignmentTarget/.test(native + winget), 'nothing is assigned to All Devices');
  assert.ok(/groupAssignmentTarget/.test(winget), 'WinGet apps are assigned to a group');
  const auto = src('services/autoRemediationService.js');
  assert.ok(!/deployToAllDevices:\s*true/.test(auto), 'the scheduler never asks for All Devices');
  assert.ok(!/=\s*'approved';\s*\/\/\s*fail-open/.test(auto), 'an approval failure is not an approval');
  assert.ok(/const REQUIRE_APPROVAL\s*=\s*\(\)\s*=>\s*true/.test(auto), 'approval cannot be switched off');
});

test('no Telegram answer is never an approval', async () => {
  const keys = ['TELEGRAM_BOT_TOKEN', 'TELEGRAM_CHAT_ID'];
  const saved = Object.fromEntries(keys.map(k => [k, process.env[k]]));
  const modPath = require.resolve('../src/services/telegramService');
  const cached = require.cache[modPath];
  try {
    for (const k of keys) delete process.env[k];
    delete require.cache[modPath];
    const telegram = require('../src/services/telegramService');
    const decision = await telegram.requestCveApproval('t1', 'CVE-2026-0003', { productName: 'x', severity: 'high' }, 10);
    assert.strictEqual(decision, 'skipped');
  } finally {
    for (const k of keys) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
    if (cached) require.cache[modPath] = cached; else delete require.cache[modPath];
  }
});

test('the script helpers refuse to run', async () => {
  const guard = require('../src/services/remediationGuard');
  assert.throws(() => guard.assertNotAllDevices({ assignToAllDevices: true }), (e) => e.code === 'ALL_DEVICES_BLOCKED');
  assert.doesNotThrow(() => guard.assertNotAllDevices({ deviceIds: ['d1'] }));
  assert.strictEqual(guard.unsignedScriptBlocked().code, 'UNSIGNED_SCRIPT_BLOCKED');
});
