'use strict';
// Decision #198, step 2b: Defender confirms the CVE closed before a fix widens, the customer
// sees a log, and one click stops every change.
const test = require('node:test');
const assert = require('node:assert');

const { evaluateClosure } = require('../src/services/remediationVerifier');

function fakeRes() {
  return { statusCode: 200, body: null, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; return this; } };
}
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
function stubSettings({ revoked = false, pilotGroupId = null } = {}) {
  const s = require('../src/services/settingsService');
  const saved = { getAdmins: s.getAdmins, get: s.getSettingsAsync, save: s.saveSettingsAsync };
  const state = { remediation: { ...(pilotGroupId ? { pilotGroupId } : {}), ...(revoked ? { revoked: true } : {}) } };
  s.getAdmins = () => [];
  s.getSettingsAsync = async () => state;
  s.saveSettingsAsync = async (_t, patch) => { Object.assign(state, patch); return state; };
  return { state, restore: () => Object.assign(s, { getAdmins: saved.getAdmins, getSettingsAsync: saved.get, saveSettingsAsync: saved.save }) };
}
function loadRouter() {
  delete require.cache[require.resolve('../src/routes/remediation')];
  return require('../src/routes/remediation');
}
const session = { tenant: { tenantId: 't2b', userEmail: 'admin@contoso.com' } };

test('closure: closed only when no pilot device is still listed; unknown without pilot devices', () => {
  assert.strictEqual(evaluateClosure({ stillAffected: ['PC-1.corp.local'], pilotDevices: ['pc-2'] }).status, 'closed');
  const open = evaluateClosure({ stillAffected: ['PC-1.corp.local', 'x'], pilotDevices: ['pc-1', 'pc-2'] });
  assert.strictEqual(open.status, 'still-open');
  assert.deepStrictEqual(open.remaining, ['pc-1']);
  assert.strictEqual(evaluateClosure({ stillAffected: [], pilotDevices: [] }).status, 'unknown');
});

test('widening beyond the pilot needs a second confirmation and a fresh Defender confirmation', async () => {
  const st = stubSettings({ pilotGroupId: '11111111-2222-3333-4444-555555555555' });
  const webapp = require('../src/services/webappExecutionClient');
  const store = require('../src/services/remediationHistoryStore');
  const calls = [];
  const savedExec = webapp.executeApplicationRemediation;
  webapp.executeApplicationRemediation = async (p) => { calls.push(p); return { ok: true }; };
  try {
    const router = loadRouter();
    const group = '99999999-2222-3333-4444-555555555555';
    const body = { finding: { cveId: 'CVE-2026-0100' }, plan: { executor: 'webapp' }, expansionGroupId: group };

    let res = await runRoute(router, 'post', '/expand', { session, body });
    assert.strictEqual(res.statusCode, 428);

    res = await runRoute(router, 'post', '/expand', { session, body: { ...body, confirm: true } });
    assert.strictEqual(res.statusCode, 409);
    assert.strictEqual(res.body.code, 'VERIFICATION_REQUIRED');

    res = await runRoute(router, 'post', '/expand', { session, body: { ...body, confirm: true, options: { deployToAllDevices: true } } });
    assert.strictEqual(res.body.code, 'ALL_DEVICES_BLOCKED');
    assert.deepStrictEqual(calls, []);

    await store.saveRemediationRecord({ tenantId: 't2b', cveId: 'CVE-2026-0100', category: 'verification', status: 'verified-open', message: '' });
    res = await runRoute(router, 'post', '/expand', { session, body: { ...body, confirm: true } });
    assert.strictEqual(res.body.code, 'VERIFICATION_REQUIRED', 'a still-open result does not unlock widening');

    await store.saveRemediationRecord({ tenantId: 't2b', cveId: 'CVE-2026-0100', category: 'verification', status: 'verified-closed', message: '', result: { verification: { status: 'closed', pilotGroupId: '11111111-2222-3333-4444-555555555555' } } });
    res = await runRoute(router, 'post', '/expand', { session, body: { ...body, confirm: true } });
    assert.strictEqual(res.statusCode, 200);
    await new Promise(r => setImmediate(r));
    assert.strictEqual(calls.length, 1);
    assert.strictEqual(calls[0].pilotGroupId, group);
  } finally { webapp.executeApplicationRemediation = savedExec; st.restore(); }
});

test('one click switches Remediate off: execute and expand refuse, the log says so, switching on needs confirmation', async () => {
  const st = stubSettings({ pilotGroupId: '11111111-2222-3333-4444-555555555555' });
  const native = require('../src/services/nativeRemediationExecutor');
  const calls = [];
  const saved = native.executeNativeRemediation;
  native.executeNativeRemediation = async (p) => { calls.push(p); return { ok: true }; };
  try {
    const router = loadRouter();
    let res = await runRoute(router, 'post', '/revoke', { session, body: {} });
    assert.strictEqual(res.statusCode, 200);
    assert.strictEqual(res.body.revoked, true);

    res = await runRoute(router, 'post', '/execute', { session, body: { confirm: true, finding: { cveId: 'CVE-2026-0200' }, plan: {}, options: {} } });
    assert.strictEqual(res.statusCode, 403);
    assert.strictEqual(res.body.code, 'REMEDIATE_REVOKED');
    res = await runRoute(router, 'post', '/expand', { session, body: { confirm: true, finding: { cveId: 'CVE-2026-0200' }, expansionGroupId: '99999999-2222-3333-4444-555555555555' } });
    assert.strictEqual(res.body.code, 'REMEDIATE_REVOKED');
    assert.deepStrictEqual(calls, []);

    res = await runRoute(router, 'get', '/log', { session });
    assert.strictEqual(res.body.revoked, true);
    assert.ok(res.body.entries.some(e => e.status === 'remediate-off'), 'the switch itself is in the log');

    res = await runRoute(router, 'post', '/revoke', { session, body: { revoked: false } });
    assert.strictEqual(res.statusCode, 428);
    res = await runRoute(router, 'post', '/revoke', { session, body: { revoked: false, confirm: true } });
    assert.strictEqual(res.body.revoked, false);
  } finally { native.executeNativeRemediation = saved; st.restore(); }
});

test('auto-remediation does nothing while Remediate is off', async () => {
  const st = stubSettings({ revoked: true });
  try {
    const auto = require('../src/services/autoRemediationService');
    const summary = await auto.runForTenant('t2b', {});
    const s = summary.summary || summary;
    assert.ok(s.skippedAll === 'remediate-revoked' || JSON.stringify(summary).includes('remediate-revoked'));
  } finally { st.restore(); }
});

test('a newer verification cancels an older closed result', async () => {
  const st = stubSettings({ pilotGroupId: '11111111-2222-3333-4444-555555555555' });
  const webapp = require('../src/services/webappExecutionClient');
  const store = require('../src/services/remediationHistoryStore');
  const calls = [];
  const saved = webapp.executeApplicationRemediation;
  webapp.executeApplicationRemediation = async (p) => { calls.push(p); return { ok: true }; };
  try {
    const router = loadRouter();
    const body = { confirm: true, finding: { cveId: 'CVE-2026-0300' }, plan: { executor: 'webapp' }, expansionGroupId: '99999999-2222-3333-4444-555555555555' };
    await store.saveRemediationRecord({ tenantId: 't2b', cveId: 'CVE-2026-0300', category: 'verification', status: 'verified-closed', message: '', result: { verification: { status: 'closed', pilotGroupId: '11111111-2222-3333-4444-555555555555' } } });
    await new Promise(r => setTimeout(r, 5));
    await store.saveRemediationRecord({ tenantId: 't2b', cveId: 'CVE-2026-0300', category: 'verification', status: 'verified-open', message: '' });
    const res = await runRoute(router, 'post', '/expand', { session, body });
    assert.strictEqual(res.body.code, 'VERIFICATION_REQUIRED');
    assert.deepStrictEqual(calls, []);
  } finally { webapp.executeApplicationRemediation = saved; st.restore(); }
});

test('an incomplete Defender answer is never "closed"', async () => {
  const defender = require('../src/services/tenantDefenderClient');
  const graph = require('../src/services/graphService');
  const sg = { l: defender.listTenantVulnerabilityMachines, c: graph.getClientForTenant };
  defender.listTenantVulnerabilityMachines = async () => ({ count: 1000, items: Array.from({ length: 1000 }, (_, i) => ({ computerDnsName: `other-${i}` })) });
  graph.getClientForTenant = async () => ({ api: () => ({ get: async () => ({ value: [{ displayName: 'pilot-1' }] }) }) });
  try {
    delete require.cache[require.resolve('../src/services/remediationVerifier')];
    const { verifyCveClosed } = require('../src/services/remediationVerifier');
    const v = await verifyCveClosed('t2b', 'CVE-2026-0400', '11111111-2222-3333-4444-555555555555');
    assert.strictEqual(v.status, 'unknown');
    assert.strictEqual(v.reason, 'incomplete-defender-results');
  } finally { defender.listTenantVulnerabilityMachines = sg.l; graph.getClientForTenant = sg.c; }
});

test('a closure proof for another pilot group does not unlock widening', async () => {
  const st = stubSettings({ pilotGroupId: '11111111-2222-3333-4444-555555555555' });
  const store = require('../src/services/remediationHistoryStore');
  try {
    const router = loadRouter();
    await store.saveRemediationRecord({ tenantId: 't2b', cveId: 'CVE-2026-0500', category: 'verification', status: 'verified-closed', message: '', result: { verification: { status: 'closed', pilotGroupId: 'aaaaaaaa-2222-3333-4444-555555555555' } } });
    const res = await runRoute(router, 'post', '/expand', { session, body: { confirm: true, finding: { cveId: 'CVE-2026-0500' }, plan: { executor: 'webapp' }, expansionGroupId: '99999999-2222-3333-4444-555555555555' } });
    assert.strictEqual(res.body.code, 'VERIFICATION_REQUIRED');
  } finally { st.restore(); }
});

test('an affected machine without a name is never "closed"', async () => {
  const defender = require('../src/services/tenantDefenderClient');
  const graph = require('../src/services/graphService');
  const sg = { l: defender.listTenantVulnerabilityMachines, c: graph.getClientForTenant };
  defender.listTenantVulnerabilityMachines = async () => ({ count: 1, items: [{ computerDnsName: null }] });
  graph.getClientForTenant = async () => ({ api: () => ({ get: async () => ({ value: [{ displayName: 'pilot-1' }] }) }) });
  try {
    delete require.cache[require.resolve('../src/services/remediationVerifier')];
    const { verifyCveClosed } = require('../src/services/remediationVerifier');
    const v = await verifyCveClosed('t2b', 'CVE-2026-0600', '11111111-2222-3333-4444-555555555555');
    assert.strictEqual(v.status, 'unknown');
  } finally { defender.listTenantVulnerabilityMachines = sg.l; graph.getClientForTenant = sg.c; }
});

test('a verification record does not start the retry cooldown for a CVE', async () => {
  const store = require('../src/services/remediationHistoryStore');
  await store.saveRemediationRecord({ tenantId: 't2b', cveId: 'CVE-2026-0700', category: 'verification', status: 'verified-open', message: '' });
  assert.strictEqual(await store.getRecentAttemptForCve('t2b', 'CVE-2026-0700', 6), null);
  await store.saveRemediationRecord({ tenantId: 't2b', cveId: 'CVE-2026-0700', category: 'application', status: 'failed', message: '' });
  assert.ok(await store.getRecentAttemptForCve('t2b', 'CVE-2026-0700', 6));
});

test('Remediate counts as off when the tenant settings cannot be read', async () => {
  const tableStorage = require('../src/services/tableStorage');
  const settingsService = require('../src/services/settingsService');
  delete require.cache[require.resolve('../src/services/remediationGuard')];
  const { isRemediateRevoked, assertRemediateEnabled } = require('../src/services/remediationGuard');
  const saved = tableStorage.getTenantSettings;
  tableStorage.getTenantSettings = async () => { throw new Error('storage down'); };
  try {
    settingsService.clearCache && settingsService.clearCache('t-down');
    assert.strictEqual(await isRemediateRevoked('t-down'), true);
    await assert.rejects(() => assertRemediateEnabled('t-down'), (e) => e.code === 'REMEDIATE_REVOKED');
  } finally { tableStorage.getTenantSettings = saved; settingsService.clearCache && settingsService.clearCache('t-down'); }
  // A tenant with no saved settings (storage answered) is not revoked.
  tableStorage.getTenantSettings = async () => null;
  try {
    settingsService.clearCache && settingsService.clearCache('t-new');
    assert.strictEqual(await isRemediateRevoked('t-new'), false);
  } finally { tableStorage.getTenantSettings = saved; settingsService.clearCache && settingsService.clearCache('t-new'); }
});

test('an app that finishes publishing after Remediate was switched off is not assigned', () => {
  const fs = require('fs'), path = require('path');
  const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'services', 'wingetService.js'), 'utf8');
  const guardAt = src.indexOf('isRemediateRevoked(tenantId)');
  const assignAt = src.indexOf('await assignToGroup(accessToken, appId, pilotGroupId)');
  const waitAt = src.indexOf('await waitForPublished(accessToken, appId)');
  assert.ok(guardAt > waitAt && guardAt < assignAt, 'the switch is read after publishing and before the assignment');
  assert.ok(/published && pilotGroupId && !revoked/.test(src));
});

test('a deployment cancelled by the switch is reported as not ok', async () => {
  const winget = require('../src/services/wingetService');
  const saved = winget.deployRemediationForFinding;
  winget.deployRemediationForFinding = async () => ({ ok: true, revoked: true, assigned: false, appId: 'a1', wingetId: 'X.Y', message: 'published but not assigned: Remediate was switched off.' });
  try {
    delete require.cache[require.resolve('../src/services/webappExecutionClient')];
    const { executeApplicationRemediation } = require('../src/services/webappExecutionClient');
    const r = await executeApplicationRemediation({ tenantId: 't2b', finding: { cveId: 'CVE-2026-0800' }, pilotGroupId: '11111111-2222-3333-4444-555555555555' });
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.status, 'cancelled');
  } finally { winget.deployRemediationForFinding = saved; delete require.cache[require.resolve('../src/services/webappExecutionClient')]; }
});

test('widening a non-application finding is refused up front', async () => {
  const st = stubSettings({ pilotGroupId: '11111111-2222-3333-4444-555555555555' });
  const store = require('../src/services/remediationHistoryStore');
  try {
    await store.saveRemediationRecord({ tenantId: 't2b', cveId: 'CVE-2026-0900', category: 'verification', status: 'verified-closed', message: '', result: { verification: { status: 'closed', pilotGroupId: '11111111-2222-3333-4444-555555555555' } } });
    const router = loadRouter();
    const res = await runRoute(router, 'post', '/expand', { session, body: { confirm: true, finding: { cveId: 'CVE-2026-0900', productName: 'Windows 11', description: 'Windows cumulative security update KB5000000' }, plan: {}, expansionGroupId: '99999999-2222-3333-4444-555555555555' } });
    assert.strictEqual(res.statusCode, 400);
    assert.strictEqual(res.body.code, 'EXPANSION_UNSUPPORTED');
  } finally { st.restore(); }
});

test('a pilot device without a name makes the check unknown', async () => {
  const defender = require('../src/services/tenantDefenderClient');
  const graph = require('../src/services/graphService');
  const sg = { l: defender.listTenantVulnerabilityMachines, c: graph.getClientForTenant };
  defender.listTenantVulnerabilityMachines = async () => ({ count: 0, items: [] });
  graph.getClientForTenant = async () => ({ api: () => ({ get: async () => ({ value: [{ displayName: 'pilot-1' }, { displayName: null }] }) }) });
  try {
    delete require.cache[require.resolve('../src/services/remediationVerifier')];
    const { verifyCveClosed } = require('../src/services/remediationVerifier');
    const v = await verifyCveClosed('t2b', 'CVE-2026-1000', '11111111-2222-3333-4444-555555555555');
    assert.strictEqual(v.status, 'unknown');
  } finally { defender.listTenantVulnerabilityMachines = sg.l; graph.getClientForTenant = sg.c; }
});

test('the newest verification for a CVE is read directly, among many other records', async () => {
  const store = require('../src/services/remediationHistoryStore');
  await store.saveRemediationRecord({ tenantId: 't2b-big', cveId: 'CVE-2026-1100', category: 'verification', status: 'verified-closed', message: '' });
  await new Promise(r => setTimeout(r, 5));
  await store.saveRemediationRecord({ tenantId: 't2b-big', cveId: 'CVE-2026-1100', category: 'verification', status: 'verified-open', message: '' });
  for (let i = 0; i < 300; i++) await store.saveRemediationRecord({ tenantId: 't2b-big', cveId: `CVE-2026-2${String(i).padStart(3, '0')}`, category: 'application', status: 'failed', message: '' });
  const latest = await store.getLatestVerificationForCve('t2b-big', 'CVE-2026-1100');
  assert.strictEqual(latest.status, 'verified-open');
  assert.strictEqual(await store.getLatestVerificationForCve('t2b-big', 'CVE-2026-9999'), null);
});
