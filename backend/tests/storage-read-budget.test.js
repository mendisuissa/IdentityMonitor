// KillWindowsApp-Mvp#199 (incident, fixed under #105 by #53/#54/#55): from 04.11 to 11.11.2026 the
// background jobs read tenant settings from Azure Table Storage about 1.6 million times a day.
// App Insights showed TableClient.getEntity on tenants(PartitionKey='settings',RowKey=<tenantId>)
// for almost all of ~6M calls in 10 days, plus repeated alert-partition and baseline reads, and
// that telemetry alone cost $41. Causes: every settings lookup made while the 60 s cache entry was
// expired started its own read (the automation sweep does 2-4 lookups per open alert), and the
// scan listed the tenant's whole alert partition once per candidate alert.
//
// The other #105 tests stub tableStorage functions. These count calls at the TableClient boundary
// (the calls Azure bills and App Insights records) and pin the invariant: in one automation sweep
// or one scan, the storage reads per tenant are a small constant, never proportional to the
// number of alerts. A new per-alert read anywhere in these paths fails the budget tests.
// Run: node --test backend/tests/storage-read-budget.test.js
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const NC_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'nc-199-'));
process.env.NOTIFICATION_CENTER_DIR = NC_DIR;
process.env.AUDIT_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-199-'));
process.env.AZURE_STORAGE_CONNECTION_STRING =
  'DefaultEndpointsProtocol=https;AccountName=test;AccountKey=dGVzdA==;TableEndpoint=http://127.0.0.1:9/test';
// A passphrase, as in production: decrypting the stored Telegram token runs the key derivation.
process.env.ENCRYPTION_KEY = 'a-passphrase-not-a-hex-key-199';
// Nothing in these tests may send a message.
delete process.env.TELEGRAM_BOT_TOKEN;
delete process.env.TELEGRAM_CHAT_ID;
delete process.env.BILLING_DISABLED;

// ── In-memory Table Storage that records every call ─────────────────────────────────────────
// Each call is { table, op, pk, rk }. Every call yields once, like a network round trip, so
// lookups made in one synchronous burst all start before any of them completes (as in prod).
const { TableClient } = require('@azure/data-tables');
const tables = new Map(); // table → Map(pk → Map(rk → entity))
const calls = [];
const io = () => new Promise((r) => setImmediate(r));

function partition(table, pk) {
  if (!tables.has(table)) tables.set(table, new Map());
  const t = tables.get(table);
  if (!t.has(pk)) t.set(pk, new Map());
  return t.get(pk);
}
function notFound() { const e = new Error('ResourceNotFound'); e.statusCode = 404; return e; }
function pkOf(filter) { const m = /PartitionKey eq '((?:[^']|'')*)'/.exec(filter || ''); return m ? m[1].replace(/''/g, "'") : undefined; }
function put(table, entity, merge) {
  const p = partition(table, entity.partitionKey);
  const prev = merge ? p.get(entity.rowKey) || {} : {};
  p.set(entity.rowKey, { ...prev, ...entity });
}

TableClient.prototype.createTable = async function () { calls.push({ table: this.tableName, op: 'createTable' }); };
TableClient.prototype.getEntity = async function (pk, rk) {
  calls.push({ table: this.tableName, op: 'getEntity', pk, rk });
  await io();
  const e = partition(this.tableName, pk).get(rk);
  if (!e) throw notFound();
  return { ...e, partitionKey: pk, rowKey: rk };
};
TableClient.prototype.listEntities = function (options = {}) {
  const table = this.tableName;
  const pk = pkOf(options.queryOptions?.filter);
  calls.push({ table, op: 'listEntities', pk });
  return (async function* () {
    await io();
    for (const [p, rows] of tables.get(table) || []) {
      if (pk !== undefined && p !== pk) continue;
      for (const [rk, e] of rows) yield { ...e, partitionKey: p, rowKey: rk };
    }
  })();
};
for (const op of ['upsertEntity', 'createEntity', 'updateEntity']) {
  TableClient.prototype[op] = async function (entity, mode) {
    calls.push({ table: this.tableName, op, pk: entity.partitionKey, rk: entity.rowKey });
    await io();
    put(this.tableName, entity, op !== 'createEntity' && mode !== 'Replace');
  };
}
TableClient.prototype.deleteEntity = async function (pk, rk) {
  calls.push({ table: this.tableName, op: 'deleteEntity', pk, rk });
  await io();
  partition(this.tableName, pk).delete(rk);
};
TableClient.prototype.submitTransaction = async function () { throw new Error('submitTransaction is not used by these paths'); };

const READ_OPS = new Set(['getEntity', 'listEntities']);
const isSettingsRead = (tenantId) => (c) => c.table === 'tenants' && c.op === 'getEntity' && c.pk === 'settings' && c.rk === tenantId;
// Every call that belongs to one tenant: its partitions, plus its settings/profile rows.
const ofTenant = (tenantId) => (c) => c.pk === tenantId || (c.table === 'tenants' && c.rk === tenantId);

// Notification store reads/writes (a JSON file per tenant), the store #55 stopped re-reading.
const store = { reads: new Map(), writes: new Map() };
const realRead = fs.readFileSync;
const realWrite = fs.writeFileSync;
const storeTenant = (p) => (String(p).startsWith(NC_DIR) ? path.basename(String(p), '.json') : null);
const bump = (m, k) => m.set(k, (m.get(k) || 0) + 1);
fs.readFileSync = function (p, ...rest) { const t = storeTenant(p); if (t) bump(store.reads, t); return realRead.call(this, p, ...rest); };
fs.writeFileSync = function (p, ...rest) { const t = storeTenant(p); if (t) bump(store.writes, t); return realWrite.call(this, p, ...rest); };

// Moves Date.now() forward, so the 60 s settings TTL lapses as it does between 15-min sweeps.
let skewMs = 0;
const realNow = Date.now;
Date.now = () => realNow() + skewMs;
const advance = (ms) => { skewMs += ms; };

// Lets every fire-and-forget read started by fn (settings refresh, workflow load, playbooks)
// complete and be counted.
async function settle() { for (let i = 0; i < 25; i++) await new Promise((r) => setTimeout(r, 2)); }

// Runs fn and returns the storage calls it caused.
async function measure(fn) {
  const mark = calls.length;
  store.reads.clear(); store.writes.clear();
  const result = await fn();
  await settle();
  return { result, calls: calls.slice(mark), storeReads: new Map(store.reads), storeWrites: new Map(store.writes) };
}

function summary(list) {
  const out = {};
  for (const c of list) { const k = `${c.table}.${c.op}`; out[k] = (out[k] || 0) + 1; }
  return JSON.stringify(out);
}

const tableStorage = require('../src/services/tableStorage');
const { encrypt } = require('../src/services/encryptionService');

// ── Fixtures ────────────────────────────────────────────────────────────────────────────────
const LARGE = 'tenant-199-large';
const SMALL = 'tenant-199-small';
const SCAN = 'tenant-199-scan';
const LARGE_ALERTS = 500;
const SMALL_ALERTS = 50;
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const OLD = new Date(realNow() - 3 * 24 * 3600 * 1000).toISOString(); // past every SLA

function seedSettings(tenantId, overrides = {}) {
  // The stored row as saveTenantSettings writes it: nested objects as JSON strings.
  const row = {
    tenantId,
    updatedAt: '2026-11-01T00:00:00.000Z',
    billing: { plan: 'active' },
    notifications: { telegramBotToken: encrypt('123456:telegram-token'), telegramChatId: '42', adminEmails: [] },
    whitelist: { ips: [], countries: [], devices: [], users: [] },
    ...overrides,
  };
  const flat = { partitionKey: 'settings', rowKey: tenantId };
  for (const [k, v] of Object.entries(row)) flat[k] = typeof v === 'object' ? JSON.stringify(v) : v;
  put('tenants', flat, false);
}

function seedOpenAlerts(tenantId, n) {
  for (let i = 0; i < n; i++) {
    const id = `${tenantId}-alert-${i}`;
    put('alerts', {
      partitionKey: tenantId, rowKey: id, id, tenantId, status: 'open', severity: SEVERITIES[i % 4],
      anomalyType: 'NEW_COUNTRY', anomalyLabel: `New country ${i}`, userPrincipalName: `user${i}@example.test`,
      roles: JSON.stringify(['Global Administrator']), detectedAt: OLD,
    }, false);
  }
}

seedSettings(LARGE);
seedSettings(SMALL);
seedOpenAlerts(LARGE, LARGE_ALERTS);
seedOpenAlerts(SMALL, SMALL_ALERTS);

const tenantRegistry = require('../src/services/tenantRegistry');
const registered = [LARGE, SMALL];
tenantRegistry.getAllTenantIds = () => registered.slice();
tenantRegistry.getActiveTenants = () => [];

const alertsStore = require('../src/services/alertsStore');
const workflowStore = require('../src/services/workflowStore');
const settingsService = require('../src/services/settingsService');
const automationService = require('../src/services/automationService');

// Startup state, as index.js leaves it: alerts in memory, workflows loaded, cases past their SLA.
// Earlier sweeps then escalate every case to level 3 and fill the notification store, so the
// measured sweep is the steady state that runs every 15 minutes.
async function prepareSweep(tenantId, expected) {
  await settingsService.getSettingsAsync(tenantId);
  await alertsStore.loadFromAzure(tenantId);
  const open = alertsStore.getOpen(tenantId);
  assert.strictEqual(open.length, expected);
  await Promise.all(open.map((a) => workflowStore.getAlertWorkflowAsync(tenantId, a.id)));
  for (const a of open) workflowStore.patchAlertWorkflow(tenantId, a.id, { dueAt: OLD }, 'system');
}

let sweepReady = null;
function readySweep() {
  sweepReady ||= (async () => {
    await prepareSweep(LARGE, LARGE_ALERTS);
    await prepareSweep(SMALL, SMALL_ALERTS);
    for (let i = 0; i < 4; i++) { advance(15 * 60 * 1000); automationService.runAutomationSweep(LARGE); automationService.runAutomationSweep(SMALL); await settle(); }
  })();
  return sweepReady;
}

// Per-tenant reads allowed in one steady-state sweep: one settings refresh (the entry has expired
// since the last sweep), with one spare. Nothing else in the sweep needs Table Storage.
const SETTINGS_READS_PER_SWEEP = 2;
const TABLE_CALLS_PER_SWEEP = 3;
const STORE_READS_PER_SWEEP = 2; // notification store: read when the batch opens and at flush
const STORE_WRITES_PER_SWEEP = 1;

function assertSweepBudget(m, tenantId, label) {
  const mine = m.calls.filter(ofTenant(tenantId));
  const settingsReads = mine.filter(isSettingsRead(tenantId)).length;
  const alertLists = mine.filter((c) => c.table === 'alerts' && c.op === 'listEntities').length;
  const reads = mine.filter((c) => READ_OPS.has(c.op)).length;
  const detail = `${label} ${tenantId}: ${summary(mine)}, store reads=${m.storeReads.get(tenantId) || 0} writes=${m.storeWrites.get(tenantId) || 0}`;
  console.log(`[199] ${detail}`);
  assert.ok(settingsReads <= SETTINGS_READS_PER_SWEEP, `${settingsReads} settings reads in one sweep (budget ${SETTINGS_READS_PER_SWEEP}). ${detail}`);
  assert.strictEqual(alertLists, 0, `the sweep listed the alert partition ${alertLists} times. ${detail}`);
  assert.ok(mine.length <= TABLE_CALLS_PER_SWEEP, `${mine.length} Table Storage calls in one sweep (budget ${TABLE_CALLS_PER_SWEEP}). ${detail}`);
  assert.ok((m.storeReads.get(tenantId) || 0) <= STORE_READS_PER_SWEEP, `notification store read ${m.storeReads.get(tenantId)} times. ${detail}`);
  assert.ok((m.storeWrites.get(tenantId) || 0) <= STORE_WRITES_PER_SWEEP, `notification store written ${m.storeWrites.get(tenantId)} times. ${detail}`);
  return { settingsReads, reads, total: mine.length };
}

test(`the cron sweep reads each tenant's settings at most ${SETTINGS_READS_PER_SWEEP}x, not per alert (${LARGE_ALERTS} open alerts)`, async () => {
  await readySweep();
  advance(15 * 60 * 1000); // next cron tick: the 60 s settings entry expired long ago
  const m = await measure(() => automationService.runAutomationSweepAsync());
  assert.strictEqual(m.result.length, 2);
  assert.strictEqual(m.result.find((r) => r.tenantId === LARGE).openAlerts, LARGE_ALERTS);
  const large = assertSweepBudget(m, LARGE, 'cron sweep');
  const small = assertSweepBudget(m, SMALL, 'cron sweep');
  assert.ok(large.settingsReads >= 1, 'an expired entry is refreshed (the sweep must not run on stale settings forever)');
  // 10x the alerts, the same storage cost.
  assert.strictEqual(large.reads, small.reads, `reads grew with the alert count: ${small.reads} for ${SMALL_ALERTS} alerts, ${large.reads} for ${LARGE_ALERTS}`);
  assert.strictEqual(large.total, small.total, `storage calls grew with the alert count: ${small.total} → ${large.total}`);
});

test(`the synchronous single-tenant sweep (GET /alerts/cases) has the same budget`, async () => {
  await readySweep();
  advance(15 * 60 * 1000);
  const m = await measure(() => automationService.runAutomationSweep(LARGE));
  assert.strictEqual(m.result[0].openAlerts, LARGE_ALERTS);
  assertSweepBudget(m, LARGE, 'sync sweep');
});

test('sweeps back to back: the settings read count does not grow with alerts or with sweeps', async () => {
  await readySweep();
  const mark = calls.length;
  const SWEEPS = 4;
  for (let i = 0; i < SWEEPS; i++) {
    advance(15 * 60 * 1000);
    await automationService.runAutomationSweepAsync();
    await settle();
  }
  const settingsReads = calls.slice(mark).filter(isSettingsRead(LARGE)).length;
  const perAlertRate = settingsReads / (SWEEPS * LARGE_ALERTS);
  console.log(`[199] ${SWEEPS} sweeps over ${LARGE_ALERTS} alerts: ${settingsReads} settings reads (${perAlertRate.toFixed(4)} per alert per sweep)`);
  assert.ok(settingsReads <= SWEEPS * SETTINGS_READS_PER_SWEEP, `${settingsReads} settings reads in ${SWEEPS} sweeps`);
});

test('concurrent settings lookups share one Table read: cold, expired and fresh entries', async () => {
  const T = 'tenant-199-concurrent';
  seedSettings(T);
  const N = 200;
  const burst = () => Promise.all([
    ...Array.from({ length: N }, () => settingsService.getSettingsAsync(T)),
    ...Array.from({ length: N }, () => Promise.resolve(settingsService.getSettings(T))),
  ]);

  // Never loaded in this process (just after a restart).
  let m = await measure(burst);
  assert.strictEqual(m.calls.filter(isSettingsRead(T)).length, 1, `cold entry: ${m.calls.filter(isSettingsRead(T)).length} reads for ${2 * N} concurrent lookups`);
  assert.strictEqual(m.result[0].notifications.telegramBotToken, '123456:telegram-token');

  // Expired: one refresh for everyone, and the tenant keeps its real settings meanwhile.
  advance(61 * 1000);
  m = await measure(burst);
  assert.strictEqual(m.calls.filter(isSettingsRead(T)).length, 1, `expired entry: ${m.calls.filter(isSettingsRead(T)).length} reads for ${2 * N} concurrent lookups`);
  assert.ok(m.result.every((s) => s.billing.plan === 'active'), 'a lookup fell back to free-plan defaults while the entry refreshed');

  // Fresh: no read at all.
  m = await measure(async () => { for (let i = 0; i < 5000; i++) settingsService.getSettings(T); });
  assert.strictEqual(m.calls.filter(isSettingsRead(T)).length, 0, 'a fresh entry was read from Table Storage again');
});

// ── Scan (60 s cycle) ───────────────────────────────────────────────────────────────────────
const graphService = require('../src/services/graphService');
const anomalyService = require('../src/services/anomalyService');

const STORED_HISTORY = 3000;   // old alerts already in the tenant's partition
const USERS = 2;
const SIGNINS_PER_USER = 250;  // failed sign-ins in the 48 h window: one candidate alert each
const ALREADY_STORED = 100;    // of user 0's candidates, alerted on by an earlier process

const scanUsers = Array.from({ length: USERS }, (_, u) => ({
  id: `scan-user-${u}`, displayName: `Admin ${u}`, userPrincipalName: `admin${u}@example.test`, roles: ['Global Administrator'],
}));
const signInsOf = (u) => Array.from({ length: SIGNINS_PER_USER }, (_, i) => ({
  id: `si-${u}-${i}`,
  createdDateTime: new Date(Date.parse('2026-11-10T10:00:00Z') - i * 11 * 60000).toISOString(),
  ipAddress: `203.0.${u}.${i % 250}`,
  location: { countryOrRegion: 'NL', city: 'Amsterdam' },
  deviceDetail: {},
  status: { errorCode: 50126 },
  appDisplayName: 'Azure Portal',
}));

graphService.getPrivilegedUsers = async () => { await io(); return scanUsers.map((u) => ({ ...u })); };
graphService.getUserSignIns = async (tenantId, userId) => { await io(); return signInsOf(Number(userId.split('-').pop())); };
graphService.getUserAuditActions = async () => { await io(); return []; };
graphService.revokeUserSessions = async () => { throw new Error('the scan test must not remediate'); };
graphService.disableUser = async () => { throw new Error('the scan test must not remediate'); };

// Free plan and no recipients: the scan detects and stores, and sends nothing.
seedSettings(SCAN, { billing: { plan: 'free' }, notifications: { telegramBotToken: '', telegramChatId: '', adminEmails: [] } });
for (let i = 0; i < STORED_HISTORY; i++) {
  const id = `${SCAN}-old-${i}`;
  put('alerts', { partitionKey: SCAN, rowKey: id, id, tenantId: SCAN, status: 'resolved', severity: 'medium', detectedAt: OLD }, false);
}
for (const s of signInsOf(0).slice(0, ALREADY_STORED)) {
  const id = `${SCAN}-${scanUsers[0].id}-${s.id}-FAILED_SIGN_IN`;
  put('alerts', { partitionKey: SCAN, rowKey: id.replace(/[^a-zA-Z0-9_-]/g, '_'), id, tenantId: SCAN, status: 'open', anomalyType: 'FAILED_SIGN_IN', detectedAt: s.createdDateTime }, false);
}

function scanReads(m) {
  const mine = m.calls.filter(ofTenant(SCAN));
  const alertPointReads = mine.filter((c) => c.table === 'alerts' && c.op === 'getEntity');
  const ids = new Set(alertPointReads.map((c) => c.rk));
  return {
    mine,
    settingsReads: mine.filter(isSettingsRead(SCAN)).length,
    alertLists: mine.filter((c) => c.table === 'alerts' && c.op === 'listEntities').length,
    alertPointReads: alertPointReads.length,
    ids,
    baselineReads: mine.filter((c) => c.table === 'baselines' && c.op === 'getEntity').length,
    otherLists: mine.filter((c) => c.op === 'listEntities' && c.table !== 'alerts').length,
  };
}

// The first scan after a restart (nothing cached), run once and shared by the scan tests so
// each of them still works when run on its own.
let firstScan = null;
function runFirstScan() {
  firstScan ||= measure(() => anomalyService.runFullScan(SCAN)).then((m) => ({ m, r: scanReads(m) }));
  return firstScan;
}

test(`a scan over ${USERS * SIGNINS_PER_USER} candidate alerts never lists the alert partition and reads settings and baselines once`, async () => {
  const { m, r } = await runFirstScan();
  console.log(`[199] scan 1: ${m.result.length} new alerts, ${summary(r.mine)}`);
  assert.strictEqual(r.alertLists, 0, `the scan listed the alert partition ${r.alertLists} times (once per candidate alert before #53)`);
  assert.strictEqual(r.otherLists, 0, 'the scan listed a partition');
  assert.strictEqual(r.alertPointReads, r.ids.size, 'an alert id was read twice in one scan');
  assert.ok(r.ids.size <= USERS * SIGNINS_PER_USER * 2, `${r.ids.size} alert point reads`);
  assert.strictEqual(m.result.length, r.ids.size - ALREADY_STORED, 'only ids missing from Azure become new alerts');
  assert.ok(r.settingsReads <= 1, `${r.settingsReads} settings reads in one scan`);
  assert.ok(r.baselineReads <= USERS, `${r.baselineReads} baseline reads for ${USERS} users`);
});

test('the next scan cycle reads no known alert, baseline or settings row again (beyond one settings refresh)', async () => {
  const first = await runFirstScan();
  advance(61 * 1000); // next 60 s cycle: the settings entry expired
  const m = await measure(() => anomalyService.runFullScan(SCAN));
  const r = scanReads(m);
  console.log(`[199] scan 2: ${m.result.length} new alerts, ${summary(r.mine)}`);
  const reread = [...r.ids].filter((id) => first.r.ids.has(id));
  assert.deepStrictEqual(reread, [], `${reread.length} known alerts were looked up again`);
  assert.strictEqual(r.alertLists, 0, `the scan listed the alert partition ${r.alertLists} times`);
  assert.strictEqual(r.baselineReads, 0, `${r.baselineReads} baseline rows read again`);
  assert.ok(r.settingsReads <= 1, `${r.settingsReads} settings reads in one scan`);
  // Whatever the second cycle reads is new work only: at most one read per new alert id, plus settings.
  const reads = r.mine.filter((c) => READ_OPS.has(c.op)).length;
  assert.ok(reads <= r.ids.size + 1, `${reads} reads for ${r.ids.size} new alert ids`);
});

test('a steady-state scan cycle (nothing new) reads one settings row and nothing else', async () => {
  await runFirstScan();
  // Cycles until the replayed 48 h window yields no new alert ids (the third cycle, in practice).
  let m;
  for (let i = 0; i < 5; i++) {
    advance(61 * 1000);
    m = await measure(() => anomalyService.runFullScan(SCAN));
    if (m.result.length === 0) break;
  }
  assert.strictEqual(m.result.length, 0, 'the replayed window kept producing new alerts');
  const r = scanReads(m);
  const reads = r.mine.filter((c) => READ_OPS.has(c.op));
  console.log(`[199] steady scan: ${summary(r.mine)}`);
  assert.ok(reads.length <= 1, `${reads.length} reads in a scan with nothing new: ${summary(reads)}`);
});

// ── Baseline writes (IdentityMonitor#60) ────────────────────────────────────────────────────
const baselineWrites = (m) => m.calls.filter(ofTenant(SCAN)).filter((c) => c.table === 'baselines' && c.op === 'upsertEntity').length;

test('a scan cycle with no new sign-in writes no baseline row', async () => {
  await runFirstScan();
  advance(61 * 1000);
  await measure(() => anomalyService.runFullScan(SCAN));
  advance(61 * 1000);
  const m = await measure(() => anomalyService.runFullScan(SCAN));
  assert.strictEqual(baselineWrites(m), 0, `${baselineWrites(m)} baseline writes for ${USERS * SIGNINS_PER_USER} sign-ins already stored`);
});

test('the first scan after a restart writes one baseline row per user', async () => {
  const { m } = await runFirstScan();
  assert.strictEqual(baselineWrites(m), USERS, `${baselineWrites(m)} baseline writes for ${USERS} users`);
});

const incidentStore = require('../src/services/incidentStore');
const cleanSignIn = (id, minute = 0) => ({ id, createdDateTime: new Date(Date.parse('2026-11-10T10:00:00Z') + minute * 60000).toISOString(), ipAddress: '198.51.100.7', location: { countryOrRegion: 'NL' }, deviceDetail: {}, status: { errorCode: 0 } });
const replay = (user, signIns) => measure(async () => {
  for (const s of signIns) incidentStore.updateBaselineProfile(SCAN, user, s);
  await incidentStore.flushBaselineProfile(SCAN, user);
});

test('a new sign-in is written once; a replayed one is not written again', async () => {
  const batch = Array.from({ length: 200 }, (_, i) => cleanSignIn(`b-${i}`, i));
  assert.strictEqual(baselineWrites(await replay('budget-user', batch)), 1);
  assert.strictEqual((await tableStorage.getBaseline(SCAN, 'budget-user')).recentSignIns.at(-1).id, 'b-199');
  assert.strictEqual(baselineWrites(await replay('budget-user', batch)), 0);
  assert.strictEqual(baselineWrites(await replay('budget-user', [...batch, cleanSignIn('b-200', 200)])), 1);
  assert.strictEqual((await tableStorage.getBaseline(SCAN, 'budget-user')).recentSignIns.at(-1).id, 'b-200');
});

test('late sign-ins older than the stored ones do not leave a stale row behind', async () => {
  const newer = Array.from({ length: 40 }, (_, i) => cleanSignIn(`new-${i}`, 100 + i));
  const older = Array.from({ length: 40 }, (_, i) => cleanSignIn(`old-${i}`, i));
  await replay('late-user', newer);
  assert.strictEqual(baselineWrites(await replay('late-user', [...older, ...newer])), 1);
  const stored = (await tableStorage.getBaseline(SCAN, 'late-user')).recentSignIns.map((s) => s.id);
  assert.deepStrictEqual(stored, newer.map((s) => s.id), 'the stored history ends where the scan ended');
});

test('a baseline write that failed is tried again in the next cycle', async () => {
  const real = tableStorage.saveBaseline;
  const one = [cleanSignIn('retry-1')];
  tableStorage.saveBaseline = async () => { throw new Error('storage is down'); };
  try { await replay('retry-user', one); } finally { tableStorage.saveBaseline = real; }
  assert.strictEqual(baselineWrites(await replay('retry-user', one)), 1);
  assert.strictEqual(baselineWrites(await replay('retry-user', one)), 0);
});
