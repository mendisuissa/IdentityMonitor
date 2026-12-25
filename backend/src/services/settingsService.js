// settingsService.js — per-tenant settings persisted to Azure Table Storage
const tableStorage = require('./tableStorage');
const { encrypt, decrypt } = require('./encryptionService');

const ENCRYPTED_NOTIFICATION_FIELDS = ['telegramBotToken'];

function encryptNotificationSecrets(settings) {
  if (!settings?.notifications) return settings;
  const notif = { ...settings.notifications };
  ENCRYPTED_NOTIFICATION_FIELDS.forEach(f => { if (notif[f]) notif[f] = encrypt(notif[f]); });
  return { ...settings, notifications: notif };
}

function decryptNotificationSecrets(settings) {
  if (!settings?.notifications) return settings;
  const notif = { ...settings.notifications };
  ENCRYPTED_NOTIFICATION_FIELDS.forEach(f => { if (notif[f]) notif[f] = decrypt(notif[f]); });
  return { ...settings, notifications: notif };
}

const _cache = new Map();
const CACHE_TTL = 60 * 1000;
// #105: one Azure read per tenant at a time. Without this, every getSettings call made while the
// entry was expired started its own read (and its own decrypt), so a sweep over N open alerts
// queued ~3N reads whose completions then blocked the event loop for minutes.
const _inFlight = new Map();

function _cacheGet(tenantId) {
  const entry = _cache.get(tenantId);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) return null; // expired; kept for _cacheStale until refreshed
  return entry.data;
}
// The last settings loaded for the tenant, even if expired (null if never loaded).
function _cacheStale(tenantId) {
  const entry = _cache.get(tenantId);
  return entry ? entry.data : null;
}
function _cacheSet(tenantId, data) { _cache.set(tenantId, { data, expiresAt: Date.now() + CACHE_TTL }); }

function defaultSettings(tenantId) {
  return {
    tenantId, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
    billing: { plan: 'free', pricePerMonth: 15, currency: 'USD', tenantCount: 1 },
    admins: [],
    notifications: { adminEmails: [], userNotify: true, emailOnSeverity: ['critical', 'high', 'medium'], telegramBotToken: process.env.TELEGRAM_BOT_TOKEN || '', telegramChatId: process.env.TELEGRAM_CHAT_ID || '', telegramOnSeverity: ['critical', 'high'] },
    detectionRules: { NEW_IP: { enabled: true, severity: 'medium' }, NEW_COUNTRY: { enabled: true, severity: 'high' }, UNKNOWN_DEVICE: { enabled: true, severity: 'medium' }, IMPOSSIBLE_TRAVEL: { enabled: true, severity: 'critical' }, OFF_HOURS: { enabled: false, severity: 'low' }, FAILED_MFA: { enabled: true, severity: 'high' }, HIGH_RISK: { enabled: true, severity: 'critical' }, FAILED_SIGN_IN: { enabled: true, severity: 'medium' } },
    workHours: { timezone: 'Asia/Jerusalem', startHour: 7, endHour: 20, workDays: [0,1,2,3,4], slaMode: 'business_hours', criticalRuns24x7: true, quietHoursEnabled: false, quietStartHour: 22, quietEndHour: 6 },
    businessHours: { timezone: 'Asia/Jerusalem', startHour: 7, endHour: 20, workDays: [0,1,2,3,4], slaMode: 'business_hours', criticalRuns24x7: true, quietHoursEnabled: false, quietStartHour: 22, quietEndHour: 6 },
    autoActions: { critical: { revokeSession: true, disableUser: false, telegramPlaybook: true }, high: { revokeSession: true, disableUser: false, telegramPlaybook: true }, medium: { revokeSession: false, disableUser: false, telegramPlaybook: false }, low: { revokeSession: false, disableUser: false, telegramPlaybook: false } },
    whitelist: { ips: [], countries: [], devices: [], users: [] },
    monitoredRoles: ['Global Administrator', 'Intune Administrator', 'Cloud Device Administrator', 'Privileged Role Administrator'],
    policyPack: 'balanced',
    escalation: { enabled: true, criticalMinutes: 30, highMinutes: 120, notifyRoles: ['owner', 'admin', 'msp_operator'] },
    approvalPolicies: { critical: ['responder', 'admin', 'owner'], high: ['responder', 'admin'], medium: ['analyst'], low: ['analyst'] },
    assignmentRules: { enabled: true, severityOwners: { critical: '', high: '', medium: '', low: '' }, defaultOwner: '' },
    runbooks: { critical: ['Validate sign-in context and correlated alerts', 'Trigger session revoke if user risk remains elevated', 'Escalate to tenant owner for emergency approval'], high: ['Review sign-in evidence and confirm device posture', 'Notify owner and responder lane'], medium: ['Review anomaly details', 'Add comment and assign analyst'], low: ['Monitor only'] },
    orchestrationPolicies: { allowCrossTenantSweep: true, allowBulkNotify: true, requireApprovalForDisable: true, maxTenantsPerRun: 10 },
    responsePolicies: { critical: { slaMinutes: 30, autoContain: true, requireApproval: true, notifyRoles: ['owner', 'admin', 'responder'], allowedActions: ['monitor', 'revoke', 'disable'] }, high: { slaMinutes: 120, autoContain: false, requireApproval: true, notifyRoles: ['owner', 'admin'], allowedActions: ['monitor', 'revoke'] }, medium: { slaMinutes: 240, autoContain: false, requireApproval: false, notifyRoles: ['analyst'], allowedActions: ['monitor'] }, low: { slaMinutes: 480, autoContain: false, requireApproval: false, notifyRoles: ['analyst'], allowedActions: ['monitor'] } },
    suppressionRules: [],
    responseExceptions: { rolesRequireApproval: ['Global Administrator', 'Privileged Role Administrator'], blockedActionsByRole: { 'Break Glass Account': ['disable'], 'Emergency Access': ['disable'] } },
    retentionPolicy: { incidentDays: 180, auditDays: 365, reportDays: 365, includeDismissedInTrend: true }
  };
}

function _migrate(data, tenantId) {
  const def = defaultSettings(tenantId);
  ['billing','admins','workHours','businessHours','policyPack','escalation','approvalPolicies','assignmentRules','runbooks','orchestrationPolicies','responsePolicies','suppressionRules','responseExceptions','retentionPolicy'].forEach(k => { if (!data[k]) data[k] = def[k]; });
  if (data.workHours && !data.businessHours) data.businessHours = data.workHours;
  return data;
}

async function _fetchAndCache(tenantId) {
  let loadFailed = false;
  try {
    const raw = await tableStorage.getTenantSettings(tenantId);
    if (raw && Object.keys(raw).length > 2) {
      const fetched = decryptNotificationSecrets(_migrate({ ...raw, tenantId }, tenantId));
      // Only overwrite cache if fetched data is newer than what's currently cached
      // (saveSettings sets updatedAt to now, so a recent save wins over a stale Azure read)
      const current = _cacheGet(tenantId);
      if (!current || new Date(fetched.updatedAt || 0) >= new Date(current.updatedAt || 0)) {
        _cacheSet(tenantId, fetched);
      }
      return fetched;
    }
  } catch (err) { loadFailed = true; console.warn('[Settings] Azure fetch failed:', err.message); }
  // Only set defaults if nothing else has populated the cache in the meantime. A failed refresh
  // of an expired entry keeps the last loaded settings for another TTL instead of resetting the
  // tenant to defaults.
  if (!_cacheGet(tenantId)) {
    const stale = _cacheStale(tenantId);
    if (stale) { _cacheSet(tenantId, stale); return stale; }
    const def = defaultSettings(tenantId);
    // Defaults made up after a failed read say nothing about the tenant's real choices
    // (for example that Remediate was switched off). Safety checks read this marker.
    if (loadFailed) Object.defineProperty(def, '_loadFailed', { value: true, enumerable: false });
    _cacheSet(tenantId, def);
    return def;
  }
  return _cacheGet(tenantId);
}

// Sync read. On an expired entry it returns the last loaded settings while one refresh runs
// (it used to return free-plan defaults until the read came back); defaults only before the
// tenant's settings were ever loaded.
function getSettings(tenantId) {
  const cached = _cacheGet(tenantId);
  if (cached) return cached;
  _refresh(tenantId).catch(() => {});
  return _cacheStale(tenantId) || defaultSettings(tenantId);
}

async function getSettingsAsync(tenantId) {
  const cached = _cacheGet(tenantId);
  if (cached) return cached;
  return _refresh(tenantId);
}

function _refresh(tenantId) {
  let p = _inFlight.get(tenantId);
  if (p) return p;
  p = _fetchAndCache(tenantId).finally(() => { if (_inFlight.get(tenantId) === p) _inFlight.delete(tenantId); });
  _inFlight.set(tenantId, p);
  return p;
}

function saveSettings(tenantId, updates) {
  const current = _cacheGet(tenantId) || _cacheStale(tenantId) || defaultSettings(tenantId);
  const merged = deepMerge(current, updates);
  if (merged.workHours && !merged.businessHours) merged.businessHours = merged.workHours;
  merged.tenantId = tenantId; merged.updatedAt = new Date().toISOString();
  _cacheSet(tenantId, merged);
  tableStorage.saveTenantSettings(tenantId, encryptNotificationSecrets(merged)).catch(err => console.error('[Settings] save error:', err.message));
  return merged;
}

async function saveSettingsAsync(tenantId, updates) {
  const current = await getSettingsAsync(tenantId);
  const merged = deepMerge(current, updates);
  if (merged.workHours && !merged.businessHours) merged.businessHours = merged.workHours;
  merged.tenantId = tenantId; merged.updatedAt = new Date().toISOString();
  await tableStorage.saveTenantSettings(tenantId, encryptNotificationSecrets(merged));
  _cacheSet(tenantId, merged);
  return merged;
}

const INTERNAL_DOMAINS = ['modernendpoint.tech', '365-poc.com'];

function isInternalEmail(email) {
  const e = (email || '').toLowerCase().trim();
  return e !== '' && INTERNAL_DOMAINS.some(d => e.endsWith('@' + d));
}

function getTrialStatus(tenantId, userEmail) {
  // BILLING_DISABLED=true → always treat as active (useful for self-hosted / dev environments)
  if (process.env.BILLING_DISABLED === 'true') return { status: 'active', daysLeft: null };

  // Owner/internal tenants are always Pro
  // 1. Explicit tenant ID list (env var, comma-separated)
  const ownerIds = (process.env.OWNER_TENANT_IDS || process.env.OWNER_TENANT_ID || '')
    .split(',').map(s => s.trim()).filter(Boolean);
  if (ownerIds.includes(tenantId)) return { status: 'active', daysLeft: null };

  // 2. Email passed directly by caller (e.g. from session)
  if (isInternalEmail(userEmail)) return { status: 'active', daysLeft: null };

  // 3. Fall back to tenant registry primaryEmail
  try {
    const registry = require('./tenantRegistry');
    const entry = registry.getTenant(tenantId);
    if (isInternalEmail(entry?.primaryEmail)) return { status: 'active', daysLeft: null };
  } catch (_) { /* registry not available — fall through */ }

  const s = getSettings(tenantId);
  const billing = s.billing || {};
  // Freemium model: 'active' = paid subscription, everything else = free tier
  if (billing.plan === 'active') return { status: 'active', daysLeft: null };
  return { status: 'free', daysLeft: null };
}

/** Returns true only when the tenant has an active paid Gumroad subscription. */
function isPremium(tenantId) {
  if (process.env.BILLING_DISABLED === 'true') return true;
  return getTrialStatus(tenantId).status === 'active';
}

/** In freemium model every tenant can access the app — returns true always. */
function isTrialOrActive(/* tenantId */) { return true; }
async function addAdmin(tenantId, admin) {
  const s = await getSettingsAsync(tenantId);
  if (!s.admins) s.admins = [];
  if (!s.admins.find(a => a.email === admin.email)) s.admins.push({ ...admin, addedAt: new Date().toISOString() });
  return saveSettingsAsync(tenantId, { admins: s.admins });
}
async function removeAdmin(tenantId, email) {
  const s = await getSettingsAsync(tenantId);
  s.admins = (s.admins || []).filter(a => a.email !== email);
  return saveSettingsAsync(tenantId, { admins: s.admins });
}
function getAdmins(tenantId) { return getSettings(tenantId).admins || []; }

function isOffHours(settings, dateStr) {
  const wh = settings.workHours; if (!wh) return false;
  try {
    const d = new Date(dateStr);
    const localHour = new Date(d.toLocaleString('en-US', { timeZone: wh.timezone })).getHours();
    const localDay  = new Date(d.toLocaleString('en-US', { timeZone: wh.timezone })).getDay();
    return !(wh.workDays || [0,1,2,3,4]).includes(localDay) || !(localHour >= (wh.startHour || 7) && localHour < (wh.endHour || 20));
  } catch (e) { return false; }
}

function isWhitelisted(settings, signIn) {
  const wl = settings.whitelist || {};
  if (wl.users    && wl.users.includes(signIn.userPrincipalName)) return true;
  if (wl.ips      && signIn.ipAddress && wl.ips.includes(signIn.ipAddress)) return true;
  const country = signIn.location?.countryOrRegion;
  if (wl.countries && country && wl.countries.includes(country)) return true;
  const deviceName = signIn.deviceDetail?.displayName;
  const deviceId   = signIn.deviceDetail?.deviceId;
  if (wl.devices && ((deviceName && wl.devices.includes(deviceName)) || (deviceId && wl.devices.includes(deviceId)))) return true;
  return false;
}

function isRuleEnabled(settings, anomalyType) { return settings.detectionRules?.[anomalyType]?.enabled !== false; }
function getEffectiveSeverity(settings, anomalyType) { return settings.detectionRules?.[anomalyType]?.severity || 'medium'; }

function getAdminEmails(settings) {
  const emails = [...(settings.notifications?.adminEmails || [])];
  for (const admin of (settings.admins || [])) {
    if (['owner', 'admin'].includes(admin.role) && admin.email && !emails.includes(admin.email)) emails.push(admin.email);
  }
  return emails;
}

function deepMerge(target, source) {
  const result = Object.assign({}, target);
  for (const key of Object.keys(source)) {
    if (source[key] && typeof source[key] === 'object' && !Array.isArray(source[key])) result[key] = deepMerge(target[key] || {}, source[key]);
    else result[key] = source[key];
  }
  return result;
}

function clearCache(tenantId) { _cache.delete(tenantId); }

module.exports = { getSettings, getSettingsAsync, saveSettings, saveSettingsAsync, getTrialStatus, isPremium, isTrialOrActive, addAdmin, removeAdmin, getAdmins, isWhitelisted, isRuleEnabled, getEffectiveSeverity, getAdminEmails, isOffHours, defaultSettings, clearCache };
