'use strict';
// Decision #198, step 2 (30.11.2026): a fix reaches a customer's devices only after an admin
// approves that exact fix, only on the pilot group the customer chose, and never through a
// PowerShell script that IdentityMonitor wrote and did not sign.

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function guardError(code, message, status = 409) {
  const err = new Error(message);
  err.code = code;
  err.status = status;
  return err;
}

function unsignedScriptBlocked() {
  return guardError(
    'UNSIGNED_SCRIPT_BLOCKED',
    'IdentityMonitor does not push its own PowerShell scripts to devices, because they are not signed. ' +
    'Fix this with Windows Update or a WinGet package, or run a Device Health Script you already have in Intune.'
  );
}

function assertNotAllDevices(options = {}) {
  if (options.deployToAllDevices || options.assignToAllDevices) {
    throw guardError(
      'ALL_DEVICES_BLOCKED',
      'IdentityMonitor no longer deploys a fix to every device at once. It installs on your pilot group first.'
    );
  }
}

function isGuid(value) {
  return GUID.test(String(value || '').trim());
}

async function getPilotGroupId(tenantId) {
  const settingsService = require('./settingsService');
  const settings = await settingsService.getSettingsAsync(tenantId).catch(() => null);
  const id = String(settings?.remediation?.pilotGroupId || '').trim();
  return isGuid(id) ? id : null;
}

function pilotGroupRequired() {
  return guardError(
    'PILOT_GROUP_REQUIRED',
    'Choose a pilot group first. IdentityMonitor installs a fix only on the Entra group you pick, never on every device.'
  );
}

// Step 2b: one switch that stops every change to the customer's devices.
// Fails closed: if the tenant's settings cannot be read, Remediate counts as off, because the
// saved "off" switch cannot be seen.
async function isRemediateRevoked(tenantId) {
  const settingsService = require('./settingsService');
  let settings = null;
  try { settings = await settingsService.getSettingsAsync(tenantId); } catch (_) { return true; }
  if (!settings || settings._loadFailed === true) return true;
  return settings.remediation?.revoked === true;
}

async function assertRemediateEnabled(tenantId) {
  if (await isRemediateRevoked(tenantId)) {
    throw guardError(
      'REMEDIATE_REVOKED',
      'Remediate is switched off for this tenant. IdentityMonitor makes no changes until an admin switches it back on.',
      403
    );
  }
}

module.exports = { isRemediateRevoked, assertRemediateEnabled, guardError, unsignedScriptBlocked, assertNotAllDevices, getPilotGroupId, pilotGroupRequired, isGuid };
