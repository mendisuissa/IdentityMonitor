'use strict';
// Step 2b of decision #198: after a fix, ask Defender whether the CVE is really closed on the
// pilot devices. A fix is "installed" until Defender agrees; only then is it "closed".

const MACHINE_LIMIT = 1000;

function normName(n) { return String(n || '').trim().toLowerCase().split('.')[0]; }

// Pure: compares the devices Defender still lists for the CVE with the pilot devices.
function evaluateClosure({ stillAffected, pilotDevices }) {
  const pilot = new Set((pilotDevices || []).map(normName).filter(Boolean));
  if (pilot.size === 0) return { status: 'unknown', reason: 'no-pilot-devices', remaining: [] };
  const remaining = [...new Set((stillAffected || []).map(normName).filter((n) => pilot.has(n)))];
  return remaining.length === 0
    ? { status: 'closed', remaining: [] }
    : { status: 'still-open', remaining };
}

async function listPilotDeviceNames(tenantId, pilotGroupId) {
  const { getClientForTenant } = require('./graphService');
  const client = await getClientForTenant(tenantId);
  const out = [];
  let url = `/groups/${encodeURIComponent(pilotGroupId)}/members/microsoft.graph.device?$select=displayName&$top=100`;
  for (let i = 0; i < 20 && url; i++) {
    const page = await client.api(url).get();
    for (const d of page.value || []) {
      // A pilot device we cannot name could still be vulnerable: the check must not go on without it.
      if (!normName(d.displayName)) throw new Error('a pilot group device has no name');
      out.push(d.displayName);
    }
    url = page['@odata.nextLink'] || null;
  }
  if (url) throw new Error('pilot group has more devices than the check can read');
  return out;
}

// Never throws: if Defender or Graph cannot answer, the answer is "unknown", not "closed".
async function verifyCveClosed(tenantId, cveId, pilotGroupId) {
  try {
    const { listTenantVulnerabilityMachines } = require('./tenantDefenderClient');
    const [pilotDevices, machines] = await Promise.all([
      listPilotDeviceNames(tenantId, pilotGroupId),
      listTenantVulnerabilityMachines(tenantId, cveId, MACHINE_LIMIT)
    ]);
    // A full page means Defender may have more rows than we read: never call that "closed".
    if (machines.items.length >= MACHINE_LIMIT) return { status: 'unknown', reason: 'incomplete-defender-results', remaining: [] };
    if (machines.unsupportedIdentifier) return { status: 'unknown', reason: 'not-a-cve', remaining: [] };
    // A row without a device name could be a pilot device: never call that "closed".
    if (machines.items.some((m) => !normName(m.computerDnsName))) return { status: 'unknown', reason: 'unidentified-affected-machine', remaining: [] };
    const r = evaluateClosure({ stillAffected: machines.items.map((m) => m.computerDnsName), pilotDevices });
    return { ...r, pilotDeviceCount: pilotDevices.length, pilotGroupId };
  } catch (err) {
    return { status: 'unknown', reason: String(err?.message || err).slice(0, 200), remaining: [] };
  }
}

module.exports = { evaluateClosure, verifyCveClosed };
