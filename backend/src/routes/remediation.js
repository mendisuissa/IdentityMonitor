const express = require('express');
const { classifyFinding, enrichFinding } = require('../services/remediationCatalog');
const {
  getExternalHealth,
  resolveApplicationRemediation,
  executeApplicationRemediation
} = require('../services/webappExecutionClient');
const {
  planNativeRemediation,
  executeNativeRemediation,
  executeImmediateWindowsUpdate,
  listTenantConfigurationPolicies,
  listTenantDeviceScripts
} = require('../services/nativeRemediationExecutor');
const { BUILT_IN_POLICY_TEMPLATES, getRecommendedPolicyTemplates } = require('../services/builtInPolicyTemplates');
const { saveRemediationRecord, getRemediationHistory, getRemediationStats } = require('../services/remediationHistoryStore');
const { sendRemediationNotification } = require('../services/emailService');
const autoRemediationService = require('../services/autoRemediationService');
const { requirePermission, getActor } = require('../services/accessControl');
const { assertNotAllDevices, assertRemediateEnabled, isRemediateRevoked, guardError, getPilotGroupId, pilotGroupRequired, isGuid } = require('../services/remediationGuard');
const settingsService = require('../services/settingsService');
const { verifyCveClosed } = require('../services/remediationVerifier');
const { getClientForTenant } = require('../services/graphService');

const router = express.Router();

// ── In-memory job store for async auto-remediation runs ──────────────────────
// Key: jobId (string)  Value: { status: 'running'|'completed'|'error', summaries?, error? }
const _autoRemJobs = new Map();
function _cleanupJob(jobId) {
  setTimeout(() => _autoRemJobs.delete(jobId), 15 * 60 * 1000); // expire after 15 min
}

function getTenantIdFromRequest(req) {
  const sessionTenantId = req.session?.tenant?.tenantId || null;
  const requestedTenantId = req.body?.tenantId || null;
  if (!sessionTenantId) {
    const err = new Error('No authenticated tenant session was found.');
    err.status = 401;
    throw err;
  }
  if (requestedTenantId && requestedTenantId !== sessionTenantId) {
    const err = new Error('Cross-tenant remediation requests are not allowed.');
    err.status = 403;
    throw err;
  }
  return sessionTenantId;
}


router.get('/catalog/intune-policies', async (req, res) => {
  try {
    const tenantId = getTenantIdFromRequest({ session: req.session, body: { tenantId: req.query?.tenantId || null } });
    const finding = enrichFinding({
      cveId: req.query?.cveId || null,
      productName: req.query?.productName || null,
      displayProductName: req.query?.displayProductName || null,
      category: req.query?.category || null,
      description: req.query?.description || null,
      classification: {
        type: req.query?.classificationType || null,
        family: req.query?.classificationFamily || null,
      },
    });
    const recommended = getRecommendedPolicyTemplates(finding);
    const tenantPolicies = await listTenantConfigurationPolicies(tenantId);
    res.json({
      ok: true,
      tenantId,
      recommended,
      builtIn: BUILT_IN_POLICY_TEMPLATES,
      tenantPolicies,
    });
  } catch (error) {
    return res.status(error.status || 500).json({ ok: false, error: error.message, details: error.details || null });
  }
});

router.get('/catalog/intune-scripts', async (req, res) => {
  try {
    const tenantId = getTenantIdFromRequest({ session: req.session, body: { tenantId: req.query?.tenantId || null } });
    const scripts = await listTenantDeviceScripts(tenantId);
    res.json({ ok: true, tenantId, scripts });
  } catch (error) {
    return res.status(error.status || 500).json({ ok: false, error: error.message, details: error.details || null });
  }
});

router.get('/health', async (_req, res) => {
  const external = await getExternalHealth();
  res.json({
    ok: true,
    service: 'identity-remediation-orchestrator',
    graphConfigured: !!process.env.CLIENT_ID && !!process.env.CLIENT_SECRET,
    external
  });
});

// Debug: resolve a finding against the Webapp — call from browser to diagnose
// GET /api/remediation/debug-resolve?productName=microsoft_edge&publisher=microsoft
router.get('/debug-resolve', async (req, res) => {
  try {
    const { resolveApplicationRemediation } = require('../services/webappExecutionClient');
    const { enrichFinding } = require('../services/remediationCatalog');
    const finding = enrichFinding({
      productName: req.query.productName || null,
      softwareName: req.query.softwareName || null,
      publisher: req.query.publisher || null,
      description: req.query.description || null,
      category: req.query.category || 'application',
      cveId: req.query.cveId || null,
    });
    const result = await resolveApplicationRemediation(finding);
    return res.json({ ok: true, finding, result });
  } catch (err) {
    return res.json({ ok: false, error: err?.message, status: err?.status, details: err?.details });
  }
});

router.post('/plan', async (req, res) => {
  try {
    const tenantId = getTenantIdFromRequest(req);
    const { finding = {}, options = {} } = req.body || {};
    const enrichedFinding = enrichFinding(finding);
    const classification = enrichedFinding.classification || classifyFinding(enrichedFinding);

    if (classification.type === 'unsupported-platform') {
      const platformHint = (() => {
        const p = String(enrichedFinding.productName || '').toLowerCase();
        const pub = String(enrichedFinding.publisher || '').toLowerCase();
        if (/ubuntu|debian|rhel|centos|fedora|alpine|opensuse|linux/.test(p) || ['canonical','debian','red hat','redhat'].some(x => pub.includes(x))) return 'Linux';
        if (/macos|os x|xcode/.test(p) || pub.includes('apple')) return 'macOS';
        if (/iphone|ipad|ipados|on ios|for ios/.test(p)) return 'iOS';
        if (/android/.test(p)) return 'Android';
        return 'non-Windows';
      })();
      return res.json({
        ok: true, tenantId, classification, finding: enrichedFinding,
        plan: {
          executor: 'none',
          supported: false,
          remediationType: 'manual-review',
          autoRemediate: false,
          app: null, candidates: [], checkedSources: [],
          executionMode: 'guided-manual',
          message: `This CVE affects a ${platformHint} platform. Automated remediation via Intune WinGet is only available for Windows applications. Remediate through the platform's native package manager or app store.`,
          statusCard: {
            code: 'unsupported-platform',
            label: `${platformHint} · not supported`,
            tone: 'warning',
            message: `${platformHint} platform — Intune WinGet remediation does not apply. Use the platform's native update mechanism.`
          },
          executionPath: {
            classification: 'unsupported-platform',
            family: 'non-windows',
            executor: 'none',
            status: 'manual',
            route: `${platformHint} → Manual / native package manager`
          },
          manualSteps: platformHint === 'Linux'
            ? [
                'Identify all affected Linux devices using the Exposed devices tab.',
                'Run the appropriate package manager: `apt-get upgrade <package>` (Debian/Ubuntu) or `yum update <package>` (RHEL/CentOS).',
                'Verify remediation by re-running a Defender scan or checking the package version.',
                'Document the action taken and mark the case as resolved.'
              ]
            : platformHint === 'macOS'
            ? [
                'Identify all affected macOS devices.',
                'Deploy the update via Jamf, Mosyle, or the relevant MDM solution for macOS.',
                'Alternatively, use `brew upgrade <package>` if Homebrew is centrally managed.',
                'Verify remediation and document.'
              ]
            : (platformHint === 'iOS' || platformHint === 'Android')
            ? [
                'Identify all affected mobile devices.',
                'Ensure the app is set to auto-update via the App Store / Google Play, or push the update via Intune MAM or Apple Business Manager.',
                'Verify device compliance status in Intune.',
                'Document the action taken.'
              ]
            : [
                'Identify all affected devices using the Exposed devices tab.',
                'Apply the vendor-recommended update or patch on each affected device.',
                'Verify remediation by re-running a Defender scan.',
                'Document the action taken and mark the case as resolved.'
              ],
        }
      });
    }

    if (classification.type === 'application') {
      // Fast catalog resolve — no Graph calls at plan time, only at execute time
      const resolved = await resolveApplicationRemediation(enrichedFinding);
      const isResolved = resolved.ok && resolved.supported;
      const plan = {
        executor: 'local-winget',
        supported: isResolved,
        remediationType: isResolved ? 'winget-intune-upgrade' : 'manual-review',
        autoRemediate: isResolved,
        app: resolved.app || null,
        candidates: [],
        checkedSources: ['local-catalog'],
        message: resolved.message || (isResolved
          ? `Ready to deploy "${resolved.app?.displayName}" (${resolved.app?.wingetId}) via Intune WinGet.`
          : 'No WinGet package found. Manual remediation required.'),
        executionMode: isResolved ? 'local-winget-live' : 'guided-manual',
        statusCard: {
          code: isResolved ? 'local-winget-ready' : 'no-winget-package',
          label: isResolved ? 'WinGet · ready' : 'manual remediation',
          tone: isResolved ? 'success' : 'warning',
          message: isResolved
            ? `Package resolved: ${resolved.app?.wingetId}. Click Execute to deploy via Intune.`
            : resolved.message || 'No matching WinGet package found for this CVE.',
        },
        executionPath: {
          classification: 'application',
          family: 'software',
          executor: isResolved ? 'local-winget' : 'guided-manual',
          status: isResolved ? 'ready' : 'manual',
          route: isResolved
            ? `Application → WinGet (${resolved.app?.wingetId}) → Intune All Devices`
            : 'Application → Manual remediation',
        },
        ...(!isResolved && {
          manualSteps: [
            'Identify all affected devices using the Exposed devices tab.',
            'Apply the vendor-recommended update or patch on each affected device.',
            'Verify remediation by re-running a Defender scan.',
            'Document the action taken and mark the case as resolved.'
          ],
        }),
      };
      return res.json({ ok: true, tenantId, classification, finding: enrichedFinding, plan });
    }

    const plan = await planNativeRemediation({ classification, finding: enrichedFinding, options });
    return res.json({ ok: true, tenantId, classification, finding: enrichedFinding, plan });
  } catch (error) {
    return res.status(error.status || 500).json({ ok: false, error: error.message, details: error.details || null });
  }
});

// Decision #198: a fix runs only when an admin (alerts.approve) confirms that exact fix,
// only on explicit devices or the pilot group, never on every device.
router.post('/execute', requirePermission('alerts.approve'), async (req, res) => {
  try {
    const tenantId = getTenantIdFromRequest(req);
    const { approvalId = null, finding = {}, devices = [], plan = {}, options = {}, confirm = false } = req.body || {};
    if (confirm !== true) {
      return res.status(428).json({ ok: false, code: 'CONFIRM_REQUIRED', error: 'Approve this fix first. IdentityMonitor changes devices only after an admin confirms the fix.' });
    }
    await assertRemediateEnabled(tenantId);
    assertNotAllDevices(options);
    const approvedBy = getActor(req);
    const enrichedFinding = enrichFinding(finding);
    const classification = enrichedFinding.classification || classifyFinding(enrichedFinding);

    const cveId       = enrichedFinding.cveId || enrichedFinding.id || finding.cveId || finding.id || '';
    const productName = enrichedFinding.productName || enrichedFinding.displayProductName || '';
    const category    = classification.type || 'unknown';
    const severity    = enrichedFinding.severity || finding.severity || '';

    /** Helper: persist result to history and send email notification (fire-and-forget) */
    function saveHistory(status, message, result) {
      saveRemediationRecord({
        tenantId, cveId, productName, category, severity,
        status, message,
        executor:    'manual',
        triggeredBy: 'ui',
        result: { ...(result || {}), approvedBy },
      }).then(record => {
        if (record && (status === 'success' || status === 'failed')) {
          sendRemediationNotification(record, tenantId).catch(() => {});
        }
      }).catch(() => {});
    }

    if (plan.executor === 'local-winget' || plan.executor === 'webapp' || classification.type === 'application') {
      const pilotGroupId = await getPilotGroupId(tenantId);
      if (!pilotGroupId) throw pilotGroupRequired();
      // Fire-and-forget: start deployment, respond immediately to avoid Azure 230s gateway timeout
      res.json({ ok: true, tenantId, approvalId, forwardedTo: 'local-winget', status: 'in-progress', message: 'Deployment started — check remediation history for result.' });

      executeApplicationRemediation({ tenantId, approvalId, finding: enrichedFinding, devices, plan, options, pilotGroupId })
        .then(result => {
          const ok = result?.ok !== false && result?.status !== 'failed';
          saveHistory(ok ? 'success' : 'failed', result?.message || '', result);
        })
        .catch(execError => {
          console.error('[Remediation/execute] local-winget failed:', execError?.message, execError?.status);
          const isNotSupported = execError?.status === 400 || execError?.status === 403;
          saveHistory('failed', execError?.message || 'Remediation execution failed.', {
            supported: false,
            status: isNotSupported ? 'unsupported-application' : 'execution-error',
            executionMode: 'guided-manual',
            message: execError?.message || 'Remediation execution failed.',
          });
        });
      return;
    }

    // Immediate Windows Update (Update Now button)
    if ((classification.type === 'windows-update' || options.updateMode === 'immediate') && options.updateMode === 'immediate') {
      const updateType = options.updateType === 'feature' ? 'feature' : 'security';
      const deviceIds = options.deviceIds || devices || [];
      const affectedDeviceNames = options.affectedDeviceNames || enrichedFinding.affectedMachines || [];

      const result = await executeImmediateWindowsUpdate(tenantId, updateType, deviceIds, affectedDeviceNames);
      const ok = result?.ok !== false;
      saveHistory(ok ? 'success' : 'failed', result?.message || 'Windows Update dispatched.', result);
      return res.json({ ok: true, tenantId, approvalId, forwardedTo: 'native', result });
    }

    const result = await executeNativeRemediation({
      tenantId,
      finding: enrichedFinding,
      classification,
      options: {
        ...options,
        deviceIds: options.deviceIds || devices,
        affectedDeviceNames: options.affectedDeviceNames || enrichedFinding.affectedMachines || []
      }
    });
    const ok = result?.ok !== false;
    saveHistory(ok ? 'success' : 'failed', result?.message || '', result);
    return res.json({ ok: true, tenantId, approvalId, forwardedTo: 'native', result });
  } catch (error) {
    return res.status(error.status || 500).json({
      ok: false,
      error: error.message,
      ...(error.code ? { code: error.code } : {}),
      details: error.details || null,
      ...(error.needsConsent ? { needsConsent: true } : {})
    });
  }
});

// ── Pilot group (decision #198) ───────────────────────────────────────────────
// The Entra group a fix is installed on. The customer creates it and picks it here.
router.get('/pilot-group', async (req, res) => {
  try {
    const tenantId = getTenantIdFromRequest(req);
    const settings = await settingsService.getSettingsAsync(tenantId);
    const r = settings?.remediation || {};
    return res.json({ ok: true, pilotGroupId: r.pilotGroupId || null, pilotGroupName: r.pilotGroupName || null });
  } catch (error) {
    return res.status(error.status || 500).json({ ok: false, error: error.message });
  }
});

router.put('/pilot-group', requirePermission('settings.manage'), async (req, res) => {
  try {
    const tenantId = getTenantIdFromRequest(req);
    const groupId = String(req.body?.pilotGroupId || '').trim();
    if (!isGuid(groupId)) return res.status(400).json({ ok: false, code: 'INVALID_GROUP_ID', error: 'Paste the Object ID of an Entra group (a GUID).' });
    let group;
    try {
      const client = await getClientForTenant(tenantId);
      group = await client.api(`/groups/${groupId}`).select('id,displayName').get();
    } catch (err) {
      return res.status(400).json({ ok: false, code: 'GROUP_NOT_FOUND', error: 'No Entra group with this Object ID was found in your tenant.' });
    }
    await settingsService.saveSettingsAsync(tenantId, { remediation: { pilotGroupId: group.id, pilotGroupName: group.displayName || '', pilotGroupSetBy: getActor(req), pilotGroupSetAt: new Date().toISOString() } });
    return res.json({ ok: true, pilotGroupId: group.id, pilotGroupName: group.displayName || '' });
  } catch (error) {
    return res.status(error.status || 500).json({ ok: false, error: error.message });
  }
});

// ── Remediation History ───────────────────────────────────────────────────────

router.get('/history', async (req, res) => {
  try {
    const tenantId = getTenantIdFromRequest({ session: req.session, body: { tenantId: req.query?.tenantId || null } });
    const limit = Math.min(Number(req.query?.limit || 200), 500);
    // Fetch once; derive stats from the same records — avoids a second Azure round-trip.
    const records = await getRemediationHistory(tenantId, { limit: Math.max(limit, 500) });
    const stats   = await getRemediationStats(tenantId, records);
    const trimmed = limit > 0 ? records.slice(0, limit) : records;
    return res.json({ ok: true, tenantId, records: trimmed, total: records.length, stats });
  } catch (error) {
    return res.status(error.status || 500).json({ ok: false, error: error.message });
  }
});

// Keep /history/stats for backwards compat but serve from same single fetch
router.get('/history/stats', async (req, res) => {
  try {
    const tenantId = getTenantIdFromRequest({ session: req.session, body: { tenantId: req.query?.tenantId || null } });
    const records = await getRemediationHistory(tenantId, { limit: 500 });
    const stats   = await getRemediationStats(tenantId, records);
    return res.json({ ok: true, tenantId, stats });
  } catch (error) {
    return res.status(error.status || 500).json({ ok: false, error: error.message });
  }
});

// ── Auto-Remediation Control ──────────────────────────────────────────────────

router.get('/auto-remediation/status', async (req, res) => {
  return res.json({
    ok: true,
    enabled: autoRemediationService.isEnabled(),
    intervalMinutes: Math.max(5, Number(process.env.AUTO_REMEDIATION_INTERVAL_MINUTES || 60)),
    maxPerRun: Math.max(1, Math.min(Number(process.env.AUTO_REMEDIATION_MAX_PER_RUN || 10), 50)),
  });
});

// Fire-and-forget: return a jobId immediately, run in background.
// Azure App Service has a 230s gateway timeout so we cannot await the full run.
router.post('/auto-remediation/trigger', requirePermission('alerts.approve'), async (req, res) => {
  try {
    const tenantId = getTenantIdFromRequest(req);
    const jobId = `${Date.now()}-${Math.random().toString(36).substr(2, 8)}`;
    _autoRemJobs.set(jobId, { status: 'running' });

    // 8-minute hard ceiling. The HTTP response is already sent (fire-and-forget),
    // so this only controls when the background job is marked failed vs completed.
    const RUN_TIMEOUT_MS = 8 * 60 * 1000;
    const runPromise = autoRemediationService.runForTenant(tenantId);
    const timeoutPromise = new Promise((_, reject) =>
      setTimeout(() => reject(new Error('Auto-remediation run timed out after 8 minutes')), RUN_TIMEOUT_MS)
    );
    Promise.race([runPromise, timeoutPromise])
      .then(summaries => {
        _autoRemJobs.set(jobId, { status: 'completed', summaries: summaries || [] });
        _cleanupJob(jobId);
      })
      .catch(err => {
        _autoRemJobs.set(jobId, { status: 'error', error: err.message || 'Run failed.' });
        _cleanupJob(jobId);
      });

    res.json({ ok: true, jobId, status: 'running' });
  } catch (error) {
    return res.status(error.status || 500).json({ ok: false, error: error.message });
  }
});

// Poll endpoint — frontend calls this every 2s until status !== 'running'
router.get('/auto-remediation/job/:jobId', async (req, res) => {
  const job = _autoRemJobs.get(req.params.jobId);
  if (!job) {
    // Job not found — server restarted and cleared in-memory map, or jobId expired
    return res.json({ status: 'error', error: 'Job not found — the server restarted during the run. Please try again.' });
  }
  res.json(job);
});

// ── Step 2b of decision #198 ────────────────────────────────────────────────

const VERIFY_FRESH_MS = 7 * 24 * 60 * 60 * 1000;

function parseResult(r) {
  if (r && typeof r.result === 'string') { try { return JSON.parse(r.result); } catch (_) { return {}; } }
  return (r && r.result) || {};
}

// Asks Defender whether the CVE is closed on the pilot devices and writes the answer to the log.
router.post('/verify', requirePermission('alerts.approve'), async (req, res) => {
  try {
    const tenantId = getTenantIdFromRequest(req);
    const cveId = String(req.body?.cveId || '').toUpperCase().trim();
    if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) return res.status(400).json({ ok: false, code: 'CVE_REQUIRED', error: 'A CVE id is required.' });
    const pilotGroupId = await getPilotGroupId(tenantId);
    if (!pilotGroupId) throw pilotGroupRequired();
    const v = await verifyCveClosed(tenantId, cveId, pilotGroupId);
    const message = v.status === 'closed' ? 'Defender no longer lists this CVE on the pilot devices.'
      : v.status === 'still-open' ? `Defender still lists this CVE on ${v.remaining.length} pilot device(s).`
      : 'Defender could not confirm the result yet. Try again after the next device scan.';
    await saveRemediationRecord({
      tenantId, cveId, category: 'verification', status: v.status === 'closed' ? 'verified-closed' : v.status === 'still-open' ? 'verified-open' : 'verification-unknown',
      executor: 'manual', triggeredBy: 'ui', message,
      result: { verification: v, verifiedBy: getActor(req) }
    });
    return res.json({ ok: true, tenantId, cveId, verification: v, message });
  } catch (error) {
    return res.status(error.status || 500).json({ ok: false, error: error.message, ...(error.code ? { code: error.code } : {}) });
  }
});

// Second approval: widen a fix beyond the pilot group, only after Defender confirmed the pilot.
router.post('/expand', requirePermission('alerts.approve'), async (req, res) => {
  try {
    const tenantId = getTenantIdFromRequest(req);
    const { finding = {}, plan = {}, options = {}, expansionGroupId = '', confirm = false } = req.body || {};
    if (confirm !== true) return res.status(428).json({ ok: false, code: 'CONFIRM_REQUIRED', error: 'A second approval is needed to widen this fix beyond the pilot group.' });
    await assertRemediateEnabled(tenantId);
    assertNotAllDevices(options);
    if (!isGuid(expansionGroupId)) return res.status(400).json({ ok: false, code: 'GROUP_REQUIRED', error: 'Choose the Entra group to widen to.' });
    const cveId = String(finding.cveId || finding.id || '').toUpperCase().trim();
    const records = await getRemediationHistory(tenantId, { limit: 500 });
    const currentPilot = await getPilotGroupId(tenantId);
    // The newest verification decides: a later "still open" or "unknown" cancels an older "closed".
    const latest = records
      .filter((r) => r.cveId === cveId && r.category === 'verification')
      .sort((a, b) => Date.parse(b.executedAt) - Date.parse(a.executedAt))[0];
    const proof = latest && latest.status === 'verified-closed' && parseResult(latest).verification?.pilotGroupId === currentPilot && Date.now() - Date.parse(latest.executedAt) < VERIFY_FRESH_MS ? latest : null;
    if (!proof) throw guardError('VERIFICATION_REQUIRED', 'Widen a fix only after Defender confirmed that it closed the CVE on the pilot devices. Verify the pilot first.');
    const approvedBy = getActor(req);
    const enrichedFinding = enrichFinding(finding);
    // Widening is only built for WinGet application fixes. Say so now instead of starting and failing.
    const category = (enrichedFinding.classification || classifyFinding(enrichedFinding)).type;
    if (!(plan.executor === 'local-winget' || plan.executor === 'webapp' || category === 'application')) {
      return res.status(400).json({ ok: false, code: 'EXPANSION_UNSUPPORTED', error: `Widening is available for application fixes only, not for "${category}" findings.` });
    }
    res.json({ ok: true, tenantId, status: 'in-progress', message: 'Widening started — check the remediation log for the result.' });
    executeApplicationRemediation({ tenantId, approvalId: `expand-${cveId}-${Date.now()}`, finding: enrichedFinding, devices: [], plan, options, pilotGroupId: expansionGroupId })
      .then((result) => {
        const ok = result?.ok !== false && result?.status !== 'failed';
        return saveRemediationRecord({ tenantId, cveId, productName: enrichedFinding.productName || '', category: 'application', severity: enrichedFinding.severity || '', status: ok ? 'success' : 'failed', executor: 'manual', triggeredBy: 'ui', message: `Widened to group ${expansionGroupId}. ${result?.message || ''}`.trim(), result: { ...(result || {}), approvedBy, stage: 'expansion', expansionGroupId } });
      })
      .catch((e) => saveRemediationRecord({ tenantId, cveId, category: 'application', status: 'failed', executor: 'manual', triggeredBy: 'ui', message: e?.message || 'Widening failed.', result: { approvedBy, stage: 'expansion', expansionGroupId } }).catch(() => {}));
  } catch (error) {
    return res.status(error.status || 500).json({ ok: false, error: error.message, ...(error.code ? { code: error.code } : {}) });
  }
});

// The log the customer sees: what ran, on which stage, who approved it, and whether Defender agrees.
router.get('/log', async (req, res) => {
  try {
    const tenantId = getTenantIdFromRequest({ session: req.session, body: {} });
    const records = await getRemediationHistory(tenantId, { limit: 500 });
    const entries = records.map((r) => {
      const result = parseResult(r);
      return {
        id: r.id, at: r.executedAt, cveId: r.cveId, product: r.productName, status: r.status,
        kind: r.category === 'verification' ? 'verification' : (result.stage === 'expansion' ? 'expansion' : 'fix'),
        approvedBy: result.approvedBy || result.verifiedBy || (r.executor === 'auto' ? 'auto-remediation (approved in Telegram)' : ''),
        message: r.message || '',
        verification: result.verification || null
      };
    });
    const settings = await settingsService.getSettingsAsync(tenantId).catch(() => null);
    return res.json({ ok: true, tenantId, revoked: settings?.remediation?.revoked === true, entries });
  } catch (error) {
    return res.status(error.status || 500).json({ ok: false, error: error.message });
  }
});

// One click: IdentityMonitor makes no more changes. Switching back on is a separate, confirmed step.
router.post('/revoke', requirePermission('settings.manage'), async (req, res) => {
  try {
    const tenantId = getTenantIdFromRequest(req);
    const revoke = req.body?.revoked !== false;
    if (!revoke && req.body?.confirm !== true) return res.status(428).json({ ok: false, code: 'CONFIRM_REQUIRED', error: 'Confirm to switch Remediate back on.' });
    const current = (await settingsService.getSettingsAsync(tenantId).catch(() => null))?.remediation || {};
    await settingsService.saveSettingsAsync(tenantId, { remediation: { ...current, revoked: revoke, revokedBy: getActor(req), revokedAt: new Date().toISOString() } });
    await saveRemediationRecord({ tenantId, cveId: '-', category: 'consent', status: revoke ? 'remediate-off' : 'remediate-on', executor: 'manual', triggeredBy: 'ui', message: revoke ? 'Remediate switched off. No more changes will be made.' : 'Remediate switched on again.', result: { approvedBy: getActor(req) } });
    return res.json({ ok: true, tenantId, revoked: revoke, entraConsentUrl: `https://entra.microsoft.com/${encodeURIComponent(tenantId)}/#view/Microsoft_AAD_IAM/StartboardApplicationsMenuBlade/~/AppAppsPreview`, note: 'To remove the Remediate permissions from Entra completely, delete the Enterprise application there.' });
  } catch (error) {
    return res.status(error.status || 500).json({ ok: false, error: error.message });
  }
});

module.exports = router;
