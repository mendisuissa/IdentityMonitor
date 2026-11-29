// identity.js — Express router for Identity/Conditional Access endpoints
// Mounted at /api/identity

const express = require('express');
const router  = express.Router();

const caService        = require('../services/conditionalAccessService');
const { requirePermission } = require('../services/accessControl');

// ─── Helpers ──────────────────────────────────────────────────────────────
function getTenantId(req) {
  return req.session?.tenant?.tenantId || null;
}

const _CA_SCOPES = [
  'openid', 'profile', 'email', 'offline_access',
  'https://graph.microsoft.com/AuditLog.Read.All',
  'https://graph.microsoft.com/Directory.Read.All',
  'https://graph.microsoft.com/User.Read.All',
  'https://graph.microsoft.com/RoleManagement.Read.Directory',
  'https://graph.microsoft.com/Policy.Read.All',
  'https://graph.microsoft.com/Policy.Read.ConditionalAccess',
].join(' ');

// ─── Conditional Access is read-only (owner decision #198, 29.11.2026) ─────
// The product no longer changes CA policies or named locations in a customer tenant:
// one wrong policy can lock the whole organisation out. Each former write route now
// answers 410 with the exact steps, so the customer's admin makes the change in Entra.
const CA_PORTAL = 'https://entra.microsoft.com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies';
const CA_MANUAL_STEPS = {
  toggle: [
    'Open Entra admin center > Protection > Conditional Access > Policies.',
    'Open the policy and set "Enable policy" to Report-only first, then On after checking the sign-in logs.',
    'Save.'
  ],
  delete: [
    'Open Entra admin center > Protection > Conditional Access > Policies.',
    'Set the policy to Off and watch sign-ins for a day before deleting it.',
    'Delete the policy.'
  ],
  'block-ip': [
    'Open Entra admin center > Protection > Conditional Access > Named locations, and add an IP ranges location with the address (/32).',
    'Create a policy: Users = All users (exclude your break-glass accounts), Network = the new location, Grant = Block access.',
    'Start it in Report-only, check the sign-in logs, then turn it On.'
  ],
  'unblock-ip': [
    'Open Entra admin center > Protection > Conditional Access > Named locations.',
    'Remove the address from the location, or turn off the policy that blocks it.'
  ],
  'require-mfa': [
    'Open Entra admin center > Protection > Conditional Access > Policies > New policy.',
    'Users = the user, Target resources = All resources, Grant = Require multifactor authentication.',
    'Exclude your break-glass accounts, start in Report-only, then turn it On.'
  ],
  'block-user': [
    'For an active incident, revoke the user\'s sessions and disable the account in Entra admin center > Users.',
    'For a lasting block, create a policy: Users = the user, Target resources = All resources, Grant = Block access.',
    'Exclude your break-glass accounts.'
  ]
};

function caWriteRemoved(action) {
  return (req, res) => {
    if (!getTenantId(req)) return res.status(401).json({ error: 'Not authenticated' });
    return res.status(410).json({
      error: 'IdentityMonitor no longer changes Conditional Access in your tenant. Make this change in Entra using the steps below.',
      code: 'CA_READ_ONLY',
      readOnly: true,
      action,
      steps: CA_MANUAL_STEPS[action] || [],
      portalUrl: CA_PORTAL
    });
  };
}

// Returns a valid delegated token, refreshing silently if expired.
async function getOrRefreshToken(req) {
  const tokens = req.session?.tokens;
  if (!tokens?.accessToken) return null;
  // Token still valid (2-min buffer)
  if (!tokens.expiresAt || tokens.expiresAt >= Date.now() + 120000) {
    return tokens.accessToken;
  }
  // Expired — try refresh_token
  if (!tokens.refreshToken) return null;
  const tenantId = getTenantId(req);
  const tokenEndpoint = tenantId
    ? `https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`
    : 'https://login.microsoftonline.com/common/oauth2/v2.0/token';
  try {
    const controller = new AbortController();
    const fetchTimeout = setTimeout(() => controller.abort(), 10000);
    let resp;
    try {
      resp = await fetch(tokenEndpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id:     process.env.CLIENT_ID,
          client_secret: process.env.CLIENT_SECRET,
          refresh_token: tokens.refreshToken,
          grant_type:    'refresh_token',
          scope:         _CA_SCOPES
        }).toString(),
        signal: controller.signal
      });
    } finally {
      clearTimeout(fetchTimeout);
    }
    const data = await resp.json();
    if (data.error || !data.access_token) {
      console.warn('[Identity] Token refresh failed:', data.error_description || data.error);
      return null;
    }
    req.session.tokens = {
      accessToken:  data.access_token,
      refreshToken: data.refresh_token || tokens.refreshToken,
      expiresAt:    Date.now() + (data.expires_in * 1000)
    };
    await new Promise((resolve, reject) => req.session.save(e => e ? reject(e) : resolve()));
    console.log('[Identity] Token refreshed silently for tenant', getTenantId(req));
    return data.access_token;
  } catch (err) {
    console.warn('[Identity] Token refresh error:', err.message);
    return null;
  }
}

// ─── Helper: send error response, detecting 403 permission errors ─────────
function sendError(res, err, defaultStatus) {
  const status = err.statusCode || defaultStatus || 500;
  const body   = { error: err.message || String(err) };
  if (err.isPermissionError || status === 403) {
    body.needsConsent = true;
    if (err.graphErrorCode) body.graphErrorCode = err.graphErrorCode;
  }
  return res.status(status).json(body);
}

// ─────────────────────────────────────────────────────────────────────────
// CA POLICIES
// ─────────────────────────────────────────────────────────────────────────

// ─── Helper: return 401 with re-login hint when delegated token is missing/expired ──
async function requireDelegatedToken(req, res) {
  const token = await getOrRefreshToken(req);
  if (!token) {
    res.status(401).json({
      error: 'Session token expired. Please log out and log in again to use Conditional Access features.',
      reloginRequired: true
    });
    return null;
  }
  return token;
}

// GET /api/identity/ca-policies
router.get('/ca-policies', async (req, res) => {
  const tenantId = getTenantId(req);
  if (!tenantId) return res.status(401).json({ error: 'Not authenticated' });
  const token = await requireDelegatedToken(req, res);
  if (!token) return;
  try {
    const policies = await caService.listCaPolicies(tenantId, token);
    res.json(policies);
  } catch (err) {
    sendError(res, err);
  }
});

// GET /api/identity/ca-policies/:id
router.get('/ca-policies/:id', async (req, res) => {
  const tenantId = getTenantId(req);
  if (!tenantId) return res.status(401).json({ error: 'Not authenticated' });
  const token = await requireDelegatedToken(req, res);
  if (!token) return;
  try {
    const policy = await caService.getCaPolicy(tenantId, req.params.id, token);
    res.json(policy);
  } catch (err) {
    sendError(res, err);
  }
});

// PATCH /api/identity/ca-policies/:id — toggle state
router.patch('/ca-policies/:id', requirePermission('settings.manage'), caWriteRemoved('toggle'));

// DELETE /api/identity/ca-policies/:id
router.delete('/ca-policies/:id', requirePermission('settings.manage'), caWriteRemoved('delete'));

// ─────────────────────────────────────────────────────────────────────────
// NAMED LOCATIONS
// ─────────────────────────────────────────────────────────────────────────

// GET /api/identity/named-locations
router.get('/named-locations', async (req, res) => {
  const tenantId = getTenantId(req);
  if (!tenantId) return res.status(401).json({ error: 'Not authenticated' });
  const token = await requireDelegatedToken(req, res);
  if (!token) return;
  try {
    const locations = await caService.listNamedLocations(tenantId, token);
    res.json(locations);
  } catch (err) {
    sendError(res, err);
  }
});

// ─────────────────────────────────────────────────────────────────────────
// IP BLOCKING
// ─────────────────────────────────────────────────────────────────────────

// POST /api/identity/block-ip
router.post('/block-ip', requirePermission('settings.manage'), caWriteRemoved('block-ip'));

// DELETE /api/identity/block-ip
router.delete('/block-ip', requirePermission('settings.manage'), caWriteRemoved('unblock-ip'));

// ─────────────────────────────────────────────────────────────────────────
// MFA / BLOCK USER POLICIES
// ─────────────────────────────────────────────────────────────────────────

// POST /api/identity/require-mfa
router.post('/require-mfa', requirePermission('settings.manage'), caWriteRemoved('require-mfa'));

// POST /api/identity/block-user
router.post('/block-user', requirePermission('settings.manage'), caWriteRemoved('block-user'));

// GET /api/identity/debug-token
// Shows exactly which permissions are in the service-principal token for this tenant.
// Use this to verify that Application permissions are granted (not just Delegated).
router.get('/debug-token', async (req, res) => {
  const tenantId = getTenantId(req);
  if (!tenantId) return res.status(401).json({ error: 'Not authenticated' });

  try {
    const graphService = require('../services/graphService');
    graphService.clearTokenCache(tenantId); // always fetch fresh

    const CLIENT_ID     = process.env.CLIENT_ID;
    const CLIENT_SECRET = process.env.CLIENT_SECRET;

    const tokenRes = await fetch(
      `https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id:     CLIENT_ID,
          client_secret: CLIENT_SECRET,
          scope:         'https://graph.microsoft.com/.default',
          grant_type:    'client_credentials'
        }).toString()
      }
    );

    const data = await tokenRes.json();
    if (data.error) return res.status(400).json({ error: data.error_description || data.error });

    // Decode the JWT payload (middle segment)
    const parts   = data.access_token.split('.');
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));

    const roles = payload.roles || [];
    const hasCaRead  = roles.includes('Policy.Read.ConditionalAccess')  || roles.includes('Policy.Read.All');
    const hasCaWrite = roles.includes('Policy.ReadWrite.ConditionalAccess');

    // Actually call the CA policies endpoint to see the real error
    let caCallResult;
    try {
      const caRes = await fetch('https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies', {
        headers: { Authorization: 'Bearer ' + data.access_token }
      });
      const caBody = await caRes.json();
      caCallResult = { httpStatus: caRes.status, body: caBody };
    } catch (caErr) {
      caCallResult = { error: caErr.message };
    }

    res.json({
      tenantId,
      clientId:    CLIENT_ID?.substring(0, 8) + '...',
      tokenExpiry: new Date(payload.exp * 1000).toISOString(),
      roles,
      caPermissions: {
        read:  hasCaRead,
        write: hasCaWrite,
        verdict: hasCaWrite ? '⚠️ CA write is still granted — remove Policy.ReadWrite.ConditionalAccess (decision #198)' :
                 hasCaRead  ? '✅ Read-only CA access, as intended' :
                              '❌ Missing CA read permission — check Application (not Delegated) consent'
      },
      caApiCall: caCallResult
    });
  } catch (err) {
    res.status(500).json({ error: "Internal server error" });
  }
});

// GET /api/identity/debug-session-token
// Decodes the delegated session token (with auto-refresh) and makes a live CA call.
// Shows aud, ver, scp so you can see exactly what Graph receives.
router.get('/debug-session-token', async (req, res) => {
  const tenantId = getTenantId(req);
  if (!tenantId) return res.status(401).json({ error: 'Not authenticated' });

  // Use the same refresh logic the CA routes use — so we see the actual token Graph gets
  const rawTokens = req.session?.tokens;
  const accessToken = await getOrRefreshToken(req);
  if (!accessToken) {
    return res.status(401).json({ error: 'No valid session token. Please log in again.' });
  }

  try {
    const parts = accessToken.split('.');
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));

    const scp        = (payload.scp || '').split(' ').filter(Boolean);
    const hasCaRead  = scp.includes('Policy.Read.ConditionalAccess');
    const hasCaWrite = scp.includes('Policy.ReadWrite.ConditionalAccess');
    const wasRefreshed = rawTokens?.accessToken !== accessToken;

    // Make the actual CA call directly with fetch (no SDK) so there's no SDK interference
    let caCallResult;
    try {
      const caRes = await fetch('https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies', {
        headers: { Authorization: 'Bearer ' + accessToken }
      });
      const caBody = await caRes.json();
      caCallResult = { httpStatus: caRes.status, body: caBody };
    } catch (caErr) {
      caCallResult = { error: caErr.message };
    }

    res.json({
      tenantId,
      userEmail:    payload.upn || payload.preferred_username || payload.unique_name || '?',
      tokenVersion: payload.ver || '?',
      audience:     payload.aud || '?',
      issuedAt:     payload.iat ? new Date(payload.iat * 1000).toISOString() : null,
      tokenExpiry:  new Date(payload.exp * 1000).toISOString(),
      tokenType:    payload.idtyp || (payload.scp ? 'delegated' : 'app-only'),
      wasAutoRefreshed: wasRefreshed,
      scp,
      caPermissions: {
        read:  hasCaRead,
        write: hasCaWrite,
        verdict: hasCaWrite
          ? '⚠️ CA write scope still in the token — sign in again (decision #198 removed it)'
          : hasCaRead
          ? '✅ Read-only CA scope, as intended'
          : '❌ CA read scope missing — sign in again'
      },
      caApiCall: caCallResult
    });
  } catch (err) {
    res.status(500).json({ error: "Internal server error" });
  }
});

module.exports = router;
