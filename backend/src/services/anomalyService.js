const graphService      = require('./graphService');
const alertsStore       = require('./alertsStore');
const emailService      = require('./emailService');
const settingsService   = require('./settingsService');
const behavioralEngine  = require('./behavioralEngine');
const auditAnomalyEngine = require('./auditAnomalyEngine');
const siemService       = require('./siemService');
const incidentStore     = require('./incidentStore');

// ─── Application Risk Weights ─────────────────────────────────────────────
// Sign-in to high-privilege portals = more dangerous than Outlook
const APP_RISK_WEIGHT = {
  // Critical admin surfaces — weight 3x
  'Microsoft Azure':                    3,
  'Azure Portal':                       3,
  'Microsoft Azure Management':         3,
  'Microsoft Intune':                   3,
  'Microsoft Intune Enrollment':        3,
  'Intune Company Portal':              3,
  'Microsoft 365 Admin Center':         3,
  'Microsoft Entra ID':                 3,
  'Azure Active Directory':             3,
  'Microsoft Graph':                    3,
  'Microsoft Graph Explorer':           3,
  'Privileged Identity Management':     3,
  'Azure AD Privileged Identity Mgmt':  3,
  // High admin surfaces — weight 2x
  'Exchange Admin Center':              2,
  'Security and Compliance Center':     2,
  'Microsoft Defender':                 2,
  'Microsoft Defender for Endpoint':    2,
  'Microsoft Defender for Cloud':       2,
  'SharePoint Online':                  2,
  'Microsoft Purview':                  2,
  'Microsoft Teams Admin Center':       2,
  'Power Platform Admin Center':        2,
  // Standard M365 apps — weight 1x (default)
  'Microsoft Teams':                    1,
  'Outlook':                            1,
  'OneDrive':                           1,
  'SharePoint':                         1,
  'Office 365':                         1,
};

function getAppRiskWeight(appDisplayName) {
  if (!appDisplayName) return 1;
  // Exact match first
  if (APP_RISK_WEIGHT[appDisplayName] !== undefined) return APP_RISK_WEIGHT[appDisplayName];
  // Partial match
  for (const [key, weight] of Object.entries(APP_RISK_WEIGHT)) {
    if (appDisplayName.toLowerCase().includes(key.toLowerCase())) return weight;
  }
  return 1;
}


const ANOMALY = {
  NEW_IP:            'NEW_IP',
  NEW_COUNTRY:       'NEW_COUNTRY',
  UNKNOWN_DEVICE:    'UNKNOWN_DEVICE',
  IMPOSSIBLE_TRAVEL: 'IMPOSSIBLE_TRAVEL',
  OFF_HOURS:         'OFF_HOURS',
  FAILED_MFA:        'FAILED_MFA',
  HIGH_RISK:         'HIGH_RISK'
};

const ANOMALY_LABELS = {
  NEW_IP:                'New IP Address',
  NEW_COUNTRY:           'New Country Detected',
  UNKNOWN_DEVICE:        'Unrecognized Device',
  IMPOSSIBLE_TRAVEL:     'Impossible Travel',
  OFF_HOURS:             'Off-Hours Sign-in',
  FAILED_MFA:            'MFA Failure',
  HIGH_RISK:             'High Risk Sign-in',
  // Audit-action anomalies
  UNUSUAL_DELETION:      'Unusual Deletion Activity',
  UNUSUAL_RULE_CREATION: 'Suspicious Policy/Rule Creation',
  LATERAL_MOVEMENT:      'Lateral Movement Detected',
};

function toRuntimeBaseline(profile) {
  return {
    knownIPs: new Set(profile.knownIPs || []),
    knownCountries: new Set(profile.knownCountries || []),
    knownDevices: new Set(profile.knownDevices || []),
    recentSignIns: profile.recentSignIns || [],
    lastUpdated: profile.lastUpdated || null
  };
}

function getBaseline(tenantId, userId) {
  return toRuntimeBaseline(incidentStore.getBaselineProfile(tenantId, userId));
}

function updateBaseline(tenantId, userId, signIn, options = {}) {
  incidentStore.updateBaselineProfile(tenantId, userId, signIn, options);
}

function haversineKm(lat1, lon1, lat2, lon2) {
  const R = 6371, dLat = (lat2-lat1)*Math.PI/180, dLon = (lon2-lon1)*Math.PI/180;
  const a = Math.sin(dLat/2)**2 + Math.cos(lat1*Math.PI/180)*Math.cos(lat2*Math.PI/180)*Math.sin(dLon/2)**2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
}

function isOffHours(dateStr) {
  const hour = new Date(dateStr).getUTCHours();
  return hour < 6 || hour > 22;
}

function detectAnomalies(tenantId, userId, signIn, baseline, settings) {
  const anomalies = [];
  const isSuccess = signIn.status && signIn.status.errorCode === 0;
  const ip        = signIn.ipAddress;
  const country   = signIn.location && signIn.location.countryOrRegion;
  const deviceId  = signIn.deviceDetail && signIn.deviceDetail.deviceId;
  const deviceName = signIn.deviceDetail && signIn.deviceDetail.displayName;

  // Skip whitelisted sign-ins entirely
  if (settingsService.isWhitelisted(settings, signIn)) return [];

  if (ip && baseline.knownIPs.size > 0 && !baseline.knownIPs.has(ip) &&
      settingsService.isRuleEnabled(settings, 'NEW_IP')) {
    anomalies.push({ type: ANOMALY.NEW_IP, detail: 'Sign-in from new IP: ' + ip });
  }

  if (country && baseline.knownCountries.size > 0 && !baseline.knownCountries.has(country) &&
      settingsService.isRuleEnabled(settings, 'NEW_COUNTRY')) {
    anomalies.push({ type: ANOMALY.NEW_COUNTRY, detail: 'Sign-in from new country: ' + country });
  }

  if (deviceId && baseline.knownDevices.size > 0 && !baseline.knownDevices.has(deviceId) &&
      settingsService.isRuleEnabled(settings, 'UNKNOWN_DEVICE')) {
    anomalies.push({ type: ANOMALY.UNKNOWN_DEVICE, detail: 'Unrecognized device: ' + (deviceName || deviceId) });
  }

  const lat = signIn.location && signIn.location.geoCoordinates ? signIn.location.geoCoordinates.latitude  : null;
  const lon = signIn.location && signIn.location.geoCoordinates ? signIn.location.geoCoordinates.longitude : null;
  const t   = new Date(signIn.createdDateTime).getTime();

  if (lat && lon && isSuccess && settingsService.isRuleEnabled(settings, 'IMPOSSIBLE_TRAVEL')) {
    for (const prev of baseline.recentSignIns.slice(-5)) {
      if (!prev.lat || !prev.lon) continue;
      const hrs  = Math.abs(t - new Date(prev.time).getTime()) / 3600000;
      if (hrs < 0.5) continue;
      const dist = haversineKm(prev.lat, prev.lon, lat, lon);
      if (dist > hrs * 900 && dist > 500) {
        anomalies.push({ type: ANOMALY.IMPOSSIBLE_TRAVEL, detail: Math.round(dist) + ' km in ' + hrs.toFixed(1) + ' hours — physically impossible' });
        break;
      }
    }
  }

  if (isOffHours(signIn.createdDateTime) && isSuccess &&
      settingsService.isRuleEnabled(settings, 'OFF_HOURS')) {
    anomalies.push({ type: ANOMALY.OFF_HOURS, detail: 'Sign-in at ' + new Date(signIn.createdDateTime).toUTCString() });
  }

  if (['high', 'medium'].includes(signIn.riskLevelAggregated) &&
      settingsService.isRuleEnabled(settings, 'HIGH_RISK')) {
    anomalies.push({ type: ANOMALY.HIGH_RISK, detail: 'Entra ID risk level: ' + signIn.riskLevelAggregated });
  }

  return anomalies;
}

async function scanUser(tenantId, user, signIns, settings) {
  try {
    return await scanUserSignIns(tenantId, user, signIns, settings);
  } finally {
    // One baseline write per user per scan, and only when there was a new sign-in (#60).
    await incidentStore.flushBaselineProfile(tenantId, user.id);
  }
}

async function scanUserSignIns(tenantId, user, signIns, settings) {
  const baseline   = getBaseline(tenantId, user.id);
  const newAlerts  = [];
  const sorted     = [...signIns].sort((a,b) => new Date(a.createdDateTime) - new Date(b.createdDateTime));

  for (const signIn of sorted) {
    // ── Behavioral scoring (replaces static threshold detection) ──
    const scoring   = behavioralEngine.scoreSignIn(signIn, baseline, settings);
    if (scoring.isClean) {
      updateBaseline(tenantId, user.id, signIn);
      continue;
    }
    // Convert scoring factors to anomalies format
    const anomalies = scoring.factors.map(f => ({
      type:   f.type,
      detail: f.detail,
      score:  f.score
    }));

    for (const anomaly of anomalies) {
      const severity = settingsService.getEffectiveSeverity(settings, anomaly.type);
      const alert = {
        id:                `${tenantId}-${user.id}-${signIn.id}-${anomaly.type}`,
        tenantId,
        userId:            user.id,
        userDisplayName:   user.displayName,
        userPrincipalName: user.userPrincipalName,
        roles:             user.roles,
        signInId:          signIn.id,
        signInTime:        signIn.createdDateTime,
        ipAddress:         signIn.ipAddress,
        country:           signIn.location && signIn.location.countryOrRegion,
        city:              signIn.location && signIn.location.city,
        deviceName:        signIn.deviceDetail && signIn.deviceDetail.displayName,
        deviceOs:          signIn.deviceDetail && signIn.deviceDetail.operatingSystem,
        appName:           signIn.appDisplayName,
        anomalyType:       anomaly.type,
        anomalyLabel:      behavioralEngine.ANOMALY_LABELS[anomaly.type] || anomaly.type,
        severity:          scoring.severity || severity,
        riskScore:         scoring.score,
        appTier:           scoring.appTier,
        riskFactors:       scoring.factors,
        detail:            anomaly.detail,
        status:            'open',
        detectedAt:        new Date().toISOString(),
        actionsTriggered:  []
      };

      if (!alertsStore.exists(alert.id)) {
        // Also check Azure Tables to prevent duplicates after restart.
        // #105: this used to download, parse and sort the tenant's whole alert partition once per
        // candidate alert, and a row found in Azure was never cached, so every anomalous sign-in
        // in the 48h window repeated that full read on every 60s cycle. It is a point read now,
        // and a found row is cached so the next cycle stops at alertsStore.exists().
        const tableStorage = require('./tableStorage');
        let existsInAzure = false;
        try {
          const stored = await tableStorage.getAlert(tenantId, alert.id);
          if (stored) {
            existsInAzure = true;
            alertsStore.remember({ ...stored, id: alert.id, tenantId: stored.tenantId || tenantId });
          }
        } catch (e) { /* ignore — proceed with add */ }

        if (!existsInAzure) {
          alertsStore.add(alert);

          // Run automated playbooks
          setImmediate(async () => {
            try {
              const { runPlaybooksForAlert } = require('./playbookEngine');
              await runPlaybooksForAlert(tenantId, alert);
            } catch (err) {
              console.warn('[Playbooks] Error running playbooks:', err.message);
            }
          });

          const baselineProfile = incidentStore.getBaselineProfile(tenantId, user.id);
          incidentStore.recordIncident(tenantId, alert, {
            baseline: baselineProfile,
            entraRiskContext: { riskScore: scoring.score, appTier: scoring.appTier, factors: scoring.factors },
            geoContext: { city: alert.city || null, country: alert.country || null, ipAddress: alert.ipAddress || null },
            deviceContext: { name: alert.deviceName || null, os: alert.deviceOs || null },
            recommendedAction: alert.severity === 'critical' ? 'revoke' : alert.severity === 'high' ? 'triage' : 'monitor',
            updateDetail: alert.detail
          });
          newAlerts.push(alert);
          if (settings.siem) {
            siemService.forwardAlert(alert, settings.siem).catch(e => console.error('[SIEM] forward error:', e.message));
          }
        }
      }
    } // end for anomaly
    updateBaseline(tenantId, user.id, signIn, { anomalies, severity: scoring.severity, alertId: newAlerts[newAlerts.length - 1]?.id || null });
  }
  return newAlerts;
}

// ─── Scan a user's directory audit actions for behavioral anomalies ───────
async function scanUserAuditActions(tenantId, user, auditActions, settings) {
  const auditBaseline = incidentStore.getAuditBaseline(tenantId, user.id);
  const scoring       = auditAnomalyEngine.scoreAuditActions(auditActions, auditBaseline);

  // Always update baseline (even if clean — builds the rolling 30-day history)
  const updatedBaseline = auditAnomalyEngine.updateAuditBaseline(
    auditBaseline ? { ...auditBaseline } : null,
    auditActions
  );
  incidentStore.saveAuditBaseline(tenantId, user.id, updatedBaseline);

  if (scoring.isClean) return [];

  const newAlerts = [];
  for (const factor of scoring.factors) {
    const alertId = `${tenantId}-${user.id}-audit-${factor.type}-${new Date().toISOString().slice(0, 10)}`;

    if (alertsStore.exists(alertId)) continue;

    const alert = {
      id:                alertId,
      tenantId,
      userId:            user.id,
      userDisplayName:   user.displayName,
      userPrincipalName: user.userPrincipalName,
      roles:             user.roles,
      anomalyType:       factor.type,
      anomalyLabel:      auditAnomalyEngine.ANOMALY_LABELS[factor.type] || factor.type,
      severity:          scoring.severity,
      riskScore:         scoring.score,
      detail:            factor.detail,
      riskFactors:       scoring.factors,
      status:            'open',
      detectedAt:        new Date().toISOString(),
      source:            'audit_log',
      actionsTriggered:  [],
    };

    alertsStore.add(alert);

    incidentStore.recordIncident(tenantId, alert, {
      entraRiskContext:  { riskScore: scoring.score, factors: scoring.factors },
      recommendedAction: scoring.severity === 'critical' ? 'revoke' : 'triage',
      updateDetail:      factor.detail,
    });

    newAlerts.push(alert);
  }

  return newAlerts;
}

async function runFullScan(tenantId) {
  if (!tenantId) { console.warn('[Anomaly] No tenantId — skipping'); return []; }

  // Use async version so we always get real settings from Azure (not stale defaults).
  // The 15-min cron fires long after the 60s cache TTL expires, so getSettings() would
  // return empty defaults (no Telegram token, no admin emails) every single run.
  const settings   = await settingsService.getSettingsAsync(tenantId);
  const users      = await graphService.getPrivilegedUsers(tenantId);
  const allAlerts  = [];

  for (const user of users) {
    // Skip whitelisted users
    if (settings.whitelist.users && settings.whitelist.users.includes(user.userPrincipalName)) continue;

    try {
      // ── Sign-in anomalies (existing) ────────────────────────────────────
      const signIns   = await graphService.getUserSignIns(tenantId, user.id, 48);
      const newAlerts = await scanUser(tenantId, user, signIns, settings);
      allAlerts.push(...newAlerts);
      if (newAlerts.length > 0) await triggerActions(tenantId, newAlerts, user, settings);

      // ── Audit action anomalies (new: deletions, rule creation, lateral movement) ─
      const auditActions      = await graphService.getUserAuditActions(tenantId, user.id, 48);
      const newAuditAlerts    = await scanUserAuditActions(tenantId, user, auditActions, settings);
      allAlerts.push(...newAuditAlerts);
      if (newAuditAlerts.length > 0) await triggerActions(tenantId, newAuditAlerts, user, settings);

    } catch (err) {
      console.error('[Anomaly] Error scanning user:', err.message);
    }
  }

  console.log('[Anomaly] Scan complete for', tenantId, '— new alerts:', allAlerts.length);
  return allAlerts;
}

async function triggerActions(tenantId, alerts, user, settings) {
  // Freemium gate: use the already-fetched settings object (avoids sync cache miss)
  // isPremium() sync version can return false when 60s cache expires at scan time
  const plan    = settings?.billing?.plan || 'free';
  const premium = plan === 'active' || process.env.BILLING_DISABLED === 'true';

  const adminEmails = settingsService.getAdminEmails(settings);
  const notifyCfg   = settings.notifications || {};
  const telegramCfg = settings.notifications || {};

  // ── Notification matrix ───────────────────────────────────────────────
  // critical → Telegram (immediate) + email (immediate)
  // high     → email (immediate)
  // medium   → email only if configured
  // low      → digest only (no immediate notifications)
  const emailSeverities   = notifyCfg.emailOnSeverity   || ['critical', 'high', 'medium'];
  const telegramSeverities = notifyCfg.telegramOnSeverity || ['critical', 'high'];

  const telegramToken  = telegramCfg.telegramBotToken || process.env.TELEGRAM_BOT_TOKEN;
  const telegramChatId = telegramCfg.telegramChatId   || process.env.TELEGRAM_CHAT_ID;

  for (const alert of alerts) {
    const actions     = settings.autoActions?.[alert.severity] || {};
    const shouldEmail    = emailSeverities.includes(alert.severity) && adminEmails.length > 0;
    const shouldTelegram = telegramSeverities.includes(alert.severity) && telegramToken && telegramChatId;

    // ── Immediate Telegram (critical/high) — rich playbook with action buttons ──
    // PREMIUM ONLY: Telegram notifications require an active subscription
    if (shouldTelegram && premium) {
      try {
        const telegramService = require('./telegramService');
        await telegramService.sendAlertWithPlaybook(alert, telegramToken, telegramChatId);
        alertsStore.addAction(alert.id, 'telegram_sent');
      } catch (err) {
        console.error('[Actions] Telegram failed:', err.message);
      }
    }

    // ── Email (critical/high/medium) ──────────────────────────────────
    // PREMIUM ONLY: Email notifications require an active subscription
    if (shouldEmail && premium) {
      for (const email of adminEmails) {
        try {
          await emailService.sendAdminAlert(alert, tenantId, email);
          alertsStore.addAction(alert.id, 'admin_email_sent:' + email);
        } catch (err) {
          console.error('[Actions] Email notification failed:', err.message);
        }
      }
    }

    // A third, independent auto-revoke/disable path found live (2026-08-11)
    // during a company-wide sweep for this exact bug class — gated only by
    // billing plan, with no corroboration check, unlike the two paths
    // already fixed tonight (playbookEngine.js, telegramService.js). Worse:
    // settingsService.js ships revokeSession:true by DEFAULT for 'critical'
    // on every new tenant, so this fires out of the box, not just for
    // tenants who opted into an aggressive policy. Same guard applied.
    const hasCorroboration = (alert.riskFactors || []).length >= 2;

    // ── Revoke sessions ───────────────────────────────────────────────
    // PREMIUM ONLY: Auto-remediation requires an active subscription
    if (actions.revokeSession && premium) {
      if (!hasCorroboration) {
        console.log(`[Actions] revokeSession blocked for ${user.userPrincipalName || user.id}: only ${(alert.riskFactors || []).length} risk factor(s), need 2+`);
      } else {
        let revoked = false;
        try {
          await graphService.revokeUserSessions(tenantId, user.id);
          alertsStore.addAction(alert.id, 'sessions_revoked');
          revoked = true;
        } catch (err) {
          console.error('[Actions] Revoke failed:', err.message);
        }
        // The notice is separate, so a mail failure is not logged as a failed revoke.
        if (revoked && notifyCfg.userNotify && (user.mail || user.userPrincipalName)) {
          try {
            await emailService.sendUserSecurityNotice(user, alert, tenantId);
            alertsStore.addAction(alert.id, 'user_notified');
          } catch (err) {
            console.error('[Actions] User notice email failed:', err.message);
          }
        }
      }
    }

    // ── Disable user ──────────────────────────────────────────────────
    // PREMIUM ONLY: Auto-remediation requires an active subscription
    if (actions.disableUser && premium) {
      if (!hasCorroboration) {
        console.log(`[Actions] disableUser blocked for ${user.userPrincipalName || user.id}: only ${(alert.riskFactors || []).length} risk factor(s), need 2+`);
      } else {
        try {
          await graphService.disableUser(tenantId, user.id);
          alertsStore.addAction(alert.id, 'user_disabled');
          console.log('[Actions] User account disabled (id:', user.id, ')');
        } catch (err) {
          console.error('[Actions] Disable user failed:', err.message);
        }
      }
    }
  }
}

function escMd(str) {
  if (!str) return '';
  return String(str).replace(/[_*[\]()~`>#+=|{}.!\\-]/g, '\\$&');
}


// ─── Upgrade severity based on app risk ───────────────────────────────────
function upgradeSeverityByApp(baseSeverity, appDisplayName) {
  const weight = getAppRiskWeight(appDisplayName);
  if (weight < 2) return baseSeverity; // Standard apps — no upgrade

  // High/critical apps — bump up one level
  const LEVELS = ['low', 'medium', 'high', 'critical'];
  const idx = LEVELS.indexOf(baseSeverity);
  if (idx < 0) return baseSeverity;

  if (weight >= 3) {
    // Critical admin portals — bump up two levels
    return LEVELS[Math.min(idx + 2, LEVELS.length - 1)];
  }
  // High admin portals — bump up one level
  return LEVELS[Math.min(idx + 1, LEVELS.length - 1)];
}

module.exports = { runFullScan, scanUser, ANOMALY, ANOMALY_LABELS };
