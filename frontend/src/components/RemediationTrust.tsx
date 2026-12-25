import React, { useEffect, useState, useCallback } from 'react';
import { api } from '../services/api';

const TIERS = [
  { name: 'Monitor (read only)', note: 'Every customer. Cannot change anything in your tenant.', scopes: [
    'User.Read.All', 'Directory.Read.All', 'AuditLog.Read.All', 'Policy.Read.All',
    'RoleManagement.Read.Directory', 'IdentityRiskyUser.Read.All', 'Reports.Read.All', 'Defender (read)'
  ] },
  { name: 'Remediate (optional, approved separately)', note: 'Only for customers who bought fixes. Every fix needs an admin to approve it, runs on your pilot group first, and Defender must confirm the CVE closed before it widens.', scopes: [
    'DeviceManagementApps.ReadWrite.All', 'WindowsUpdates.ReadWrite.All', 'Intune script permissions'
  ] },
];

const NEVER = ['Policy.ReadWrite.ConditionalAccess (a wrong CA change can lock your whole organization out)', 'Mail.Send (alerts are sent from our own mailbox)'];

const STATUS_LABEL: Record<string, string> = {
  'success': 'Installed', 'failed': 'Failed', 'skipped': 'Skipped', 'in-progress': 'In progress',
  'verified-closed': 'Closed (Defender confirmed)', 'verified-open': 'Still open in Defender',
  'verification-unknown': 'Not confirmed yet', 'remediate-off': 'Remediate off', 'remediate-on': 'Remediate on'
};

export default function RemediationTrust() {
  const [log, setLog] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');

  const load = useCallback(() => {
    api.getRemediationLog().then(setLog).catch(() => setLog({ entries: [], revoked: false }));
  }, []);
  useEffect(() => { load(); }, [load]);

  const toggle = async () => {
    const revoke = !log?.revoked;
    const question = revoke
      ? 'Switch Remediate off? IdentityMonitor will make no more changes to your devices.'
      : 'Switch Remediate back on? Every fix will still need your approval first.';
    if (!window.confirm(question)) return;
    setBusy(true); setMsg('');
    try {
      const r = await api.setRemediateRevoked(revoke);
      setMsg(revoke ? 'Remediate is off. To remove the permissions completely, delete the IdentityMonitor enterprise application in Entra.' : 'Remediate is on again.');
      if (r?.entraConsentUrl && revoke) setMsg((m) => m + ' ' + r.entraConsentUrl);
      load();
    } catch (e: any) { setMsg(e.message || 'Failed'); }
    setBusy(false);
  };

  const entries: any[] = log?.entries || [];

  return (
    <div className="card" style={{ marginTop: 24 }}>
      <h3 style={{ marginTop: 0 }}>What IdentityMonitor may do in your tenant</h3>
      {TIERS.map((t) => (
        <div key={t.name} style={{ marginBottom: 14 }}>
          <div style={{ fontWeight: 600 }}>{t.name}</div>
          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{t.note}</div>
          <div style={{ fontSize: 12, marginTop: 4 }}>{t.scopes.join(' · ')}</div>
        </div>
      ))}
      <div style={{ fontSize: 12, marginBottom: 16 }}>
        <strong>Never requested:</strong> {NEVER.join('; ')}.
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 16 }}>
        <span style={{ fontWeight: 600 }}>Remediate: {log?.revoked ? 'OFF' : 'ON'}</span>
        <button className="btn btn-ghost btn-sm" disabled={busy || !log} onClick={toggle}>
          {log?.revoked ? 'Switch back on' : 'Switch off with one click'}
        </button>
      </div>
      {msg && <div style={{ fontSize: 12, marginBottom: 12 }}>{msg}</div>}

      <h4>Fix log</h4>
      {entries.length === 0 ? (
        <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>No fixes have run yet.</div>
      ) : (
        <table style={{ width: '100%', fontSize: 12 }}>
          <thead><tr><th align="left">When</th><th align="left">CVE</th><th align="left">What</th><th align="left">Result</th><th align="left">Approved by</th></tr></thead>
          <tbody>
            {entries.slice(0, 50).map((e) => (
              <tr key={e.id}>
                <td>{new Date(e.at).toLocaleString()}</td>
                <td>{e.cveId !== '-' ? e.cveId : ''}</td>
                <td>{e.kind === 'verification' ? 'Defender check' : e.kind === 'expansion' ? 'Widened beyond pilot' : (e.product || 'Fix')}</td>
                <td title={e.message}>{STATUS_LABEL[e.status] || e.status}</td>
                <td>{e.approvedBy}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
