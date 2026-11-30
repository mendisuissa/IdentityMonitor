import React, { useEffect, useMemo, useState } from 'react';
import { api } from '../services/api';

type RelatedProduct = {
  productName?: string;
  publisher?: string;
  productVersion?: string;
};

type Finding = {
  id?: string;
  cveId?: string;
  productName?: string;
  productNames?: string[];
  relatedProducts?: RelatedProduct[];
  name?: string;
  softwareName?: string;
  publisher?: string;
  category?: string;
  severity?: string;
  status?: string;
  recommendation?: string;
  description?: string;
  cvss?: number | null;
  publishedOn?: string | null;
  updatedOn?: string | null;
  affectedMachineCount?: number;
  affectedMachines?: string[];
  inferenceSource?: string | null;
  epss?: number | null;
  publicExploit?: boolean;
  exploitVerified?: boolean;
  exploitInKit?: boolean;
  displayProductName?: string;
  displayPublisher?: string;
  displayCategoryLabel?: string;
  classification?: { type?: string; family?: string };
  suggestedWingetId?: string | null;
  fixVersion?: string | null;
  remediationConfidence?: 'high' | 'medium' | 'low';
};

type Recommendation = {
  id?: string;
  recommendationName?: string;
  productName?: string;
  publisher?: string;
  description?: string;
  category?: string;
  fixingKbId?: string;
};

type MainTab = 'vulnerabilities' | 'recommendations' | 'history' | 'auto';
type DetailTab = 'details' | 'devices' | 'plan';

type Props = { tenantId?: string; tenantName?: string };

function getFriendlyErrorMessage(error: any) {
  const raw = error?.message || error?.error || error?.details?.error?.message || '';
  const normalized = String(raw).toLowerCase();
  if (normalized.includes('no tvm license')) return 'Live Defender vulnerability data is not available for this tenant.';
  if (normalized.includes('unauthorized')) return 'The Defender integration is connected, but this tenant is not authorized.';
  if (normalized.includes('failed to fetch')) return 'The app could not reach the Defender integration service.';
  if (normalized.includes('not authenticated') || normalized.includes('no authenticated') || normalized.includes('please sign in'))
    return 'Connect a Microsoft tenant to load live Defender vulnerability data.';
  return raw || 'Failed to load Defender vulnerabilities.';
}

function getDisplayProduct(finding: Finding) {
  return finding.displayProductName || finding.productName || finding.softwareName || finding.name || 'Unknown product';
}

function getDisplayPublisher(finding: Finding) {
  return finding.displayPublisher || finding.publisher || 'Not provided by Defender payload';
}

function getDisplayCategory(finding: Finding) {
  return finding.displayCategoryLabel || finding.classification?.type || finding.category || 'unknown';
}

function normalizeProblemLabel(finding: Finding) {
  const product = getDisplayProduct(finding);
  const severity = finding.severity || 'Unknown severity';
  return `${product} exposure • ${severity}`;
}

function isCveId(value?: string | null) {
  return !!value && /^CVE-/i.test(value);
}

function severityClass(value?: string | null) {
  const normalized = String(value || '').toLowerCase();
  if (normalized === 'critical') return 'critical';
  if (normalized === 'high') return 'high';
  if (normalized === 'medium') return 'medium';
  if (normalized === 'low') return 'low';
  return 'neutral';
}

function formatDate(value?: string | null) {
  if (!value) return 'Not available';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toLocaleString();
}

function formatEpss(value?: number | null) {
  if (value === null || value === undefined) return 'Not available';
  if (value === 0) return '0';
  if (value < 0.01) return value.toFixed(5);
  return value.toFixed(3);
}

function getPlanBadge(planResult: any) {
  const card = planResult?.plan?.statusCard;
  if (!card) return null;
  return {
    label: card.label || card.code || 'status',
    tone: card.tone || 'neutral',
    message: card.message || '',
  };
}

function getAffectedDeviceCount(finding: Finding, affectedMachines: string[]) {
  if (affectedMachines.length) return affectedMachines.length;
  return finding.affectedMachineCount ?? 0;
}

function toCsvLines(input: string) {
  return input.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
}

type BuiltInScriptOption = {
  id: string;
  label: string;
  value: string;
  tags?: string[];
};

const BUILT_IN_SCRIPT_OPTIONS: BuiltInScriptOption[] = [
  { id: 'edge-update', label: 'Update Microsoft Edge', value: 'Update Microsoft Edge', tags: ['edge', 'browser', 'update'] },
  { id: 'chrome-update', label: 'Update Google Chrome', value: 'Update Google Chrome', tags: ['chrome', 'browser', 'update'] },
  { id: 'edge-restart', label: 'Restart Microsoft Edge', value: 'Restart Microsoft Edge', tags: ['edge', 'browser', 'restart'] },
  { id: 'edge-cache', label: 'Clear Edge cache', value: 'Clear Edge cache', tags: ['edge', 'browser', 'cache'] },
  { id: 'wu-reset', label: 'Reset Windows Update components', value: 'Reset Windows Update components', tags: ['windows', 'update', 'wu'] },
  { id: 'wu-scan', label: 'Trigger Windows Update scan', value: 'Trigger Windows Update scan', tags: ['windows', 'update', 'scan'] },
  { id: 'wu-services', label: 'Repair Windows Update services', value: 'Repair Windows Update services', tags: ['windows', 'update', 'services'] },
  { id: 'intune-sync', label: 'Force Intune device sync', value: 'Force Intune device sync', tags: ['intune', 'sync', 'mdm'] },
  { id: 'mdm-repair', label: 'Repair MDM enrollment tasks', value: 'Repair MDM enrollment tasks', tags: ['intune', 'mdm', 'enrollment'] },
  { id: 'teams-cache', label: 'Clear Teams cache', value: 'Clear Teams cache', tags: ['teams', 'cache'] },
  { id: 'office-c2r', label: 'Repair Office Click-to-Run', value: 'Repair Office Click-to-Run', tags: ['office', 'click-to-run'] },
  { id: 'defender-refresh', label: 'Refresh Defender signatures', value: 'Refresh Defender signatures', tags: ['defender', 'signatures'] },
];

function getRecommendedBuiltInScripts(finding: Finding | null) {
  if (!finding) return BUILT_IN_SCRIPT_OPTIONS.slice(0, 4);
  const hay = `${getDisplayProduct(finding)} ${finding.description || ''} ${getDisplayCategory(finding)}`.toLowerCase();
  const hits = BUILT_IN_SCRIPT_OPTIONS.filter((item) =>
    (item.tags || []).some((tag) => hay.includes(tag))
  );
  return hits.length ? hits.slice(0, 4) : BUILT_IN_SCRIPT_OPTIONS.slice(0, 4);
}

// Module-level — survives component remounts so we never run two poll loops at once.
// If the user navigates away and back, cancelActivePoll() kills the old loop.
let _cancelActivePoll: (() => void) | null = null;
function cancelActivePoll() {
  if (_cancelActivePoll) { _cancelActivePoll(); _cancelActivePoll = null; }
}

export default function RemediationPage({ tenantId, tenantName }: Props) {

  const componentStyles = `
    .remediation-shell{
      color:var(--text-primary);
      display:flex;
      flex-direction:column;
      gap:16px;
    }
    .remediation-shell *{ box-sizing:border-box; }
    .remediation-banner,
    .remediation-filters,
    .remediation-list-card,
    .remediation-detail-card,
    .remediation-stat-card,
    .card-block{
      background:var(--navy-800);
      border:1px solid var(--navy-border);
      border-radius:var(--radius-xl);
      box-shadow:0 2px 12px rgba(0,0,0,.18);
    }
    .remediation-tenant-line{
      display:flex;
      flex-wrap:wrap;
      gap:16px;
      color:var(--text-secondary);
      font-size:13px;
      margin-top:4px;
    }
    .btn{
      border:none;
      border-radius:12px;
      padding:10px 16px;
      font-weight:700;
      cursor:pointer;
      transition:.18s ease;
    }
    .btn:hover{ transform:translateY(-1px); }
    .btn:disabled{ opacity:.55; cursor:not-allowed; transform:none; }
    .btn-primary{
      background:var(--amber-500);
      color:#111827;
    }
    .btn-secondary{
      background:var(--navy-700);
      color:var(--text-primary);
      border:1px solid var(--navy-border-light);
    }
    .remediation-main-tabs{
      display:flex;
      gap:4px;
      border-bottom:2px solid var(--navy-border);
      padding:0 4px;
    }
    .remediation-main-tabs button{
      background:none;
      border:none;
      border-bottom:2px solid transparent;
      margin-bottom:-2px;
      padding:10px 18px;
      font-size:14px;
      font-weight:600;
      color:var(--text-secondary);
      cursor:pointer;
      border-radius:6px 6px 0 0;
      transition:color .15s,border-color .15s;
    }
    .remediation-main-tabs button:hover{ color:var(--text-primary); }
    .remediation-main-tabs button.active{
      color:var(--text-accent,#f97316);
      border-bottom-color:var(--text-accent,#f97316);
    }
    .rec-table{ width:100%; border-collapse:collapse; font-size:13px; }
    .rec-table th{
      text-align:left; padding:10px 14px; font-size:11px; font-weight:700;
      text-transform:uppercase; letter-spacing:.06em; color:var(--text-secondary);
      border-bottom:1px solid var(--navy-border);
    }
    .rec-table td{ padding:12px 14px; border-bottom:1px solid var(--navy-border,rgba(255,255,255,.07)); vertical-align:top; }
    .rec-table tr:last-child td{ border-bottom:none; }
    .rec-table tr:hover td{ background:rgba(255,255,255,.03); }
    .rec-name{ font-weight:600; color:var(--text-primary); line-height:1.4; }
    .rec-product{ font-size:12px; color:var(--text-secondary); margin-top:2px; }
    .rec-badge{
      display:inline-block; padding:2px 8px; border-radius:4px; font-size:11px;
      font-weight:700; background:rgba(99,102,241,.15); color:#818cf8;
    }
    .remediation-stats-grid{
      display:grid;
      grid-template-columns:repeat(4,minmax(0,1fr));
      gap:14px;
    }
    .remediation-stat-card{
      padding:16px 18px;
      min-height:84px;
      display:flex;
      flex-direction:column;
      justify-content:space-between;
    }
    .remediation-stat-card span{
      color:var(--text-secondary);
      font-size:13px;
    }
    .remediation-stat-card strong{
      font-size:20px;
      color:var(--text-primary);
    }
    .remediation-banner{
      padding:16px 18px;
    }
    .remediation-banner.warning{ border-color:rgba(245,158,11,.35); }
    .remediation-banner.success{ border-color:rgba(16,185,129,.35); }
    .remediation-banner.danger{ border-color:rgba(239,68,68,.35); }
    .remediation-banner-actions{ margin-top:12px; }
    .remediation-banner details{ margin-top:10px; }
    .remediation-banner pre,
    .detail-summary-block pre{
      white-space:pre-wrap;
      word-break:break-word;
      max-height:320px;
      overflow:auto;
      background:var(--navy-950);
      padding:12px;
      border-radius:12px;
      border:1px solid var(--navy-border);
      color:var(--text-primary);
      font-size:12px;
    }
    .remediation-filters{
      padding:16px;
      display:flex;
      flex-direction:column;
      gap:14px;
    }
    .filters-headline{
      display:flex;
      justify-content:space-between;
      align-items:flex-start;
      gap:16px;
    }
    .filters-headline h3{
      margin:0 0 4px;
      color:var(--text-primary);
      font-size:18px;
    }
    .filters-headline p{
      margin:0;
      color:var(--text-secondary);
    }
    .filters-inline{
      display:flex;
      flex-wrap:wrap;
      gap:16px;
    }
    .filters-inline label{
      display:flex;
      align-items:center;
      gap:8px;
      color:var(--text-primary);
      font-size:14px;
    }
    .filters-grid{
      display:grid;
      grid-template-columns:repeat(3,minmax(0,1fr));
      gap:12px;
    }
    .filters-grid input,
    .filters-grid select,
    .plan-form-grid input,
    .plan-form-grid select,
    .plan-form-grid textarea{
      width:100%;
      background:var(--navy-800);
      color:var(--text-primary);
      border:1px solid var(--navy-border-light);
      border-radius:10px;
      padding:11px 12px;
      outline:none;
    }
    .filters-grid select option,
    .plan-form-grid select option{
      background:var(--navy-900);
      color:var(--text-primary);
    }
    .filters-grid input::placeholder,
    .plan-form-grid input::placeholder,
    .plan-form-grid textarea::placeholder{
      color:var(--text-muted);
    }
    .remediation-layout{
      display:grid;
      grid-template-columns:300px minmax(0,1fr);
      gap:16px;
      align-items:start;
    }
    .remediation-list-card{
      padding:16px;
      position:sticky;
      top:16px;
      min-height:560px;
      background:var(--navy-800);
      border:1px solid var(--navy-border);
      border-radius:var(--radius-xl);
    }
    .list-card-header h3{
      margin:0 0 6px;
      color:var(--text-primary);
    }
    .list-card-header p{
      margin:0;
      color:var(--text-secondary);
      font-size:13px;
    }
    .finding-list{
      display:flex;
      flex-direction:column;
      gap:12px;
      margin-top:14px;
      max-height:920px;
      overflow:auto;
      padding-right:4px;
    }
    .finding-card{
      width:100%;
      text-align:left;
      padding:12px 14px;
      background:rgba(255,255,255,0.03);
      border:1px solid var(--navy-border);
      border-radius:var(--radius-lg);
      color:var(--text-primary);
      cursor:pointer;
      transition:.18s ease;
    }
    .finding-card:hover{
      border-color:var(--navy-border-light);
      background:rgba(255,255,255,0.05);
    }
    .finding-card.active{
      border-color:var(--indigo);
      background:rgba(232,120,74,0.06);
    }
    .finding-card-topline,
    .finding-card-footer{
      display:flex;
      justify-content:space-between;
      gap:10px;
      align-items:center;
    }
    .finding-card-cve{
      font-size:13px;
      font-weight:700;
      color:var(--text-primary);
    }
    .finding-card-title{
      margin:10px 0 8px;
      font-size:15px;
      line-height:1.3;
      color:var(--text-primary);
      font-weight:800;
    }
    .finding-card-meta,
    .finding-card-footer{
      color:var(--text-secondary);
      font-size:12px;
      line-height:1.45;
    }
    .severity-pill,
    .status-badge{
      display:inline-flex;
      align-items:center;
      justify-content:center;
      min-height:24px;
      padding:4px 9px;
      border-radius:999px;
      font-size:11px;
      font-weight:800;
      text-transform:uppercase;
      letter-spacing:.03em;
    }
    .severity-pill.high,
    .status-badge.warning{
      background:rgba(249,115,22,.15);
      color:#ffb366;
      border:1px solid rgba(249,115,22,.26);
    }
    .severity-pill.critical{
      background:var(--red-glow);
      color:#ff8ca0;
      border:1px solid rgba(239,68,68,.28);
    }
    .severity-pill.medium{
      background:rgba(59,130,246,.15);
      color:#8ec4ff;
      border:1px solid rgba(59,130,246,.24);
    }
    .severity-pill.low,
    .severity-pill.neutral,
    .status-badge.neutral{
      background:rgba(148,163,184,.14);
      color:var(--text-secondary);
      border:1px solid rgba(148,163,184,.22);
    }
    .status-badge.success{
      background:rgba(16,185,129,.15);
      color:#83f0a5;
      border:1px solid rgba(16,185,129,.22);
    }
    .status-badge.danger{
      background:var(--red-glow);
      color:#ff91a4;
      border:1px solid rgba(239,68,68,.28);
    }
    .status-badge.platform{
      background:rgba(100,116,139,.15);
      color:#94a3b8;
      border:1px solid rgba(100,116,139,.28);
    }
    .remediation-detail-card{
      padding:18px;
      min-height:400px;
    }
    .detail-header{
      display:flex;
      justify-content:space-between;
      gap:16px;
      align-items:flex-start;
    }
    .detail-header h2{
      margin:0 0 8px;
      font-size:22px;
      color:var(--text-primary);
    }
    .detail-status-line{
      color:var(--text-primary);
      display:flex;
      align-items:center;
      gap:8px;
      font-size:14px;
    }
    .detail-status-dot{
      width:9px;
      height:9px;
      border-radius:999px;
      background:var(--red-critical);
      display:inline-block;
    }
    .detail-header-actions,
    .detail-tab-strip{
      display:flex;
      gap:8px;
      flex-wrap:wrap;
    }
    .chip-button,
    .detail-tab-strip button{
      border-radius:999px;
      border:1px solid var(--navy-border-light);
      background:var(--navy-800);
      color:var(--text-secondary);
      padding:8px 12px;
      cursor:pointer;
      font-weight:700;
    }
    .chip-button.active,
    .detail-tab-strip button.active{
      background:var(--navy-600);
      border-color:var(--indigo);
      color:var(--text-primary);
    }
    .detail-tab-strip{
      margin-top:14px;
      padding-bottom:12px;
      border-bottom:1px solid var(--navy-border);
    }
    .detail-banner{
      margin-top:16px;
      padding:12px 14px;
      border-radius:12px;
      background:var(--navy-800);
      color:var(--text-primary);
      border:1px solid var(--navy-border);
    }
    .detail-banner.slim{ margin-top:0; }
    .detail-banner.subtle-error{
      background:rgba(127,29,29,.2);
      color:#ffd0d0;
      border-color:rgba(239,68,68,.18);
    }
    .detail-section{ margin-top:16px; }
    .card-block{ padding:18px; }
    .detail-grid{
      display:grid;
      grid-template-columns:repeat(2,minmax(0,1fr));
      gap:16px 20px;
    }
    .detail-grid.compact{ margin-top:14px; }
    .detail-grid > div{
      display:flex;
      flex-direction:column;
      gap:6px;
      min-width:0;
    }
    .detail-grid span,
    .plan-form-grid label span{
      color:var(--text-secondary);
      font-size:12px;
    }
    .detail-grid strong{
      color:var(--text-primary);
      line-height:1.45;
      word-break:break-word;
    }
    .detail-summary-block{
      margin-top:18px;
      padding:14px;
      border-radius:14px;
      background:var(--navy-800);
      border:1px solid var(--navy-border);
    }
    .detail-summary-block.compact{ margin-top:16px; }
    .detail-summary-block h4,
    .detail-related-products h4{
      margin:0 0 8px;
      color:var(--text-primary);
    }
    .detail-summary-block p,
    .detail-related-products li{
      margin:0;
      color:var(--text-primary);
      line-height:1.6;
    }
    .detail-related-products{
      margin-top:18px;
    }
    .detail-related-grid{
      display:grid;
      grid-template-columns:repeat(2,minmax(0,1fr));
      gap:12px;
    }
    .detail-related-card,
    .device-list-item{
      padding:12px 14px;
      border-radius:12px;
      background:var(--navy-800);
      border:1px solid var(--navy-border);
      color:var(--text-primary);
    }
    .device-list{
      display:flex;
      flex-direction:column;
      gap:10px;
      margin-top:8px;
    }
    .device-list-item{
      display:flex;
      justify-content:space-between;
      gap:12px;
      align-items:center;
    }
    .muted{ color:var(--text-secondary); }
    .plan-header-row,
    .section-headline,
    .section-headline.inline,
    .plan-actions-row{
      display:flex;
      justify-content:space-between;
      gap:12px;
      align-items:flex-start;
    }
    .plan-header-row h3,
    .section-headline h3{
      margin:0;
      color:var(--text-primary);
      font-size:17px;
    }
    .plan-header-row p,
    .section-headline span{
      margin:6px 0 0;
      color:var(--text-secondary);
    }
    .plan-execution-path{ margin-top:18px; }
    .plan-form-grid{
      margin-top:18px;
      display:grid;
      grid-template-columns:repeat(2,minmax(0,1fr));
      gap:14px;
    }
    .plan-form-grid label{
      display:flex;
      flex-direction:column;
      gap:8px;
    }
    .plan-form-grid .span-2{ grid-column:span 2; }
    .plan-actions-row{ margin-top:18px; }
    .finding-empty{
      display:flex;
      align-items:center;
      justify-content:center;
      text-align:center;
      min-height:120px;
      color:var(--text-secondary);
      border:1px dashed var(--navy-border-light);
      border-radius:14px;
      background:var(--navy-800);
      padding:16px;
    }
    .success-block{ border-color:rgba(16,185,129,.22); }
    .update-now-panel{
      margin-top:18px;
      padding:16px 18px;
      border-radius:14px;
      background:rgba(245,158,11,.06);
      border:1px solid rgba(245,158,11,.28);
    }
    .update-now-panel h4{
      margin:0 0 4px;
      color:var(--text-primary);
      font-size:15px;
    }
    .update-now-panel p{
      margin:0 0 12px;
      color:var(--text-secondary);
      font-size:13px;
    }
    .update-now-radio-row{
      display:flex;
      gap:20px;
      margin-bottom:14px;
    }
    .update-now-radio-row label{
      display:flex;
      align-items:center;
      gap:7px;
      color:var(--text-primary);
      font-size:14px;
      cursor:pointer;
    }
    .btn-update-now{
      background:rgba(245,158,11,.18);
      color:#fbbf24;
      border:1px solid rgba(245,158,11,.45);
      border-radius:12px;
      padding:10px 18px;
      font-weight:700;
      cursor:pointer;
      transition:.18s ease;
    }
    .btn-update-now:hover{ background:rgba(245,158,11,.28); transform:translateY(-1px); }
    .btn-update-now:disabled{ opacity:.55; cursor:not-allowed; transform:none; }
    @media (max-width: 1100px){
      .remediation-layout{ grid-template-columns:1fr; }
      .remediation-list-card{ position:static; min-height:unset; }
      .remediation-stats-grid,
      .filters-grid,
      .detail-grid,
      .detail-related-grid,
      .plan-form-grid{
        grid-template-columns:1fr 1fr;
      }
    }
    @keyframes spin { to { transform: rotate(360deg); } }
    @media (max-width: 760px){
      .remediation-hero,
      .filters-headline,
      .detail-header,
      .plan-header-row,
      .section-headline,
      .plan-actions-row{
        flex-direction:column;
      }
      .remediation-stats-grid,
      .filters-grid,
      .detail-grid,
      .detail-related-grid,
      .plan-form-grid{
        grid-template-columns:1fr;
      }
      .plan-form-grid .span-2{ grid-column:span 1; }
      .device-list-item,
      .finding-card-topline,
      .finding-card-footer{
        flex-direction:column;
        align-items:flex-start;
      }
    }

    /* ── Loading indicator bar ── */
    @keyframes rem-shimmer{
      0%{background-position:200% center}
      100%{background-position:-200% center}
    }
    .remediation-loading-bar{
      display:flex;
      align-items:center;
      gap:12px;
      padding:10px 18px;
      border-radius:10px;
      background:rgba(99,102,241,0.08);
      border:1px solid rgba(99,102,241,0.2);
      font-size:13px;
      color:var(--text-secondary);
    }
    .remediation-loading-bar .rem-spinner{
      width:14px;
      height:14px;
      border:2px solid rgba(99,102,241,0.25);
      border-top-color:#6366f1;
      border-radius:50%;
      animation:spin 0.75s linear infinite;
      flex-shrink:0;
    }
    @keyframes spin{ to{ transform:rotate(360deg); } }
    .remediation-loading-bar .rem-track{
      flex:1;
      height:3px;
      border-radius:2px;
      background:rgba(99,102,241,0.12);
      overflow:hidden;
    }
    .remediation-loading-bar .rem-track::after{
      content:'';
      display:block;
      height:100%;
      width:40%;
      background:linear-gradient(90deg,transparent,#6366f1,transparent);
      background-size:200% auto;
      animation:rem-shimmer 1.4s linear infinite;
    }
  `;

  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [loadingFindings, setLoadingFindings] = useState(true);
  const [planning, setPlanning] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [planResult, setPlanResult] = useState<any>(null);
  const [execResult, setExecResult] = useState<any>(null);
  const [error, setError] = useState('');
  const [technicalError, setTechnicalError] = useState('');
  const [tenantConfig, setTenantConfig] = useState<any>(null);
  const [needsAdminConsent, setNeedsAdminConsent] = useState(false);
  const [adminConsentUrl, setAdminConsentUrl] = useState('');
  const [consentBanner, setConsentBanner] = useState('');
  const [needsReConsent, setNeedsReConsent] = useState(false);
  const [search, setSearch] = useState('');
  const [filterCve, setFilterCve] = useState('');
  const [filterProduct, setFilterProduct] = useState('');
  const [filterPublisher, setFilterPublisher] = useState('');
  const [filterCategory, setFilterCategory] = useState('');
  const [filterSeverity, setFilterSeverity] = useState('');
  const [remediationRequiredOnly, setRemediationRequiredOnly] = useState(false);
  const [exposedDevicesOnly, setExposedDevicesOnly] = useState(false);
  const [mainTab, setMainTab] = useState<MainTab>('vulnerabilities');
  const [recommendations, setRecommendations] = useState<Recommendation[]>([]);
  const [loadingRecs, setLoadingRecs] = useState(false);
  const [recsError, setRecsError] = useState('');
  const [selectedRecIndex, setSelectedRecIndex] = useState<number | null>(null);
  // History tab
  const [historyRecords, setHistoryRecords] = useState<any[]>([]);
  const [historyStats, setHistoryStats] = useState<any>(null);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [historyError, setHistoryError] = useState('');
  // Pilot group (decision #198): every fix installs on this Entra group only
  const [pilotGroup, setPilotGroup] = useState<{ id: string | null; name: string | null }>({ id: null, name: null });
  const [pilotInput, setPilotInput] = useState('');
  const [savingPilot, setSavingPilot] = useState(false);
  const [pilotMessage, setPilotMessage] = useState('');
  useEffect(() => {
    api.getPilotGroup()
      .then((r: any) => setPilotGroup({ id: r?.pilotGroupId || null, name: r?.pilotGroupName || null }))
      .catch(() => {});
  }, []);
  async function savePilotGroup() {
    setSavingPilot(true);
    setPilotMessage('');
    try {
      const r: any = await api.setPilotGroup(pilotInput.trim());
      setPilotGroup({ id: r?.pilotGroupId || null, name: r?.pilotGroupName || null });
      setPilotInput('');
      setPilotMessage('Pilot group saved.');
    } catch (err: any) {
      setPilotMessage(err?.message || 'Could not save the pilot group.');
    } finally {
      setSavingPilot(false);
    }
  }
  // Auto-remediation tab
  const [autoStatus, setAutoStatus] = useState<any>(null);
  const [autoTriggering, setAutoTriggering] = useState(false);
  const [autoTriggerResult, setAutoTriggerResult] = useState<any>(null);
  // Cancel any in-flight poll when the component unmounts (module-level _cancelActivePoll handles the rest)
  React.useEffect(() => { return () => cancelActivePoll(); }, []);
  const [machinesLoading, setMachinesLoading] = useState(false);
  const [affectedMachines, setAffectedMachines] = useState<string[]>([]);
  const [affectedMachinesError, setAffectedMachinesError] = useState('');
  const [activeTab, setActiveTab] = useState<DetailTab>('details');
  const [updateType, setUpdateType] = useState<'security' | 'feature'>('security');
  const [rebootBehavior, setRebootBehavior] = useState<'ifRequired' | 'force' | 'defer'>('ifRequired');
  const [updateNowType, setUpdateNowType] = useState<'security' | 'feature'>('security');
  const [executingUpdateNow, setExecutingUpdateNow] = useState(false);
  const [updateNowResult, setUpdateNowResult] = useState<any>(null);
  const [deviceIdsText, setDeviceIdsText] = useState('');
  const [policyTarget, setPolicyTarget] = useState('');
  const [scriptName, setScriptName] = useState('');
  const [scriptMode, setScriptMode] = useState<'recommended' | 'builtin' | 'custom' | 'intune'>('recommended');
  const [selectedBuiltInScript, setSelectedBuiltInScript] = useState('');
  const [intuneScripts, setIntuneScripts] = useState<{ id: string; displayName: string }[]>([]);
  const [selectedIntuneScript, setSelectedIntuneScript] = useState('');
  const [executionNotes, setExecutionNotes] = useState('');
  const [rescanLoading, setRescanLoading] = useState(false);
  const [cacheRefreshedAt, setCacheRefreshedAt] = useState<string | null>(null);
  const [scopeDetails, setScopeDetails] = useState<any>(null);

  useEffect(() => {
    let mounted = true;
    async function loadFindings() {
      setLoadingFindings(true);
      setError('');
      setTechnicalError('');
      setNeedsAdminConsent(false);
      setAdminConsentUrl('');
      try {
        const [config, result] = await Promise.all([
          api.getDefenderTenantConfig(),
          api.getDefenderVulnerabilities(500)
        ]);
        if (!mounted) return;
        const items = Array.isArray(result?.items) ? result.items : [];
        setTenantConfig(config || null);
        setNeedsAdminConsent(!!config?.needsAdminConsent);
        setAdminConsentUrl(config?.adminConsentUrl || '');
        setFindings(items);
        setSelectedIndex(0);
        if (result?.cacheRefreshedAt) setCacheRefreshedAt(result.cacheRefreshedAt);
      } catch (err: any) {
        if (!mounted) return;
        setError(getFriendlyErrorMessage(err));
        setTechnicalError(err?.details ? JSON.stringify(err.details, null, 2) : (err?.message || ''));
        setTenantConfig(null);
        setFindings([]);
        setNeedsAdminConsent(!!err?.needsAdminConsent);
        setAdminConsentUrl(err?.adminConsentUrl || '');
      } finally {
        if (mounted) setLoadingFindings(false);
      }
    }
    loadFindings();
    // Fetch scope details in parallel (non-blocking)
    api.getDefenderScopes().then((s: any) => { if (mounted) setScopeDetails(s); }).catch(() => {});
    return () => { mounted = false; };
  }, [tenantId]);

  const handleRescan = async () => {
    setRescanLoading(true);
    setError('');
    setTechnicalError('');
    try {
      const result = await api.getDefenderVulnerabilities(500, { refresh: true });
      const items = Array.isArray(result?.items) ? result.items : [];
      setFindings(items);
      setSelectedIndex(0);
      if (result?.cacheRefreshedAt) setCacheRefreshedAt(result.cacheRefreshedAt);
    } catch (err: any) {
      setError(getFriendlyErrorMessage(err));
      setTechnicalError(err?.details ? JSON.stringify(err.details, null, 2) : (err?.message || ''));
    } finally {
      setRescanLoading(false);
    }
  };

  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      const cve = (f.cveId || f.id || '').toLowerCase();
      const product = getDisplayProduct(f).toLowerCase();
      const publisher = getDisplayPublisher(f).toLowerCase();
      const category = getDisplayCategory(f).toLowerCase();
      const severity = (f.severity || '').toLowerCase();
      const status = (f.status || '').toLowerCase();
      const haystack = `${cve} ${product} ${publisher} ${category} ${severity} ${status} ${f.description || ''}`.toLowerCase();
      if (search && !haystack.includes(search.toLowerCase())) return false;
      if (filterCve && !cve.includes(filterCve.toLowerCase())) return false;
      if (filterProduct && !product.includes(filterProduct.toLowerCase())) return false;
      if (filterPublisher && !publisher.includes(filterPublisher.toLowerCase())) return false;
      if (filterCategory && !category.includes(filterCategory.toLowerCase())) return false;
      if (filterSeverity && severity !== filterSeverity.toLowerCase()) return false;
      // "Remediation required only" — hide CVEs that are explicitly marked as already remediated/fixed.
      // We cannot check for 'remediationrequired' equality because Defender often returns null/Active.
      if (remediationRequiredOnly) {
        const s = String(f.status || '').toLowerCase();
        if (s === 'remediated' || s === 'fixed' || s === 'closed') return false;
      }
      if (exposedDevicesOnly && (f.affectedMachineCount ?? 0) <= 0) return false;
      return true;
    });
  }, [findings, search, filterCve, filterProduct, filterPublisher, filterCategory, filterSeverity, remediationRequiredOnly, exposedDevicesOnly]);

  useEffect(() => {
    setSelectedIndex(0);
  }, [search, filterCve, filterProduct, filterPublisher, filterCategory, filterSeverity, remediationRequiredOnly, exposedDevicesOnly]);

  // When user types a specific CVE ID and it's not in the loaded list → fetch it directly
  useEffect(() => {
    const cvePattern = /^CVE-\d{4}-\d+$/i;
    const trimmed = filterCve.trim();
    if (!cvePattern.test(trimmed)) return;
    if (findings.some((f) => (f.cveId || f.id || '').toUpperCase() === trimmed.toUpperCase())) return;

    let mounted = true;
    api.getDefenderVulnerabilityByCveId(trimmed.toUpperCase())
      .then((res: any) => {
        if (!mounted || !res?.item) return;
        setFindings((prev: any[]) => {
          const already = prev.some((f) => (f.cveId || f.id || '').toUpperCase() === trimmed.toUpperCase());
          return already ? prev : [res.item, ...prev];
        });
      })
      .catch(() => {/* not found — filter will just show 0 results */});
    return () => { mounted = false; };
  }, [filterCve, findings.length]);

  useEffect(() => {
    if (mainTab !== 'recommendations' || recommendations.length > 0) return;
    let mounted = true;
    setLoadingRecs(true);
    setRecsError('');
    api.getDefenderRecommendations(0)
      .then((res: any) => {
        if (!mounted) return;
        setRecommendations(Array.isArray(res?.items) ? res.items : []);
      })
      .catch((err: any) => {
        if (!mounted) return;
        setRecsError(err?.message || 'Failed to load recommendations.');
      })
      .finally(() => { if (mounted) setLoadingRecs(false); });
    return () => { mounted = false; };
  }, [mainTab]);

  useEffect(() => {
    if (mainTab !== 'history') return;
    let mounted = true;
    setLoadingHistory(true);
    setHistoryError('');
    // Single call — backend now returns records + stats together to avoid two Azure round-trips
    api.getRemediationHistory({ limit: 200 })
      .then((res: any) => {
        if (!mounted) return;
        setHistoryRecords(Array.isArray(res?.records) ? res.records : []);
        setHistoryStats(res?.stats || null);
      })
      .catch((err: any) => {
        if (!mounted) return;
        setHistoryError(err?.message || 'Failed to load history.');
      })
      .finally(() => { if (mounted) setLoadingHistory(false); });
    return () => { mounted = false; };
  }, [mainTab]);

  useEffect(() => {
    if (mainTab !== 'auto') return;
    let mounted = true;
    api.getAutoRemediationStatus()
      .then((res: any) => { if (mounted) setAutoStatus(res); })
      .catch(() => {});
    return () => { mounted = false; };
  }, [mainTab]);

  const selectedFinding = useMemo(() => filteredFindings[selectedIndex] || null, [filteredFindings, selectedIndex]);
  const selectedExecutor = planResult?.plan?.executor || null;
  const isWindowsExecutor = selectedExecutor === 'native-windows-update';
  const isIntuneExecutor = selectedExecutor === 'native-intune-policy';
  const isScriptExecutor = selectedExecutor === 'native-script';
  const isWebappExecutor = selectedExecutor === 'webapp';
  const isWindowsUpdateFinding =
    planResult?.plan?.classification?.type === 'windows-update' ||
    planResult?.plan?.executionPath?.classification === 'windows-update' ||
    isWindowsExecutor;
  const planBadge = getPlanBadge(planResult);
  const primaryProducts = Array.isArray(selectedFinding?.relatedProducts) ? selectedFinding!.relatedProducts!.slice(0, 6) : [];
  const recommendedBuiltInScripts = useMemo(() => getRecommendedBuiltInScripts(selectedFinding), [selectedFinding]);

  useEffect(() => {
    setPlanResult(null);
    setExecResult(null);
    setUpdateNowResult(null);
    setActiveTab('details');
    setAffectedMachines([]);
    setAffectedMachinesError('');
    setScriptMode('recommended');
    setSelectedBuiltInScript('');
    setScriptName('');
  }, [selectedFinding?.id, selectedFinding?.cveId]);

  useEffect(() => {
    let mounted = true;
    async function loadMachines() {
      setAffectedMachines([]);
      setAffectedMachinesError('');
      if (!selectedFinding || activeTab !== 'devices') return;
      const cve = selectedFinding.cveId || selectedFinding.id || '';
      if (!isCveId(cve)) {
        setAffectedMachinesError('Device drill-down is available only for CVE findings.');
        return;
      }
      setMachinesLoading(true);
      try {
        const result = await api.getDefenderVulnerabilityMachines(cve, 100);
        if (!mounted) return;
        const items = Array.isArray(result?.items) ? result.items : [];
        const names = items.map((x: any) => x.deviceName || x.computerDnsName || x.machineName || x.name).filter(Boolean);
        setAffectedMachines(names);
        if (!names.length) setAffectedMachinesError('No affected device names were returned for this finding.');
      } catch (err: any) {
        if (!mounted) return;
        setAffectedMachinesError(err?.message || 'Affected device drill-down is not available for this finding.');
      } finally {
        if (mounted) setMachinesLoading(false);
      }
    }
    loadMachines();
    return () => { mounted = false; };
  }, [selectedFinding?.id, selectedFinding?.cveId, activeTab]);

  useEffect(() => {
    if (!planResult?.plan || !selectedFinding) return;
    setPlanResult((current: any) => {
      if (!current?.plan) return current;
      const inferredDeviceNames = affectedMachines.length ? affectedMachines : (current.plan.inferredDeviceNames || []);
      return {
        ...current,
        finding: {
          ...current.finding,
          ...selectedFinding,
          affectedMachines: affectedMachines.length ? affectedMachines : (current.finding?.affectedMachines || selectedFinding.affectedMachines || []),
        },
        plan: {
          ...current.plan,
          targetHint: getDisplayProduct(selectedFinding),
          inferredDeviceNames,
        },
      };
    });
  }, [affectedMachines, selectedFinding]);

  useEffect(() => {
    const lower = String(selectedFinding?.classification?.type || '').toLowerCase();
    const shouldPrefetch = lower === 'script' || lower === 'windows-update';
    if (!selectedFinding || !shouldPrefetch || affectedMachines.length || machinesLoading) return;
    const cve = selectedFinding.cveId || selectedFinding.id || '';
    if (!isCveId(cve)) return;
    let cancelled = false;
    (async () => {
      try {
        setMachinesLoading(true);
        const result = await api.getDefenderVulnerabilityMachines(cve, 100);
        if (cancelled) return;
        const items = Array.isArray(result?.items) ? result.items : [];
        const names = items.map((x: any) => x.deviceName || x.computerDnsName || x.machineName || x.name).filter(Boolean);
        setAffectedMachines(names);
        if (!names.length) setAffectedMachinesError('No affected device names were returned for this finding.');
      } catch (err: any) {
        if (!cancelled) setAffectedMachinesError(err?.message || 'Affected device drill-down is not available for this finding.');
      } finally {
        if (!cancelled) setMachinesLoading(false);
      }
    })();
    return () => { cancelled = true; };
  }, [selectedFinding?.id, selectedFinding?.cveId, selectedFinding?.classification?.type]);

  function getEffectiveScriptName() {
    if (scriptMode === 'custom') return scriptName.trim();
    if (scriptMode === 'intune') return selectedIntuneScript.trim();
    if (selectedBuiltInScript.trim()) return selectedBuiltInScript.trim();
    return recommendedBuiltInScripts[0]?.value || scriptName.trim();
  }

  async function ensureAffectedMachinesLoaded() {
    if (!selectedFinding) return affectedMachines;
    if (affectedMachines.length) return affectedMachines;
    const cve = selectedFinding.cveId || selectedFinding.id || '';
    if (!isCveId(cve)) return affectedMachines;
    try {
      setMachinesLoading(true);
      const result = await api.getDefenderVulnerabilityMachines(cve, 100);
      const items = Array.isArray(result?.items) ? result.items : [];
      const names = items.map((x: any) => x.deviceName || x.computerDnsName || x.machineName || x.name).filter(Boolean);
      setAffectedMachines(names);
      if (!names.length) setAffectedMachinesError('No affected device names were returned for this finding.');
      return names;
    } catch (err: any) {
      setAffectedMachinesError(err?.message || 'Affected device drill-down is not available for this finding.');
      return [];
    } finally {
      setMachinesLoading(false);
    }
  }

  useEffect(() => {
    if (scriptMode === 'custom') return;
    if (selectedBuiltInScript) return;
    const fallback = (scriptMode === 'recommended' ? recommendedBuiltInScripts[0] : BUILT_IN_SCRIPT_OPTIONS[0])?.value || '';
    if (fallback) setSelectedBuiltInScript(fallback);
  }, [scriptMode, recommendedBuiltInScripts, selectedBuiltInScript]);

  async function handlePlan() {
    if (!selectedFinding) return;
    setPlanning(true);
    setError('');
    setTechnicalError('');
    setExecResult(null);
    try {
      const classificationType = String(selectedFinding.classification?.type || '').toLowerCase();
      const names = (classificationType === 'script' || classificationType === 'windows-update')
        ? await ensureAffectedMachinesLoaded()
        : affectedMachines;

      // Always enrich CVE findings to get suggestedWingetId, productName, publisher, affected machines.
      let enrichedFinding = { ...selectedFinding };
      const cveId = selectedFinding.cveId || selectedFinding.id || '';
      if (cveId.toUpperCase().startsWith('CVE-')) {
        try {
          const enrichRes = await api.enrichDefenderVulnerability(cveId);
          if (enrichRes?.finding) enrichedFinding = { ...enrichedFinding, ...enrichRes.finding };
        } catch (_) { /* enrichment is best-effort */ }
      }

      const result = await api.planRemediation({
        tenantId,
        finding: {
          ...enrichedFinding,
          affectedMachines: names.length ? names : (enrichedFinding.affectedMachines || []),
        },
        options: {
          updateType,
          rebootBehavior,
          policyTarget,
          scriptName: getEffectiveScriptName(),
          affectedDeviceNames: names,
        },
      });
      setPlanResult({ ...result, enrichedFinding: enrichedFinding });
      setActiveTab('plan');
    } catch (err: any) {
      setError(err?.message || 'Planning failed.');
      setTechnicalError(err?.details ? JSON.stringify(err.details, null, 2) : '');
    } finally {
      setPlanning(false);
    }
  }

  async function handleExecute() {
    if (!selectedFinding || !planResult?.plan) return;
    const deviceIds = toCsvLines(deviceIdsText);
    let resolvedNames = affectedMachines.length ? affectedMachines : (planResult?.plan?.inferredDeviceNames || []);

    // Webapp executor targets devices autonomously via the external service —
    // no local device resolution required before execution.
    const isWebapp = planResult.plan.executor === 'webapp';

    if (!isWebapp) {
      if (!deviceIds.length && !resolvedNames.length) {
        resolvedNames = await ensureAffectedMachinesLoaded();
      }
      if (!deviceIds.length && !resolvedNames.length) {
        setError('No target devices were resolved yet. Open Exposed devices or enter Microsoft Entra device IDs manually before executing remediation.');
        setTechnicalError('');
        return;
      }
    }
    const resolvedFinding = planResult?.enrichedFinding || selectedFinding;

    // Block execution if we cannot confidently identify the target product for software CVEs
    if (isWebapp && resolvedFinding.remediationConfidence === 'low' && !resolvedFinding.suggestedWingetId) {
      setError(
        'Cannot execute automatically: the target product for this CVE could not be identified. ' +
        'Check the CVE description and set the product manually, or remediate via Windows Update.'
      );
      return;
    }

    const fixName = resolvedFinding?.displayProductName || resolvedFinding?.productName || resolvedFinding?.cveId || 'this fix';
    const target = isWebapp
      ? `the pilot group${pilotGroup.name ? ` "${pilotGroup.name}"` : ''}`
      : `${deviceIds.length || resolvedNames.length} device(s)`;
    if (!window.confirm(`Apply ${fixName} to ${target}?\n\nThis changes devices in your tenant. Every change is recorded in Remediation History.`)) return;

    setExecuting(true);
    setError('');
    setTechnicalError('');

    // Snapshot BEFORE execute so fast deployments don't slip past the filter
    let knownIds = new Set<string>();
    const executeTime = Date.now();
    try {
      const h: any = await api.getRemediationHistory({ limit: 50 });
      const recs: any[] = Array.isArray(h) ? h : (h?.records || h?.items || []);
      knownIds = new Set(recs.map((r: any) => r.id || r.cveId + r.executedAt));
    } catch { /* best-effort */ }

    try {
      const result = await api.executeRemediation({
        tenantId,
        approvalId: 'apr-ui-001',
        confirm: true,
        devices: deviceIds,
        finding: {
          ...resolvedFinding,
          affectedMachines: resolvedNames,
        },
        plan: planResult.plan,
        options: {
          updateType,
          rebootBehavior,
          deviceIds,
          targetDeviceIds: deviceIds,
          affectedDeviceNames: resolvedNames,
          suggestedWingetId: resolvedFinding.suggestedWingetId || undefined,
          policyTarget,
          scriptName: getEffectiveScriptName(),
          notes: executionNotes,
        },
      });
      setExecResult(result);
      setActiveTab('plan');

      // If deployment is in-progress (async), poll history until result arrives
      if (result?.status === 'in-progress') {
        const cveId = resolvedFinding?.cveId || resolvedFinding?.id || '';
        const productName = (resolvedFinding?.productName || resolvedFinding?.displayProductName || '').toLowerCase();

        const poll = setInterval(async () => {
          if (Date.now() - executeTime > 180_000) {
            clearInterval(poll);
            setExecResult({ ok: false, status: 'failed', message: 'Deployment timed out waiting for result. Check Remediation History.' });
            return;
          }
          try {
            const hist = await api.getRemediationHistory({ limit: 20 });
            const records: any[] = Array.isArray(hist) ? hist : (hist?.records || hist?.items || []);
            const match = records.find(r => {
              const done = r.status === 'success' || r.status === 'failed';
              if (!done) return false;
              const rid = r.id || r.cveId + r.executedAt;
              if (knownIds.has(rid)) return false; // pre-existing record
              // Match by cveId, product name, or timestamp (any new record written after execute)
              if (cveId && r.cveId === cveId) return true;
              if (productName && (r.productName || '').toLowerCase().includes(productName.split(' ')[0])) return true;
              const recordTime = r.executedAt ? new Date(r.executedAt).getTime() : 0;
              if (recordTime >= executeTime - 5000) return true;
              return false;
            });
            if (match) {
              clearInterval(poll);
              setExecResult({ ok: match.status === 'success', status: match.status, message: match.message, result: match });
            }
          } catch { /* ignore */ }
        }, 4000);
      }
    } catch (err: any) {
      setError(err?.message || 'Execution failed.');
      setTechnicalError(err?.details ? JSON.stringify(err.details, null, 2) : '');
      if (err?.needsConsent) setNeedsReConsent(true);
    } finally {
      setExecuting(false);
    }
  }

  async function handleUpdateNow() {
    if (!selectedFinding) return;
    let resolvedNames = affectedMachines.length ? affectedMachines : (planResult?.plan?.inferredDeviceNames || []);
    if (!resolvedNames.length) {
      resolvedNames = await ensureAffectedMachinesLoaded();
    }
    const deviceIds = toCsvLines(deviceIdsText);
    const count = deviceIds.length || resolvedNames.length;
    if (!count) {
      setError('Choose the devices first. Open Exposed devices or enter Microsoft Entra device IDs.');
      return;
    }
    if (!window.confirm(`Install the latest ${updateNowType} update on ${count} device(s) now, ahead of your update rings?\n\nThis changes devices in your tenant. Every change is recorded in Remediation History.`)) return;
    setExecutingUpdateNow(true);
    setError('');
    setTechnicalError('');
    try {
      const result = await api.executeRemediation({
        tenantId,
        approvalId: 'apr-ui-updatenow',
        confirm: true,
        devices: deviceIds,
        finding: {
          ...selectedFinding,
          affectedMachines: resolvedNames,
        },
        plan: planResult?.plan || {},
        options: {
          updateMode: 'immediate',
          updateType: updateNowType,
          deviceIds,
          targetDeviceIds: deviceIds,
          affectedDeviceNames: resolvedNames,
        },
      });
      setUpdateNowResult(result);
    } catch (err: any) {
      setError(err?.message || 'Update Now failed.');
      setTechnicalError(err?.details ? JSON.stringify(err.details, null, 2) : '');
      if (err?.needsConsent) setNeedsReConsent(true);
    } finally {
      setExecutingUpdateNow(false);
    }
  }

  const clearFilters = () => {
    setSearch('');
    setFilterCve('');
    setFilterProduct('');
    setFilterPublisher('');
    setFilterCategory('');
    setFilterSeverity('');
    setRemediationRequiredOnly(false);
    setExposedDevicesOnly(false);
  };

  const totalFindings = findings.length;
  const shownFindings = filteredFindings.length;
  const exposedCount = findings.filter((f) => (f.affectedMachineCount ?? 0) > 0).length;
  const remediationRequiredCount = findings.filter((f) => String(f.status || '').toLowerCase() === 'remediationrequired').length;
  const highOrCriticalCount = findings.filter((f) => ['high', 'critical'].includes(String(f.severity || '').toLowerCase())).length;

  return (
    <>
      <style>{componentStyles}</style>
      <div className="remediation-shell">
      <div className="page-header">
        <div>
          <div className="page-title">Vulnerability Remediation</div>
          <div className="page-subtitle">Plan and execute remediation paths for software and platform exposure</div>
          <div className="remediation-tenant-line">
            <div>Active tenant: <strong>{tenantName || tenantId || 'Current connected tenant'}</strong></div>
            {tenantConfig ? <div>Defender: <strong>{tenantConfig.defenderEnabled ? 'Enabled' : 'Disabled'}</strong></div> : null}
            <div>Showing: <strong>{shownFindings} of {totalFindings}</strong></div>
            {cacheRefreshedAt && <div style={{ color: 'var(--text-muted)', fontSize: 12 }}>Last scan: {new Date(cacheRefreshedAt).toLocaleString()}</div>}
          </div>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <button
            className="btn btn-ghost btn-sm"
            onClick={handleRescan}
            disabled={rescanLoading || loadingFindings}
            title="Force a fresh pull from Microsoft Defender (bypasses 5-min cache)"
          >
            <i className={`ti ti-refresh${rescanLoading ? ' spin' : ''}`} style={{ fontSize: 13, marginRight: 4 }}></i>
            {rescanLoading ? 'Scanning…' : 'Re-scan CVEs'}
          </button>
        </div>
      </div>

      {loadingFindings && (
        <div className="remediation-loading-bar">
          <span className="rem-spinner" />
          <span>Fetching vulnerability data from Microsoft Defender…</span>
          <span className="rem-track" />
        </div>
      )}

      <div className="stats-grid" style={{ gridTemplateColumns: 'repeat(4,1fr)' }}>
        <div className="stat-card" onClick={() => {}} style={{ cursor: 'default' }}>
          <i className="ti ti-bug stat-icon" aria-hidden="true"></i>
          <div className="stat-value">{shownFindings}</div>
          <div className="stat-label">Findings in scope</div>
        </div>
        <div className="stat-card" onClick={() => {}} style={{ cursor: 'default' }}>
          <i className="ti ti-tool stat-icon" aria-hidden="true"></i>
          <div className="stat-value">{remediationRequiredCount}</div>
          <div className="stat-label">Remediation required</div>
        </div>
        <div className="stat-card" onClick={() => {}} style={{ cursor: 'default' }}>
          <i className="ti ti-device-laptop stat-icon" aria-hidden="true"></i>
          <div className="stat-value">{exposedCount}</div>
          <div className="stat-label">Exposed devices</div>
        </div>
        <div className="stat-card" onClick={() => {}} style={{ cursor: 'default' }}>
          <i className="ti ti-alert-triangle stat-icon" aria-hidden="true"></i>
          <div className="stat-value">{highOrCriticalCount}</div>
          <div className="stat-label">High / Critical</div>
        </div>
      </div>

      <div className="remediation-main-tabs">
        <button className={mainTab === 'vulnerabilities' ? 'active' : ''} onClick={() => setMainTab('vulnerabilities')}>
          <i className="ti ti-virus" style={{ marginRight: 5 }}></i>
          Vulnerabilities {findings.length > 0 ? `· ${findings.length}` : ''}
        </button>
        <button className={mainTab === 'recommendations' ? 'active' : ''} onClick={() => setMainTab('recommendations')}>
          <i className="ti ti-list-check" style={{ marginRight: 5 }}></i>
          Recommendations {recommendations.length > 0 ? `· ${recommendations.length}` : ''}
        </button>
        <button className={mainTab === 'history' ? 'active' : ''} onClick={() => setMainTab('history')}>
          <i className="ti ti-clock-hour-4" style={{ marginRight: 5 }}></i>
          History {historyRecords.length > 0 ? `· ${historyRecords.length}` : ''}
        </button>
        <button className={mainTab === 'auto' ? 'active' : ''} onClick={() => setMainTab('auto')}>
          <i className="ti ti-cpu" style={{ marginRight: 5 }}></i>
          Auto-Remediation {autoStatus?.enabled ? '· ON' : ''}
        </button>
      </div>

      {needsAdminConsent && (
        <section className="remediation-banner warning">
          <div>
            <strong>Defender access needs admin consent.</strong>
            <div style={{ marginTop: 4 }}>This customer tenant must complete Defender admin consent before the app can read live vulnerability data.</div>
            {scopeDetails?.defender?.roles && (
              <div style={{ marginTop: 12 }}>
                <div style={{ fontSize: 12, fontWeight: 700, color: 'var(--text-secondary)', marginBottom: 6, textTransform: 'uppercase', letterSpacing: '0.05em' }}>Required Defender permissions</div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                  {scopeDetails.defender.roles.map((r: any) => (
                    <div key={r.role} style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13 }}>
                      <span style={{ color: r.status === 'missing' ? '#f87171' : '#fbbf24', fontSize: 15, flexShrink: 0 }}>
                        {r.status === 'missing' ? '✗' : '?'}
                      </span>
                      <code style={{ background: 'rgba(255,255,255,0.06)', padding: '1px 6px', borderRadius: 4, fontSize: 12 }}>{r.role}</code>
                      <span style={{ color: 'var(--text-muted)', fontSize: 12 }}>— {r.description}</span>
                    </div>
                  ))}
                </div>
                <div style={{ marginTop: 8, fontSize: 12, color: 'var(--text-muted)' }}>
                  Granted via: <code style={{ background: 'rgba(255,255,255,0.06)', padding: '1px 5px', borderRadius: 4 }}>https://api.securitycenter.microsoft.com/.default</code>
                </div>
              </div>
            )}
          </div>
          <div className="remediation-banner-actions">
            {adminConsentUrl ? <a className="btn btn-primary" href={adminConsentUrl}>Grant Defender admin consent</a> : null}
          </div>
        </section>
      )}

      {needsReConsent && (
        <section className="remediation-banner warning">
          <div>
            <strong>Missing permission: DeviceManagementScripts.ReadWrite.All</strong>
            <div>The app is missing a required permission in this tenant. A Global Admin must re-grant admin consent to continue using script-based remediation.</div>
          </div>
          <div className="remediation-banner-actions">
            <a className="btn btn-primary" href="/api/auth/admin-consent">Re-grant Admin Consent</a>
            <button className="btn btn-secondary" onClick={() => setNeedsReConsent(false)}>Dismiss</button>
          </div>
        </section>
      )}

      {!!consentBanner && !needsAdminConsent && (
        <section className="remediation-banner success">
          <div>{consentBanner}</div>
        </section>
      )}

      {error && mainTab === 'vulnerabilities' && (
        <section className="remediation-banner danger">
          <div>
            <strong>Unable to load remediation data</strong>
            <div>{error}</div>
            {technicalError ? <details><summary>Technical details</summary><pre>{technicalError}</pre></details> : null}
          </div>
        </section>
      )}

      {mainTab === 'recommendations' && (
        <section className="remediation-list-card" style={{padding:'20px 24px'}}>
          <div style={{display:'flex',justifyContent:'space-between',alignItems:'flex-start',marginBottom:18}}>
            <div>
              <h3 style={{margin:'0 0 4px'}}>Security Recommendations</h3>
              <p style={{margin:0,color:'var(--text-secondary)',fontSize:13}}>
                Configuration-level hardening actions from Defender TVM. Click any row for details and deployment options.
              </p>
            </div>
            {recommendations.length > 0 && (
              <button className="btn btn-secondary" style={{flexShrink:0,marginLeft:16}} onClick={() => {
                const rows = [['Recommendation','Product','Publisher','Category','ID']];
                recommendations.forEach(r => rows.push([
                  r.recommendationName || '',
                  r.productName || '',
                  r.publisher || '',
                  r.category || 'ASR / Config',
                  r.id || '',
                ]));
                const csv = rows.map(r => r.map(c => `"${String(c).replace(/"/g,'""')}"`).join(',')).join('\n');
                const a = document.createElement('a');
                a.href = URL.createObjectURL(new Blob([csv], {type:'text/csv'}));
                a.download = 'security-recommendations.csv';
                a.click();
              }}>Export CSV</button>
            )}
          </div>
          {loadingRecs && <div style={{padding:32,textAlign:'center',color:'var(--text-secondary)'}}>Loading recommendations…</div>}
          {recsError && <div style={{padding:16,color:'var(--danger,#ef4444)'}}>{recsError}</div>}
          {!loadingRecs && !recsError && recommendations.length === 0 && (
            <div style={{padding:32,textAlign:'center',color:'var(--text-secondary)'}}>No recommendations found for this tenant.</div>
          )}
          {!loadingRecs && recommendations.length > 0 && (
            <table className="rec-table">
              <thead>
                <tr>
                  <th>Recommendation</th>
                  <th>Product</th>
                  <th>Publisher</th>
                  <th>Category</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {recommendations.map((rec, i) => {
                  const isOpen = selectedRecIndex === i;
                  const defenderUrl = rec.id
                    ? `https://security.microsoft.com/security-recommendations?id=${encodeURIComponent(rec.id)}`
                    : 'https://security.microsoft.com/security-recommendations';
                  return (
                    <React.Fragment key={rec.id || i}>
                      <tr
                        style={{cursor:'pointer'}}
                        onClick={() => setSelectedRecIndex(isOpen ? null : i)}
                      >
                        <td>
                          <div className="rec-name">{rec.recommendationName || rec.id || '—'}</div>
                          {rec.description && <div className="rec-product">{rec.description}</div>}
                        </td>
                        <td><div className="rec-product">{rec.productName || '—'}</div></td>
                        <td><div className="rec-product">{rec.publisher || '—'}</div></td>
                        <td>{rec.category ? <span className="rec-badge">{rec.category}</span> : <span className="rec-badge">ASR / Config</span>}</td>
                        <td style={{textAlign:'right',color:'var(--text-secondary)',fontSize:18}}>{isOpen ? '▲' : '▼'}</td>
                      </tr>
                      {isOpen && (
                        <tr>
                          <td colSpan={5} style={{padding:0}}>
                            <div style={{background:'rgba(99,102,241,.06)',border:'1px solid rgba(99,102,241,.2)',borderRadius:10,margin:'4px 0 8px',padding:'16px 20px',display:'flex',flexDirection:'column',gap:12}}>
                              <div style={{display:'flex',gap:24,flexWrap:'wrap'}}>
                                <div style={{flex:1,minWidth:220}}>
                                  <div style={{fontSize:11,fontWeight:700,textTransform:'uppercase',letterSpacing:'.06em',color:'var(--text-secondary)',marginBottom:6}}>Deployment methods</div>
                                  <ul style={{margin:0,paddingLeft:18,fontSize:13,lineHeight:1.7,color:'var(--text-primary)'}}>
                                    <li><strong>Intune</strong> — Endpoint Security → Attack Surface Reduction policy</li>
                                    <li><strong>Group Policy</strong> — Computer Config → Admin Templates → Windows Defender</li>
                                    <li><strong>MDM</strong> — ./Vendor/MSFT/Policy/Config/Defender/AttackSurfaceReductionRules</li>
                                  </ul>
                                </div>
                                <div style={{flex:1,minWidth:200}}>
                                  <div style={{fontSize:11,fontWeight:700,textTransform:'uppercase',letterSpacing:'.06em',color:'var(--text-secondary)',marginBottom:6}}>Recommended mode</div>
                                  <div style={{fontSize:13,color:'var(--text-primary)',lineHeight:1.6}}>
                                    Start in <strong>Audit</strong> mode to review impact, then switch to <strong>Block</strong> mode once validated.
                                  </div>
                                  {rec.fixingKbId && (
                                    <div style={{marginTop:8,fontSize:13}}>
                                      KB: <a href={`https://support.microsoft.com/kb/${rec.fixingKbId}`} target="_blank" rel="noreferrer" style={{color:'var(--text-accent)'}}>
                                        {rec.fixingKbId}
                                      </a>
                                    </div>
                                  )}
                                </div>
                              </div>
                              <div style={{display:'flex',gap:10,paddingTop:4}}>
                                <a href={defenderUrl} target="_blank" rel="noreferrer" className="btn btn-primary" style={{fontSize:13,padding:'7px 16px'}}>
                                  Open in Defender →
                                </a>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          )}
        </section>
      )}

      {/* ── History Tab ───────────────────────────────────────────────────── */}
      {mainTab === 'history' && (
        <section className="remediation-list-card" style={{ padding: '20px 24px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 20 }}>
            <div>
              <h3 style={{ margin: 0 }}>Remediation History</h3>
              <p style={{ margin: '4px 0 0', color: 'var(--text-muted)', fontSize: 13 }}>
                All manual and automatic remediation actions recorded for this tenant.
              </p>
            </div>
            <button className="btn btn-secondary btn-sm" onClick={() => {
              setHistoryRecords([]); setHistoryStats(null);
              setLoadingHistory(true); setHistoryError('');
              Promise.all([api.getRemediationHistory({ limit: 200 }), api.getRemediationStats()])
                .then(([h, s]: any[]) => { setHistoryRecords(Array.isArray(h?.records) ? h.records : []); setHistoryStats(s?.stats || null); })
                .catch((e: any) => setHistoryError(e?.message || 'Failed.'))
                .finally(() => setLoadingHistory(false));
            }}>⟳ Refresh</button>
          </div>

          {historyStats && (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 12, marginBottom: 20 }}>
              {[
                { label: 'Total actions', value: historyStats.total, color: 'var(--text-primary)' },
                { label: '✅ Success', value: historyStats.byStatus?.success || 0, color: '#22c55e' },
                { label: '❌ Failed', value: historyStats.byStatus?.failed || 0, color: '#ef4444' },
                { label: '⏭ Skipped', value: (historyStats.byStatus?.skipped || 0) + (historyStats.byStatus?.unsupported || 0), color: '#94a3b8' },
              ].map(s => (
                <div key={s.label} className="remediation-stat-card" style={{ padding: '14px 16px', textAlign: 'center' }}>
                  <div style={{ fontSize: 26, fontWeight: 700, color: s.color }}>{s.value}</div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>{s.label}</div>
                </div>
              ))}
            </div>
          )}

          {loadingHistory && <div style={{ textAlign: 'center', padding: 40, color: 'var(--text-muted)' }}>Loading history…</div>}
          {historyError && <div style={{ color: '#ef4444', padding: 12 }}>{historyError}</div>}

          {!loadingHistory && !historyError && historyRecords.length === 0 && (
            <div style={{ textAlign: 'center', padding: 48, color: 'var(--text-muted)' }}>
              <div style={{ fontSize: 32, marginBottom: 12 }}>📜</div>
              <div style={{ fontWeight: 600, marginBottom: 6 }}>No remediation history yet</div>
              <div style={{ fontSize: 13 }}>Actions taken in the Vulnerabilities tab or by Auto-Remediation will appear here.</div>
            </div>
          )}

          {!loadingHistory && historyRecords.length > 0 && (
            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid var(--navy-border)', textAlign: 'left' }}>
                    {['Time', 'CVE / ID', 'Product', 'Category', 'Severity', 'Status', 'Executor', 'Message'].map(h => (
                      <th key={h} style={{ padding: '8px 10px', color: 'var(--text-muted)', fontWeight: 600, whiteSpace: 'nowrap' }}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {historyRecords.map((r: any, i: number) => {
                    const statusColor = r.status === 'success' ? '#22c55e' : r.status === 'failed' ? '#ef4444' : '#94a3b8';
                    return (
                      <tr key={r.id || i} style={{ borderBottom: '1px solid var(--navy-border)', verticalAlign: 'top' }}>
                        <td style={{ padding: '8px 10px', color: 'var(--text-muted)', whiteSpace: 'nowrap', fontSize: 11 }}>
                          {r.executedAt ? new Date(r.executedAt).toLocaleString() : '—'}
                        </td>
                        <td style={{ padding: '8px 10px', fontFamily: 'monospace', fontSize: 12, whiteSpace: 'nowrap' }}>
                          {r.cveId || '—'}
                        </td>
                        <td style={{ padding: '8px 10px', maxWidth: 160, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {r.productName || '—'}
                        </td>
                        <td style={{ padding: '8px 10px' }}>
                          <span className="role-tag" style={{ textTransform: 'capitalize' }}>{r.category || '—'}</span>
                        </td>
                        <td style={{ padding: '8px 10px' }}>
                          {r.severity ? <span className={`status-badge ${r.severity.toLowerCase()}`}>{r.severity}</span> : '—'}
                        </td>
                        <td style={{ padding: '8px 10px' }}>
                          <span style={{ color: statusColor, fontWeight: 600, textTransform: 'capitalize' }}>{r.status || '—'}</span>
                        </td>
                        <td style={{ padding: '8px 10px', color: 'var(--text-muted)', fontSize: 11 }}>
                          {r.triggeredBy === 'cron' ? '🤖 auto' : '👤 manual'}
                        </td>
                        <td style={{ padding: '8px 10px', color: 'var(--text-muted)', maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {r.message || '—'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* ── Auto-Remediation Tab ───────────────────────────────────────────── */}
      {mainTab === 'auto' && (
        <section className="remediation-list-card" style={{ padding: '24px 28px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 24 }}>
            <div>
              <h3 style={{ margin: 0 }}>🤖 Auto-Remediation</h3>
              <p style={{ margin: '6px 0 0', color: 'var(--text-muted)', fontSize: 13 }}>
                Automatically remediates CVEs on a schedule — WinGet apps and Windows Updates are deployed to all devices without manual intervention.
              </p>
            </div>
            <button
              className="btn btn-primary"
              disabled={autoTriggering}
              onClick={async () => {
                setAutoTriggering(true);
                setAutoTriggerResult(null);
                try {
                  const trigger = await api.triggerAutoRemediation();
                  if (!trigger.ok) {
                    setAutoTriggerResult({ ok: false, error: trigger.error || 'Failed to start.' });
                  } else {
                    setAutoTriggerResult({ ok: true, started: true });
                  }
                } catch (e: any) {
                  setAutoTriggerResult({ ok: false, error: e?.message || 'Failed to trigger.' });
                } finally {
                  // Re-enable button after 3 minutes so user can't spam-click
                  setTimeout(() => setAutoTriggering(false), 3 * 60 * 1000);
                }
              }}
            >
              {autoTriggering ? <><span className="spin">⟳</span> Starting…</> : '▶ Run Now'}
            </button>
          </div>

          {/* Status card */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 16, marginBottom: 24 }}>
            <div className="remediation-stat-card" style={{ padding: '16px 18px' }}>
              <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 6 }}>Status</div>
              <div style={{ fontWeight: 700, fontSize: 16, color: autoStatus?.enabled ? '#22c55e' : '#94a3b8' }}>
                {autoStatus?.enabled ? '● Active' : '○ Disabled'}
              </div>
            </div>
            <div className="remediation-stat-card" style={{ padding: '16px 18px' }}>
              <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 6 }}>Run interval</div>
              <div style={{ fontWeight: 700, fontSize: 16 }}>
                {autoStatus ? `Every ${autoStatus.intervalMinutes} min` : '—'}
              </div>
            </div>
            <div className="remediation-stat-card" style={{ padding: '16px 18px' }}>
              <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 6 }}>Max CVEs / run</div>
              <div style={{ fontWeight: 700, fontSize: 16 }}>{autoStatus?.maxPerRun ?? '—'}</div>
            </div>
          </div>

          {/* Enable instructions */}
          {autoStatus && !autoStatus.enabled && (
            <div className="detail-banner" style={{ marginBottom: 20 }}>
              <strong>Auto-Remediation is currently disabled.</strong>
              <p style={{ margin: '6px 0 0', fontSize: 13 }}>
                To enable it, set <code>AUTO_REMEDIATION_ENABLED=true</code> in your backend environment variables, then restart the server.
                You can also configure <code>AUTO_REMEDIATION_INTERVAL_MINUTES</code> (default: 60) and <code>AUTO_REMEDIATION_MAX_PER_RUN</code> (default: 10, max: 50).
              </p>
            </div>
          )}

          {/* Manual trigger result */}
          {autoTriggerResult && (
            <div className={`detail-summary-block ${autoTriggerResult.ok ? 'success-block' : ''}`}
              style={{ marginBottom: 20, borderLeft: `3px solid ${autoTriggerResult.ok ? '#22c55e' : '#ef4444'}` }}>
              {autoTriggerResult.ok ? (
                <>
                  <div style={{ fontWeight: 700, marginBottom: 4 }}>✅ Remediation job started</div>
                  <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>
                    Running in background — check the <strong>History</strong> tab in 2–3 minutes to see results.
                    Button re-enables automatically after 3 minutes.
                  </div>
                </>
              ) : (
                <div style={{ color: '#ef4444', fontWeight: 600 }}>❌ {autoTriggerResult.error}</div>
              )}
            </div>
          )}

          {/* What gets auto-remediated */}
          <div className="card-block" style={{ marginTop: 8 }}>
            <h4 style={{ margin: '0 0 14px' }}>What gets auto-remediated</h4>
            <div style={{ display: 'grid', gap: 10 }}>
              {[
                { icon: '📦', label: 'WinGet Applications', desc: 'Third-party apps (Chrome, Firefox, 7-Zip, Acrobat…) are updated via Intune WinGet deployment to All Devices.', supported: true },
                { icon: '🪟', label: 'Windows Updates', desc: 'OS security patches are deployed via Windows Update for Business expedite policy through Intune.', supported: true },
                { icon: '🐧', label: 'Linux / macOS / iOS', desc: 'Detected as unsupported platform — logged and skipped. Manual remediation instructions are generated.', supported: false },
                { icon: '🔒', label: 'Identity / Conditional Access', desc: 'Require manual review by a security administrator. Auto-remediation is not performed.', supported: false },
              ].map(item => (
                <div key={item.label} style={{ display: 'flex', gap: 14, alignItems: 'flex-start', padding: '10px 12px', borderRadius: 10, background: 'var(--navy-800)', border: '1px solid var(--navy-border)' }}>
                  <span style={{ fontSize: 20, lineHeight: 1.3 }}>{item.icon}</span>
                  <div style={{ flex: 1 }}>
                    <div style={{ fontWeight: 600, fontSize: 14 }}>{item.label}</div>
                    <div style={{ fontSize: 13, color: 'var(--text-muted)', marginTop: 3 }}>{item.desc}</div>
                  </div>
                  <span style={{ fontSize: 11, fontWeight: 700, color: item.supported ? '#22c55e' : '#94a3b8', whiteSpace: 'nowrap' }}>
                    {item.supported ? '✅ Auto' : '⏭ Skip'}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </section>
      )}

      {mainTab === 'vulnerabilities' && (<><section className="remediation-filters">
        <div className="filters-headline">
          <div>
            <h3>Refine the Defender view</h3>
            <p>Keep the fast filters, but stay in the cleaner tabbed layout.</p>
          </div>
          <button className="btn btn-secondary" onClick={clearFilters}>Clear filters</button>
        </div>
        <div className="filters-inline toggles">
          <label><input type="checkbox" checked={remediationRequiredOnly} onChange={(e) => setRemediationRequiredOnly(e.target.checked)} /> Remediation required only</label>
          <label><input type="checkbox" checked={exposedDevicesOnly} onChange={(e) => setExposedDevicesOnly(e.target.checked)} /> Exposed devices only</label>
        </div>
        <div className="filters-grid">
          <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search vulnerabilities" />
          <input value={filterCve} onChange={(e) => setFilterCve(e.target.value)} placeholder="CVE-2026-25188" />
          <input value={filterProduct} onChange={(e) => setFilterProduct(e.target.value)} placeholder="Filter by product" />
          <input value={filterPublisher} onChange={(e) => setFilterPublisher(e.target.value)} placeholder="Filter by publisher" />
          <input value={filterCategory} onChange={(e) => setFilterCategory(e.target.value)} placeholder="Filter by category" />
          <select value={filterSeverity} onChange={(e) => setFilterSeverity(e.target.value)}>
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
      </section>

      <section className="remediation-layout">
        <aside className="remediation-list-card">
          <div className="list-card-header">
            <div>
              <h3>Vulnerability list</h3>
              <p>{loadingFindings ? 'Loading findings…' : `${shownFindings} item${shownFindings === 1 ? '' : 's'} currently match your filters`}</p>
            </div>
          </div>
          <div className="finding-list">
            {loadingFindings ? <div className="finding-empty">Loading Defender vulnerability data…</div> : null}
            {!loadingFindings && !filteredFindings.length ? <div className="finding-empty">No vulnerabilities match the current filters.</div> : null}
            {!loadingFindings && filteredFindings.map((finding, index) => {
              const active = index === selectedIndex;
              const count = getAffectedDeviceCount(finding, active ? affectedMachines : []);
              return (
                <button key={finding.id || finding.cveId || index} className={`finding-card ${active ? 'active' : ''}`} onClick={() => setSelectedIndex(index)}>
                  <div className="finding-card-topline">
                    <div className="finding-card-cve">{finding.cveId || finding.id || 'Vulnerability'}</div>
                    <span className={`severity-pill ${severityClass(finding.severity)}`}>{finding.severity || 'Unknown'}</span>
                  </div>
                  <div className="finding-card-title">{getDisplayProduct(finding)}</div>
                  <div className="finding-card-meta">{getDisplayPublisher(finding)} &nbsp; {getDisplayCategory(finding)}</div>
                  <div className="finding-card-footer">
                    <span>{finding.status || 'Unknown status'}</span>
                    {getDisplayCategory(finding).includes('unsupported')
                      ? <span className="status-badge platform">non-Windows</span>
                      : <span>{count} exposed device{count === 1 ? '' : 's'}</span>
                    }
                  </div>
                </button>
              );
            })}
          </div>
        </aside>

        <article className="remediation-detail-card">
          {!selectedFinding ? (
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', minHeight: 320, gap: 12, color: 'var(--text-secondary)' }}>
              <i className="ti ti-shield-search" style={{ fontSize: 40, opacity: 0.25 }} />
              <div style={{ fontWeight: 700, fontSize: 15, color: 'var(--text-primary)', opacity: 0.5 }}>No vulnerability selected</div>
              <div style={{ fontSize: 13, opacity: 0.5 }}>Pick a CVE from the list to see details and plan remediation.</div>
            </div>
          ) : (
            <>
              <div className="detail-header">
                <div>
                  <h2>{selectedFinding.cveId || selectedFinding.id || 'Selected vulnerability'}</h2>
                  <div className="detail-status-line"><span className="detail-status-dot" /> {selectedFinding.status || 'Remediation required'}</div>
                </div>
              </div>

              <div className="detail-tab-strip">
                <button className={activeTab === 'details' ? 'active' : ''} onClick={() => setActiveTab('details')}>Vulnerability details</button>
                <button className={activeTab === 'devices' ? 'active' : ''} onClick={() => setActiveTab('devices')}>Exposed devices</button>
                <button className={activeTab === 'plan' ? 'active' : ''} onClick={() => setActiveTab('plan')}>Remediation plan</button>
              </div>

              {getDisplayCategory(selectedFinding).includes('unsupported')
                ? <div className="detail-banner warning" style={{marginTop:12}}>
                    <strong>⚠️ Non-Windows platform — automated remediation not available</strong>
                    <div style={{marginTop:4,fontSize:13}}>
                      This CVE affects a non-Windows platform ({getDisplayProduct(selectedFinding)}).
                      Intune WinGet deployment only supports Windows applications.
                      Use the <strong>Remediation plan</strong> tab for platform-specific manual steps.
                    </div>
                  </div>
                : <div className="detail-banner">The vulnerability data shown here is sourced from your connected Defender tenant and mapped into a remediation workflow.</div>
              }

              {activeTab === 'details' && (
                <section className="detail-section card-block">
                  <div className="detail-grid">
                    <div><span>Vulnerability name</span><strong>{selectedFinding.cveId || selectedFinding.id || 'Not available'}</strong></div>
                    <div><span>Affected product</span><strong>{getDisplayProduct(selectedFinding)}</strong></div>
                    <div><span>Publisher</span><strong>{getDisplayPublisher(selectedFinding)}</strong></div>
                    <div><span>Severity</span><strong>{selectedFinding.severity || 'Not available'}</strong></div>
                    <div><span>CVSS</span><strong>{selectedFinding.cvss ?? 'Not available'}</strong></div>
                    <div><span>Status</span><strong>{selectedFinding.status || 'Not available'}</strong></div>
                    <div><span>Published on</span><strong>{formatDate(selectedFinding.publishedOn)}</strong></div>
                    <div><span>Updated on</span><strong>{formatDate(selectedFinding.updatedOn)}</strong></div>
                    <div><span>Category</span><strong>{getDisplayCategory(selectedFinding)}</strong></div>
                    <div><span>EPSS</span><strong>{formatEpss(selectedFinding.epss)}</strong></div>
                    <div><span>Public exploit</span><strong>{selectedFinding.publicExploit ? 'Yes' : 'No'}</strong></div>
                    <div><span>Exploit verified</span><strong>{selectedFinding.exploitVerified ? 'Yes' : 'No'}</strong></div>
                  </div>
                  <div className="detail-summary-block">
                    <h4>Description</h4>
                    <p>{selectedFinding.description || 'No description was provided by Defender.'}</p>
                  </div>
                  {primaryProducts.length > 0 ? (
                    <div className="detail-related-products">
                      <h4>Related products</h4>
                      <div className="detail-related-grid">
                        {primaryProducts.map((item, idx) => (
                          <div key={`${item.productName || 'product'}-${idx}`} className="detail-related-card">
                            {item.productName || 'Unknown product'}{item.productVersion ? ` ${item.productVersion}` : ''} · {item.publisher || 'unknown publisher'}
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : null}
                </section>
              )}

              {activeTab === 'devices' && (
                <section className="detail-section card-block">
                  <div className="section-headline">
                    <h3>Exposed devices</h3>
                    <span>{getAffectedDeviceCount(selectedFinding, affectedMachines)} item{getAffectedDeviceCount(selectedFinding, affectedMachines) === 1 ? '' : 's'}</span>
                  </div>
                  {machinesLoading ? <div className="finding-empty">Loading affected devices…</div> : null}
                  {!machinesLoading && affectedMachinesError ? <div className="detail-banner subtle-error">{affectedMachinesError}</div> : null}
                  {!machinesLoading && !affectedMachinesError && !affectedMachines.length ? <div className="finding-empty">No affected devices were returned for this vulnerability.</div> : null}
                  {!machinesLoading && !!affectedMachines.length ? (
                    <div className="device-list">
                      {affectedMachines.map((name) => (
                        <div key={name} className="device-list-item">
                          <span>{name}</span>
                          <span className="muted">Update available</span>
                        </div>
                      ))}
                    </div>
                  ) : null}
                  <div style={{ marginTop: 20, display: 'flex', justifyContent: 'flex-end' }}>
                    <button
                      className="btn btn-primary"
                      onClick={() => { handlePlan(); setActiveTab('plan'); }}
                      disabled={planning || needsAdminConsent}
                    >
                      {planning ? 'Planning…' : 'Plan remediation →'}
                    </button>
                  </div>
                </section>
              )}

              {activeTab === 'plan' && (
                <section className="detail-section card-block">
                  <div className="plan-header-row">
                    <div>
                      <h3>Plan details</h3>
                      <p>{normalizeProblemLabel(selectedFinding)}</p>
                    </div>
                    {planBadge ? <span className={`status-badge ${planBadge.tone}`}>{planBadge.label}</span> : null}
                  </div>

                  {planResult?.plan ? (
                    <>
                      <div className="detail-summary-block compact">
                        <p>{planResult.plan.message || 'Review and execute the recommended remediation path for this finding.'}</p>
                      </div>

                      <div className="detail-grid">
                        <div><span>Affected product</span><strong>{getDisplayProduct(selectedFinding)}</strong></div>
                        <div><span>Publisher</span><strong>{getDisplayPublisher(selectedFinding)}</strong></div>
                        <div><span>Affected devices</span><strong>{affectedMachines.length ? affectedMachines.join(', ') : ((planResult.plan.inferredDeviceNames || []).join(', ') || affectedMachinesError || 'Not available')}</strong></div>
                        <div><span>Executor</span><strong>{planResult.plan.executor || 'Not planned yet'}</strong></div>
                        <div><span>Execution mode</span><strong>{planResult.plan.executionMode || 'Not planned yet'}</strong></div>
                      </div>

                      <div className="plan-execution-path">
                        <div className="section-headline inline">
                          <h3>Execution path</h3>
                          {planBadge ? <span className={`status-badge ${planBadge.tone}`}>{planBadge.label}</span> : null}
                        </div>
                        <div className="detail-banner slim">{planBadge?.message || 'Plan remediation to calculate route'}</div>
                        <div className="detail-grid compact">
                          <div><span>Route</span><strong>{planResult.plan.executionPath?.route || 'Plan remediation to calculate route'}</strong></div>
                          <div><span>Classification</span><strong>{planResult.plan.executionPath?.classification || selectedFinding.classification?.type || 'unknown'}</strong></div>
                          <div><span>Family</span><strong>{planResult.plan.executionPath?.family || selectedFinding.classification?.family || 'unknown'}</strong></div>
                          {planResult.plan.executor === 'webapp' ? <div><span>External state</span><strong>{planResult.plan.external?.connected ? 'Connected' : 'Not connected'}</strong></div> : null}
                        </div>
                      </div>

                      {isWebappExecutor && (
                        <div className="plan-form-grid">
                          <label className="span-2" style={{ flexDirection: 'column', gap: 8 }}>
                            <span>External remediation service</span>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '10px 14px', background: 'var(--surface-raised, rgba(255,255,255,0.04))', borderRadius: 8, border: '1px solid var(--border)' }}>
                              <span style={{ fontSize: 18 }}>{planResult.plan.external?.connected ? '🟢' : '🔴'}</span>
                              <div>
                                <div style={{ fontWeight: 600, fontSize: 13 }}>
                                  {planResult.plan.external?.connected ? 'Connected — ready to patch' : 'Not connected'}
                                </div>
                                <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}>
                                  {planResult.plan.external?.connected
                                    ? 'The external remediation service will identify affected devices and apply the patch automatically.'
                                    : 'Configure WEBAPP_REMEDIATION_BASE_URL and WEBAPP_REMEDIATION_TOKEN in Azure App Service settings.'}
                                </div>
                              </div>
                            </div>
                          </label>
                          {planResult.plan.app?.name && (
                            <div style={{ padding: '8px 14px', background: 'var(--surface-raised, rgba(255,255,255,0.04))', borderRadius: 8, border: '1px solid var(--border)', fontSize: 13 }}>
                              <span style={{ color: 'var(--text-muted)', fontSize: 11, display: 'block', marginBottom: 3 }}>Application</span>
                              <strong>{planResult.plan.app.name}</strong>
                              {planResult.plan.app.version && <span style={{ color: 'var(--text-muted)', marginLeft: 8, fontSize: 12 }}>v{planResult.plan.app.version}</span>}
                            </div>
                          )}
                          {planResult.plan.remediationType && (
                            <div style={{ padding: '8px 14px', background: 'var(--surface-raised, rgba(255,255,255,0.04))', borderRadius: 8, border: '1px solid var(--border)', fontSize: 13 }}>
                              <span style={{ color: 'var(--text-muted)', fontSize: 11, display: 'block', marginBottom: 3 }}>Remediation type</span>
                              <strong style={{ textTransform: 'capitalize' }}>{planResult.plan.remediationType.replace(/-/g, ' ')}</strong>
                            </div>
                          )}
                        </div>
                      )}

                      {isWindowsExecutor && (
                        <div className="plan-form-grid">
                          <label>
                            <span>Windows Update options</span>
                            <select value={updateType} onChange={(e) => setUpdateType(e.target.value as 'security' | 'feature')}>
                              <option value="security">Security update</option>
                              <option value="feature">Feature update</option>
                            </select>
                          </label>
                          <label>
                            <span>Reboot behavior</span>
                            <select value={rebootBehavior} onChange={(e) => setRebootBehavior(e.target.value as 'ifRequired' | 'force' | 'defer')}>
                              <option value="ifRequired">Reboot if required</option>
                              <option value="force">Force reboot</option>
                              <option value="defer">Defer reboot</option>
                            </select>
                          </label>
                          <label className="span-2">
                            <span>Microsoft Entra device IDs (optional), comma or new line separated</span>
                            <textarea rows={3} value={deviceIdsText} onChange={(e) => setDeviceIdsText(e.target.value)} placeholder="6ca3d4cf-0a77-f70a-1df1-b0fc447442eb" />
                          </label>
                        </div>
                      )}

                      {isIntuneExecutor && (
                        <div className="plan-form-grid">
                          <label className="span-2">
                            <span>Policy target</span>
                            <input value={policyTarget} onChange={(e) => setPolicyTarget(e.target.value)} placeholder="Policy ID or exact policy name | Entra group object ID" />
                          </label>
                        </div>
                      )}

                      {isScriptExecutor && (
                        <>
                          <div className="plan-form-grid">
                            <label>
                              <span>Script source</span>
                              <select value={scriptMode} onChange={(e) => {
                                const mode = e.target.value as 'recommended' | 'builtin' | 'custom' | 'intune';
                                setScriptMode(mode);
                                if (mode === 'intune' && !intuneScripts.length) {
                                  api.getIntuneScripts().then((r: any) => setIntuneScripts(r?.scripts || [])).catch(() => {});
                                }
                              }}>
                                <option value="recommended">Recommended built-ins</option>
                                <option value="builtin">All built-in remediations</option>
                                <option value="intune">Existing Intune scripts</option>
                                <option value="custom">Custom policy ID / display name</option>
                              </select>
                            </label>
                            <label>
                              <span>Resolved target devices</span>
                              <input value={affectedMachines.length ? `${affectedMachines.length} device(s) ready` : (machinesLoading ? 'Resolving devices…' : 'Will resolve from Exposed devices')} readOnly />
                            </label>
                            {scriptMode === 'intune' ? (
                              <label className="span-2">
                                <span>Intune PowerShell script</span>
                                <select value={selectedIntuneScript} onChange={(e) => setSelectedIntuneScript(e.target.value)}>
                                  <option value="">— select a script —</option>
                                  {intuneScripts.map((s) => (
                                    <option key={s.id} value={s.id}>{s.displayName}</option>
                                  ))}
                                </select>
                                {!intuneScripts.length && <small style={{ color: 'var(--text-secondary)', marginTop: 4, display: 'block' }}>No existing scripts found or still loading…</small>}
                              </label>
                            ) : scriptMode !== 'custom' ? (
                              <label className="span-2">
                                <span>{scriptMode === 'recommended' ? 'Recommended built-in remediation' : 'Built-in remediation catalog'}</span>
                                <select value={selectedBuiltInScript} onChange={(e) => setSelectedBuiltInScript(e.target.value)}>
                                  {(scriptMode === 'recommended' ? recommendedBuiltInScripts : BUILT_IN_SCRIPT_OPTIONS).map((item) => (
                                    <option key={item.id} value={item.value}>{item.label}</option>
                                  ))}
                                </select>
                              </label>
                            ) : (
                              <label className="span-2">
                                <span>Script policy ID or display name</span>
                                <input value={scriptName} onChange={(e) => setScriptName(e.target.value)} placeholder="Device health script policy ID or exact display name" />
                              </label>
                            )}
                          </div>
                          <div className="detail-summary-block compact">
                            {scriptMode === 'intune'
                              ? <p>Select an existing Intune PowerShell script. It will be re-assigned to all managed devices and run at next check-in.</p>
                              : scriptMode === 'custom'
                                ? <p>Enter an existing Intune device health script policy ID or exact display name.</p>
                                : <p>The remediation will deploy: <strong>{getEffectiveScriptName() || 'Select a script above.'}</strong> — a PowerShell script will be created in Intune and assigned to all managed devices (runs at next check-in, ~30 min).</p>}
                          </div>
                        </>
                      )}

                      <div className="plan-form-grid">
                        <label className="span-2">
                          <span>Execution notes</span>
                          <textarea rows={3} value={executionNotes} onChange={(e) => setExecutionNotes(e.target.value)} placeholder="Optional notes for the remediation run" />
                        </label>
                      </div>

                      {isWindowsUpdateFinding && (
                        <div className="update-now-panel">
                          <h4>🔄 Immediate Update</h4>
                          <p>Installs the update on the selected devices now, ahead of your update rings. You confirm before it runs.</p>
                          <div className="update-now-radio-row">
                            <label>
                              <input type="radio" name="updateNowType" value="security" checked={updateNowType === 'security'} onChange={() => setUpdateNowType('security')} />
                              Security update
                            </label>
                            <label>
                              <input type="radio" name="updateNowType" value="feature" checked={updateNowType === 'feature'} onChange={() => setUpdateNowType('feature')} />
                              Feature update
                            </label>
                          </div>
                          <button
                            className="btn-update-now"
                            onClick={handleUpdateNow}
                            disabled={executingUpdateNow}
                          >
                            {executingUpdateNow ? 'Pushing update…' : 'Update Now'}
                          </button>
                          {updateNowResult && (() => {
                            const r = updateNowResult?.result ?? updateNowResult;
                            const ok = r?.ok !== false && r?.result?.ok !== false;
                            const inner = r?.result ?? r;
                            const msg = inner?.message || (ok ? 'Update pushed successfully.' : 'Update Now failed.');
                            const isExpedite = inner?.mode === 'wufb-expedite';
                            const isFallback = inner?.mode === 'script-fallback';
                            return (
                              <div className={`detail-summary-block compact ${ok ? 'success-block' : ''}`} style={{ marginTop: 12, borderLeft: `3px solid ${ok ? 'var(--success, #22c55e)' : 'var(--danger, #ef4444)'}` }}>
                                <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 6 }}>
                                  <span style={{ fontSize: 18 }}>{ok ? '✅' : '❌'}</span>
                                  <h4 style={{ margin: 0 }}>
                                    {isExpedite ? '🚀 Expedited update dispatched' : isFallback ? '⚠️ Script fallback deployed' : `Update Now ${ok ? 'dispatched' : 'failed'}`}
                                  </h4>
                                </div>
                                <p style={{ margin: 0, fontSize: 13 }}>{msg}</p>
                                {isExpedite && inner?.deploymentId && <p style={{ margin: '4px 0 0', fontSize: 12, color: 'var(--text-muted)' }}>Deployment ID: <code>{inner.deploymentId}</code></p>}
                                {isFallback && inner?.wufbUnavailable && <p style={{ margin: '4px 0 0', fontSize: 12, color: 'var(--text-muted)' }}>WUfB unavailable: {inner.wufbUnavailable}</p>}
                                {inner?.scriptName && <p style={{ margin: '4px 0 0', fontSize: 12, color: 'var(--text-muted)' }}>Script: <code>{inner.scriptName}</code></p>}
                                {inner?.syncedDevices?.length > 0 && <p style={{ margin: '4px 0 0', fontSize: 12, color: 'var(--text-muted)' }}>{inner.syncedDevices.filter((d: any) => d.ok).length}/{inner.syncedDevices.length} device(s) synced</p>}
                                {inner?.manualUrl && <p style={{ margin: '4px 0 0', fontSize: 12 }}><a href={inner.manualUrl} target="_blank" rel="noreferrer" style={{ color: 'var(--accent, #6366f1)' }}>View in Intune →</a></p>}
                              </div>
                            );
                          })()}
                        </div>
                      )}

                      {isWebappExecutor && (
                        <div className="plan-form-grid">
                          <label className="span-2">
                            <span>Pilot group</span>
                            {pilotGroup.id ? (
                              <small>Fixes install on <strong>{pilotGroup.name || pilotGroup.id}</strong> only, never on every device. To change it, paste another group's Object ID.</small>
                            ) : (
                              <small>Create an Entra group with a few test devices and paste its Object ID. Fixes install on this group only, never on every device.</small>
                            )}
                            <div style={{ display: 'flex', gap: 8, marginTop: 6 }}>
                              <input value={pilotInput} onChange={(e) => setPilotInput(e.target.value)} placeholder="Entra group Object ID" style={{ flex: 1 }} />
                              <button className="btn btn-secondary" onClick={savePilotGroup} disabled={savingPilot || !pilotInput.trim()}>{savingPilot ? 'Saving…' : 'Save'}</button>
                            </div>
                            {pilotMessage && <small>{pilotMessage}</small>}
                          </label>
                        </div>
                      )}

                      <div className="plan-actions-row">
                        {/* Don't show refresh/execute for unsupported platforms */}
                        {planResult.plan.executor !== 'none' && (
                          <button className="btn btn-secondary" onClick={handlePlan} disabled={planning}>{planning ? 'Refreshing…' : 'Refresh plan'}</button>
                        )}
                        {/* Webapp: show Execute when connected */}
                        {isWebappExecutor && planResult.plan.external?.connected && planResult.plan.executionMode !== 'guided-manual' && (
                          <button className="btn btn-primary" onClick={handleExecute} disabled={executing}>{executing ? 'Executing…' : 'Execute remediation'}</button>
                        )}
                        {/* Native executors */}
                        {!isWebappExecutor && planResult.plan.autoRemediate !== false && planResult.plan.executionMode !== 'guided-manual' && planResult.plan.executor !== 'none' && (
                          <button className="btn btn-primary" onClick={handleExecute} disabled={executing}>{executing ? 'Executing…' : 'Execute remediation'}</button>
                        )}
                      </div>

                      {Array.isArray(planResult.plan.manualSteps) && planResult.plan.manualSteps.length ? (
                        <div className="detail-related-products">
                          <h4>Operator guidance</h4>
                          <ul>
                            {planResult.plan.manualSteps.map((step: string, idx: number) => <li key={idx}>{step}</li>)}
                          </ul>
                        </div>
                      ) : null}
                    </>
                  ) : (
                    <div className="finding-empty">Plan remediation to calculate the route and execution mode for this finding.</div>
                  )}

                  {execResult ? (() => {
                    const r = execResult?.result ?? execResult;
                    const ok = r?.ok !== false && r?.status !== 'external-not-connected' && r?.status !== 'failed';
                    const statusLabel = r?.status ?? (ok ? 'success' : 'failed');
                    const isPending = r?.status === 'in-progress';
                    const msg = isPending ? 'Deploying via Intune — waiting for result…' : (r?.message || r?.details?.message || (ok ? 'Remediation dispatched successfully.' : 'Execution failed — check the external service.'));
                    return (
                      <div className={`detail-summary-block compact ${ok && !isPending ? 'success-block' : ''}`} style={{ marginTop: 16, borderLeft: `3px solid ${isPending ? '#f59e0b' : ok ? 'var(--success, #22c55e)' : 'var(--danger, #ef4444)'}` }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
                          <span style={{ fontSize: 20 }}>{isPending ? '⏳' : ok ? '✅' : '❌'}</span>
                          <h4 style={{ margin: 0 }}>Execution {isPending ? 'in progress…' : ok ? 'dispatched' : 'failed'}</h4>
                          {statusLabel && <span className="role-tag" style={{ marginLeft: 'auto', textTransform: 'capitalize' }}>{statusLabel.replace(/-/g, ' ')}</span>}
                        </div>
                        <p style={{ margin: 0, fontSize: 13 }}>{msg}</p>
                        {r?.jobId && <p style={{ margin: '6px 0 0', fontSize: 12, color: 'var(--text-muted)' }}>Job ID: <code>{r.jobId}</code></p>}
                        {r?.scriptId && <p style={{ margin: '4px 0 0', fontSize: 12, color: 'var(--text-muted)' }}>Script ID: <code>{r.scriptId}</code>{r?.created ? ' (newly created)' : ''}</p>}
                        {r?.manualUrl && <p style={{ margin: '4px 0 0', fontSize: 12 }}><a href={r.manualUrl} target="_blank" rel="noreferrer" style={{ color: 'var(--accent, #6366f1)' }}>View in Intune →</a></p>}
                        {r?.trackingUrl && <p style={{ margin: '4px 0 0', fontSize: 12 }}><a href={r.trackingUrl} target="_blank" rel="noreferrer" style={{ color: 'var(--accent, #6366f1)' }}>Track remediation →</a></p>}
                        {r?.forwardedTo && <p style={{ margin: '4px 0 0', fontSize: 12, color: 'var(--text-muted)' }}>Forwarded to: {r.forwardedTo}</p>}
                      </div>
                    );
                  })() : null}
                </section>
              )}
            </>
          )}
        </article>
      </section></>)}
    </div>
    </>
  );
}
