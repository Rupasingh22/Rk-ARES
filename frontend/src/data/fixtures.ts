import type {
  ActivityEvent,
  AlertTrendPoint,
  DataSource,
  NotificationItem,
  SecurityAlert,
  SecurityIncident,
  Severity,
  TimeRange,
  TimeRangeMeta,
} from '../types/security'

/** Fixed reference timestamp so synthetic ages and ranges remain deterministic. */
export const SYNTHETIC_REFERENCE_TIME = '2026-12-29T09:00:00Z'

export const TIME_RANGE_OPTIONS: TimeRangeMeta[] = [
  { value: '24h', label: 'Last 24 hours', shortLabel: '24h', hours: 24 },
  { value: '7d', label: 'Last 7 days', shortLabel: '7d', hours: 24 * 7 },
  { value: '30d', label: 'Last 30 days', shortLabel: '30d', hours: 24 * 30 },
]

export const SEVERITY_ORDER: Severity[] = [
  'critical',
  'high',
  'medium',
  'low',
  'informational',
]

export const SEVERITY_META: Record<
  Severity,
  { label: string; color: string; bgClass: string; textClass: string; borderClass: string }
> = {
  critical: {
    label: 'Critical',
    color: '#EF4444',
    bgClass: 'bg-red-500/15',
    textClass: 'text-red-300',
    borderClass: 'border-red-500/35',
  },
  high: {
    label: 'High',
    color: '#F97316',
    bgClass: 'bg-orange-500/15',
    textClass: 'text-orange-300',
    borderClass: 'border-orange-500/35',
  },
  medium: {
    label: 'Medium',
    color: '#EAB308',
    bgClass: 'bg-yellow-500/15',
    textClass: 'text-yellow-300',
    borderClass: 'border-yellow-500/35',
  },
  low: {
    label: 'Low',
    color: '#60A5FA',
    bgClass: 'bg-blue-400/15',
    textClass: 'text-blue-300',
    borderClass: 'border-blue-400/35',
  },
  informational: {
    label: 'Informational',
    color: '#34D399',
    bgClass: 'bg-emerald-500/15',
    textClass: 'text-emerald-300',
    borderClass: 'border-emerald-500/35',
  },
}

/**
 * Fictional synthetic alerts using RFC 5737 documentation IP ranges
 * (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and example.com identities.
 */
export const SYNTHETIC_ALERTS: SecurityAlert[] = [
  {
    id: 'ALT-2041',
    title: 'Repeated MFA push denials followed by login',
    severity: 'critical',
    source: 'Identity audit logs',
    affectedEntity: 'svc-deploy@example.com',
    sourceIp: '203.0.113.42',
    firstSeen: '2026-12-29T08:42:00Z',
    lastSeen: '2026-12-29T08:54:00Z',
    status: 'new',
    owner: 'Unassigned',
    category: 'Identity & Access',
    ruleId: 'RULE-ID-108',
    eventsCount: 19,
    description:
      'Synthetic demo alert: Multiple denied multi-factor prompts occurred within six minutes, followed by a successful session grant from an unfamiliar documentation IP range.',
  },
  {
    id: 'ALT-2040',
    title: 'Unsigned script spawned from office document',
    severity: 'critical',
    source: 'Endpoint security logs',
    affectedEntity: 'WKSTN-FIN-014',
    sourceIp: '192.0.2.18',
    firstSeen: '2026-12-29T07:55:00Z',
    lastSeen: '2026-12-29T08:11:00Z',
    status: 'investigating',
    owner: 'A. Nair',
    category: 'Execution',
    ruleId: 'RULE-EP-221',
    eventsCount: 7,
    description:
      'Synthetic demo alert: A macro-like child process sequence invoked an unsigned script interpreter on a fictional finance workstation.',
  },
  {
    id: 'ALT-2039',
    title: 'Public read policy attached to staging bucket',
    severity: 'high',
    source: 'Cloud audit logs',
    affectedEntity: 'bucket/rk-demo-staging-artifacts',
    sourceIp: '198.51.100.77',
    firstSeen: '2026-12-29T06:18:00Z',
    lastSeen: '2026-12-29T06:22:00Z',
    status: 'investigating',
    owner: 'M. Patel',
    category: 'Cloud Configuration',
    ruleId: 'RULE-CLD-044',
    eventsCount: 3,
    description:
      'Synthetic demo alert: An object storage policy change expanded read permissions beyond the designated internal VPC boundary.',
  },
  {
    id: 'ALT-2038',
    title: 'Elevated outbound connection attempts on port 4444',
    severity: 'high',
    source: 'Firewall logs',
    affectedEntity: 'APP-NODE-07',
    sourceIp: '192.0.2.88',
    firstSeen: '2026-12-29T04:40:00Z',
    lastSeen: '2026-12-29T05:15:00Z',
    status: 'new',
    owner: 'Unassigned',
    category: 'Network Egress',
    ruleId: 'RULE-FW-312',
    eventsCount: 41,
    description:
      'Synthetic demo alert: Repeated blocked outbound TCP connections to a non-standard port originated from a fictional application server.',
  },
  {
    id: 'ALT-2037',
    title: 'Privileged group membership modified outside window',
    severity: 'high',
    source: 'Identity audit logs',
    affectedEntity: 'group/platform-admins',
    sourceIp: '198.51.100.14',
    firstSeen: '2026-12-29T02:10:00Z',
    lastSeen: '2026-12-29T02:12:00Z',
    status: 'contained',
    owner: 'R. Verma',
    category: 'Privilege Change',
    ruleId: 'RULE-ID-092',
    eventsCount: 2,
    description:
      'Synthetic demo alert: A fictional account was added to a privileged administrative group outside the scheduled maintenance window.',
  },
  {
    id: 'ALT-2036',
    title: 'Anomalous API token enumeration burst',
    severity: 'medium',
    source: 'Cloud audit logs',
    affectedEntity: 'api-gateway/sandbox-v1',
    sourceIp: '203.0.113.105',
    firstSeen: '2026-12-28T22:05:00Z',
    lastSeen: '2026-12-28T22:41:00Z',
    status: 'new',
    owner: 'S. Iyer',
    category: 'API Abuse',
    ruleId: 'RULE-CLD-119',
    eventsCount: 64,
    description:
      'Synthetic demo alert: A burst of 401/403 API requests targeted sequential resource identifiers on a sandbox gateway.',
  },
  {
    id: 'ALT-2035',
    title: 'Local archive utility accessed sensitive folder',
    severity: 'medium',
    source: 'Endpoint security logs',
    affectedEntity: 'WKSTN-OPS-009',
    sourceIp: '192.0.2.53',
    firstSeen: '2026-12-28T19:30:00Z',
    lastSeen: '2026-12-28T19:44:00Z',
    status: 'investigating',
    owner: 'A. Nair',
    category: 'Data Access',
    ruleId: 'RULE-EP-117',
    eventsCount: 11,
    description:
      'Synthetic demo alert: Archival process enumerated a protected local directory containing synthetic audit records.',
  },
  {
    id: 'ALT-2034',
    title: 'Firewall rule shadowing detected on edge policy',
    severity: 'medium',
    source: 'Firewall logs',
    affectedEntity: 'FW-EDGE-WEST-01',
    sourceIp: '198.51.100.3',
    firstSeen: '2026-12-28T14:20:00Z',
    lastSeen: '2026-12-28T14:20:00Z',
    status: 'resolved',
    owner: 'R. Verma',
    category: 'Policy Drift',
    ruleId: 'RULE-FW-081',
    eventsCount: 1,
    description:
      'Synthetic demo alert: Configuration audit flagged a permissive rule positioned ahead of a more restrictive deny entry.',
  },
  {
    id: 'ALT-2033',
    title: 'Dormant service account performed read query',
    severity: 'low',
    source: 'Identity audit logs',
    affectedEntity: 'svc-report@example.com',
    sourceIp: '192.0.2.120',
    firstSeen: '2026-12-28T11:05:00Z',
    lastSeen: '2026-12-28T11:09:00Z',
    status: 'resolved',
    owner: 'M. Patel',
    category: 'Account Hygiene',
    ruleId: 'RULE-ID-031',
    eventsCount: 4,
    description:
      'Synthetic demo alert: A fictional reporting service account inactive for 45 days executed a read-only metadata query.',
  },
  {
    id: 'ALT-2032',
    title: 'TLS certificate expires within 14 days',
    severity: 'low',
    source: 'Cloud audit logs',
    affectedEntity: 'portal-demo.example.com',
    sourceIp: '203.0.113.19',
    firstSeen: '2026-12-27T16:40:00Z',
    lastSeen: '2026-12-27T16:40:00Z',
    status: 'new',
    owner: 'Unassigned',
    category: 'Certificate Hygiene',
    ruleId: 'RULE-CLD-015',
    eventsCount: 1,
    description:
      'Synthetic demo alert: Automated synthetic inventory check detected an upcoming certificate renewal deadline.',
  },
  {
    id: 'ALT-2031',
    title: 'Multiple SSH key rotations recorded for build host',
    severity: 'informational',
    source: 'Endpoint security logs',
    affectedEntity: 'CI-RUNNER-03',
    sourceIp: '192.0.2.64',
    firstSeen: '2026-12-26T09:15:00Z',
    lastSeen: '2026-12-26T09:28:00Z',
    status: 'resolved',
    owner: 'S. Iyer',
    category: 'Change Tracking',
    ruleId: 'RULE-EP-008',
    eventsCount: 6,
    description:
      'Synthetic demo alert: Routine synthetic key rotation event logged on a continuous integration host.',
  },
  {
    id: 'ALT-2030',
    title: 'Port scan probe blocked at perimeter',
    severity: 'low',
    source: 'Firewall logs',
    affectedEntity: 'DMZ-LB-02',
    sourceIp: '203.0.113.201',
    firstSeen: '2026-12-25T05:12:00Z',
    lastSeen: '2026-12-25T05:19:00Z',
    status: 'resolved',
    owner: 'R. Verma',
    category: 'Reconnaissance',
    ruleId: 'RULE-FW-019',
    eventsCount: 52,
    description:
      'Synthetic demo alert: Sequential TCP SYN probes from a documentation IP address were dropped by perimeter rules.',
  },
  {
    id: 'ALT-2029',
    title: 'Synthetic backup verification job completed late',
    severity: 'informational',
    source: 'Cloud audit logs',
    affectedEntity: 'job/nightly-archive-check',
    sourceIp: '198.51.100.92',
    firstSeen: '2026-12-24T04:50:00Z',
    lastSeen: '2026-12-24T04:50:00Z',
    status: 'resolved',
    owner: 'M. Patel',
    category: 'Operational',
    ruleId: 'RULE-CLD-004',
    eventsCount: 1,
    description:
      'Synthetic demo alert: Scheduled verification job exceeded its soft duration target by 12 minutes.',
  },
  {
    id: 'ALT-2028',
    title: 'Unusual concurrent VPN session locations',
    severity: 'high',
    source: 'Identity audit logs',
    affectedEntity: 'j.doe@example.com',
    sourceIp: '198.51.100.140',
    firstSeen: '2026-12-20T18:10:00Z',
    lastSeen: '2026-12-20T18:24:00Z',
    status: 'contained',
    owner: 'A. Nair',
    category: 'Identity & Access',
    ruleId: 'RULE-ID-112',
    eventsCount: 5,
    description:
      'Synthetic demo alert: Two simulated VPN sessions originated from geographically distant documentation test profiles.',
  },
  {
    id: 'ALT-2027',
    title: 'Bulk object deletion attempted on archive container',
    severity: 'critical',
    source: 'Cloud audit logs',
    affectedEntity: 'bucket/rk-demo-audit-archive',
    sourceIp: '203.0.113.88',
    firstSeen: '2026-12-14T13:20:00Z',
    lastSeen: '2026-12-14T13:27:00Z',
    status: 'resolved',
    owner: 'M. Patel',
    category: 'Data Destruction',
    ruleId: 'RULE-CLD-209',
    eventsCount: 28,
    description:
      'Synthetic demo alert: Simulated delete batch exceeded baseline threshold and was blocked by retention lock policy.',
  },
  {
    id: 'ALT-2026',
    title: 'New scheduled task created on lab workstation',
    severity: 'medium',
    source: 'Endpoint security logs',
    affectedEntity: 'WKSTN-LAB-021',
    sourceIp: '192.0.2.155',
    firstSeen: '2026-12-08T10:15:00Z',
    lastSeen: '2026-12-08T10:15:00Z',
    status: 'resolved',
    owner: 'S. Iyer',
    category: 'Persistence',
    ruleId: 'RULE-EP-142',
    eventsCount: 2,
    description:
      'Synthetic demo alert: A non-baseline scheduled task entry was observed on a fictional sandbox endpoint.',
  },
]

export const SYNTHETIC_INCIDENTS: SecurityIncident[] = [
  {
    id: 'INC-412',
    title: 'Potential account takeover attempt on svc-deploy',
    severity: 'critical',
    status: 'open',
    assignee: 'A. Nair',
    linkedAlertIds: ['ALT-2041'],
    createdAt: '2026-12-29T08:48:00Z',
  },
  {
    id: 'INC-411',
    title: 'Suspicious script execution on WKSTN-FIN-014',
    severity: 'critical',
    status: 'triaging',
    assignee: 'A. Nair',
    linkedAlertIds: ['ALT-2040'],
    createdAt: '2026-12-29T08:05:00Z',
  },
  {
    id: 'INC-410',
    title: 'Staging storage bucket exposure review',
    severity: 'high',
    status: 'open',
    assignee: 'M. Patel',
    linkedAlertIds: ['ALT-2039'],
    createdAt: '2026-12-29T06:30:00Z',
  },
  {
    id: 'INC-409',
    title: 'Out-of-window privilege escalation review',
    severity: 'high',
    status: 'mitigated',
    assignee: 'R. Verma',
    linkedAlertIds: ['ALT-2037'],
    createdAt: '2026-12-29T02:25:00Z',
  },
  {
    id: 'INC-408',
    title: 'Archive bulk-delete lock verification',
    severity: 'critical',
    status: 'closed',
    assignee: 'M. Patel',
    linkedAlertIds: ['ALT-2027'],
    createdAt: '2026-12-14T13:35:00Z',
  },
]

export const SYNTHETIC_SOURCES: DataSource[] = [
  {
    id: 'SRC-IDP',
    name: 'Identity audit logs',
    category: 'Identity',
    status: 'healthy',
    lastEventAt: '2026-12-29T08:59:12Z',
    eventsPerMinute: 412,
    description: 'Simulated SSO, MFA, and directory role modification stream.',
  },
  {
    id: 'SRC-EDR',
    name: 'Endpoint security logs',
    category: 'Endpoint',
    status: 'healthy',
    lastEventAt: '2026-12-29T08:58:44Z',
    eventsPerMinute: 1280,
    description: 'Simulated process execution and host telemetry events.',
  },
  {
    id: 'SRC-CLD',
    name: 'Cloud audit logs',
    category: 'Cloud',
    status: 'degraded',
    lastEventAt: '2026-12-29T08:41:05Z',
    eventsPerMinute: 185,
    description: 'Simulated IAM, storage, and API control-plane audit trail.',
  },
  {
    id: 'SRC-FW',
    name: 'Firewall logs',
    category: 'Network',
    status: 'healthy',
    lastEventAt: '2026-12-29T08:59:48Z',
    eventsPerMinute: 2340,
    description: 'Simulated perimeter allow/deny and egress session records.',
  },
]

export const SYNTHETIC_ACTIVITIES: ActivityEvent[] = [
  {
    id: 'ACT-901',
    type: 'alert_created',
    title: 'New Critical alert ALT-2041 generated',
    detail: 'Repeated MFA push denials detected for svc-deploy@example.com.',
    actor: 'Detection Engine (Demo)',
    timestamp: '2026-12-29T08:42:00Z',
    severity: 'critical',
  },
  {
    id: 'ACT-902',
    type: 'incident_updated',
    title: 'Incident INC-411 moved to Triaging',
    detail: 'Endpoint isolation checklist opened for WKSTN-FIN-014 (synthetic).',
    actor: 'A. Nair',
    timestamp: '2026-12-29T08:12:00Z',
    severity: 'critical',
  },
  {
    id: 'ACT-903',
    type: 'source_status',
    title: 'Cloud audit logs shifted to Degraded',
    detail: 'Simulated ingestion latency exceeded 15 minutes threshold.',
    actor: 'Source Monitor (Demo)',
    timestamp: '2026-12-29T08:41:05Z',
    severity: 'medium',
  },
  {
    id: 'ACT-904',
    type: 'analyst_note',
    title: 'Analyst note added to INC-410',
    detail: 'Verified staging bucket contains only fictional test fixtures.',
    actor: 'M. Patel',
    timestamp: '2026-12-29T07:05:00Z',
    severity: 'informational',
  },
  {
    id: 'ACT-905',
    type: 'incident_updated',
    title: 'Incident INC-409 marked Mitigated',
    detail: 'Temporary admin assignment reverted in simulated directory.',
    actor: 'R. Verma',
    timestamp: '2026-12-29T03:02:00Z',
    severity: 'low',
  },
]

export const SYNTHETIC_NOTIFICATIONS: NotificationItem[] = [
  {
    id: 'NOT-1',
    title: 'Critical demo alert: ALT-2041',
    detail: 'Repeated MFA push denials on svc-deploy@example.com.',
    timestamp: '2026-12-29T08:42:00Z',
    severity: 'critical',
    read: false,
  },
  {
    id: 'NOT-2',
    title: 'Source degraded: Cloud audit logs',
    detail: 'Simulated event lag detected (last event 19m ago).',
    timestamp: '2026-12-29T08:41:05Z',
    severity: 'medium',
    read: false,
  },
  {
    id: 'NOT-3',
    title: 'Incident assigned: INC-410',
    detail: 'Staging bucket exposure review assigned to M. Patel.',
    timestamp: '2026-12-29T06:30:00Z',
    severity: 'high',
    read: true,
  },
]

/**
 * Generate consistent time-series trend buckets for the selected range.
 * Values are deterministic synthetic samples scaled around the alert dataset.
 */
export function getAlertTrendsByRange(range: TimeRange): AlertTrendPoint[] {
  if (range === '24h') {
    return [
      { bucket: '12:00', critical: 0, high: 1, medium: 2, low: 3, informational: 4, eventsProcessed: 18240 },
      { bucket: '16:00', critical: 0, high: 0, medium: 3, low: 4, informational: 5, eventsProcessed: 21410 },
      { bucket: '20:00', critical: 0, high: 1, medium: 4, low: 2, informational: 3, eventsProcessed: 16980 },
      { bucket: '00:00', critical: 0, high: 1, medium: 1, low: 2, informational: 2, eventsProcessed: 12150 },
      { bucket: '04:00', critical: 1, high: 2, medium: 2, low: 3, informational: 3, eventsProcessed: 14890 },
      { bucket: '08:00', critical: 1, high: 2, medium: 3, low: 4, informational: 5, eventsProcessed: 24310 },
    ]
  }
  if (range === '7d') {
    return [
      { bucket: 'Dec 23', critical: 0, high: 2, medium: 4, low: 6, informational: 8, eventsProcessed: 98400 },
      { bucket: 'Dec 24', critical: 0, high: 1, medium: 5, low: 7, informational: 9, eventsProcessed: 102100 },
      { bucket: 'Dec 25', critical: 0, high: 1, medium: 3, low: 8, informational: 6, eventsProcessed: 88200 },
      { bucket: 'Dec 26', critical: 1, high: 2, medium: 4, low: 5, informational: 10, eventsProcessed: 112400 },
      { bucket: 'Dec 27', critical: 0, high: 3, medium: 6, low: 7, informational: 7, eventsProcessed: 118900 },
      { bucket: 'Dec 28', critical: 1, high: 2, medium: 5, low: 6, informational: 8, eventsProcessed: 126300 },
      { bucket: 'Dec 29', critical: 2, high: 3, medium: 4, low: 5, informational: 6, eventsProcessed: 107980 },
    ]
  }
  return [
    { bucket: 'Wk 1', critical: 1, high: 5, medium: 14, low: 22, informational: 31, eventsProcessed: 682400 },
    { bucket: 'Wk 2', critical: 2, high: 7, medium: 18, low: 26, informational: 34, eventsProcessed: 741900 },
    { bucket: 'Wk 3', critical: 1, high: 8, medium: 16, low: 24, informational: 29, eventsProcessed: 719300 },
    { bucket: 'Wk 4', critical: 3, high: 9, medium: 21, low: 28, informational: 37, eventsProcessed: 814200 },
  ]
}

export function filterAlertsByTimeRange(
  alerts: SecurityAlert[],
  range: TimeRange,
): SecurityAlert[] {
  const meta = TIME_RANGE_OPTIONS.find((item) => item.value === range)
  const cutoffMs = new Date(SYNTHETIC_REFERENCE_TIME).getTime() - (meta?.hours ?? 24) * 3600 * 1000
  return alerts.filter((alert) => new Date(alert.firstSeen).getTime() >= cutoffMs)
}

export function getSeverityCounts(alerts: SecurityAlert[]): Record<Severity, number> {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    informational: 0,
  }
  for (const alert of alerts) {
    counts[alert.severity] += 1
  }
  return counts
}
