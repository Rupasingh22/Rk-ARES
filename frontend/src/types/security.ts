export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational'

export type AlertStatus = 'new' | 'investigating' | 'contained' | 'resolved'

export type IncidentStatus = 'open' | 'triaging' | 'mitigated' | 'closed'

export type SourceStatus = 'healthy' | 'degraded' | 'offline'

export type TimeRange = '24h' | '7d' | '30d'

export type BackendConnectionState = 'checking' | 'connected' | 'disconnected'

export interface SecurityAlert {
  id: string
  title: string
  severity: Severity
  source: string
  affectedEntity: string
  sourceIp: string
  firstSeen: string
  lastSeen: string
  status: AlertStatus
  owner: string
  description: string
  category: string
  ruleId: string
  eventsCount: number
}

export interface SecurityIncident {
  id: string
  title: string
  severity: Severity
  status: IncidentStatus
  assignee: string
  linkedAlertIds: string[]
  createdAt: string
}

export interface DataSource {
  id: string
  name: string
  category: string
  status: SourceStatus
  lastEventAt: string
  eventsPerMinute: number
  description: string
}

export interface ActivityEvent {
  id: string
  type: 'alert_created' | 'incident_updated' | 'analyst_note' | 'source_status'
  title: string
  detail: string
  actor: string
  timestamp: string
  severity?: Severity
}

export interface AlertTrendPoint {
  bucket: string
  critical: number
  high: number
  medium: number
  low: number
  informational: number
  eventsProcessed: number
}

export interface NotificationItem {
  id: string
  title: string
  detail: string
  timestamp: string
  severity: Severity
  read: boolean
}

export interface TimeRangeMeta {
  value: TimeRange
  label: string
  shortLabel: string
  hours: number
}
