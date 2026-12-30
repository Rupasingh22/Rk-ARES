import type { Severity } from './security'

export type RuleType = 'single_event' | 'threshold' | 'sequence'

export type ManagedAlertStatus =
  | 'new'
  | 'acknowledged'
  | 'investigating'
  | 'resolved'
  | 'false_positive'

export interface DetectionRuleConditions {
  event_category?: string
  event_type?: string
  severity_in?: string[]
  source?: string
  source_type?: string
  source_ip?: string
  destination_ip?: string
  username?: string
  hostname?: string
  keyword?: string
  group_by?: string[]
  sequence_follow_up_category?: string
  sequence_follow_up_type?: string
}

export interface DetectionRuleRecord {
  id: string
  tenant_id: string
  rule_code: string
  name: string
  description: string
  category: string
  severity: Severity
  rule_type: RuleType
  conditions: DetectionRuleConditions
  threshold_count: number
  time_window_minutes: number
  remediation: string
  mitre_tactic: string | null
  mitre_technique: string | null
  is_enabled: boolean
  is_system: boolean
  version: number
  alert_count: number
  created_at: string
  updated_at: string
}

export interface CreateRulePayload {
  rule_code: string
  name: string
  description: string
  category: string
  severity: Severity
  rule_type: RuleType
  conditions: DetectionRuleConditions
  threshold_count: number
  time_window_minutes: number
  remediation: string
  mitre_tactic?: string | null
  mitre_technique?: string | null
  is_enabled: boolean
}

export interface UpdateRulePayload {
  name?: string
  description?: string
  category?: string
  severity?: Severity
  rule_type?: RuleType
  conditions?: DetectionRuleConditions
  threshold_count?: number
  time_window_minutes?: number
  remediation?: string
  mitre_tactic?: string | null
  mitre_technique?: string | null
  is_enabled?: boolean
}

export interface DetectionRunRecord {
  id: string
  tenant_id: string
  trigger_type: string
  rule_id: string | null
  events_evaluated: number
  rules_evaluated: number
  alerts_created: number
  alerts_deduplicated: number
  status: string
  error_message: string | null
  started_at: string
  completed_at: string | null
}

export interface AlertSummaryRecord {
  id: string
  alert_code: string
  tenant_id: string
  rule_id: string | null
  rule_code: string | null
  rule_name: string
  title: string
  description: string
  severity: Severity
  status: ManagedAlertStatus
  category: string
  source: string | null
  source_ip: string | null
  hostname: string | null
  username: string | null
  asset_reference: string | null
  mitre_technique: string | null
  remediation: string
  event_count: number
  is_synthetic: boolean
  assigned_to_user_id: string | null
  assigned_to_email: string | null
  first_seen_at: string
  last_seen_at: string
  detected_at: string
  acknowledged_at: string | null
  resolved_at: string | null
  created_at: string
  updated_at: string
}

export interface AlertLinkedEventRecord {
  id: string
  event_id: string
  event_category: string
  event_type: string
  severity: Severity
  source: string
  source_ip: string | null
  hostname: string | null
  username: string | null
  event_timestamp: string
  is_synthetic: boolean
}

export interface AlertNoteRecord {
  id: string
  author_email: string
  author_name: string
  content: string
  created_at: string
}

export interface AlertHistoryRecord {
  id: string
  actor_email: string | null
  action: string
  from_value: string | null
  to_value: string | null
  detail: string
  created_at: string
}

export interface AlertDetailRecord extends AlertSummaryRecord {
  related_events: AlertLinkedEventRecord[]
  notes: AlertNoteRecord[]
  history: AlertHistoryRecord[]
}

export interface AlertListResponse {
  items: AlertSummaryRecord[]
  total: number
  page: number
  page_size: number
}

export interface TopRuleMetric {
  rule_code: string
  rule_name: string
  severity: Severity
  alert_count: number
}

export interface AlertTrendBucket {
  bucket: string
  critical: number
  high: number
  medium: number
  low: number
  informational: number
  total: number
}

export interface AlertDashboardResponse {
  total_alerts: number
  open_alerts: number
  critical_alerts: number
  high_alerts: number
  resolved_alerts: number
  by_severity: Record<string, number>
  by_status: Record<string, number>
  top_rules: TopRuleMetric[]
  trends: AlertTrendBucket[]
  recent_alerts: AlertSummaryRecord[]
}

export interface AssignableUserRecord {
  id: string
  email: string
  full_name: string
}
