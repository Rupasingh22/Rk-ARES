import type { Severity } from './security'

export type IncidentStatus =
  | 'new'
  | 'triage'
  | 'investigating'
  | 'containment'
  | 'eradication'
  | 'recovery'
  | 'resolved'
  | 'closed'

export interface IncidentSummaryItem {
  id: string
  incident_code: string
  title: string
  description: string
  severity: Severity
  priority: string
  category: string
  status: IncidentStatus
  assigned_to_user_id: string | null
  assigned_to_email: string | null
  alert_count: number
  evidence_count: number
  created_at: string
  updated_at: string
  resolved_at: string | null
  closed_at: string | null
}

export interface IncidentSummaryStats {
  total_incidents: number
  open_incidents: number
  critical_incidents: number
  by_status: Record<string, number>
}

export interface IncidentDetailRecord extends IncidentSummaryItem {
  evidence_refs: Array<{
    label: string
    reference: string
    type: string
    added_by?: string
    added_at?: string
  }>
  related_alerts: Array<{
    id: string
    alert_code: string
    title: string
    severity: Severity
    status: string
    source_ip: string | null
    username: string | null
  }>
  related_events: Array<{
    id: string
    event_id: string
    event_category: string
    event_type: string
    severity: Severity
    source_ip: string | null
    event_timestamp: string
  }>
  notes: Array<{
    id: string
    author_name: string
    author_email: string
    content: string
    created_at: string
  }>
  history: Array<{
    id: string
    action: string
    actor_email: string | null
    detail: string
    created_at: string
  }>
}

export interface PlaybookStepDef {
  name: string
  action_type: string
  parameters?: Record<string, unknown>
  condition?: Record<string, unknown> | null
}

export interface PlaybookRecord {
  id: string
  playbook_code: string
  name: string
  description: string
  is_enabled: boolean
  version: number
  trigger_type: 'manual' | 'alert' | 'event' | 'incident'
  trigger_severities: string[]
  trigger_categories: string[]
  trigger_conditions: Record<string, unknown>
  steps: PlaybookStepDef[]
  requires_approval: boolean
  timeout_seconds: number
  max_retries: number
  updated_at: string
}

export interface PlaybookExecutionRecord {
  id: string
  execution_code: string
  playbook_id: string
  playbook_code: string | null
  playbook_version: number
  trigger_type: string
  trigger_entity_type: string | null
  trigger_entity_id: string | null
  status: string
  dry_run: boolean
  error_message: string
  triggered_by_email: string | null
  started_at: string
  completed_at: string | null
  steps: Array<{
    step_index: number
    step_name: string
    action_type: string
    status: string
    attempts: number
    output: Record<string, unknown>
    error_message: string
    approval_request_id: string | null
  }>
}

export interface ApprovalRequestRecord {
  id: string
  approval_code: string
  action_type: string
  target_type: string
  target_id: string
  parameters: Record<string, unknown>
  reason: string
  risk_level: Severity
  status: 'pending' | 'approved' | 'rejected' | 'expired' | 'revoked' | 'executed'
  requested_by_user_id: string
  requested_by_email: string
  assigned_approver_email: string | null
  decided_by_email: string | null
  decision_comment: string
  require_separation_of_duties: boolean
  execution_id: string | null
  expires_at: string
  decided_at: string | null
  created_at: string
  history: Array<{
    id: string
    action: string
    actor_email: string | null
    from_status: string | null
    to_status: string | null
    comment: string
    created_at: string
  }>
}

export interface RegisteredActionDef {
  action_type: string
  description: string
  is_external: boolean
  requires_approval: boolean
  default_risk_level: string
}

export interface ResponseSummaryRecord {
  total_actions: number
  completed: number
  pending_approval: number
  failed: number
  dry_run: number
  unavailable: number
  external_provider: string
  external_provider_configured: boolean
  registered_actions: RegisteredActionDef[]
}

export interface ResponseActionRecord {
  id: string
  action_code: string
  action_type: string
  target_type: string
  target_id: string
  status: string
  dry_run: boolean
  provider: string
  approval_request_id: string | null
  execution_id: string | null
  result: Record<string, unknown>
  error_message: string
  requested_by_email: string | null
  executed_at: string | null
  created_at: string
  logs: Array<{
    id: string
    level: string
    message: string
    created_at: string
  }>
}
