export interface SocKpis {
  total_events: number
  active_alerts: number
  total_alerts: number
  critical_alerts: number
  open_incidents: number
  active_investigations: number
  pending_approvals: number
  high_risk_entities: number
  active_playbooks: number
  response_success_rate: number | null
  mttd_minutes: number | null
  mttr_minutes: number | null
  mttr_resolve_minutes: number | null
  alert_to_incident_rate: number | null
  ai_analyses_completed: number
}

export interface ChartPoint {
  name: string
  value: number
}

export interface BucketPoint {
  bucket: string
  count: number
}

export interface RiskTrendPoint {
  bucket: string
  avg_score: number
  max_score: number
  count: number
}

export interface TopIndicatorPoint {
  value: string
  indicator_type: string
  severity: string
  match_count: number
}

export interface SocActivityItem {
  id: string
  kind: 'alert' | 'incident' | 'response'
  title: string
  code: string
  severity: string
  status: string
  timestamp: string
}

export interface KpiMethodologyItem {
  kpi: string
  label: string
  formula: string
  type: string
}

export interface SocSummaryResponse {
  time_range: string
  period_start: string
  period_end: string
  kpis: SocKpis
  charts: {
    event_activity: BucketPoint[]
    alert_severity: ChartPoint[]
    incident_lifecycle: ChartPoint[]
    threat_categories: ChartPoint[]
    top_indicators: TopIndicatorPoint[]
    risk_trends: RiskTrendPoint[]
    rule_activity: ChartPoint[]
    response_outcomes: ChartPoint[]
  }
  recent_activity: SocActivityItem[]
  kpi_methodology: KpiMethodologyItem[]
  has_data: boolean
}

export interface HuntingFilter {
  field: string
  operator: string
  value: string | number | boolean | string[]
}

export interface HuntingSchema {
  operators: string[]
  max_filters: number
  max_page_size: number
  max_export_rows: number
  targets: Record<string, { fields: string[]; default_sort: string }>
}

export interface HuntingSearchResponse {
  target_type: string
  items: Array<Record<string, unknown>>
  total: number
  page: number
  page_size: number
  duration_ms: number
  applied_filters: HuntingFilter[]
  sort_by: string
  sort_dir: string
}

export interface SavedHuntingQuery {
  id: string
  name: string
  description: string
  target_type: string
  filters: HuntingFilter[]
  sort_by: string
  sort_dir: string
  created_by_email: string | null
  created_at: string | null
  updated_at: string | null
}

export interface HuntingHistoryItem {
  id: string
  saved_query_id: string | null
  target_type: string
  filters: HuntingFilter[]
  result_count: number
  duration_ms: number
  executed_by_email: string | null
  executed_at: string | null
}

export interface SecurityEntityRecord {
  id: string
  entity_type: string
  value: string
  display_name: string
  risk_score: number | null
  first_seen_at: string | null
  last_seen_at: string | null
}

export interface EntityDetailResponse {
  entity: SecurityEntityRecord
  related_events: Array<{
    id: string
    event_id: string
    severity: string
    event_category: string
    event_type: string
    source: string
    timestamp: string
  }>
  related_alerts: Array<{
    id: string
    alert_code: string
    title: string
    severity: string
    status: string
    rule_name: string
    detected_at: string
  }>
  related_incidents: Array<{
    id: string
    incident_code: string
    title: string
    severity: string
    status: string
    created_at: string
  }>
  threat_indicators: Array<{
    id: string
    indicator_type: string
    value: string
    severity: string
    confidence: number
    source: string
    is_active: boolean
  }>
  relationships: Array<{
    id: string
    relationship_type: string
    direction: string
    other_entity_id: string
    other_entity_value: string
    other_entity_type: string
    source_record_type: string
    is_hypothesis: boolean
    confidence: number
    last_seen_at: string
  }>
}

export interface EntityGraphResponse {
  root_entity_id: string
  depth: number
  max_nodes: number
  truncated: boolean
  nodes: Array<{
    id: string
    entity_type: string
    value: string
    label: string
    risk_score: number | null
    is_root: boolean
  }>
  edges: Array<{
    id: string
    source: string
    target: string
    relationship_type: string
    source_record_type: string
    is_hypothesis: boolean
    confidence: number
  }>
}

export interface TimelineItem {
  id: string
  type: string
  timestamp: string
  severity: string
  title: string
  summary: string
  actor: string | null
  link: string
  details: Record<string, unknown>
}

export interface TimelineResponse {
  items: TimelineItem[]
  total: number
  page: number
  page_size: number
  available_types: string[]
}

export interface RuleMetric {
  rule_id: string
  rule_code: string
  rule_name: string
  category: string
  severity: string
  is_enabled: boolean
  mitre_technique: string | null
  alerts_generated: number
  false_positive_count: number
  false_positive_rate: number | null
  resolved_count: number
  resolution_rate: number | null
  avg_investigation_minutes: number | null
  severity_distribution: Record<string, number>
  effectiveness_status: string
}

export interface DetectionAnalyticsResponse {
  time_range: string
  period_start: string
  period_end: string
  summary: {
    total_rules: number
    enabled_rules: number
    total_alerts: number
    false_positive_rate: number | null
    resolution_rate: number | null
    avg_investigation_minutes: number | null
    detection_runs: number
    events_evaluated: number
    alerts_created_by_runs: number
    alerts_deduplicated: number
  }
  rule_metrics: RuleMetric[]
  detection_trends: BucketPoint[]
  metric_notes: string[]
}

export interface AttackTechniqueCoverage {
  technique_id: string
  name: string
  sub_techniques: string[]
  configured_rule_count: number
  configured_rules: string[]
  observed_alert_count: number
  observed_incident_count: number
  status: 'covered_and_observed' | 'covered' | 'observed_gap' | 'gap'
}

export interface AttackCoverageResponse {
  catalog_version: string
  scope_note: string
  summary: {
    total_catalog_techniques: number
    configured_covered_techniques: number
    observed_active_techniques: number
    coverage_gaps: number
    subset_coverage_pct: number
    unmapped_rules_count: number
  }
  tactics: Array<{
    tactic_id: string
    name: string
    techniques: AttackTechniqueCoverage[]
  }>
  unmapped_rules: Array<{
    id: string
    rule_code: string
    name: string
    category: string
    raw_mitre_technique: string | null
    is_enabled: boolean
  }>
}

export interface ReportTypeOption {
  type: string
  label: string
  default_days: number
}

export interface GeneratedReportRecord {
  id: string
  report_code: string
  report_type: string
  title: string
  period_start: string
  period_end: string
  record_count: number
  generated_by_email: string | null
  created_at: string
  payload?: Record<string, unknown>
}

export interface WorkspaceResponse {
  user: { id: string; email: string }
  counts: {
    my_alerts: number
    my_incidents: number
    pending_approvals: number
    saved_queries: number
    high_priority_tasks: number
  }
  my_alerts: Array<{
    id: string
    alert_code: string
    title: string
    severity: string
    status: string
    detected_at: string | null
  }>
  my_incidents: Array<{
    id: string
    incident_code: string
    title: string
    severity: string
    priority: string
    status: string
    updated_at: string | null
  }>
  pending_approvals: Array<{
    id: string
    approval_code: string
    action_type: string
    target_id: string
    risk_level: string
    requested_by_email: string
    created_at: string | null
  }>
  recent_investigations: Array<{
    id: string
    code: string
    title: string
    severity: string
    status: string
    link: string
    updated_at: string | null
  }>
  saved_queries: Array<{
    id: string
    name: string
    target_type: string
    filter_count: number
    updated_at: string | null
  }>
  high_priority_tasks: Array<{
    id: string
    kind: string
    severity: string
    title: string
    link: string
  }>
  analyst_notes: Array<{
    id: string
    kind: string
    content: string
    link: string
    created_at: string | null
  }>
}
