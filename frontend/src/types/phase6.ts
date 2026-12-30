import type { Severity } from './security'

export type IndicatorType = 'ip' | 'domain' | 'url' | 'hash'
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical'

export interface ThreatIndicatorRecord {
  id: string
  tenant_id: string
  indicator_type: IndicatorType
  value: string
  threat_category: string
  severity: Severity
  confidence: number
  source: string
  description: string
  is_active: boolean
  first_seen_at: string
  last_seen_at: string
  expires_at: string | null
  alert_match_count: number
  event_match_count: number
  created_at: string
  updated_at: string
}

export interface IndicatorListResponse {
  items: ThreatIndicatorRecord[]
  total: number
  page: number
  page_size: number
}

export interface IndicatorSummaryResponse {
  total_indicators: number
  active_indicators: number
  by_type: Record<string, number>
  by_severity: Record<string, number>
  total_alert_matches: number
  total_event_matches: number
  external_provider: string
  external_provider_configured: boolean
}

export interface CreateIndicatorPayload {
  indicator_type: IndicatorType
  value: string
  threat_category: string
  severity: Severity
  confidence: number
  source: string
  description: string
  is_active: boolean
  expires_at?: string | null
}

export interface UpdateIndicatorPayload {
  threat_category?: string
  severity?: Severity
  confidence?: number
  source?: string
  description?: string
  is_active?: boolean
  expires_at?: string | null
}

export interface CorrelatedAlertItem {
  alert_id: string
  alert_code: string
  title: string
  severity: Severity
  status: string
  matched_field: string
  matched_value: string
}

export interface CorrelatedEventItem {
  id: string
  event_id: string
  event_category: string
  event_type: string
  severity: Severity
  source_ip: string | null
  matched_field: string
  matched_value: string
}

export interface IndicatorCorrelationResponse {
  indicator: ThreatIndicatorRecord
  related_alerts: CorrelatedAlertItem[]
  related_events: CorrelatedEventItem[]
}

export interface RiskFactorItem {
  factor: string
  max_points: number
  contribution: number
  explanation: string
}

export interface RiskScoreRecord {
  alert_id: string
  score: number
  risk_level: RiskLevel
  ti_match_count: number
  ai_confidence_score: number | null
  factors: RiskFactorItem[]
  calculated_at: string
}

export interface RiskHistoryRecord {
  id: string
  score: number
  risk_level: RiskLevel
  reason: string
  factors: RiskFactorItem[]
  calculated_at: string
}

export interface AlertRiskDetailResponse {
  current: RiskScoreRecord | null
  history: RiskHistoryRecord[]
}

export interface HighestRiskAlertItem {
  alert_id: string
  alert_code: string
  title: string
  severity: Severity
  status: string
  score: number
  risk_level: RiskLevel
  ti_match_count: number
  ai_confidence_score: number | null
  factors: RiskFactorItem[]
  calculated_at: string
}

export interface RiskTrendBucket {
  bucket: string
  average_score: number
  count: number
}

export interface RiskOverviewResponse {
  scored_alerts: number
  average_score: number
  distribution: Record<string, number>
  highest_risk_alerts: HighestRiskAlertItem[]
  trends: RiskTrendBucket[]
}

export interface AIProviderStatusResponse {
  configured: boolean
  provider: string
  model: string | null
  message: string
}

export interface AIAnalysisRecord {
  id: string
  alert_id: string
  alert_code: string | null
  alert_title: string | null
  status: 'completed' | 'unavailable' | 'failed'
  provider: string
  model: string
  threat_summary: string
  threat_category: string
  risk_assessment: string
  confidence_score: number | null
  evidence: string[]
  potential_attack_techniques: string[]
  missing_evidence: string[]
  recommended_investigation_steps: string[]
  recommended_remediation_actions: string[]
  uncertainties: string[]
  raw_error: string
  review_status: 'pending_review' | 'approved' | 'rejected'
  redaction_count: number
  requested_by_email: string | null
  created_at: string
}
