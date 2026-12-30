export interface ManagedAssetRecord {
  id: string
  asset_ref: string
  name: string
  asset_type: string
  hostname: string | null
  ip_address: string | null
  environment: string
  business_owner: string | null
  department: string | null
  criticality: string
  status: string
  operating_system: string | null
  data_sensitivity: string
  external_exposure: boolean
  discovery_source: string
  is_verified: boolean
  tags: string[]
  description: string
  first_seen_at: string | null
  last_seen_at: string | null
  updated_at: string | null
}

export interface DiscoveryCandidateRecord {
  id: string
  identifier_type: string
  identifier_value: string
  discovery_source: string
  confidence: number
  observation_count: number
  status: string
  reconciled_asset_id: string | null
  last_seen_at: string | null
}

export interface VulnerabilityRecord {
  id: string
  vuln_code: string
  cve_id: string | null
  title: string
  description: string
  severity: string
  cvss_score: string | null
  cvss_version: string | null
  cwe_id: string | null
  known_exploited: boolean
  exploitation_source: string | null
  detection_source: string
  remediation_guidance: string
  assigned_to_email: string | null
  status: string
  first_detected_at: string | null
  last_detected_at: string | null
}

export interface ExposureScoreRecord {
  asset_id: string
  asset_ref: string
  asset_name: string
  criticality: string
  score: number
  exposure_level: string
  factors: Array<{ factor: string; value: unknown; points: number; type: string }>
  missing_data_notes: string[]
  calculated_at: string | null
}

export interface RemediationTaskRecord {
  id: string
  task_code: string
  title: string
  description: string
  vulnerability_id: string | null
  asset_id: string | null
  incident_id: string | null
  assigned_to_email: string | null
  priority: string
  status: string
  is_overdue: boolean
  due_date: string | null
  verification_evidence: string
  verified_by_email: string | null
  verified_at: string | null
  created_at: string
}

export interface RiskAcceptanceRecord {
  id: string
  acceptance_code: string
  title: string
  business_justification: string
  compensating_controls: string
  risk_owner_email: string
  requested_by_email: string
  approved_by_email: string | null
  status: string
  decision_reason: string
  expires_at: string | null
  created_at: string | null
}

export interface SecurityControlRecord {
  id: string
  control_ref: string
  framework_code: string
  framework_name: string
  family: string
  title: string
  implementation_status: string
  owner_email: string | null
  evidence_refs: string[]
  assessed_at: string | null
}

export interface PostureDashboardResponse {
  kpis: {
    total_assets: number
    critical_assets: number
    assets_with_vulnerabilities: number
    open_vulnerabilities: number
    critical_vulnerabilities: number
    known_exploited_vulnerabilities: number
    overdue_remediation_tasks: number
    remediation_completion_rate: number | null
    active_risk_acceptances: number
    controls_assessed: number
    controls_total: number
    control_assessment_coverage_pct: number | null
  }
  top_exposed_assets: Array<{
    asset_id: string
    asset_ref: string
    name: string
    score: number
    exposure_level: string
  }>
  has_data: boolean
}
