export interface AIProviderStatus {
  configured: boolean
  provider: string
  model: string | null
  message: string
}

export interface AIConversationRecord {
  id: string
  title: string
  context_type: string | null
  context_ref: string | null
  is_archived: boolean
  created_at: string | null
  updated_at: string | null
}

export interface AICitation {
  type: string
  ref: string | number | null
  label: string | null
  link: string
}

export interface AIMessageRecord {
  id: string
  role: 'user' | 'assistant' | 'system'
  content: string
  structured_payload: Record<string, unknown> | null
  citations: AICitation[]
  confidence: number | null
  provider_status: string
  injection_flagged: boolean
  created_at: string | null
}

export interface AIInvestigationRecord {
  id: string
  investigation_code: string
  title: string
  source_type: string
  source_id: string
  status: string
  summary: string
  root_cause_payload: Record<string, unknown> | null
  attack_techniques: string[]
  confidence_level: string
  provider_used: string
  error_message: string
  retry_count: number
  assigned_to_email: string | null
  created_by_email: string | null
  started_at: string | null
  completed_at: string | null
  created_at: string | null
  updated_at: string | null
}

export interface AIInvestigationStepRecord {
  id: string
  step_index: number
  step_name: string
  status: string
  detail: string
  output_summary: Record<string, unknown>
  completed_at: string | null
}

export interface AIInvestigationEvidenceRecord {
  id: string
  evidence_type: string
  source_id: string
  source_label: string
  summary: string
  relevance_score: number
  analyst_annotation: string
  collected_at: string | null
}

export interface AIInvestigationFindingRecord {
  id: string
  classification: string
  title: string
  statement: string
  supporting_evidence_ids: string[]
  confidence: number
  is_ai_generated: boolean
  created_at: string | null
}

export interface AIRecommendationRecord {
  id: string
  category: string
  description: string
  reasoning_summary: string
  supporting_evidence_ids: string[]
  risk_level: string
  confidence: number
  requires_human_approval: boolean
  review_status: string
  reviewer_email: string | null
  reviewed_at: string | null
  created_at: string | null
}

export interface AIInvestigationDetailResponse {
  investigation: AIInvestigationRecord
  steps: AIInvestigationStepRecord[]
  evidence: AIInvestigationEvidenceRecord[]
  findings: AIInvestigationFindingRecord[]
  recommendations: AIRecommendationRecord[]
}

export interface AIKnowledgeEntryRecord {
  id: string
  title: string
  summary: string
  lessons_learned: string
  source_investigation_id: string | null
  evidence_refs: Array<Record<string, unknown>>
  tags: string[]
  review_status: string
  created_by_email: string | null
  reviewed_by_email: string | null
  reviewed_at: string | null
  created_at: string | null
  updated_at: string | null
}

export interface AIQualityResponse {
  provider_status: AIProviderStatus
  investigations: {
    total: number
    completed_or_review: number
    completion_rate: number | null
  }
  provider_usage: {
    total_requests: number
    success_requests: number
    failed_requests: number
    unavailable_requests: number
    schema_validation_errors: number
    success_rate: number | null
    avg_latency_ms: number | null
    total_redactions: number
    total_input_tokens: number | null
    total_output_tokens: number | null
  }
  analyst_feedback: {
    total_recommendations: number
    reviewed_count: number
    accepted_count: number
    rejected_count: number
    acceptance_rate: number | null
    rejection_rate: number | null
  }
  recent_evaluations: Array<{
    id: string
    dataset_name: string
    total_cases: number
    passed_cases: number
    metrics: Record<string, unknown>
    created_at: string
  }>
}
