import type { Severity } from './security'

export interface SecurityEventRecord {
  id: string
  event_id: string
  tenant_id: string
  source: string
  source_type: string
  event_category: string
  event_type: string
  event_timestamp: string
  ingestion_timestamp: string
  severity: Severity
  hostname: string | null
  source_ip: string | null
  destination_ip: string | null
  username: string | null
  asset_reference: string | null
  raw_payload: Record<string, unknown>
  normalized_payload: Record<string, unknown>
  correlation_id: string
  processing_status: string
  is_synthetic: boolean
}

export interface EventListResponse {
  items: SecurityEventRecord[]
  total: number
  page: number
  page_size: number
}

export interface EventSummaryResponse {
  total_events: number
  by_severity: Record<string, number>
  by_category: Record<string, number>
  sources: string[]
  supported_categories: string[]
}

export interface BatchIngestResponse {
  received: number
  stored: number
  duplicates: number
  rejected: number
  results: Array<{
    index: number
    outcome: string
    event_id?: string | null
    reason?: string | null
  }>
}
