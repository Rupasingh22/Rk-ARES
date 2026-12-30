import { env } from '../lib/env'
import type { ApiErrorEnvelope } from '../types/auth'
import type {
  AttackCoverageResponse,
  DetectionAnalyticsResponse,
  EntityDetailResponse,
  EntityGraphResponse,
  GeneratedReportRecord,
  HuntingFilter,
  HuntingHistoryItem,
  HuntingSchema,
  HuntingSearchResponse,
  ReportTypeOption,
  SavedHuntingQuery,
  SecurityEntityRecord,
  SocSummaryResponse,
  TimelineResponse,
  WorkspaceResponse,
} from '../types/phase8'
import { AuthApiError } from './authApi'

const CSRF_COOKIE_NAME = 'rk_ares_csrf'
const CSRF_HEADER_NAME = 'X-CSRF-Token'

function csrfHeaders(): Record<string, string> {
  if (typeof document === 'undefined') return {}
  const target = `${CSRF_COOKIE_NAME}=`
  for (const part of document.cookie.split(';')) {
    const trimmed = part.trim()
    if (trimmed.startsWith(target)) {
      return { [CSRF_HEADER_NAME]: decodeURIComponent(trimmed.slice(target.length)) }
    }
  }
  return {}
}

async function handleResponse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    let message = `Request failed with status ${response.status}`
    try {
      const body = (await response.json()) as ApiErrorEnvelope & { detail?: string }
      message = body.error?.message || body.detail || message
    } catch {
      // ignore
    }
    throw new AuthApiError(message, response.status)
  }
  return (await response.json()) as T
}

async function apiGet<T>(path: string, signal?: AbortSignal): Promise<T> {
  const resp = await fetch(`${env.apiBaseUrl}${path}`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })
  return handleResponse<T>(resp)
}

async function apiSend<T>(method: 'POST' | 'PUT' | 'DELETE', path: string, body?: unknown): Promise<T> {
  const resp = await fetch(`${env.apiBaseUrl}${path}`, {
    method,
    credentials: 'include',
    headers: {
      Accept: 'application/json',
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...csrfHeaders(),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  })
  return handleResponse<T>(resp)
}

// --- SOC Command Center ---
export const fetchSocSummary = (
  params: { range?: string; start?: string; end?: string } = {},
  signal?: AbortSignal,
) => {
  const qs = new URLSearchParams()
  if (params.range) qs.set('range', params.range)
  if (params.start) qs.set('start', params.start)
  if (params.end) qs.set('end', params.end)
  return apiGet<SocSummaryResponse>(`/api/v1/soc/summary?${qs.toString()}`, signal)
}

export const fetchRealtimeStatus = (signal?: AbortSignal) =>
  apiGet<{ mode: string; distributed: boolean; note: string; active_tenant_connections: number; heartbeat_seconds: number }>(
    '/api/v1/soc/realtime-status',
    signal,
  )

// --- Threat Hunting ---
export const fetchHuntingSchema = (signal?: AbortSignal) =>
  apiGet<HuntingSchema>('/api/v1/hunting/schema', signal)

export const runHuntingSearch = (payload: {
  target_type: string
  filters: HuntingFilter[]
  sort_by?: string
  sort_dir?: string
  start?: string
  end?: string
  page?: number
  page_size?: number
}) => apiSend<HuntingSearchResponse>('POST', '/api/v1/hunting/search', payload)

export async function downloadHuntingCsv(payload: {
  target_type: string
  filters: HuntingFilter[]
  sort_by?: string
  sort_dir?: string
}): Promise<void> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/hunting/export`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...csrfHeaders(),
    },
    body: JSON.stringify(payload),
  })
  if (!resp.ok) {
    throw new AuthApiError(`CSV export failed (${resp.status})`, resp.status)
  }
  const blob = await resp.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `rk-ares-hunting-${payload.target_type}.csv`
  a.click()
  URL.revokeObjectURL(url)
}

export const fetchSavedQueries = (signal?: AbortSignal) =>
  apiGet<SavedHuntingQuery[]>('/api/v1/hunting/saved', signal)

export const createSavedQuery = (payload: {
  name: string
  description: string
  target_type: string
  filters: HuntingFilter[]
  sort_by: string
  sort_dir: string
}) => apiSend<SavedHuntingQuery>('POST', '/api/v1/hunting/saved', payload)

export const updateSavedQuery = (
  id: string,
  payload: Partial<{
    name: string
    description: string
    target_type: string
    filters: HuntingFilter[]
    sort_by: string
    sort_dir: string
  }>,
) => apiSend<SavedHuntingQuery>('PUT', `/api/v1/hunting/saved/${encodeURIComponent(id)}`, payload)

export const deleteSavedQuery = (id: string) =>
  apiSend<{ deleted: boolean }>('DELETE', `/api/v1/hunting/saved/${encodeURIComponent(id)}`)

export const executeSavedQuery = (id: string, page = 1) =>
  apiSend<HuntingSearchResponse>('POST', `/api/v1/hunting/saved/${encodeURIComponent(id)}/execute?page=${page}`)

export const fetchHuntingHistory = (signal?: AbortSignal) =>
  apiGet<HuntingHistoryItem[]>('/api/v1/hunting/history', signal)

// --- Entities ---
export const fetchEntities = (
  params: { entity_type?: string; search?: string; page?: number } = {},
  signal?: AbortSignal,
) => {
  const qs = new URLSearchParams({ page: String(params.page ?? 1), page_size: '25' })
  if (params.entity_type && params.entity_type !== 'all') qs.set('entity_type', params.entity_type)
  if (params.search?.trim()) qs.set('search', params.search.trim())
  return apiGet<{ items: SecurityEntityRecord[]; total: number; page: number; page_size: number }>(
    `/api/v1/entities?${qs.toString()}`,
    signal,
  )
}

export const syncEntities = () =>
  apiSend<{ entities_processed: number; edges_created: number }>('POST', '/api/v1/entities/sync')

export const fetchEntityDetail = (id: string, signal?: AbortSignal) =>
  apiGet<EntityDetailResponse>(`/api/v1/entities/${encodeURIComponent(id)}`, signal)

export const fetchEntityGraph = (id: string, depth = 2, signal?: AbortSignal) =>
  apiGet<EntityGraphResponse>(`/api/v1/entities/${encodeURIComponent(id)}/graph?depth=${depth}`, signal)

// --- Timeline ---
export const fetchUnifiedTimeline = (
  params: {
    event_types?: string
    severity?: string
    entity?: string
    incident_id?: string
    start?: string
    end?: string
    page?: number
  } = {},
  signal?: AbortSignal,
) => {
  const qs = new URLSearchParams({ page: String(params.page ?? 1), page_size: '30' })
  if (params.event_types) qs.set('event_types', params.event_types)
  if (params.severity && params.severity !== 'all') qs.set('severity', params.severity)
  if (params.entity?.trim()) qs.set('entity', params.entity.trim())
  if (params.incident_id?.trim()) qs.set('incident_id', params.incident_id.trim())
  if (params.start) qs.set('start', params.start)
  if (params.end) qs.set('end', params.end)
  return apiGet<TimelineResponse>(`/api/v1/timeline?${qs.toString()}`, signal)
}

// --- Detection Analytics ---
export const fetchDetectionAnalytics = (range = '30d', signal?: AbortSignal) =>
  apiGet<DetectionAnalyticsResponse>(`/api/v1/analytics/detections?range=${encodeURIComponent(range)}`, signal)

// --- MITRE ATT&CK Coverage ---
export const fetchAttackCoverage = (signal?: AbortSignal) =>
  apiGet<AttackCoverageResponse>('/api/v1/attack-coverage', signal)

// --- Reports ---
export const fetchReportTypes = (signal?: AbortSignal) =>
  apiGet<ReportTypeOption[]>('/api/v1/reports/types', signal)

export const fetchReports = (signal?: AbortSignal) =>
  apiGet<GeneratedReportRecord[]>('/api/v1/reports', signal)

export const fetchReportDetail = (id: string, signal?: AbortSignal) =>
  apiGet<GeneratedReportRecord>(`/api/v1/reports/${encodeURIComponent(id)}`, signal)

export const generateReport = (payload: {
  report_type: string
  title?: string
  period_start?: string
  period_end?: string
}) => apiSend<GeneratedReportRecord>('POST', '/api/v1/reports/generate', payload)

export async function downloadReportCsv(id: string, reportCode: string): Promise<void> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/reports/${encodeURIComponent(id)}/export`, {
    method: 'GET',
    credentials: 'include',
  })
  if (!resp.ok) {
    throw new AuthApiError(`Report CSV export failed (${resp.status})`, resp.status)
  }
  const blob = await resp.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `${reportCode}.csv`
  a.click()
  URL.revokeObjectURL(url)
}

// --- Analyst Workspace ---
export const fetchWorkspace = (signal?: AbortSignal) =>
  apiGet<WorkspaceResponse>('/api/v1/workspace', signal)
