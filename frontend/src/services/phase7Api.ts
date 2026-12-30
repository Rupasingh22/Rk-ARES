import { env } from '../lib/env'
import type { ApiErrorEnvelope } from '../types/auth'
import type {
  ApprovalRequestRecord,
  IncidentDetailRecord,
  IncidentSummaryItem,
  IncidentSummaryStats,
  PlaybookExecutionRecord,
  PlaybookRecord,
  PlaybookStepDef,
  ResponseActionRecord,
  ResponseSummaryRecord,
} from '../types/phase7'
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
      const body = (await response.json()) as ApiErrorEnvelope
      message = body.error?.message || message
    } catch {
      // ignore parse errors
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

// --- Incidents ---
export const fetchIncidentSummary = (signal?: AbortSignal) =>
  apiGet<IncidentSummaryStats>('/api/v1/incidents/summary', signal)

export const fetchIncidents = (
  params: { status?: string; severity?: string; search?: string } = {},
  signal?: AbortSignal,
) => {
  const qs = new URLSearchParams({ page_size: '50' })
  if (params.status && params.status !== 'all') qs.set('status', params.status)
  if (params.severity && params.severity !== 'all') qs.set('severity', params.severity)
  if (params.search?.trim()) qs.set('search', params.search.trim())
  return apiGet<{ items: IncidentSummaryItem[]; total: number }>(`/api/v1/incidents?${qs.toString()}`, signal)
}

export const createIncident = (payload: {
  title: string
  description: string
  severity: string
  priority: string
  category: string
  alert_refs?: string[]
}) => apiSend<IncidentSummaryItem>('POST', '/api/v1/incidents', payload)

export const fetchIncidentDetail = (ref: string, signal?: AbortSignal) =>
  apiGet<IncidentDetailRecord>(`/api/v1/incidents/${encodeURIComponent(ref)}`, signal)

export const updateIncidentStatus = (ref: string, status: string, reason = '') =>
  apiSend<IncidentSummaryItem>('POST', `/api/v1/incidents/${encodeURIComponent(ref)}/status`, { status, reason })

export const assignIncident = (ref: string, user_id: string | null) =>
  apiSend<IncidentSummaryItem>('POST', `/api/v1/incidents/${encodeURIComponent(ref)}/assign`, { user_id })

export const addIncidentNote = (ref: string, content: string) =>
  apiSend<unknown>('POST', `/api/v1/incidents/${encodeURIComponent(ref)}/notes`, { content })

export const addIncidentEvidence = (ref: string, payload: { label: string; reference: string; evidence_type: string }) =>
  apiSend<IncidentDetailRecord>('POST', `/api/v1/incidents/${encodeURIComponent(ref)}/evidence`, payload)

export const linkAlertToIncident = (ref: string, alert_ref: string) =>
  apiSend<IncidentDetailRecord>('POST', `/api/v1/incidents/${encodeURIComponent(ref)}/alerts`, { alert_ref })

// --- Playbooks ---
export const fetchPlaybooks = (signal?: AbortSignal) => apiGet<PlaybookRecord[]>('/api/v1/playbooks', signal)

export const fetchPlaybookExecutions = (signal?: AbortSignal) =>
  apiGet<PlaybookExecutionRecord[]>('/api/v1/playbooks/executions', signal)

export const createPlaybook = (payload: {
  playbook_code: string
  name: string
  description: string
  trigger_type: string
  trigger_severities: string[]
  trigger_categories: string[]
  steps: PlaybookStepDef[]
  requires_approval: boolean
  timeout_seconds: number
  max_retries: number
}) => apiSend<PlaybookRecord>('POST', '/api/v1/playbooks', payload)

export const updatePlaybook = (ref: string, payload: Partial<PlaybookRecord>) =>
  apiSend<PlaybookRecord>('PUT', `/api/v1/playbooks/${encodeURIComponent(ref)}`, payload)

export const executePlaybook = (
  ref: string,
  payload: { trigger_entity_type?: string; trigger_entity_id?: string; dry_run: boolean; context?: Record<string, unknown> },
) => apiSend<PlaybookExecutionRecord>('POST', `/api/v1/playbooks/${encodeURIComponent(ref)}/execute`, payload)

export const deletePlaybook = (ref: string) =>
  apiSend<{ status: string }>('DELETE', `/api/v1/playbooks/${encodeURIComponent(ref)}`)

// --- Approvals ---
export const fetchApprovals = (status = 'all', signal?: AbortSignal) => {
  const qs = status !== 'all' ? `?status=${encodeURIComponent(status)}` : ''
  return apiGet<ApprovalRequestRecord[]>(`/api/v1/approvals${qs}`, signal)
}

export const approveRequest = (ref: string, comment = '') =>
  apiSend<ApprovalRequestRecord>('POST', `/api/v1/approvals/${encodeURIComponent(ref)}/approve`, { comment })

export const rejectRequest = (ref: string, comment: string) =>
  apiSend<ApprovalRequestRecord>('POST', `/api/v1/approvals/${encodeURIComponent(ref)}/reject`, { comment })

// --- Response Operations ---
export const fetchResponseSummary = (signal?: AbortSignal) =>
  apiGet<ResponseSummaryRecord>('/api/v1/response/summary', signal)

export const fetchResponseActions = (signal?: AbortSignal) =>
  apiGet<ResponseActionRecord[]>('/api/v1/response/actions', signal)

export const executeResponseAction = (payload: {
  action_type: string
  target_type: string
  target_id: string
  dry_run: boolean
  parameters?: Record<string, unknown>
}) => apiSend<ResponseActionRecord>('POST', '/api/v1/response/execute', payload)
