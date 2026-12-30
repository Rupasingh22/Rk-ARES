import { env } from '../lib/env'
import type { ApiErrorEnvelope } from '../types/auth'
import type {
  AIConversationRecord,
  AIInvestigationDetailResponse,
  AIInvestigationEvidenceRecord,
  AIInvestigationRecord,
  AIKnowledgeEntryRecord,
  AIMessageRecord,
  AIProviderStatus,
  AIQualityResponse,
  AIRecommendationRecord,
} from '../types/phase9'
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

// --- Copilot ---
export const fetchCopilotStatus = (signal?: AbortSignal) =>
  apiGet<AIProviderStatus>('/api/v1/copilot/status', signal)

export const fetchConversations = (includeArchived = false, signal?: AbortSignal) =>
  apiGet<AIConversationRecord[]>(`/api/v1/copilot/conversations?include_archived=${includeArchived}`, signal)

export const createConversation = (payload: {
  title: string
  context_type?: string | null
  context_ref?: string | null
}) => apiSend<AIConversationRecord>('POST', '/api/v1/copilot/conversations', payload)

export const fetchConversationDetail = (id: string, signal?: AbortSignal) =>
  apiGet<AIConversationRecord & { messages: AIMessageRecord[] }>(
    `/api/v1/copilot/conversations/${encodeURIComponent(id)}`,
    signal,
  )

export const archiveConversation = (id: string, is_archived = true) =>
  apiSend<AIConversationRecord>('PUT', `/api/v1/copilot/conversations/${encodeURIComponent(id)}`, { is_archived })

export const sendCopilotMessage = (conversationId: string, content: string) =>
  apiSend<{ user_message: AIMessageRecord; assistant_message: AIMessageRecord }>(
    'POST',
    `/api/v1/copilot/conversations/${encodeURIComponent(conversationId)}/messages`,
    { content },
  )

// --- Investigations ---
export const fetchInvestigations = (status?: string, signal?: AbortSignal) => {
  const qs = status && status !== 'all' ? `?status=${encodeURIComponent(status)}` : ''
  return apiGet<AIInvestigationRecord[]>(`/api/v1/investigations${qs}`, signal)
}

export const createInvestigation = (payload: {
  title?: string
  source_type: string
  source_id: string
  auto_run?: boolean
}) => apiSend<AIInvestigationRecord>('POST', '/api/v1/investigations', payload)

export const fetchInvestigationDetail = (id: string, signal?: AbortSignal) =>
  apiGet<AIInvestigationDetailResponse>(`/api/v1/investigations/${encodeURIComponent(id)}`, signal)

export const cancelInvestigation = (id: string) =>
  apiSend<AIInvestigationRecord>('POST', `/api/v1/investigations/${encodeURIComponent(id)}/cancel`)

export const reviewRecommendation = (id: string, status: string, comment = '') =>
  apiSend<AIRecommendationRecord>(
    'POST',
    `/api/v1/investigations/recommendations/${encodeURIComponent(id)}/review`,
    { status, comment },
  )

export const annotateEvidence = (id: string, annotation: string) =>
  apiSend<AIInvestigationEvidenceRecord>(
    'PUT',
    `/api/v1/investigations/evidence/${encodeURIComponent(id)}/annotate`,
    { annotation },
  )

// --- Knowledge Base ---
export const fetchKnowledge = (params: { search?: string; status?: string } = {}, signal?: AbortSignal) => {
  const qs = new URLSearchParams()
  if (params.search?.trim()) qs.set('search', params.search.trim())
  if (params.status && params.status !== 'all') qs.set('status', params.status)
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return apiGet<AIKnowledgeEntryRecord[]>(`/api/v1/knowledge${suffix}`, signal)
}

export const createKnowledge = (payload: {
  title: string
  summary: string
  lessons_learned?: string
  tags?: string[]
}) => apiSend<AIKnowledgeEntryRecord>('POST', '/api/v1/knowledge', payload)

export const reviewKnowledge = (id: string, review_status: string) =>
  apiSend<AIKnowledgeEntryRecord>('POST', `/api/v1/knowledge/${encodeURIComponent(id)}/review`, { review_status })

// --- AI Quality ---
export const fetchAIQuality = (signal?: AbortSignal) =>
  apiGet<AIQualityResponse>('/api/v1/ai-quality', signal)

export const runAIEvaluation = () =>
  apiSend<{ id: string; dataset_name: string; total_cases: number; passed_cases: number; metrics: Record<string, unknown> }>(
    'POST',
    '/api/v1/ai-quality/evaluate',
  )
