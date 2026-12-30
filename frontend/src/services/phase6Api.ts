import { env } from '../lib/env'
import type { ApiErrorEnvelope } from '../types/auth'
import type {
  AIAnalysisRecord,
  AIProviderStatusResponse,
  AlertRiskDetailResponse,
  CreateIndicatorPayload,
  IndicatorCorrelationResponse,
  IndicatorListResponse,
  IndicatorSummaryResponse,
  RiskOverviewResponse,
  RiskScoreRecord,
  ThreatIndicatorRecord,
  UpdateIndicatorPayload,
} from '../types/phase6'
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
      const base = body.error?.message || message
      const details = body.error?.details
      if (Array.isArray(details) && details.length > 0) {
        const formatted = details
          .map((d) => {
            const field = Array.isArray(d.loc) ? String(d.loc[d.loc.length - 1] ?? '') : ''
            return field ? `${field}: ${d.msg || 'Invalid'}` : d.msg || 'Invalid'
          })
          .join('; ')
        message = `${base} (${formatted})`
      } else {
        message = base
      }
    } catch {
      // keep fallback
    }
    throw new AuthApiError(message, response.status)
  }
  return (await response.json()) as T
}

// --- Threat Intelligence ---

export async function fetchIndicatorSummary(
  signal?: AbortSignal,
): Promise<IndicatorSummaryResponse> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/threat-intelligence/summary`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })
  return handleResponse<IndicatorSummaryResponse>(resp)
}

export async function fetchIndicators(
  params: {
    indicatorType?: string
    severity?: string
    isActive?: string
    search?: string
  } = {},
  signal?: AbortSignal,
): Promise<IndicatorListResponse> {
  const qs = new URLSearchParams()
  qs.set('page_size', '50')
  if (params.indicatorType && params.indicatorType !== 'all') {
    qs.set('indicator_type', params.indicatorType)
  }
  if (params.severity && params.severity !== 'all') qs.set('severity', params.severity)
  if (params.isActive === 'true' || params.isActive === 'false') {
    qs.set('is_active', params.isActive)
  }
  if (params.search?.trim()) qs.set('search', params.search.trim())

  const resp = await fetch(`${env.apiBaseUrl}/api/v1/threat-intelligence/indicators?${qs.toString()}`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })
  return handleResponse<IndicatorListResponse>(resp)
}

export async function fetchIndicatorDetail(
  indicatorId: string,
  signal?: AbortSignal,
): Promise<IndicatorCorrelationResponse> {
  const resp = await fetch(
    `${env.apiBaseUrl}/api/v1/threat-intelligence/indicators/${encodeURIComponent(indicatorId)}`,
    {
      method: 'GET',
      credentials: 'include',
      headers: { Accept: 'application/json' },
      signal,
    },
  )
  return handleResponse<IndicatorCorrelationResponse>(resp)
}

export async function createIndicator(
  payload: CreateIndicatorPayload,
): Promise<ThreatIndicatorRecord> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/threat-intelligence/indicators`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...csrfHeaders(),
    },
    body: JSON.stringify(payload),
  })
  return handleResponse<ThreatIndicatorRecord>(resp)
}

export async function updateIndicator(
  indicatorId: string,
  payload: UpdateIndicatorPayload,
): Promise<ThreatIndicatorRecord> {
  const resp = await fetch(
    `${env.apiBaseUrl}/api/v1/threat-intelligence/indicators/${encodeURIComponent(indicatorId)}`,
    {
      method: 'PUT',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        ...csrfHeaders(),
      },
      body: JSON.stringify(payload),
    },
  )
  return handleResponse<ThreatIndicatorRecord>(resp)
}

export async function deleteIndicator(indicatorId: string): Promise<void> {
  const resp = await fetch(
    `${env.apiBaseUrl}/api/v1/threat-intelligence/indicators/${encodeURIComponent(indicatorId)}`,
    {
      method: 'DELETE',
      credentials: 'include',
      headers: { Accept: 'application/json', ...csrfHeaders() },
    },
  )
  await handleResponse<{ status: string }>(resp)
}

export async function correlateIndicator(
  indicatorId: string,
): Promise<{ new_alert_matches: number; new_event_matches: number }> {
  const resp = await fetch(
    `${env.apiBaseUrl}/api/v1/threat-intelligence/indicators/${encodeURIComponent(indicatorId)}/correlate`,
    {
      method: 'POST',
      credentials: 'include',
      headers: { Accept: 'application/json', ...csrfHeaders() },
    },
  )
  return handleResponse<{ new_alert_matches: number; new_event_matches: number }>(resp)
}

// --- Risk Scoring ---

export async function fetchRiskOverview(
  days = 7,
  signal?: AbortSignal,
): Promise<RiskOverviewResponse> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/risk/overview?days=${days}`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })
  return handleResponse<RiskOverviewResponse>(resp)
}

export async function recalculateAllRiskScores(): Promise<{ alerts_scored: number }> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/risk/recalculate`, {
    method: 'POST',
    credentials: 'include',
    headers: { Accept: 'application/json', ...csrfHeaders() },
  })
  return handleResponse<{ alerts_scored: number }>(resp)
}

export async function fetchAlertRisk(
  alertRef: string,
  signal?: AbortSignal,
): Promise<AlertRiskDetailResponse> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/risk/alerts/${encodeURIComponent(alertRef)}`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })
  return handleResponse<AlertRiskDetailResponse>(resp)
}

export async function recalculateAlertRisk(alertRef: string): Promise<RiskScoreRecord> {
  const resp = await fetch(
    `${env.apiBaseUrl}/api/v1/risk/alerts/${encodeURIComponent(alertRef)}/recalculate`,
    {
      method: 'POST',
      credentials: 'include',
      headers: { Accept: 'application/json', ...csrfHeaders() },
    },
  )
  return handleResponse<RiskScoreRecord>(resp)
}

// --- AI Threat Analysis ---

export async function fetchAIProviderStatus(
  signal?: AbortSignal,
): Promise<AIProviderStatusResponse> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/ai/analysis/status`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })
  return handleResponse<AIProviderStatusResponse>(resp)
}

export async function fetchAIAnalyses(
  alertRef?: string,
  signal?: AbortSignal,
): Promise<AIAnalysisRecord[]> {
  const qs = alertRef ? `?alert_ref=${encodeURIComponent(alertRef)}` : ''
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/ai/analysis${qs}`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })
  return handleResponse<AIAnalysisRecord[]>(resp)
}

export async function requestAIAnalysis(alertRef: string): Promise<AIAnalysisRecord> {
  const resp = await fetch(
    `${env.apiBaseUrl}/api/v1/ai/analysis/alerts/${encodeURIComponent(alertRef)}`,
    {
      method: 'POST',
      credentials: 'include',
      headers: { Accept: 'application/json', ...csrfHeaders() },
    },
  )
  return handleResponse<AIAnalysisRecord>(resp)
}

export async function reviewAIAnalysis(
  analysisId: string,
  decision: 'approved' | 'rejected',
): Promise<AIAnalysisRecord> {
  const resp = await fetch(
    `${env.apiBaseUrl}/api/v1/ai/analysis/${encodeURIComponent(analysisId)}/review`,
    {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        ...csrfHeaders(),
      },
      body: JSON.stringify({ decision }),
    },
  )
  return handleResponse<AIAnalysisRecord>(resp)
}
