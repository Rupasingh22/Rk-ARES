import { env } from '../lib/env'
import type { ApiErrorEnvelope } from '../types/auth'
import type {
  AlertDashboardResponse,
  AlertDetailRecord,
  AlertListResponse,
  AlertNoteRecord,
  AlertSummaryRecord,
  AssignableUserRecord,
  CreateRulePayload,
  DetectionRuleRecord,
  DetectionRunRecord,
  ManagedAlertStatus,
  UpdateRulePayload,
} from '../types/detections'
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
        const summary = details
          .map((d) => {
            const field = Array.isArray(d.loc) ? String(d.loc[d.loc.length - 1] ?? '') : ''
            return field ? `${field}: ${d.msg || 'Invalid'}` : d.msg || 'Invalid'
          })
          .join('; ')
        message = `${base} (${summary})`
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

// --- Detection Rules & Runs ---

export async function fetchDetectionRules(
  params: { severity?: string; category?: string; search?: string; isEnabled?: string } = {},
  signal?: AbortSignal,
): Promise<DetectionRuleRecord[]> {
  const qs = new URLSearchParams()
  if (params.severity && params.severity !== 'all') qs.set('severity', params.severity)
  if (params.category && params.category !== 'all') qs.set('category', params.category)
  if (params.search?.trim()) qs.set('search', params.search.trim())
  if (params.isEnabled === 'true' || params.isEnabled === 'false') {
    qs.set('is_enabled', params.isEnabled)
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/detections/rules${suffix}`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })
  return handleResponse<DetectionRuleRecord[]>(resp)
}

export async function createDetectionRule(payload: CreateRulePayload): Promise<DetectionRuleRecord> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/detections/rules`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...csrfHeaders(),
    },
    body: JSON.stringify(payload),
  })
  return handleResponse<DetectionRuleRecord>(resp)
}

export async function updateDetectionRule(
  ruleId: string,
  payload: UpdateRulePayload,
): Promise<DetectionRuleRecord> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/detections/rules/${encodeURIComponent(ruleId)}`, {
    method: 'PUT',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...csrfHeaders(),
    },
    body: JSON.stringify(payload),
  })
  return handleResponse<DetectionRuleRecord>(resp)
}

export async function toggleDetectionRule(
  ruleId: string,
  isEnabled: boolean,
): Promise<DetectionRuleRecord> {
  const resp = await fetch(
    `${env.apiBaseUrl}/api/v1/detections/rules/${encodeURIComponent(ruleId)}/toggle`,
    {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        ...csrfHeaders(),
      },
      body: JSON.stringify({ is_enabled: isEnabled }),
    },
  )
  return handleResponse<DetectionRuleRecord>(resp)
}

export async function deleteDetectionRule(ruleId: string): Promise<void> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/detections/rules/${encodeURIComponent(ruleId)}`, {
    method: 'DELETE',
    credentials: 'include',
    headers: {
      Accept: 'application/json',
      ...csrfHeaders(),
    },
  })
  await handleResponse<{ status: string }>(resp)
}

export async function seedDefaultRules(): Promise<{ created: number; total_rules: number }> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/detections/seed-defaults`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      Accept: 'application/json',
      ...csrfHeaders(),
    },
  })
  return handleResponse<{ created: number; total_rules: number }>(resp)
}

export async function runDetectionEngine(
  payload: { rule_id?: string; lookback_hours?: number } = {},
): Promise<DetectionRunRecord> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/detections/run`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...csrfHeaders(),
    },
    body: JSON.stringify({ lookback_hours: payload.lookback_hours ?? 168, ...(payload.rule_id ? { rule_id: payload.rule_id } : {}) }),
  })
  return handleResponse<DetectionRunRecord>(resp)
}

export async function fetchDetectionRuns(signal?: AbortSignal): Promise<DetectionRunRecord[]> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/detections/runs?limit=15`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })
  return handleResponse<DetectionRunRecord[]>(resp)
}

// --- Alerts ---

export async function fetchAlertDashboard(
  days = 7,
  signal?: AbortSignal,
): Promise<AlertDashboardResponse> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/alerts/dashboard?days=${days}`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })
  return handleResponse<AlertDashboardResponse>(resp)
}

export interface AlertQueryParams {
  page?: number
  pageSize?: number
  severity?: string
  status?: string
  assignedTo?: string
  search?: string
  sinceHours?: number
  sortBy?: string
  sortDir?: 'asc' | 'desc'
}

export async function fetchAlerts(
  params: AlertQueryParams = {},
  signal?: AbortSignal,
): Promise<AlertListResponse> {
  const qs = new URLSearchParams()
  qs.set('page', String(params.page ?? 1))
  qs.set('page_size', String(params.pageSize ?? 25))
  if (params.severity && params.severity !== 'all') qs.set('severity', params.severity)
  if (params.status && params.status !== 'all') qs.set('status', params.status)
  if (params.assignedTo && params.assignedTo !== 'all') qs.set('assigned_to', params.assignedTo)
  if (params.search?.trim()) qs.set('search', params.search.trim())
  if (params.sinceHours) qs.set('since_hours', String(params.sinceHours))
  if (params.sortBy) qs.set('sort_by', params.sortBy)
  if (params.sortDir) qs.set('sort_dir', params.sortDir)

  const resp = await fetch(`${env.apiBaseUrl}/api/v1/alerts?${qs.toString()}`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })
  return handleResponse<AlertListResponse>(resp)
}

export async function fetchAlertDetail(
  alertRef: string,
  signal?: AbortSignal,
): Promise<AlertDetailRecord> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/alerts/${encodeURIComponent(alertRef)}`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })
  return handleResponse<AlertDetailRecord>(resp)
}

export async function updateAlertStatus(
  alertRef: string,
  status: ManagedAlertStatus,
  reason = '',
): Promise<AlertSummaryRecord> {
  const resp = await fetch(
    `${env.apiBaseUrl}/api/v1/alerts/${encodeURIComponent(alertRef)}/status`,
    {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        ...csrfHeaders(),
      },
      body: JSON.stringify({ status, reason }),
    },
  )
  return handleResponse<AlertSummaryRecord>(resp)
}

export async function assignAlert(
  alertRef: string,
  userId: string | null,
): Promise<AlertSummaryRecord> {
  const resp = await fetch(
    `${env.apiBaseUrl}/api/v1/alerts/${encodeURIComponent(alertRef)}/assign`,
    {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        ...csrfHeaders(),
      },
      body: JSON.stringify({ user_id: userId }),
    },
  )
  return handleResponse<AlertSummaryRecord>(resp)
}

export async function addAlertNote(
  alertRef: string,
  content: string,
): Promise<AlertNoteRecord> {
  const resp = await fetch(
    `${env.apiBaseUrl}/api/v1/alerts/${encodeURIComponent(alertRef)}/notes`,
    {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        ...csrfHeaders(),
      },
      body: JSON.stringify({ content }),
    },
  )
  return handleResponse<AlertNoteRecord>(resp)
}

export async function fetchAssignableUsers(
  signal?: AbortSignal,
): Promise<AssignableUserRecord[]> {
  const resp = await fetch(`${env.apiBaseUrl}/api/v1/alerts/assignable-users`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })
  return handleResponse<AssignableUserRecord[]>(resp)
}
