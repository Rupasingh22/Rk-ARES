import { env } from '../lib/env'
import type {
  BatchIngestResponse,
  EventListResponse,
  EventSummaryResponse,
} from '../types/events'
import { AuthApiError } from './authApi'

const CSRF_COOKIE_NAME = 'rk_ares_csrf'
const CSRF_HEADER_NAME = 'X-CSRF-Token'

function readCsrfCookie(): string {
  if (typeof document === 'undefined') return ''
  const target = `${CSRF_COOKIE_NAME}=`
  for (const part of document.cookie.split(';')) {
    const trimmed = part.trim()
    if (trimmed.startsWith(target)) {
      return decodeURIComponent(trimmed.slice(target.length))
    }
  }
  return ''
}

async function handleResponse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    let message = `Request failed with status ${response.status}`
    try {
      const body = (await response.json()) as { error?: { message?: string } }
      if (body.error?.message) message = body.error.message
    } catch {
      // keep fallback message
    }
    throw new AuthApiError(message, response.status)
  }
  return (await response.json()) as T
}

export interface EventQueryParams {
  page?: number
  pageSize?: number
  severity?: string
  source?: string
  category?: string
  search?: string
  sinceHours?: number
}

export async function fetchEvents(
  params: EventQueryParams,
  signal?: AbortSignal,
): Promise<EventListResponse> {
  const qs = new URLSearchParams()
  qs.set('page', String(params.page ?? 1))
  qs.set('page_size', String(params.pageSize ?? 15))
  if (params.severity && params.severity !== 'all') qs.set('severity', params.severity)
  if (params.source && params.source !== 'all') qs.set('source', params.source)
  if (params.category && params.category !== 'all') qs.set('category', params.category)
  if (params.search && params.search.trim()) qs.set('search', params.search.trim())
  if (params.sinceHours) qs.set('since_hours', String(params.sinceHours))

  const response = await fetch(`${env.apiBaseUrl}/api/v1/events?${qs.toString()}`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })
  return handleResponse<EventListResponse>(response)
}

export async function fetchEventSummary(signal?: AbortSignal): Promise<EventSummaryResponse> {
  const response = await fetch(`${env.apiBaseUrl}/api/v1/events/summary`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })
  return handleResponse<EventSummaryResponse>(response)
}

export async function generateSyntheticEvents(count = 10): Promise<BatchIngestResponse> {
  const csrf = readCsrfCookie()
  const response = await fetch(`${env.apiBaseUrl}/api/v1/events/generate-synthetic`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...(csrf ? { [CSRF_HEADER_NAME]: csrf } : {}),
    },
    body: JSON.stringify({ count }),
  })
  return handleResponse<BatchIngestResponse>(response)
}
