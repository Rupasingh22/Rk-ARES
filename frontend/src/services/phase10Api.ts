import { env } from '../lib/env'
import type { ApiErrorEnvelope } from '../types/auth'
import type {
  DiscoveryCandidateRecord,
  ExposureScoreRecord,
  ManagedAssetRecord,
  PostureDashboardResponse,
  RemediationTaskRecord,
  RiskAcceptanceRecord,
  SecurityControlRecord,
  VulnerabilityRecord,
} from '../types/phase10'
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

// --- Posture ---
export const fetchPosture = (signal?: AbortSignal) =>
  apiGet<PostureDashboardResponse>('/api/v1/posture', signal)

// --- Assets & Discovery ---
export const fetchAssets = (params: { search?: string; asset_type?: string } = {}, signal?: AbortSignal) => {
  const qs = new URLSearchParams({ page_size: '50' })
  if (params.search?.trim()) qs.set('search', params.search.trim())
  if (params.asset_type && params.asset_type !== 'all') qs.set('asset_type', params.asset_type)
  return apiGet<{ items: ManagedAssetRecord[]; total: number }>(`/api/v1/assets?${qs.toString()}`, signal)
}

export const createAsset = (payload: {
  name: string
  asset_type: string
  hostname?: string
  ip_address?: string
  criticality: string
  external_exposure?: boolean
}) => apiSend<ManagedAssetRecord>('POST', '/api/v1/assets', payload)

export const fetchAssetDetail = (ref: string, signal?: AbortSignal) =>
  apiGet<{
    asset: ManagedAssetRecord
    vulnerabilities: Array<{ id: string; vuln_code: string; cve_id: string | null; title: string; severity: string; status: string }>
    alerts: Array<{ id: string; alert_code: string; title: string; severity: string; status: string }>
    observations: Array<{ id: string; source_type: string; observed_hostname: string | null; observed_ip: string | null; observed_at: string | null }>
  }>(`/api/v1/assets/${encodeURIComponent(ref)}`, signal)

export const runPassiveDiscovery = () =>
  apiSend<{ candidates_created: number; candidates_updated: number }>('POST', '/api/v1/discovery/scan-passive')

export const fetchDiscoveryCandidates = (signal?: AbortSignal) =>
  apiGet<DiscoveryCandidateRecord[]>('/api/v1/discovery/candidates', signal)

export const reviewDiscoveryCandidate = (id: string, decision: 'approve' | 'reject') =>
  apiSend<{ candidate_id: string; status: string; asset_id: string | null }>(
    'POST',
    `/api/v1/discovery/candidates/${encodeURIComponent(id)}/review`,
    { decision },
  )

// --- Vulnerabilities ---
export const fetchVulnProviderStatus = (signal?: AbortSignal) =>
  apiGet<{ provider: string; configured: boolean; external_enabled: boolean; note: string }>(
    '/api/v1/vulnerabilities/provider-status',
    signal,
  )

export const fetchVulnerabilities = (params: { search?: string; severity?: string } = {}, signal?: AbortSignal) => {
  const qs = new URLSearchParams({ page_size: '50' })
  if (params.search?.trim()) qs.set('search', params.search.trim())
  if (params.severity && params.severity !== 'all') qs.set('severity', params.severity)
  return apiGet<{ items: VulnerabilityRecord[]; total: number }>(`/api/v1/vulnerabilities?${qs.toString()}`, signal)
}

export const createVulnerability = (payload: {
  title: string
  severity: string
  cve_id?: string
  cvss_score?: string
  description?: string
  known_exploited?: boolean
  asset_ids?: string[]
}) => apiSend<VulnerabilityRecord>('POST', '/api/v1/vulnerabilities', payload)

export const fetchVulnerabilityDetail = (ref: string, signal?: AbortSignal) =>
  apiGet<{
    vulnerability: VulnerabilityRecord
    assets: Array<{ id: string; asset_ref: string; name: string; criticality: string }>
    history: Array<{ id: string; actor_email: string | null; action: string; from_status: string | null; to_status: string | null; detail: string; created_at: string | null }>
  }>(`/api/v1/vulnerabilities/${encodeURIComponent(ref)}`, signal)

export const updateVulnerabilityStatus = (ref: string, status: string, detail = '') =>
  apiSend<VulnerabilityRecord>('POST', `/api/v1/vulnerabilities/${encodeURIComponent(ref)}/status`, { status, detail })

// --- Exposure ---
export const fetchExposureScores = (signal?: AbortSignal) =>
  apiGet<ExposureScoreRecord[]>('/api/v1/exposure', signal)

export const recalculateAllExposure = () =>
  apiSend<{ assets_scored: number }>('POST', '/api/v1/exposure/recalculate')

// --- Remediation ---
export const fetchRemediationTasks = (status?: string, signal?: AbortSignal) => {
  const qs = status && status !== 'all' ? `?status=${encodeURIComponent(status)}` : ''
  return apiGet<RemediationTaskRecord[]>(`/api/v1/remediation${qs}`, signal)
}

export const createRemediationTask = (payload: {
  title: string
  priority: string
  assigned_to_email?: string
  due_date?: string
}) => apiSend<{ id: string; task_code: string; title: string; status: string }>('POST', '/api/v1/remediation', payload)

export const verifyRemediationTask = (id: string, evidence: string) =>
  apiSend<{ id: string; status: string }>('POST', `/api/v1/remediation/${encodeURIComponent(id)}/verify`, { evidence })

// --- Risk Acceptance ---
export const fetchRiskAcceptances = (signal?: AbortSignal) =>
  apiGet<RiskAcceptanceRecord[]>('/api/v1/risk-acceptance', signal)

export const createRiskAcceptance = (payload: {
  title: string
  business_justification: string
  compensating_controls?: string
  risk_owner_email: string
  expires_days: number
}) => apiSend<RiskAcceptanceRecord>('POST', '/api/v1/risk-acceptance', payload)

export const decideRiskAcceptance = (id: string, decision: 'approve' | 'reject' | 'revoke', reason = '') =>
  apiSend<RiskAcceptanceRecord>('POST', `/api/v1/risk-acceptance/${encodeURIComponent(id)}/decide`, { decision, reason })

// --- Controls ---
export const fetchControls = (signal?: AbortSignal) =>
  apiGet<SecurityControlRecord[]>('/api/v1/controls', signal)

export const bootstrapControls = () =>
  apiSend<{ frameworks_created: number; controls_created: number }>('POST', '/api/v1/controls/bootstrap')

export const assessControl = (id: string, status: string, notes = '', evidence_refs: string[] = []) =>
  apiSend<{ id: string; control_ref: string; implementation_status: string }>(
    'POST',
    `/api/v1/controls/${encodeURIComponent(id)}/assess`,
    { status, notes, evidence_refs },
  )
