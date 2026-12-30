import { env } from '../lib/env'
import type {
  ApiErrorEnvelope,
  AuthenticatedUser,
  LoginPayload,
  RegisterPayload,
  RegisterResponse,
} from '../types/auth'

const CSRF_COOKIE_NAME = 'rk_ares_csrf'
const CSRF_HEADER_NAME = 'X-CSRF-Token'

export class AuthApiError extends Error {
  readonly status: number
  readonly correlationId?: string

  constructor(message: string, status: number, correlationId?: string) {
    super(message)
    this.name = 'AuthApiError'
    this.status = status
    this.correlationId = correlationId
  }
}

function readCookie(name: string): string {
  if (typeof document === 'undefined') return ''
  const target = `${name}=`
  const parts = document.cookie.split(';')
  for (const rawPart of parts) {
    const part = rawPart.trim()
    if (part.startsWith(target)) {
      return decodeURIComponent(part.slice(target.length))
    }
  }
  return ''
}

async function parseError(response: Response): Promise<AuthApiError> {
  try {
    const body = (await response.json()) as ApiErrorEnvelope
    const baseMessage = body.error?.message || `Request failed with status ${response.status}`
    const details = body.error?.details
    if (Array.isArray(details) && details.length > 0) {
      const formatted = details
        .map((item) => {
          const field = Array.isArray(item.loc) ? String(item.loc[item.loc.length - 1] ?? '') : ''
          const msg = item.msg || 'Invalid value'
          return field ? `${field.replaceAll('_', ' ')}: ${msg}` : msg
        })
        .join('; ')
      return new AuthApiError(
        `${baseMessage} (${formatted})`,
        response.status,
        body.error?.correlation_id,
      )
    }
    return new AuthApiError(baseMessage, response.status, body.error?.correlation_id)
  } catch {
    return new AuthApiError(`Request failed with status ${response.status}`, response.status)
  }
}

export async function loginRequest(payload: LoginPayload): Promise<AuthenticatedUser> {
  const response = await fetch(`${env.apiBaseUrl}/api/v1/auth/login`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(payload),
  })

  if (!response.ok) {
    throw await parseError(response)
  }
  return (await response.json()) as AuthenticatedUser
}

export async function registerRequest(payload: RegisterPayload): Promise<RegisterResponse> {
  const response = await fetch(`${env.apiBaseUrl}/api/v1/auth/register`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(payload),
  })

  if (!response.ok) {
    throw await parseError(response)
  }
  return (await response.json()) as RegisterResponse
}

export async function logoutRequest(): Promise<void> {
  const csrfToken = readCookie(CSRF_COOKIE_NAME)
  const response = await fetch(`${env.apiBaseUrl}/api/v1/auth/logout`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      Accept: 'application/json',
      ...(csrfToken ? { [CSRF_HEADER_NAME]: csrfToken } : {}),
    },
  })

  if (!response.ok && response.status !== 401) {
    throw await parseError(response)
  }
}

export async function fetchCurrentUser(signal?: AbortSignal): Promise<AuthenticatedUser> {
  const response = await fetch(`${env.apiBaseUrl}/api/v1/auth/me`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal,
  })

  if (!response.ok) {
    throw await parseError(response)
  }
  return (await response.json()) as AuthenticatedUser
}
