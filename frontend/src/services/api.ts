import { env } from '../lib/env'

export interface HealthResponse {
  status: string
  service: string
  version: string
  environment: string
  timestamp: string
}

export async function fetchHealth(signal?: AbortSignal): Promise<HealthResponse> {
  const url = `${env.apiBaseUrl}/api/v1/health`
  const response = await fetch(url, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  })

  if (!response.ok) {
    throw new Error(`Health check failed with status ${response.status}`)
  }

  return (await response.json()) as HealthResponse
}
