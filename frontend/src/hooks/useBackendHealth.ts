import { useCallback, useEffect, useState } from 'react'
import { fetchHealth, type HealthResponse } from '../services/api'
import type { BackendConnectionState } from '../types/security'

export interface UseBackendHealthResult {
  state: BackendConnectionState
  health: HealthResponse | null
  error: string | null
  refresh: () => void
}

export function useBackendHealth(): UseBackendHealthResult {
  const [state, setState] = useState<BackendConnectionState>('checking')
  const [health, setHealth] = useState<HealthResponse | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [trigger, setTrigger] = useState(0)

  const refresh = useCallback(() => {
    setState('checking')
    setError(null)
    setTrigger((count) => count + 1)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    fetchHealth(controller.signal)
      .then((data) => {
        if (controller.signal.aborted) return
        setHealth(data)
        setError(null)
        setState('connected')
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return
        setHealth(null)
        setError(err instanceof Error ? err.message : 'Backend unavailable')
        setState('disconnected')
      })
    return () => controller.abort()
  }, [trigger])

  return { state, health, error, refresh }
}
