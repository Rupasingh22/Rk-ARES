import { useEffect, useRef, useState } from 'react'
import { env } from '../lib/env'

export type StreamStatus = 'connecting' | 'connected' | 'reconnecting' | 'offline'

export interface LiveSocEvent {
  id: string
  type: string
  timestamp: string
  severity: string | null
  data: Record<string, unknown>
}

export function useSocStream(enabled = true) {
  const canStream = enabled && typeof EventSource !== 'undefined'
  const [status, setStatus] = useState<StreamStatus>(canStream ? 'connecting' : 'offline')
  const [events, setEvents] = useState<LiveSocEvent[]>([])
  const retryRef = useRef(0)

  useEffect(() => {
    if (!canStream) {
      return
    }

    let es: EventSource | null = null
    let timer: number | null = null
    let cancelled = false

    const connect = () => {
      if (cancelled) return
      es = new EventSource(`${env.apiBaseUrl}/api/v1/soc/stream`, { withCredentials: true })

      es.addEventListener('connected', () => {
        retryRef.current = 0
        setStatus('connected')
      })

      es.addEventListener('heartbeat', () => {
        setStatus('connected')
      })

      const eventTypes = [
        'alert.created',
        'alert.updated',
        'incident.created',
        'incident.updated',
        'approval.requested',
        'approval.decided',
        'soar.execution_updated',
        'risk.high_detected',
        'ai.analysis_completed',
      ]

      for (const evtType of eventTypes) {
        es.addEventListener(evtType, (ev) => {
          try {
            const parsed = JSON.parse((ev as MessageEvent<string>).data) as LiveSocEvent
            setEvents((prev) => [parsed, ...prev].slice(0, 20))
          } catch {
            // ignore malformed frame
          }
        })
      }

      es.onerror = () => {
        es?.close()
        if (cancelled) return
        setStatus('reconnecting')
        const delay = Math.min(30000, 1500 * Math.pow(2, retryRef.current))
        retryRef.current += 1
        timer = window.setTimeout(connect, delay)
      }
    }

    connect()

    return () => {
      cancelled = true
      if (timer !== null) window.clearTimeout(timer)
      es?.close()
    }
  }, [canStream])

  return { status: canStream ? status : 'offline', events }
}
