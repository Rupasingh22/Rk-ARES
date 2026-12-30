import { useEffect, useState } from 'react'
import { ChevronDown, ChevronRight, Clock, ExternalLink } from 'lucide-react'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { LoadingSkeleton } from '../components/ui/LoadingSkeleton'
import { fetchUnifiedTimeline } from '../services/phase8Api'
import type { TimelineResponse } from '../types/phase8'

const TYPE_OPTIONS = [
  { id: '', label: 'All event types' },
  { id: 'security_event', label: 'Security Events' },
  { id: 'detection_run', label: 'Detection Runs' },
  { id: 'alert_created', label: 'Alerts Created' },
  { id: 'alert_change', label: 'Alert Changes' },
  { id: 'ai_analysis', label: 'AI Analysis' },
  { id: 'risk_change', label: 'Risk Changes' },
  { id: 'incident_update', label: 'Incident Updates' },
  { id: 'analyst_note', label: 'Analyst Notes' },
  { id: 'approval_decision', label: 'Approval Decisions' },
  { id: 'soar_execution', label: 'SOAR Execution' },
]

export function TimelinePage() {
  const [eventType, setEventType] = useState('')
  const [severity, setSeverity] = useState('all')
  const [entity, setEntity] = useState('')
  const [incidentId, setIncidentId] = useState('')
  const [page, setPage] = useState(1)
  const [data, setData] = useState<TimelineResponse | null>(null)
  const [expanded, setExpanded] = useState<Record<string, boolean>>({})
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const ctrl = new AbortController()
    fetchUnifiedTimeline(
      {
        event_types: eventType || undefined,
        severity: severity !== 'all' ? severity : undefined,
        entity: entity || undefined,
        incident_id: incidentId || undefined,
        page,
      },
      ctrl.signal,
    )
      .then((res) => {
        setData(res)
        setError(null)
      })
      .catch((err) => {
        if (ctrl.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Failed to load timeline')
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false)
      })
    return () => ctrl.abort()
  }, [eventType, severity, entity, incidentId, page])

  const toggle = (id: string) => setExpanded((prev) => ({ ...prev, [id]: !prev[id] }))

  return (
    <div className="space-y-6">
      <PageHeader
        title="Unified Security Timeline"
        description="Chronological investigation view across events, detections, alerts, AI analysis, risk changes, incidents, approvals, and SOAR actions."
      />

      <div className="soc-panel flex flex-wrap items-center gap-3 p-4">
        <select
          value={eventType}
          onChange={(e) => {
            setEventType(e.target.value)
            setPage(1)
          }}
          className="rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200"
        >
          {TYPE_OPTIONS.map((t) => (
            <option key={t.id} value={t.id}>{t.label}</option>
          ))}
        </select>
        <select
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value)
            setPage(1)
          }}
          className="rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200"
        >
          <option value="all">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <input
          type="text"
          value={entity}
          onChange={(e) => {
            setEntity(e.target.value)
            setPage(1)
          }}
          placeholder="Filter by IP, host, user..."
          className="rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200"
        />
        <input
          type="text"
          value={incidentId}
          onChange={(e) => {
            setIncidentId(e.target.value)
            setPage(1)
          }}
          placeholder="Incident ID / code..."
          className="rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200"
        />
      </div>

      {error && <ErrorState description={error} />}
      {loading && !data && <LoadingSkeleton className="h-48 w-full" />}

      {data && data.items.length === 0 && (
        <EmptyState icon={Clock} title="No timeline entries found" description="No records matched your current filters." />
      )}

      {data && data.items.length > 0 && (
        <div className="soc-panel divide-y divide-border-subtle">
          {data.items.map((item) => {
            const isOpen = Boolean(expanded[item.id])
            return (
              <div key={item.id} className="p-4">
                <div className="flex items-start justify-between gap-3">
                  <button
                    type="button"
                    onClick={() => toggle(item.id)}
                    className="flex min-w-0 flex-1 items-start gap-2 text-left"
                  >
                    {isOpen ? (
                      <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                    ) : (
                      <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" />
                    )}
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded bg-obsidian-800 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-emerald-300">
                          {item.type.replace(/_/g, ' ')}
                        </span>
                        <span className="text-xs font-semibold text-slate-200">{item.title}</span>
                        <span className="text-[11px] uppercase text-slate-500">{item.severity}</span>
                      </div>
                      <p className="mt-1 text-xs text-slate-400">{item.summary}</p>
                    </div>
                  </button>
                  <div className="shrink-0 text-right text-[11px] text-slate-500">
                    <div>{new Date(item.timestamp).toLocaleString()}</div>
                    <Link to={item.link} className="mt-1 inline-flex items-center gap-1 text-emerald-300 hover:underline">
                      Open <ExternalLink className="h-3 w-3" />
                    </Link>
                  </div>
                </div>
                {isOpen && (
                  <pre className="mt-3 overflow-x-auto rounded border border-border-subtle bg-obsidian-950/70 p-3 font-mono text-[11px] text-slate-300">
                    {JSON.stringify(item.details, null, 2)}
                  </pre>
                )}
              </div>
            )
          })}
        </div>
      )}

      {data && data.total > data.page_size && (
        <div className="flex items-center justify-between text-xs text-slate-400">
          <span>
            Showing page {data.page} ({data.total} total entries)
          </span>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => p - 1)}
              className="rounded border border-border-default px-3 py-1 disabled:opacity-40"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={page * data.page_size >= data.total}
              onClick={() => setPage((p) => p + 1)}
              className="rounded border border-border-default px-3 py-1 disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
