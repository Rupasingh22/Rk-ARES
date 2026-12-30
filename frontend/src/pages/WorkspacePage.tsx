import { useEffect, useState } from 'react'
import { BellRing, Bookmark, CheckSquare, FolderKanban, ListChecks } from 'lucide-react'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { ErrorState } from '../components/ui/ErrorState'
import { LoadingSkeleton } from '../components/ui/LoadingSkeleton'
import { MetricCard } from '../components/ui/MetricCard'
import { fetchWorkspace } from '../services/phase8Api'
import type { WorkspaceResponse } from '../types/phase8'

export function WorkspacePage() {
  const [data, setData] = useState<WorkspaceResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const ctrl = new AbortController()
    fetchWorkspace(ctrl.signal)
      .then(setData)
      .catch((err) => {
        if (ctrl.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Failed to load workspace')
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false)
      })
    return () => ctrl.abort()
  }, [])

  return (
    <div className="space-y-6">
      <PageHeader
        title="SOC Analyst Workspace"
        description="Personalized, permission-aware queue of your assigned alerts, incidents, pending approvals, saved hunts, and notes."
      />

      {error && <ErrorState description={error} />}
      {loading && !data && <LoadingSkeleton className="h-48 w-full" />}

      {data && (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
            <MetricCard label="My Alerts" value={data.counts.my_alerts} timeRangeLabel="Assigned" icon={BellRing} />
            <MetricCard label="My Incidents" value={data.counts.my_incidents} timeRangeLabel="Assigned" icon={FolderKanban} />
            <MetricCard label="Pending Approvals" value={data.counts.pending_approvals} timeRangeLabel="Tenant queue" icon={CheckSquare} accentClass="text-amber-300 bg-amber-500/10 border-amber-500/20" />
            <MetricCard label="Saved Hunts" value={data.counts.saved_queries} timeRangeLabel="Available" icon={Bookmark} accentClass="text-emerald-300 bg-emerald-500/10 border-emerald-500/20" />
            <MetricCard label="Priority Tasks" value={data.counts.high_priority_tasks} timeRangeLabel="Actionable" icon={ListChecks} accentClass="text-rose-300 bg-rose-500/10 border-rose-500/20" />
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <div className="soc-panel p-4">
              <h3 className="mb-3 text-sm font-semibold text-slate-200">High-Priority Tasks</h3>
              {data.high_priority_tasks.length === 0 ? (
                <p className="text-xs text-slate-500">No high-priority tasks right now.</p>
              ) : (
                <ul className="space-y-2 text-xs">
                  {data.high_priority_tasks.map((t) => (
                    <li key={t.id} className="flex items-center justify-between gap-2 border-b border-border-subtle pb-1.5">
                      <Link to={t.link} className="truncate font-medium text-emerald-300 hover:underline">{t.title}</Link>
                      <span className="shrink-0 text-[10px] uppercase text-slate-400">{t.severity}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="soc-panel p-4">
              <h3 className="mb-3 text-sm font-semibold text-slate-200">My Assigned Alerts</h3>
              {data.my_alerts.length === 0 ? (
                <p className="text-xs text-slate-500">No alerts assigned to you.</p>
              ) : (
                <ul className="space-y-2 text-xs">
                  {data.my_alerts.map((a) => (
                    <li key={a.id} className="flex items-center justify-between gap-2 border-b border-border-subtle pb-1.5">
                      <Link to={`/alerts/${a.alert_code}`} className="truncate text-slate-200 hover:text-emerald-300">
                        <span className="font-mono text-emerald-300">{a.alert_code}</span> — {a.title}
                      </Link>
                      <span className="shrink-0 uppercase text-slate-400">{a.status}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="soc-panel p-4">
              <h3 className="mb-3 text-sm font-semibold text-slate-200">My Assigned Incidents</h3>
              {data.my_incidents.length === 0 ? (
                <p className="text-xs text-slate-500">No incidents assigned to you.</p>
              ) : (
                <ul className="space-y-2 text-xs">
                  {data.my_incidents.map((i) => (
                    <li key={i.id} className="flex items-center justify-between gap-2 border-b border-border-subtle pb-1.5">
                      <Link to={`/incidents/${i.incident_code}`} className="truncate text-slate-200 hover:text-emerald-300">
                        <span className="font-mono text-emerald-300">{i.incident_code}</span> — {i.title}
                      </Link>
                      <span className="shrink-0 uppercase text-slate-400">{i.status}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="soc-panel p-4">
              <h3 className="mb-3 text-sm font-semibold text-slate-200">Saved Hunting Queries & Notes</h3>
              <ul className="space-y-2 text-xs">
                {data.saved_queries.map((q) => (
                  <li key={q.id} className="flex items-center justify-between border-b border-border-subtle pb-1.5">
                    <Link to="/hunting" className="text-emerald-300 hover:underline">{q.name}</Link>
                    <span className="text-[10px] uppercase text-slate-500">{q.target_type}</span>
                  </li>
                ))}
                {data.saved_queries.length === 0 && (
                  <li className="text-slate-500">No saved hunting queries yet.</li>
                )}
              </ul>
              {data.analyst_notes.length > 0 && (
                <>
                  <h4 className="mb-2 mt-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400">My Recent Notes</h4>
                  <ul className="space-y-1.5 text-xs">
                    {data.analyst_notes.slice(0, 5).map((n) => (
                      <li key={n.id} className="truncate text-slate-300">
                        <Link to={n.link} className="text-emerald-300 hover:underline">[{n.kind}]</Link> {n.content}
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  )
}
