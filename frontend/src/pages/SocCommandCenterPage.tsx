import { useEffect, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  CheckSquare,
  Clock,
  Database,
  Flame,
  FolderKanban,
  Gauge,
  Radio,
  ShieldCheck,
  Workflow,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { LoadingSkeleton } from '../components/ui/LoadingSkeleton'
import { MetricCard } from '../components/ui/MetricCard'
import { useSocStream } from '../hooks/useSocStream'
import { fetchSocSummary } from '../services/phase8Api'
import type { SocSummaryResponse } from '../types/phase8'

const TIME_RANGES = [
  { id: '1h', label: '1H' },
  { id: '24h', label: '24H' },
  { id: '7d', label: '7D' },
  { id: '30d', label: '30D' },
  { id: 'custom', label: 'Custom' },
]

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#f43f5e',
  high: '#f59e0b',
  medium: '#38bdf8',
  low: '#10b981',
  info: '#64748b',
}

function fmtMinutes(val: number | null): string {
  if (val === null) return '—'
  if (val < 60) return `${val}m`
  return `${(val / 60).toFixed(1)}h`
}

export function SocCommandCenterPage() {
  const [range, setRange] = useState('7d')
  const [customStart, setCustomStart] = useState('')
  const [customEnd, setCustomEnd] = useState('')
  const [data, setData] = useState<SocSummaryResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const { status: streamStatus, events: liveEvents } = useSocStream(true)

  useEffect(() => {
    if (range === 'custom' && (!customStart || !customEnd)) return
    const ctrl = new AbortController()
    fetchSocSummary(
      range === 'custom'
        ? { range, start: new Date(customStart).toISOString(), end: new Date(customEnd).toISOString() }
        : { range },
      ctrl.signal,
    )
      .then((res) => {
        setData(res)
        setError(null)
      })
      .catch((err) => {
        if (ctrl.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Failed to load SOC telemetry')
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false)
      })
    return () => ctrl.abort()
  }, [range, customStart, customEnd])

  const rangeLabel = range === 'custom' ? 'Custom range' : `Last ${range}`

  return (
    <div className="space-y-6">
      <PageHeader
        title="SOC Command Center"
        description="Real-time, database-backed security operations telemetry, response KPIs, and threat activity."
        badges={
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
            <Radio className="h-3 w-3" />
            Live Stream: {streamStatus}
          </span>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-lg border border-border-default bg-obsidian-900 p-0.5">
              {TIME_RANGES.map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setRange(opt.id)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                    range === opt.id
                      ? 'bg-emerald-500/20 text-emerald-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
            {range === 'custom' && (
              <div className="flex items-center gap-1.5">
                <input
                  type="datetime-local"
                  value={customStart}
                  onChange={(e) => setCustomStart(e.target.value)}
                  className="rounded-md border border-border-default bg-obsidian-900 px-2 py-1 text-xs text-slate-200"
                />
                <span className="text-xs text-slate-500">to</span>
                <input
                  type="datetime-local"
                  value={customEnd}
                  onChange={(e) => setCustomEnd(e.target.value)}
                  className="rounded-md border border-border-default bg-obsidian-900 px-2 py-1 text-xs text-slate-200"
                />
              </div>
            )}
          </div>
        }
      />

      {error && <ErrorState description={error} onRetry={() => setRange((r) => r)} />}
      {loading && !data && <LoadingSkeleton className="h-48 w-full" />}

      {data && (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard label="Total Security Events" value={data.kpis.total_events} timeRangeLabel={rangeLabel} icon={Database} accentClass="text-emerald-300 bg-emerald-500/10 border-emerald-500/20" />
            <MetricCard label="Active Security Alerts" value={data.kpis.active_alerts} timeRangeLabel={rangeLabel} icon={AlertTriangle} accentClass="text-amber-300 bg-amber-500/10 border-amber-500/20" />
            <MetricCard label="Critical Alerts" value={data.kpis.critical_alerts} timeRangeLabel={rangeLabel} icon={Flame} accentClass="text-rose-300 bg-rose-500/10 border-rose-500/20" />
            <MetricCard label="Open Incidents" value={data.kpis.open_incidents} timeRangeLabel={rangeLabel} icon={FolderKanban} />
            <MetricCard label="Active Investigations" value={data.kpis.active_investigations} timeRangeLabel={rangeLabel} icon={Activity} />
            <MetricCard label="Pending Approvals" value={data.kpis.pending_approvals} timeRangeLabel="Current queue" icon={CheckSquare} accentClass="text-amber-300 bg-amber-500/10 border-amber-500/20" />
            <MetricCard label="High-Risk Entities" value={data.kpis.high_risk_entities} timeRangeLabel="Score ≥ 70" icon={Gauge} accentClass="text-rose-300 bg-rose-500/10 border-rose-500/20" />
            <MetricCard label="Active Playbooks" value={data.kpis.active_playbooks} timeRangeLabel="Enabled" icon={Workflow} accentClass="text-emerald-300 bg-emerald-500/10 border-emerald-500/20" />
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
            <MetricCard
              label="MTTD"
              value={fmtMinutes(data.kpis.mttd_minutes)}
              timeRangeLabel={rangeLabel}
              icon={Clock}
              helperText={data.kpis.mttd_minutes === null ? 'Insufficient data' : 'Avg detect lag'}
            />
            <MetricCard
              label="MTTR (Ack)"
              value={fmtMinutes(data.kpis.mttr_minutes)}
              timeRangeLabel={rangeLabel}
              icon={Clock}
              helperText={data.kpis.mttr_minutes === null ? 'Insufficient data' : 'Avg ack time'}
            />
            <MetricCard
              label="Mean Time to Resolve"
              value={fmtMinutes(data.kpis.mttr_resolve_minutes)}
              timeRangeLabel={rangeLabel}
              icon={Clock}
              helperText={data.kpis.mttr_resolve_minutes === null ? 'Insufficient data' : 'Avg resolution'}
            />
            <MetricCard
              label="Alert→Incident Rate"
              value={data.kpis.alert_to_incident_rate === null ? '—' : `${data.kpis.alert_to_incident_rate}%`}
              timeRangeLabel={rangeLabel}
              icon={FolderKanban}
              helperText={data.kpis.alert_to_incident_rate === null ? 'No alerts' : 'Escalation ratio'}
            />
            <MetricCard
              label="Response Success"
              value={data.kpis.response_success_rate === null ? '—' : `${data.kpis.response_success_rate}%`}
              timeRangeLabel={rangeLabel}
              icon={ShieldCheck}
              accentClass="text-emerald-300 bg-emerald-500/10 border-emerald-500/20"
              helperText={data.kpis.response_success_rate === null ? 'No actions' : 'Terminal actions'}
            />
          </div>

          {!data.has_data ? (
            <EmptyState
              title="No security activity in this time window"
              description="Ingest events, run detections, or widen the date range to populate SOC Command Center analytics. No synthetic or fabricated metrics are displayed."
            />
          ) : (
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
              <div className="soc-panel p-4">
                <h3 className="mb-3 text-sm font-semibold text-slate-200">Security Event Activity Over Time</h3>
                {data.charts.event_activity.length === 0 ? (
                  <EmptyState title="No events in window" description="No normalized events matched the selected time range." />
                ) : (
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={data.charts.event_activity}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
                        <XAxis dataKey="bucket" stroke="#94a3b8" fontSize={11} />
                        <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                        <Tooltip contentStyle={{ backgroundColor: '#111827', borderColor: '#374151', color: '#e2e8f0' }} />
                        <Area type="monotone" dataKey="count" stroke="#10b981" fill="#10b981" fillOpacity={0.2} />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                )}
              </div>

              <div className="soc-panel p-4">
                <h3 className="mb-3 text-sm font-semibold text-slate-200">Alert Severity Distribution</h3>
                <div className="h-64">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={data.charts.alert_severity}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
                      <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                      <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                      <Tooltip contentStyle={{ backgroundColor: '#111827', borderColor: '#374151', color: '#e2e8f0' }} />
                      <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                        {data.charts.alert_severity.map((entry) => (
                          <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] ?? '#10b981'} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="soc-panel p-4">
                <h3 className="mb-3 text-sm font-semibold text-slate-200">Risk Score Trends</h3>
                {data.charts.risk_trends.length === 0 ? (
                  <EmptyState title="No risk scores recorded" description="Risk score calculations will appear here as alerts are scored." />
                ) : (
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <LineChart data={data.charts.risk_trends}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
                        <XAxis dataKey="bucket" stroke="#94a3b8" fontSize={11} />
                        <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={11} />
                        <Tooltip contentStyle={{ backgroundColor: '#111827', borderColor: '#374151', color: '#e2e8f0' }} />
                        <Line type="monotone" dataKey="avg_score" name="Avg Score" stroke="#10b981" strokeWidth={2} />
                        <Line type="monotone" dataKey="max_score" name="Max Score" stroke="#f59e0b" strokeWidth={1.5} strokeDasharray="4 4" />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                )}
              </div>

              <div className="soc-panel p-4">
                <h3 className="mb-3 text-sm font-semibold text-slate-200">Detection Rule Activity</h3>
                {data.charts.rule_activity.length === 0 ? (
                  <EmptyState title="No rule triggers" description="No detection rules triggered alerts in this window." />
                ) : (
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={data.charts.rule_activity} layout="vertical">
                        <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
                        <XAxis type="number" stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                        <YAxis type="category" dataKey="name" stroke="#94a3b8" fontSize={11} width={140} />
                        <Tooltip contentStyle={{ backgroundColor: '#111827', borderColor: '#374151', color: '#e2e8f0' }} />
                        <Bar dataKey="value" fill="#10b981" radius={[0, 4, 4, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                )}
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
            <div className="soc-panel p-4">
              <h3 className="mb-3 text-sm font-semibold text-slate-200">Incident Lifecycle</h3>
              {data.charts.incident_lifecycle.length === 0 ? (
                <p className="text-xs text-slate-500">No incidents in window.</p>
              ) : (
                <ul className="space-y-2 text-xs">
                  {data.charts.incident_lifecycle.map((item) => (
                    <li key={item.name} className="flex items-center justify-between border-b border-border-subtle pb-1.5">
                      <span className="capitalize text-slate-300">{item.name.replace(/_/g, ' ')}</span>
                      <span className="font-mono font-semibold text-emerald-300">{item.value}</span>
                    </li>
                  ))}
                </ul>
              )}
              <h4 className="mb-2 mt-5 text-xs font-semibold uppercase tracking-wider text-slate-400">Threat Categories</h4>
              {data.charts.threat_categories.length === 0 ? (
                <p className="text-xs text-slate-500">No categorized alerts.</p>
              ) : (
                <ul className="space-y-1.5 text-xs">
                  {data.charts.threat_categories.slice(0, 6).map((c) => (
                    <li key={c.name} className="flex items-center justify-between">
                      <span className="truncate text-slate-300">{c.name}</span>
                      <span className="font-mono text-slate-400">{c.value}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="soc-panel p-4">
              <h3 className="mb-3 text-sm font-semibold text-slate-200">Top Correlated Indicators</h3>
              {data.charts.top_indicators.length === 0 ? (
                <p className="text-xs text-slate-500">No threat indicator matches in window.</p>
              ) : (
                <ul className="space-y-2 text-xs">
                  {data.charts.top_indicators.map((ind) => (
                    <li key={`${ind.indicator_type}-${ind.value}`} className="flex items-center justify-between gap-2 border-b border-border-subtle pb-1.5">
                      <div className="min-w-0">
                        <p className="truncate font-mono text-slate-200">{ind.value}</p>
                        <p className="text-[11px] uppercase text-slate-500">{ind.indicator_type} · {ind.severity}</p>
                      </div>
                      <span className="shrink-0 rounded bg-emerald-500/10 px-2 py-0.5 font-mono text-emerald-300">{ind.match_count}</span>
                    </li>
                  ))}
                </ul>
              )}
              <h4 className="mb-2 mt-5 text-xs font-semibold uppercase tracking-wider text-slate-400">Response Outcomes</h4>
              {data.charts.response_outcomes.length === 0 ? (
                <p className="text-xs text-slate-500">No response actions executed.</p>
              ) : (
                <ul className="space-y-1.5 text-xs">
                  {data.charts.response_outcomes.map((r) => (
                    <li key={r.name} className="flex items-center justify-between">
                      <span className="capitalize text-slate-300">{r.name.replace(/_/g, ' ')}</span>
                      <span className="font-mono text-slate-400">{r.value}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="soc-panel p-4">
              <h3 className="mb-3 text-sm font-semibold text-slate-200">Recent Security Activity</h3>
              {liveEvents.length > 0 && (
                <div className="mb-3 rounded border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1.5 text-[11px] text-emerald-300">
                  {liveEvents.length} live event(s) received in this session.
                </div>
              )}
              {data.recent_activity.length === 0 ? (
                <p className="text-xs text-slate-500">No recent activity in window.</p>
              ) : (
                <ul className="space-y-2.5 text-xs">
                  {data.recent_activity.slice(0, 10).map((item) => (
                    <li key={`${item.kind}-${item.id}`} className="border-b border-border-subtle pb-2">
                      <div className="flex items-center justify-between gap-2">
                        <Link
                          to={item.kind === 'alert' ? `/alerts/${item.code}` : item.kind === 'incident' ? `/incidents/${item.code}` : '/response'}
                          className="truncate font-medium text-emerald-300 hover:underline"
                        >
                          {item.code}
                        </Link>
                        <span className="text-[11px] uppercase text-slate-500">{item.kind}</span>
                      </div>
                      <p className="mt-0.5 truncate text-slate-300">{item.title}</p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          <details className="soc-panel p-4 text-xs">
            <summary className="cursor-pointer font-semibold text-slate-200">
              KPI Calculation Methodology
            </summary>
            <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
              {data.kpi_methodology.map((m) => (
                <div key={m.kpi} className="rounded border border-border-subtle bg-obsidian-950/60 p-3">
                  <p className="font-semibold text-emerald-300">{m.label}</p>
                  <p className="mt-1 font-mono text-[11px] text-slate-400">{m.formula}</p>
                </div>
              ))}
            </div>
          </details>
        </>
      )}
    </div>
  )
}
