import {
  AlertTriangle,
  BellRing,
  CheckCircle2,
  Play,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { ChartContainer } from '../components/charts/ChartContainer'
import { PageHeader } from '../components/layout/PageHeader'
import { DataTable, type ColumnDef } from '../components/tables/DataTable'
import { ErrorState } from '../components/ui/ErrorState'
import { FilterBar } from '../components/ui/FilterBar'
import { MetricCard } from '../components/ui/MetricCard'
import { SearchInput } from '../components/ui/SearchInput'
import { SeverityBadge } from '../components/ui/SeverityBadge'
import { SEVERITY_META, SEVERITY_ORDER } from '../data/fixtures'
import { useAuth } from '../features/auth/useAuth'
import { formatNumber, formatShortTimestamp } from '../lib/format'
import {
  fetchAlertDashboard,
  fetchAlerts,
  runDetectionEngine,
} from '../services/detectionsApi'
import type {
  AlertDashboardResponse,
  AlertSummaryRecord,
  ManagedAlertStatus,
} from '../types/detections'

const ALERT_STATUS_OPTIONS: Array<{ value: ManagedAlertStatus; label: string; badgeClass: string }> = [
  { value: 'new', label: 'New', badgeClass: 'border-sky-500/35 bg-sky-500/15 text-sky-300' },
  {
    value: 'acknowledged',
    label: 'Acknowledged',
    badgeClass: 'border-amber-500/35 bg-amber-500/15 text-amber-300',
  },
  {
    value: 'investigating',
    label: 'Investigating',
    badgeClass: 'border-violet-500/35 bg-violet-500/15 text-violet-300',
  },
  {
    value: 'resolved',
    label: 'Resolved',
    badgeClass: 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300',
  },
  {
    value: 'false_positive',
    label: 'False Positive',
    badgeClass: 'border-slate-500/35 bg-slate-500/15 text-slate-300',
  },
]

export function ManagedAlertStatusBadge({ status }: { status: ManagedAlertStatus }) {
  const meta =
    ALERT_STATUS_OPTIONS.find((item) => item.value === status) ?? ALERT_STATUS_OPTIONS[0]
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-medium whitespace-nowrap ${meta.badgeClass}`}
    >
      {meta.label}
    </span>
  )
}

export function AlertsPage() {
  const navigate = useNavigate()
  const { hasPermission } = useAuth()
  const canRun = hasPermission('detections:run')

  const [dashboard, setDashboard] = useState<AlertDashboardResponse | null>(null)
  const [alerts, setAlerts] = useState<AlertSummaryRecord[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [banner, setBanner] = useState<string | null>(null)
  const [running, setRunning] = useState(false)

  const [search, setSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [statusFilter, setStatusFilter] = useState('all')
  const [sinceHours, setSinceHours] = useState(168)
  const [reloadTick, setReloadTick] = useState(0)

  const refresh = useCallback(() => {
    setLoading(true)
    setError(null)
    setReloadTick((t) => t + 1)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    Promise.all([
      fetchAlertDashboard(7, controller.signal),
      fetchAlerts(
        {
          page: 1,
          pageSize: 50,
          severity: severityFilter,
          status: statusFilter,
          search,
          sinceHours,
        },
        controller.signal,
      ),
    ])
      .then(([dashResp, listResp]) => {
        if (controller.signal.aborted) return
        setDashboard(dashResp)
        setAlerts(listResp.items)
        setTotal(listResp.total)
        setError(null)
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Unable to load alerts')
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [severityFilter, statusFilter, search, sinceHours, reloadTick])

  const handleRunEngine = async () => {
    setRunning(true)
    setError(null)
    try {
      const res = await runDetectionEngine({ lookback_hours: sinceHours })
      setBanner(
        `Evaluated ${res.events_evaluated} event(s) across ${res.rules_evaluated} rule(s): created ${res.alerts_created} alert(s), deduplicated ${res.alerts_deduplicated}.`,
      )
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to run detection engine')
    } finally {
      setRunning(false)
    }
  }

  const severityChartData = SEVERITY_ORDER.map((sev) => ({
    name: SEVERITY_META[sev].label,
    count: dashboard?.by_severity[sev] ?? 0,
    color: SEVERITY_META[sev].color,
  }))

  const columns: ColumnDef<AlertSummaryRecord>[] = [
    {
      key: 'alert_code',
      header: 'Alert ID',
      sortable: true,
      sortValue: (a) => a.alert_code,
      render: (a) => (
        <span className="font-mono text-xs text-accent-emeraldSoft whitespace-nowrap">
          {a.alert_code}
        </span>
      ),
    },
    {
      key: 'title',
      header: 'Alert',
      sortable: true,
      sortValue: (a) => a.title,
      render: (a) => (
        <div>
          <p className="font-medium text-txt-primary">{a.title}</p>
          <p className="text-[11px] text-txt-muted">
            {a.rule_code ?? 'RULE'} · {a.event_count} event(s)
            {a.is_synthetic ? ' · Simulated' : ''}
          </p>
        </div>
      ),
    },
    {
      key: 'severity',
      header: 'Severity',
      sortable: true,
      sortValue: (a) => SEVERITY_ORDER.indexOf(a.severity),
      render: (a) => <SeverityBadge severity={a.severity} />,
    },
    {
      key: 'status',
      header: 'Status',
      sortable: true,
      sortValue: (a) => a.status,
      render: (a) => <ManagedAlertStatusBadge status={a.status} />,
    },
    {
      key: 'assigned_to_email',
      header: 'Assignee',
      render: (a) => (
        <span className="text-xs text-txt-secondary whitespace-nowrap">
          {a.assigned_to_email ?? 'Unassigned'}
        </span>
      ),
    },
    {
      key: 'detected_at',
      header: 'Detected',
      sortable: true,
      sortValue: (a) => a.detected_at,
      render: (a) => (
        <span className="font-mono text-xs text-txt-secondary whitespace-nowrap">
          {formatShortTimestamp(a.detected_at)}
        </span>
      ),
    },
  ]

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Alerts"
        description="Real-time database-backed alert dashboard, severity trends, and analyst triage queue."
        actions={
          <div className="flex items-center gap-2">
            {canRun && (
              <button
                type="button"
                onClick={() => void handleRunEngine()}
                disabled={running}
                className="inline-flex h-9 items-center gap-2 rounded-lg bg-accent-emerald px-3 text-xs font-medium text-graphite-bg hover:bg-accent-emeraldHover disabled:opacity-60"
              >
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                {running ? 'Evaluating…' : 'Run Detection Engine'}
              </button>
            )}
            <button
              type="button"
              onClick={refresh}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-secondary hover:text-txt-primary"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              Refresh
            </button>
          </div>
        }
      />

      {banner && (
        <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          {banner}
        </div>
      )}

      {error && <ErrorState title="Unable to load alerts" description={error} onRetry={refresh} />}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <MetricCard
          label="Total Alerts"
          value={formatNumber(dashboard?.total_alerts ?? 0)}
          timeRangeLabel="All tenant alerts"
          icon={BellRing}
        />
        <MetricCard
          label="Open Alerts"
          value={formatNumber(dashboard?.open_alerts ?? 0)}
          timeRangeLabel="New, ack, investigating"
          icon={AlertTriangle}
        />
        <MetricCard
          label="Critical"
          value={formatNumber(dashboard?.critical_alerts ?? 0)}
          timeRangeLabel="Immediate attention"
          icon={ShieldAlert}
        />
        <MetricCard
          label="High Severity"
          value={formatNumber(dashboard?.high_alerts ?? 0)}
          timeRangeLabel="Priority triage"
          icon={ShieldAlert}
        />
        <MetricCard
          label="Resolved"
          value={formatNumber(dashboard?.resolved_alerts ?? 0)}
          timeRangeLabel="Resolved / false positive"
          icon={CheckCircle2}
        />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <ChartContainer
          title="Detection Activity Trend (7 days)"
          subtitle="Daily alert counts generated by detection rules"
          className="lg:col-span-2"
        >
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={dashboard?.trends ?? []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#28303b" />
                <XAxis dataKey="bucket" stroke="#8b95a5" fontSize={11} />
                <YAxis stroke="#8b95a5" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#11161d',
                    borderColor: '#28303b',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="critical" stackId="a" fill="#ef4444" name="Critical" />
                <Bar dataKey="high" stackId="a" fill="#f97316" name="High" />
                <Bar dataKey="medium" stackId="a" fill="#eab308" name="Medium" />
                <Bar dataKey="low" stackId="a" fill="#38bdf8" name="Low" />
                <Bar dataKey="informational" stackId="a" fill="#94a3b8" name="Info" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </ChartContainer>

        <ChartContainer title="Alerts by Severity" subtitle="Current distribution">
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityChartData} layout="vertical" margin={{ left: 16 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#28303b" />
                <XAxis type="number" stroke="#8b95a5" fontSize={11} allowDecimals={false} />
                <YAxis type="category" dataKey="name" stroke="#8b95a5" fontSize={11} width={88} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#11161d',
                    borderColor: '#28303b',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="count" radius={[0, 4, 4, 0]}>
                  {severityChartData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </ChartContainer>
      </div>

      {dashboard && dashboard.top_rules.length > 0 && (
        <section className="soc-panel p-5">
          <h2 className="text-sm font-semibold text-txt-primary">Top Triggered Detection Rules</h2>
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {dashboard.top_rules.map((item) => (
              <div
                key={`${item.rule_code}-${item.rule_name}`}
                className="flex items-center justify-between rounded-lg border border-graphite-border bg-graphite-sidebar px-3.5 py-2.5"
              >
                <div className="min-w-0 pr-3">
                  <p className="font-mono text-[11px] text-accent-emeraldSoft">{item.rule_code}</p>
                  <p className="truncate text-xs font-medium text-txt-primary">{item.rule_name}</p>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <SeverityBadge severity={item.severity} />
                  <span className="font-mono text-sm font-semibold text-txt-primary">
                    {item.alert_count}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      <FilterBar>
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Search alert ID, title, IP, user, host…"
          className="w-full sm:w-72"
        />
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
        >
          <option value="all">All Severities</option>
          {SEVERITY_ORDER.map((sev) => (
            <option key={sev} value={sev}>
              {sev.charAt(0).toUpperCase() + sev.slice(1)}
            </option>
          ))}
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
        >
          <option value="all">All Statuses</option>
          {ALERT_STATUS_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
        <select
          value={sinceHours}
          onChange={(e) => setSinceHours(Number(e.target.value))}
          className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
        >
          <option value={24}>Last 24 hours</option>
          <option value={168}>Last 7 days</option>
          <option value={720}>Last 30 days</option>
        </select>
        <span className="ml-auto text-xs text-txt-muted">{formatNumber(total)} alert(s)</span>
      </FilterBar>

      <DataTable
        data={alerts}
        columns={columns}
        getRowKey={(a) => a.id}
        pageSize={15}
        onRowClick={(a) => navigate(`/alerts/${a.alert_code}`)}
        emptyTitle={loading ? 'Loading alerts…' : 'No security alerts found'}
        emptyDescription="Ingest events on Event Explorer or run the detection engine to generate alerts from matching rules."
      />
    </div>
  )
}
