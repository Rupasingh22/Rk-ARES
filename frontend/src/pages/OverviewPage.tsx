import {
  Activity,
  AlertOctagon,
  BellRing,
  Database,
  FolderKanban,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react'
import { useMemo, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { AlertTrendsChart } from '../components/charts/AlertTrendsChart'
import { ChartContainer } from '../components/charts/ChartContainer'
import { SeverityDistributionChart } from '../components/charts/SeverityDistributionChart'
import { PageHeader } from '../components/layout/PageHeader'
import { DataTable, type ColumnDef } from '../components/tables/DataTable'
import { ActivityTimeline } from '../components/ui/ActivityTimeline'
import { DemoDataBanner } from '../components/ui/DemoDataBanner'
import { FilterBar } from '../components/ui/FilterBar'
import { MetricCard } from '../components/ui/MetricCard'
import { MetricCardSkeleton } from '../components/ui/LoadingSkeleton'
import { SearchInput } from '../components/ui/SearchInput'
import { SeverityBadge } from '../components/ui/SeverityBadge'
import { StatusBadge } from '../components/ui/StatusBadge'
import { TimeRangeSelector } from '../components/ui/TimeRangeSelector'
import {
  filterAlertsByTimeRange,
  getAlertTrendsByRange,
  getSeverityCounts,
  SEVERITY_META,
  SEVERITY_ORDER,
  SYNTHETIC_ACTIVITIES,
  SYNTHETIC_ALERTS,
  SYNTHETIC_INCIDENTS,
  SYNTHETIC_SOURCES,
  TIME_RANGE_OPTIONS,
} from '../data/fixtures'
import { AlertDetailDrawer } from '../features/overview/AlertDetailDrawer'
import { SourceHealthPanel } from '../features/overview/SourceHealthPanel'
import { formatNumber, formatShortTimestamp } from '../lib/format'
import type {
  AlertStatus,
  BackendConnectionState,
  SecurityAlert,
  Severity,
  TimeRange,
} from '../types/security'

interface ShellOutletContext {
  backendState: BackendConnectionState
  backendVersion?: string
  refreshBackend: () => void
}

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  informational: 1,
}

export function OverviewPage() {
  const outlet = useOutletContext<ShellOutletContext | undefined>()
  const backendState = outlet?.backendState ?? 'checking'
  const backendVersion = outlet?.backendVersion

  const [timeRange, setTimeRange] = useState<TimeRange>('7d')
  const [refreshing, setRefreshing] = useState(false)
  const [searchQuery, setSearchQuery] = useState('')
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all')
  const [statusFilter, setStatusFilter] = useState<AlertStatus | 'all'>('all')
  const [selectedAlert, setSelectedAlert] = useState<SecurityAlert | null>(null)

  const rangeMeta =
    TIME_RANGE_OPTIONS.find((item) => item.value === timeRange) ?? TIME_RANGE_OPTIONS[1]

  const trendData = useMemo(() => getAlertTrendsByRange(timeRange), [timeRange])

  const rangedAlerts = useMemo(
    () => filterAlertsByTimeRange(SYNTHETIC_ALERTS, timeRange),
    [timeRange],
  )

  const severityCounts = useMemo(
    () => getSeverityCounts(rangedAlerts),
    [rangedAlerts],
  )

  const totalEventsProcessed = useMemo(
    () => trendData.reduce((sum, point) => sum + point.eventsProcessed, 0),
    [trendData],
  )

  const newAlertsCount = useMemo(
    () => rangedAlerts.filter((alert) => alert.status === 'new').length,
    [rangedAlerts],
  )

  const highPriorityAlertsCount = useMemo(
    () =>
      rangedAlerts.filter(
        (alert) => alert.severity === 'critical' || alert.severity === 'high',
      ).length,
    [rangedAlerts],
  )

  const openIncidentsCount = useMemo(
    () =>
      SYNTHETIC_INCIDENTS.filter(
        (incident) => incident.status === 'open' || incident.status === 'triaging',
      ).length,
    [],
  )

  const activeSourcesCount = useMemo(
    () => SYNTHETIC_SOURCES.filter((src) => src.status !== 'offline').length,
    [],
  )

  const healthySourcesCount = useMemo(
    () => SYNTHETIC_SOURCES.filter((src) => src.status === 'healthy').length,
    [],
  )

  const filteredAlerts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    return rangedAlerts.filter((alert) => {
      if (severityFilter !== 'all' && alert.severity !== severityFilter) return false
      if (statusFilter !== 'all' && alert.status !== statusFilter) return false
      if (!q) return true
      return (
        alert.id.toLowerCase().includes(q) ||
        alert.title.toLowerCase().includes(q) ||
        alert.source.toLowerCase().includes(q) ||
        alert.affectedEntity.toLowerCase().includes(q) ||
        alert.owner.toLowerCase().includes(q)
      )
    })
  }, [rangedAlerts, searchQuery, severityFilter, statusFilter])

  const handleRefreshSampleData = () => {
    setRefreshing(true)
    window.setTimeout(() => setRefreshing(false), 380)
  }

  const resetTableFilters = () => {
    setSearchQuery('')
    setSeverityFilter('all')
    setStatusFilter('all')
  }

  const alertColumns: ColumnDef<SecurityAlert>[] = [
    {
      key: 'id',
      header: 'Alert ID',
      sortable: true,
      sortValue: (row) => row.id,
      render: (row) => (
        <span className="font-mono font-medium text-accent-cyan whitespace-nowrap">
          {row.id}
        </span>
      ),
    },
    {
      key: 'title',
      header: 'Alert Title',
      sortable: true,
      sortValue: (row) => row.title,
      render: (row) => (
        <span className="font-medium text-slate-100 line-clamp-1 min-w-[200px]">
          {row.title}
        </span>
      ),
    },
    {
      key: 'severity',
      header: 'Severity',
      sortable: true,
      sortValue: (row) => SEVERITY_RANK[row.severity],
      render: (row) => <SeverityBadge severity={row.severity} />,
    },
    {
      key: 'source',
      header: 'Source',
      sortable: true,
      sortValue: (row) => row.source,
      render: (row) => <span className="whitespace-nowrap">{row.source}</span>,
    },
    {
      key: 'affectedEntity',
      header: 'Affected Entity',
      sortable: true,
      sortValue: (row) => row.affectedEntity,
      render: (row) => (
        <span className="font-mono text-[11px] text-slate-200 whitespace-nowrap">
          {row.affectedEntity}
        </span>
      ),
    },
    {
      key: 'firstSeen',
      header: 'First Seen',
      sortable: true,
      sortValue: (row) => new Date(row.firstSeen).getTime(),
      render: (row) => (
        <span className="font-mono text-[11px] text-slate-400 whitespace-nowrap">
          {formatShortTimestamp(row.firstSeen)}
        </span>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      sortable: true,
      sortValue: (row) => row.status,
      render: (row) => <StatusBadge status={row.status} />,
    },
    {
      key: 'owner',
      header: 'Owner',
      sortable: true,
      sortValue: (row) => row.owner,
      render: (row) => <span className="whitespace-nowrap">{row.owner}</span>,
    },
  ]

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Overview"
        description="Security operations summary across telemetry sources, alert volume, and open incidents. All security figures below are derived from deterministic synthetic fixtures."
        badges={<DemoDataBanner />}
        actions={
          <>
            <TimeRangeSelector value={timeRange} onChange={setTimeRange} />
            <button
              type="button"
              onClick={handleRefreshSampleData}
              disabled={refreshing}
              className="inline-flex h-9 items-center gap-2 rounded-lg border border-border-default bg-obsidian-900 px-3 text-xs font-medium text-slate-200 transition hover:border-border-strong hover:bg-obsidian-800 disabled:opacity-60"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>Refresh sample data</span>
            </button>
          </>
        }
      />

      {/* Summary Metric Cards */}
      <section aria-label="Security summary metrics">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-6">
          {refreshing ? (
            Array.from({ length: 6 }).map((_, idx) => <MetricCardSkeleton key={idx} />)
          ) : (
            <>
              <MetricCard
                label="Total Events Processed"
                value={formatNumber(totalEventsProcessed)}
                timeRangeLabel={rangeMeta.label}
                icon={Database}
                trend="Demo volume"
                trendDirection="neutral"
                accentClass="text-emerald-300 bg-emerald-500/10 border-emerald-500/25"
              />
              <MetricCard
                label="New Alerts"
                value={newAlertsCount}
                timeRangeLabel={rangeMeta.label}
                icon={BellRing}
                trend={`${rangedAlerts.length} total in range`}
                trendDirection={newAlertsCount > 0 ? 'up' : 'neutral'}
                accentClass="text-emerald-400 bg-emerald-500/10 border-emerald-500/25"
                onClick={() => setStatusFilter('new')}
              />
              <MetricCard
                label="High-Priority Alerts"
                value={highPriorityAlertsCount}
                timeRangeLabel={rangeMeta.label}
                icon={AlertOctagon}
                trend="Critical & High"
                trendDirection={highPriorityAlertsCount > 0 ? 'up' : 'neutral'}
                accentClass="text-orange-300 bg-orange-500/10 border-orange-500/25"
                onClick={() => setSeverityFilter('high')}
              />
              <MetricCard
                label="Open Incidents"
                value={openIncidentsCount}
                timeRangeLabel="Current snapshot"
                icon={FolderKanban}
                trend={`${SYNTHETIC_INCIDENTS.length} total cases`}
                trendDirection="neutral"
                accentClass="text-violet-300 bg-violet-500/10 border-violet-500/25"
              />
              <MetricCard
                label="Active Data Sources"
                value={`${activeSourcesCount}/${SYNTHETIC_SOURCES.length}`}
                timeRangeLabel="Simulated feeds"
                icon={Activity}
                helperText="No offline sources"
                accentClass="text-emerald-300 bg-emerald-500/10 border-emerald-500/25"
              />
              <MetricCard
                label="Source Health"
                value={`${Math.round((healthySourcesCount / SYNTHETIC_SOURCES.length) * 100)}%`}
                timeRangeLabel="Simulated uptime"
                icon={ShieldCheck}
                trend={`${healthySourcesCount} healthy, ${SYNTHETIC_SOURCES.length - healthySourcesCount} degraded`}
                trendDirection={healthySourcesCount === SYNTHETIC_SOURCES.length ? 'down' : 'neutral'}
                accentClass="text-amber-300 bg-amber-500/10 border-amber-500/25"
              />
            </>
          )}
        </div>
      </section>

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <ChartContainer
          title="Alert Trends"
          subtitle={`Synthetic alert volume by severity (${rangeMeta.label})`}
          loading={refreshing}
          className="lg:col-span-7 xl:col-span-8"
        >
          <AlertTrendsChart data={trendData} />
        </ChartContainer>

        <ChartContainer
          title="Alert Severity Distribution"
          subtitle={`Derived from ${rangedAlerts.length} synthetic alerts in ${rangeMeta.label.toLowerCase()}`}
          loading={refreshing}
          className="lg:col-span-5 xl:col-span-4"
        >
          <SeverityDistributionChart counts={severityCounts} />
        </ChartContainer>
      </div>

      {/* Recent Alerts Table */}
      <section className="soc-panel w-full min-w-0 p-5 space-y-4">
        <header className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Recent Alerts</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Click any row to open read-only synthetic alert details ({rangeMeta.label}).
            </p>
          </div>
          {(searchQuery || severityFilter !== 'all' || statusFilter !== 'all') && (
            <button
              type="button"
              onClick={resetTableFilters}
              className="text-xs font-medium text-accent-cyan hover:underline"
            >
              Reset filters
            </button>
          )}
        </header>

        <FilterBar>
          <SearchInput
            value={searchQuery}
            onChange={setSearchQuery}
            placeholder="Search ID, title, source, entity, or owner…"
            ariaLabel="Filter recent alerts"
            className="w-full sm:max-w-sm"
          />

          <div className="flex flex-wrap items-center gap-2">
            <label className="sr-only" htmlFor="severity-filter">
              Filter by severity
            </label>
            <select
              id="severity-filter"
              value={severityFilter}
              onChange={(event) => setSeverityFilter(event.target.value as Severity | 'all')}
              className="h-9 rounded-lg border border-border-default bg-obsidian-900 px-3 text-xs text-slate-200 focus:border-accent-cyan/60 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
            >
              <option value="all">All Severities</option>
              {SEVERITY_ORDER.map((sev) => (
                <option key={sev} value={sev}>
                  {SEVERITY_META[sev].label}
                </option>
              ))}
            </select>

            <label className="sr-only" htmlFor="status-filter">
              Filter by status
            </label>
            <select
              id="status-filter"
              value={statusFilter}
              onChange={(event) => setStatusFilter(event.target.value as AlertStatus | 'all')}
              className="h-9 rounded-lg border border-border-default bg-obsidian-900 px-3 text-xs text-slate-200 focus:border-accent-cyan/60 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
            >
              <option value="all">All Statuses</option>
              <option value="new">New</option>
              <option value="investigating">Investigating</option>
              <option value="contained">Contained</option>
              <option value="resolved">Resolved</option>
            </select>
          </div>
        </FilterBar>

        <DataTable
          data={filteredAlerts}
          columns={alertColumns}
          getRowKey={(row) => row.id}
          pageSize={6}
          onRowClick={(row) => setSelectedAlert(row)}
          caption="Synthetic recent security alerts"
          emptyTitle="No matching alerts"
          emptyDescription="No synthetic alerts match the active time range and filter criteria."
          emptyAction={
            <button
              type="button"
              onClick={resetTableFilters}
              className="rounded-lg border border-border-default bg-obsidian-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-border-strong"
            >
              Clear filters
            </button>
          }
        />
      </section>

      {/* Source Health & Recent Activity */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="min-w-0 lg:col-span-5">
          <SourceHealthPanel
            sources={SYNTHETIC_SOURCES}
            backendState={backendState}
            backendVersion={backendVersion}
          />
        </div>

        <section className="soc-panel min-w-0 p-5 lg:col-span-7">
          <header className="mb-4">
            <h2 className="text-sm font-semibold text-slate-100">Recent Activity</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Chronological stream of sample alert creations, incident updates, analyst notes, and source changes
            </p>
          </header>
          <ActivityTimeline items={SYNTHETIC_ACTIVITIES} />
        </section>
      </div>

      <AlertDetailDrawer
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
      />
    </div>
  )
}
