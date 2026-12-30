import { Activity, Database, PlusCircle, RefreshCw, ShieldAlert } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { PageHeader } from '../components/layout/PageHeader'
import { DataTable, type ColumnDef } from '../components/tables/DataTable'
import { DemoDataBanner } from '../components/ui/DemoDataBanner'
import { DetailDrawer } from '../components/ui/DetailDrawer'
import { ErrorState } from '../components/ui/ErrorState'
import { FilterBar } from '../components/ui/FilterBar'
import { MetricCard } from '../components/ui/MetricCard'
import { SearchInput } from '../components/ui/SearchInput'
import { SeverityBadge } from '../components/ui/SeverityBadge'
import { SEVERITY_META, SEVERITY_ORDER } from '../data/fixtures'
import { useAuth } from '../features/auth/useAuth'
import { formatNumber, formatShortTimestamp } from '../lib/format'
import {
  fetchEvents,
  fetchEventSummary,
  generateSyntheticEvents,
} from '../services/eventsApi'
import type {
  BatchIngestResponse,
  EventSummaryResponse,
  SecurityEventRecord,
} from '../types/events'

export function EventsPage() {
  const { hasPermission } = useAuth()
  const canIngest = hasPermission('events:ingest')

  const [events, setEvents] = useState<SecurityEventRecord[]>([])
  const [total, setTotal] = useState(0)
  const [summary, setSummary] = useState<EventSummaryResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [generating, setGenerating] = useState(false)
  const [lastBatchResult, setLastBatchResult] = useState<BatchIngestResponse | null>(null)

  const [search, setSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [categoryFilter, setCategoryFilter] = useState('all')
  const [sourceFilter, setSourceFilter] = useState('all')
  const [sinceHours, setSinceHours] = useState<number>(168)
  const [selectedEvent, setSelectedEvent] = useState<SecurityEventRecord | null>(null)
  const [reloadTick, setReloadTick] = useState(0)

  const refresh = useCallback(() => {
    setLoading(true)
    setError(null)
    setReloadTick((t) => t + 1)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    Promise.all([
      fetchEvents(
        {
          page: 1,
          pageSize: 50,
          severity: severityFilter,
          category: categoryFilter,
          source: sourceFilter,
          search,
          sinceHours,
        },
        controller.signal,
      ),
      fetchEventSummary(controller.signal),
    ])
      .then(([listResp, summaryResp]) => {
        if (controller.signal.aborted) return
        setEvents(listResp.items)
        setTotal(listResp.total)
        setSummary(summaryResp)
        setError(null)
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Unable to load ingested events')
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [severityFilter, categoryFilter, sourceFilter, search, sinceHours, reloadTick])

  const handleGenerate = async () => {
    setGenerating(true)
    setError(null)
    try {
      const result = await generateSyntheticEvents(10)
      setLastBatchResult(result)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate synthetic events')
    } finally {
      setGenerating(false)
    }
  }

  const columns: ColumnDef<SecurityEventRecord>[] = [
    {
      key: 'event_id',
      header: 'Event ID',
      sortable: true,
      sortValue: (r) => r.event_id,
      render: (r) => <span className="font-mono text-accent-emeraldSoft whitespace-nowrap">{r.event_id}</span>,
    },
    {
      key: 'event_category',
      header: 'Category',
      sortable: true,
      sortValue: (r) => r.event_category,
      render: (r) => <span className="capitalize whitespace-nowrap">{r.event_category.replaceAll('_', ' ')}</span>,
    },
    {
      key: 'event_type',
      header: 'Type',
      sortable: true,
      sortValue: (r) => r.event_type,
      render: (r) => <span className="font-mono text-[11px] text-txt-primary whitespace-nowrap">{r.event_type}</span>,
    },
    {
      key: 'severity',
      header: 'Severity',
      sortable: true,
      sortValue: (r) => r.severity,
      render: (r) => <SeverityBadge severity={r.severity} />,
    },
    {
      key: 'source',
      header: 'Source',
      sortable: true,
      sortValue: (r) => r.source,
      render: (r) => <span className="whitespace-nowrap">{r.source}</span>,
    },
    {
      key: 'hostname',
      header: 'Host / User',
      render: (r) => (
        <span className="block max-w-[180px] truncate font-mono text-[11px] text-txt-secondary">
          {r.hostname || r.username || '—'}
        </span>
      ),
    },
    {
      key: 'event_timestamp',
      header: 'Timestamp (UTC)',
      sortable: true,
      sortValue: (r) => new Date(r.event_timestamp).getTime(),
      render: (r) => (
        <span className="font-mono text-[11px] text-txt-muted whitespace-nowrap">
          {formatShortTimestamp(r.event_timestamp)}
        </span>
      ),
    },
  ]

  const criticalAndHigh =
    (summary?.by_severity.critical ?? 0) + (summary?.by_severity.high ?? 0)

  return (
    <div className="min-w-0 space-y-6">
      <PageHeader
        title="Event Explorer"
        description="Tenant-scoped ingested and normalized security events served directly from the Phase 4 backend API."
        badges={<DemoDataBanner label="Synthetic Ingestion Stream" />}
        actions={
          <>
            <button
              type="button"
              onClick={refresh}
              disabled={loading}
              className="inline-flex h-9 items-center gap-2 rounded-lg border border-graphite-border bg-graphite-card px-3 text-xs font-medium text-txt-primary transition hover:border-emerald-500/45 disabled:opacity-60"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
              <span>Refresh</span>
            </button>
            {canIngest && (
              <button
                type="button"
                onClick={() => void handleGenerate()}
                disabled={generating}
                className="inline-flex h-9 items-center gap-2 rounded-lg bg-accent-emerald px-3.5 text-xs font-medium text-graphite-bg transition hover:bg-accent-emeraldHover disabled:opacity-60"
              >
                <PlusCircle className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{generating ? 'Generating…' : 'Generate 10 Synthetic Events'}</span>
              </button>
            )}
          </>
        }
      />

      {lastBatchResult && (
        <div
          role="status"
          className="soc-panel flex flex-wrap items-center gap-4 px-4 py-3 text-xs"
        >
          <span className="font-semibold text-txt-primary">Last synthetic ingestion batch:</span>
          <span className="text-txt-secondary">Received: <strong className="text-txt-primary">{lastBatchResult.received}</strong></span>
          <span className="text-emerald-300">Stored: <strong>{lastBatchResult.stored}</strong></span>
          <span className="text-yellow-300">Duplicates: <strong>{lastBatchResult.duplicates}</strong></span>
          <span className="text-red-300">Rejected: <strong>{lastBatchResult.rejected}</strong></span>
        </div>
      )}

      {error && (
        <ErrorState
          title="Event API Error"
          description={error}
          onRetry={refresh}
        />
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard
          label="Total Ingested Events"
          value={formatNumber(summary?.total_events ?? 0)}
          timeRangeLabel="Tenant total"
          icon={Database}
          accentClass="text-emerald-300 bg-emerald-500/10 border-emerald-500/25"
        />
        <MetricCard
          label="Critical & High"
          value={formatNumber(criticalAndHigh)}
          timeRangeLabel="Normalized severity"
          icon={ShieldAlert}
          accentClass="text-orange-300 bg-orange-500/10 border-orange-500/25"
        />
        <MetricCard
          label="Matching Current Filter"
          value={formatNumber(total)}
          timeRangeLabel={`Last ${sinceHours}h`}
          icon={Activity}
          accentClass="text-blue-300 bg-blue-500/10 border-blue-500/25"
        />
        <MetricCard
          label="Active Sources"
          value={summary?.sources.length ?? 0}
          timeRangeLabel="Distinct sources"
          icon={Database}
          accentClass="text-emerald-400 bg-emerald-500/10 border-emerald-500/25"
        />
      </div>

      <section className="soc-panel w-full min-w-0 space-y-4 p-5">
        <FilterBar>
          <SearchInput
            value={search}
            onChange={setSearch}
            placeholder="Search event ID, type, source, host, or user…"
            ariaLabel="Search ingested events"
            className="w-full sm:max-w-sm"
          />
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter events by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
            >
              <option value="all">All Severities</option>
              {SEVERITY_ORDER.map((sev) => (
                <option key={sev} value={sev}>{SEVERITY_META[sev].label}</option>
              ))}
            </select>
            <select
              aria-label="Filter events by category"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
            >
              <option value="all">All Categories</option>
              {(summary?.supported_categories ?? []).map((cat) => (
                <option key={cat} value={cat}>{cat.replaceAll('_', ' ')}</option>
              ))}
            </select>
            <select
              aria-label="Filter events by source"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
            >
              <option value="all">All Sources</option>
              {(summary?.sources ?? []).map((src) => (
                <option key={src} value={src}>{src}</option>
              ))}
            </select>
            <select
              aria-label="Filter events by time range"
              value={sinceHours}
              onChange={(e) => setSinceHours(Number(e.target.value))}
              className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
            >
              <option value={24}>Last 24h</option>
              <option value={168}>Last 7d</option>
              <option value={720}>Last 30d</option>
            </select>
          </div>
        </FilterBar>

        <DataTable
          data={events}
          columns={columns}
          getRowKey={(r) => r.id}
          pageSize={8}
          onRowClick={(r) => setSelectedEvent(r)}
          emptyTitle="No ingested events yet"
          emptyDescription={
            canIngest
              ? 'Click "Generate 10 Synthetic Events" to ingest and normalize sample records into this tenant.'
              : 'No events match your current filters.'
          }
        />
      </section>

      <DetailDrawer
        open={Boolean(selectedEvent)}
        onClose={() => setSelectedEvent(null)}
        title={selectedEvent?.event_type ?? 'Event details'}
        subtitle={selectedEvent ? `${selectedEvent.event_id} · ${selectedEvent.correlation_id}` : undefined}
        headerBadge={selectedEvent ? <SeverityBadge severity={selectedEvent.severity} /> : undefined}
      >
        {selectedEvent && (
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div className="rounded-lg border border-graphite-border bg-graphite-bg p-3">
                <p className="text-[11px] text-txt-muted">Source</p>
                <p className="mt-1 font-medium text-txt-primary">{selectedEvent.source}</p>
              </div>
              <div className="rounded-lg border border-graphite-border bg-graphite-bg p-3">
                <p className="text-[11px] text-txt-muted">Category</p>
                <p className="mt-1 font-medium capitalize text-txt-primary">
                  {selectedEvent.event_category.replaceAll('_', ' ')}
                </p>
              </div>
            </div>

            <div>
              <h3 className="mb-1.5 font-semibold text-txt-primary">Normalized Payload</h3>
              <pre className="overflow-x-auto rounded-lg border border-graphite-border bg-graphite-bg p-3 font-mono text-[11px] text-emerald-200">
                {JSON.stringify(selectedEvent.normalized_payload, null, 2)}
              </pre>
            </div>

            <div>
              <h3 className="mb-1.5 font-semibold text-txt-primary">Raw Payload</h3>
              <pre className="overflow-x-auto rounded-lg border border-graphite-border bg-graphite-bg p-3 font-mono text-[11px] text-txt-secondary">
                {JSON.stringify(selectedEvent.raw_payload, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  )
}
