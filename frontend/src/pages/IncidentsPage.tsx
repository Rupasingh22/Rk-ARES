import { FolderKanban, Plus, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { DataTable, type ColumnDef } from '../components/tables/DataTable'
import { ErrorState } from '../components/ui/ErrorState'
import { FilterBar } from '../components/ui/FilterBar'
import { MetricCard } from '../components/ui/MetricCard'
import { Modal } from '../components/ui/Modal'
import { SearchInput } from '../components/ui/SearchInput'
import { SeverityBadge } from '../components/ui/SeverityBadge'
import { SEVERITY_ORDER } from '../data/fixtures'
import { useAuth } from '../features/auth/useAuth'
import { formatNumber, formatShortTimestamp } from '../lib/format'
import { createIncident, fetchIncidents, fetchIncidentSummary } from '../services/phase7Api'
import type { IncidentStatus, IncidentSummaryItem, IncidentSummaryStats } from '../types/phase7'
import type { Severity } from '../types/security'

const INCIDENT_STATUSES: IncidentStatus[] = [
  'new',
  'triage',
  'investigating',
  'containment',
  'eradication',
  'recovery',
  'resolved',
  'closed',
]

export function IncidentsPage() {
  const navigate = useNavigate()
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('incidents:write')

  const [stats, setStats] = useState<IncidentSummaryStats | null>(null)
  const [items, setItems] = useState<IncidentSummaryItem[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState('all')
  const [sevFilter, setSevFilter] = useState('all')
  const [reloadTick, setReloadTick] = useState(0)

  const [modalOpen, setModalOpen] = useState(false)
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [severity, setSeverity] = useState<Severity>('high')
  const [priority, setPriority] = useState('p2')
  const [category, setCategory] = useState('general')
  const [alertRef, setAlertRef] = useState('')
  const [saving, setSaving] = useState(false)

  const refresh = useCallback(() => {
    setLoading(true)
    setError(null)
    setReloadTick((t) => t + 1)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    Promise.all([
      fetchIncidentSummary(controller.signal),
      fetchIncidents({ status: statusFilter, severity: sevFilter, search }, controller.signal),
    ])
      .then(([s, l]) => {
        if (controller.signal.aborted) return
        setStats(s)
        setItems(l.items)
      })
      .catch((err: unknown) => {
        if (!controller.signal.aborted) setError(err instanceof Error ? err.message : 'Unable to load incidents')
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [statusFilter, sevFilter, search, reloadTick])

  const handleCreate = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    setSaving(true)
    setError(null)
    try {
      const created = await createIncident({
        title,
        description,
        severity,
        priority,
        category,
        alert_refs: alertRef.trim() ? [alertRef.trim()] : [],
      })
      setModalOpen(false)
      setTitle('')
      setDescription('')
      setAlertRef('')
      navigate(`/incidents/${created.incident_code}`)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create incident')
    } finally {
      setSaving(false)
    }
  }

  const columns: ColumnDef<IncidentSummaryItem>[] = [
    {
      key: 'incident_code',
      header: 'Incident ID',
      sortable: true,
      sortValue: (r) => r.incident_code,
      render: (r) => <span className="font-mono text-xs text-accent-emeraldSoft">{r.incident_code}</span>,
    },
    {
      key: 'title',
      header: 'Title',
      sortable: true,
      sortValue: (r) => r.title,
      render: (r) => (
        <div>
          <p className="font-medium text-txt-primary">{r.title}</p>
          <p className="text-[11px] text-txt-muted capitalize">
            {r.category} · {r.priority.toUpperCase()}
          </p>
        </div>
      ),
    },
    {
      key: 'severity',
      header: 'Severity',
      sortable: true,
      sortValue: (r) => SEVERITY_ORDER.indexOf(r.severity),
      render: (r) => <SeverityBadge severity={r.severity} />,
    },
    {
      key: 'status',
      header: 'Status',
      render: (r) => (
        <span className="rounded-full border border-graphite-border bg-graphite-elevated px-2 py-0.5 text-[11px] capitalize text-txt-primary">
          {r.status}
        </span>
      ),
    },
    {
      key: 'alert_count',
      header: 'Alerts',
      render: (r) => <span className="font-mono text-xs text-txt-secondary">{r.alert_count}</span>,
    },
    {
      key: 'assigned_to_email',
      header: 'Owner',
      render: (r) => <span className="text-xs text-txt-secondary">{r.assigned_to_email ?? 'Unassigned'}</span>,
    },
    {
      key: 'updated_at',
      header: 'Updated',
      render: (r) => <span className="font-mono text-[11px] text-txt-muted">{formatShortTimestamp(r.updated_at)}</span>,
    },
  ]

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Incidents"
        description="Coordinate incident lifecycle, linked alerts, evidence references, and investigation timelines."
        actions={
          <div className="flex items-center gap-2">
            {canWrite && (
              <button
                type="button"
                onClick={() => setModalOpen(true)}
                className="inline-flex h-9 items-center gap-2 rounded-lg bg-accent-emerald px-3 text-xs font-medium text-graphite-bg hover:bg-accent-emeraldHover"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                Create Incident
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

      {error && <ErrorState title="Incident error" description={error} onRetry={refresh} />}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <MetricCard label="Total Incidents" value={formatNumber(stats?.total_incidents ?? 0)} timeRangeLabel="Tenant total" icon={FolderKanban} />
        <MetricCard label="Open Incidents" value={formatNumber(stats?.open_incidents ?? 0)} timeRangeLabel="Active lifecycle" icon={ShieldAlert} />
        <MetricCard label="Critical Incidents" value={formatNumber(stats?.critical_incidents ?? 0)} timeRangeLabel="Highest priority" icon={ShieldCheck} />
      </div>

      <FilterBar>
        <SearchInput value={search} onChange={setSearch} placeholder="Search ID, title, category…" className="w-full sm:w-72" />
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
        >
          <option value="all">All Statuses</option>
          {INCIDENT_STATUSES.map((s) => (
            <option key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</option>
          ))}
        </select>
        <select
          value={sevFilter}
          onChange={(e) => setSevFilter(e.target.value)}
          className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
        >
          <option value="all">All Severities</option>
          {SEVERITY_ORDER.map((s) => (
            <option key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</option>
          ))}
        </select>
      </FilterBar>

      <DataTable
        data={items}
        columns={columns}
        getRowKey={(r) => r.id}
        pageSize={15}
        onRowClick={(r) => navigate(`/incidents/${r.incident_code}`)}
        emptyTitle={loading ? 'Loading incidents…' : 'No security incidents yet'}
        emptyDescription="Create an incident from existing security alerts to track investigation and response."
      />

      <Modal open={modalOpen} title="Create Security Incident" onClose={() => setModalOpen(false)}>
        <form onSubmit={(e) => void handleCreate(e)} className="space-y-3 text-xs">
          <input required value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Incident title" className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-txt-primary" />
          <textarea rows={3} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Summary & scope" className="w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 py-2 text-txt-primary" />
          <div className="grid grid-cols-3 gap-2">
            <select value={severity} onChange={(e) => setSeverity(e.target.value as Severity)} className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-2 text-txt-primary">
              {SEVERITY_ORDER.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
            <select value={priority} onChange={(e) => setPriority(e.target.value)} className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-2 text-txt-primary">
              {['p1', 'p2', 'p3', 'p4'].map((p) => <option key={p} value={p}>{p.toUpperCase()}</option>)}
            </select>
            <input value={category} onChange={(e) => setCategory(e.target.value)} placeholder="Category" className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-2 text-txt-primary" />
          </div>
          <input value={alertRef} onChange={(e) => setAlertRef(e.target.value)} placeholder="Optional Alert Code to link (e.g. ALT-XXXX)" className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 font-mono text-txt-primary" />
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setModalOpen(false)} className="h-9 rounded-lg border border-graphite-border px-4 text-txt-secondary">Cancel</button>
            <button type="submit" disabled={saving} className="h-9 rounded-lg bg-accent-emerald px-4 font-medium text-graphite-bg">{saving ? 'Creating…' : 'Create Incident'}</button>
          </div>
        </form>
      </Modal>
    </div>
  )
}
