import {
  Activity,
  Edit3,
  Globe2,
  Link2,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { DataTable, type ColumnDef } from '../components/tables/DataTable'
import { DetailDrawer } from '../components/ui/DetailDrawer'
import { ErrorState } from '../components/ui/ErrorState'
import { FilterBar } from '../components/ui/FilterBar'
import { MetricCard } from '../components/ui/MetricCard'
import { Modal } from '../components/ui/Modal'
import { SearchInput } from '../components/ui/SearchInput'
import { SeverityBadge } from '../components/ui/SeverityBadge'
import { SEVERITY_ORDER } from '../data/fixtures'
import { useAuth } from '../features/auth/useAuth'
import { formatNumber } from '../lib/format'
import {
  correlateIndicator,
  createIndicator,
  deleteIndicator,
  fetchIndicatorDetail,
  fetchIndicators,
  fetchIndicatorSummary,
  updateIndicator,
} from '../services/phase6Api'
import type {
  IndicatorCorrelationResponse,
  IndicatorSummaryResponse,
  IndicatorType,
  ThreatIndicatorRecord,
} from '../types/phase6'
import type { Severity } from '../types/security'

const TYPE_OPTIONS: IndicatorType[] = ['ip', 'domain', 'url', 'hash']

interface IndicatorFormState {
  indicator_type: IndicatorType
  value: string
  threat_category: string
  severity: Severity
  confidence: number
  source: string
  description: string
  is_active: boolean
}

const EMPTY_FORM: IndicatorFormState = {
  indicator_type: 'ip',
  value: '',
  threat_category: 'suspicious_ip',
  severity: 'high',
  confidence: 75,
  source: 'Manual Entry',
  description: '',
  is_active: true,
}

export function ThreatIntelPage() {
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('intelligence:write')
  const canDelete = hasPermission('intelligence:delete')

  const [summary, setSummary] = useState<IndicatorSummaryResponse | null>(null)
  const [items, setItems] = useState<ThreatIndicatorRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [banner, setBanner] = useState<string | null>(null)

  const [search, setSearch] = useState('')
  const [typeFilter, setTypeFilter] = useState('all')
  const [sevFilter, setSevFilter] = useState('all')
  const [activeFilter, setActiveFilter] = useState('all')
  const [reloadTick, setReloadTick] = useState(0)

  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<ThreatIndicatorRecord | null>(null)
  const [form, setForm] = useState<IndicatorFormState>(EMPTY_FORM)
  const [formError, setFormError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  const [selectedDetail, setSelectedDetail] = useState<IndicatorCorrelationResponse | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)

  const refresh = useCallback(() => {
    setLoading(true)
    setError(null)
    setReloadTick((t) => t + 1)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    Promise.all([
      fetchIndicatorSummary(controller.signal),
      fetchIndicators(
        {
          indicatorType: typeFilter,
          severity: sevFilter,
          isActive: activeFilter,
          search,
        },
        controller.signal,
      ),
    ])
      .then(([sumResp, listResp]) => {
        if (controller.signal.aborted) return
        setSummary(sumResp)
        setItems(listResp.items)
        setError(null)
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Unable to load threat intelligence')
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [typeFilter, sevFilter, activeFilter, search, reloadTick])

  const openCreate = () => {
    setEditing(null)
    setForm(EMPTY_FORM)
    setFormError(null)
    setModalOpen(true)
  }

  const openEdit = (ind: ThreatIndicatorRecord) => {
    setEditing(ind)
    setForm({
      indicator_type: ind.indicator_type,
      value: ind.value,
      threat_category: ind.threat_category,
      severity: ind.severity,
      confidence: ind.confidence,
      source: ind.source,
      description: ind.description,
      is_active: ind.is_active,
    })
    setFormError(null)
    setModalOpen(true)
  }

  const openCorrelations = async (ind: ThreatIndicatorRecord) => {
    try {
      const detail = await fetchIndicatorDetail(ind.id)
      setSelectedDetail(detail)
      setDrawerOpen(true)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load indicator correlations')
    }
  }

  const handleSave = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    setFormError(null)
    setSaving(true)
    try {
      if (editing) {
        await updateIndicator(editing.id, {
          threat_category: form.threat_category.trim(),
          severity: form.severity,
          confidence: form.confidence,
          source: form.source.trim(),
          description: form.description.trim(),
          is_active: form.is_active,
        })
        setBanner(`Updated indicator ${editing.value}.`)
      } else {
        const created = await createIndicator({
          ...form,
          value: form.value.trim(),
          threat_category: form.threat_category.trim(),
          source: form.source.trim(),
          description: form.description.trim(),
        })
        setBanner(
          `Added ${created.indicator_type.toUpperCase()} indicator ${created.value} (matched ${created.alert_match_count} alert(s), ${created.event_match_count} event(s)).`,
        )
      }
      setModalOpen(false)
      refresh()
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to save indicator')
    } finally {
      setSaving(false)
    }
  }

  const handleCorrelate = async (ind: ThreatIndicatorRecord) => {
    try {
      const res = await correlateIndicator(ind.id)
      setBanner(
        `Correlation complete for ${ind.value}: ${res.new_alert_matches} new alert match(es), ${res.new_event_matches} new event match(es).`,
      )
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Correlation failed')
    }
  }

  const handleDelete = async (ind: ThreatIndicatorRecord) => {
    if (!window.confirm(`Delete indicator ${ind.indicator_type}:${ind.value}?`)) return
    try {
      await deleteIndicator(ind.id)
      setBanner(`Deleted indicator ${ind.value}.`)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delete failed')
    }
  }

  const columns: ColumnDef<ThreatIndicatorRecord>[] = [
    {
      key: 'indicator_type',
      header: 'Type',
      sortable: true,
      sortValue: (r) => r.indicator_type,
      render: (r) => (
        <span className="rounded border border-graphite-border bg-graphite-sidebar px-1.5 py-0.5 font-mono text-[11px] uppercase text-accent-emeraldSoft">
          {r.indicator_type}
        </span>
      ),
    },
    {
      key: 'value',
      header: 'Indicator',
      sortable: true,
      sortValue: (r) => r.value,
      render: (r) => (
        <div>
          <p className="font-mono text-xs text-txt-primary">{r.value}</p>
          <p className="text-[11px] text-txt-muted">
            {r.threat_category} · {r.source}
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
      key: 'confidence',
      header: 'Confidence',
      sortable: true,
      sortValue: (r) => r.confidence,
      render: (r) => <span className="font-mono text-xs text-txt-primary">{r.confidence}%</span>,
    },
    {
      key: 'matches',
      header: 'Matches',
      sortable: true,
      sortValue: (r) => r.alert_match_count + r.event_match_count,
      render: (r) => (
        <span className="text-xs text-txt-secondary whitespace-nowrap">
          {r.alert_match_count} alerts · {r.event_match_count} events
        </span>
      ),
    },
    {
      key: 'is_active',
      header: 'Status',
      render: (r) => (
        <span
          className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
            r.is_active
              ? 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
              : 'border-slate-500/35 bg-slate-500/15 text-slate-300'
          }`}
        >
          {r.is_active ? 'Active' : 'Inactive'}
        </span>
      ),
    },
    {
      key: 'actions',
      header: 'Actions',
      render: (r) => (
        <div className="flex items-center gap-1.5">
          {canWrite && (
            <>
              <button
                type="button"
                title="Re-correlate against events and alerts"
                onClick={(e) => {
                  e.stopPropagation()
                  void handleCorrelate(r)
                }}
                className="rounded border border-graphite-border bg-graphite-elevated p-1.5 text-txt-secondary hover:text-accent-emeraldSoft"
              >
                <Link2 className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <button
                type="button"
                title="Edit indicator"
                onClick={(e) => {
                  e.stopPropagation()
                  openEdit(r)
                }}
                className="rounded border border-graphite-border bg-graphite-elevated p-1.5 text-txt-secondary hover:text-txt-primary"
              >
                <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </>
          )}
          {canDelete && (
            <button
              type="button"
              title="Delete indicator"
              onClick={(e) => {
                e.stopPropagation()
                void handleDelete(r)
              }}
              className="rounded border border-graphite-border bg-graphite-elevated p-1.5 text-red-300/80 hover:text-red-200"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
        </div>
      ),
    },
  ]

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Intelligence"
        description="Manage tenant-scoped IOC indicators (IP, domain, URL, file hash) and correlate them against security events and alerts."
        actions={
          <div className="flex items-center gap-2">
            {canWrite && (
              <button
                type="button"
                onClick={openCreate}
                className="inline-flex h-9 items-center gap-2 rounded-lg bg-accent-emerald px-3 text-xs font-medium text-graphite-bg hover:bg-accent-emeraldHover"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                Add Indicator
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

      {summary && !summary.external_provider_configured && (
        <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
          External threat intelligence feed provider is not configured (`THREAT_INTEL_PROVIDER=none`). Indicators are managed manually and correlated locally against tenant telemetry.
        </div>
      )}

      {banner && (
        <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          {banner}
        </div>
      )}
      {error && <ErrorState title="Threat intelligence error" description={error} onRetry={refresh} />}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard
          label="Total Indicators"
          value={formatNumber(summary?.total_indicators ?? 0)}
          timeRangeLabel={`${summary?.active_indicators ?? 0} active`}
          icon={Globe2}
        />
        <MetricCard
          label="Alert Matches"
          value={formatNumber(summary?.total_alert_matches ?? 0)}
          timeRangeLabel="Correlated alerts"
          icon={ShieldAlert}
        />
        <MetricCard
          label="Event Matches"
          value={formatNumber(summary?.total_event_matches ?? 0)}
          timeRangeLabel="Correlated events"
          icon={Activity}
        />
        <MetricCard
          label="External Feed"
          value={summary?.external_provider_configured ? 'Connected' : 'Manual'}
          timeRangeLabel={summary?.external_provider ?? 'none'}
          icon={Link2}
        />
      </div>

      <FilterBar>
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Search IP, domain, URL, hash, source…"
          className="w-full sm:w-72"
        />
        <select
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
          className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
        >
          <option value="all">All Types</option>
          {TYPE_OPTIONS.map((t) => (
            <option key={t} value={t}>
              {t.toUpperCase()}
            </option>
          ))}
        </select>
        <select
          value={sevFilter}
          onChange={(e) => setSevFilter(e.target.value)}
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
          value={activeFilter}
          onChange={(e) => setActiveFilter(e.target.value)}
          className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
        >
          <option value="all">All States</option>
          <option value="true">Active Only</option>
          <option value="false">Inactive Only</option>
        </select>
      </FilterBar>

      <DataTable
        data={items}
        columns={columns}
        getRowKey={(r) => r.id}
        pageSize={15}
        onRowClick={(r) => void openCorrelations(r)}
        emptyTitle={loading ? 'Loading indicators…' : 'No threat indicators added yet'}
        emptyDescription="Add IP, domain, URL, or file hash indicators to correlate against tenant alerts and events."
      />

      <Modal
        open={modalOpen}
        title={editing ? `Edit Indicator: ${editing.value}` : 'Add Threat Indicator'}
        onClose={() => setModalOpen(false)}
      >
        <form onSubmit={(e) => void handleSave(e)} className="space-y-4">
          {formError && (
            <div className="rounded-lg border border-red-500/35 bg-red-500/10 p-2.5 text-xs text-red-200">
              {formError}
            </div>
          )}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-txt-secondary">Indicator Type</label>
              <select
                disabled={Boolean(editing)}
                value={form.indicator_type}
                onChange={(e) =>
                  setForm({ ...form, indicator_type: e.target.value as IndicatorType })
                }
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary disabled:opacity-60"
              >
                {TYPE_OPTIONS.map((t) => (
                  <option key={t} value={t}>
                    {t.toUpperCase()}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-txt-secondary">Severity</label>
              <select
                value={form.severity}
                onChange={(e) => setForm({ ...form, severity: e.target.value as Severity })}
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
              >
                {SEVERITY_ORDER.map((sev) => (
                  <option key={sev} value={sev}>
                    {sev.charAt(0).toUpperCase() + sev.slice(1)}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs text-txt-secondary">Value</label>
            <input
              type="text"
              required
              disabled={Boolean(editing)}
              value={form.value}
              onChange={(e) => setForm({ ...form, value: e.target.value })}
              placeholder="e.g. 198.51.100.42 or evil.example.com"
              className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 font-mono text-xs text-txt-primary disabled:opacity-60"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs text-txt-secondary">Threat Category</label>
              <input
                type="text"
                required
                value={form.threat_category}
                onChange={(e) => setForm({ ...form, threat_category: e.target.value })}
                placeholder="c2, brute_force, phishing"
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-txt-secondary">Confidence (0–100)</label>
              <input
                type="number"
                min={0}
                max={100}
                value={form.confidence}
                onChange={(e) => setForm({ ...form, confidence: Number(e.target.value) || 0 })}
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-txt-secondary">Source Attribution</label>
              <input
                type="text"
                required
                value={form.source}
                onChange={(e) => setForm({ ...form, source: e.target.value })}
                placeholder="Internal SOC"
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs text-txt-secondary">Description</label>
            <textarea
              rows={2}
              value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
              className="w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 py-2 text-xs text-txt-primary"
            />
          </div>

          <label className="inline-flex items-center gap-2 text-xs text-txt-secondary">
            <input
              type="checkbox"
              checked={form.is_active}
              onChange={(e) => setForm({ ...form, is_active: e.target.checked })}
              className="accent-emerald-500"
            />
            Active for correlation
          </label>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setModalOpen(false)}
              className="h-9 rounded-lg border border-graphite-border px-4 text-xs text-txt-secondary"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="h-9 rounded-lg bg-accent-emerald px-4 text-xs font-medium text-graphite-bg disabled:opacity-60"
            >
              {saving ? 'Saving…' : editing ? 'Save Changes' : 'Create & Correlate'}
            </button>
          </div>
        </form>
      </Modal>

      <DetailDrawer
        open={drawerOpen}
        title={selectedDetail ? `${selectedDetail.indicator.indicator_type.toUpperCase()}: ${selectedDetail.indicator.value}` : 'Indicator Correlations'}
        onClose={() => setDrawerOpen(false)}
      >
        {selectedDetail && (
          <div className="space-y-4 text-xs">
            <p className="text-txt-secondary">{selectedDetail.indicator.description || 'No description provided.'}</p>
            <div>
              <h3 className="font-semibold text-txt-primary">
                Correlated Alerts ({selectedDetail.related_alerts.length})
              </h3>
              {selectedDetail.related_alerts.length === 0 ? (
                <p className="mt-1 text-txt-muted">No matching alerts.</p>
              ) : (
                <ul className="mt-2 space-y-2">
                  {selectedDetail.related_alerts.map((a) => (
                    <li
                      key={a.alert_id}
                      className="rounded-lg border border-graphite-border bg-graphite-sidebar p-2.5"
                    >
                      <Link
                        to={`/alerts/${a.alert_code}`}
                        className="font-mono text-accent-emeraldSoft hover:underline"
                      >
                        {a.alert_code}
                      </Link>
                      <p className="mt-0.5 text-txt-primary">{a.title}</p>
                      <p className="text-[11px] text-txt-muted">Matched field: {a.matched_field}</p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <div>
              <h3 className="font-semibold text-txt-primary">
                Correlated Events ({selectedDetail.related_events.length})
              </h3>
              {selectedDetail.related_events.length === 0 ? (
                <p className="mt-1 text-txt-muted">No matching events.</p>
              ) : (
                <ul className="mt-2 space-y-2">
                  {selectedDetail.related_events.map((evt) => (
                    <li
                      key={evt.id}
                      className="rounded-lg border border-graphite-border bg-graphite-sidebar p-2.5"
                    >
                      <span className="font-mono text-accent-emeraldSoft">{evt.event_id}</span>
                      <p className="text-txt-primary">
                        {evt.event_category} / {evt.event_type}
                      </p>
                      <p className="text-[11px] text-txt-muted">Matched field: {evt.matched_field}</p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  )
}
