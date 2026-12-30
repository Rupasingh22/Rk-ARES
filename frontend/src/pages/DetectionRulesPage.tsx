import {
  Edit3,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Trash2,
} from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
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
import {
  createDetectionRule,
  deleteDetectionRule,
  fetchDetectionRules,
  fetchDetectionRuns,
  runDetectionEngine,
  seedDefaultRules,
  toggleDetectionRule,
  updateDetectionRule,
} from '../services/detectionsApi'
import type {
  DetectionRuleRecord,
  DetectionRunRecord,
  RuleType,
} from '../types/detections'
import type { Severity } from '../types/security'

const CATEGORY_OPTIONS = [
  'failed_login',
  'successful_login',
  'authentication',
  'privilege_change',
  'security_policy',
  'suspicious_process',
  'firewall',
  'dns',
  'network_connection',
  'endpoint_activity',
]

const GROUP_BY_OPTIONS = ['source_ip', 'username', 'hostname', 'source', 'asset_reference']

interface RuleFormState {
  rule_code: string
  name: string
  description: string
  category: string
  severity: Severity
  rule_type: RuleType
  event_category: string
  event_type: string
  sequence_follow_up_category: string
  source_ip: string
  keyword: string
  group_by: string[]
  threshold_count: number
  time_window_minutes: number
  remediation: string
  mitre_tactic: string
  mitre_technique: string
  is_enabled: boolean
}

const EMPTY_FORM: RuleFormState = {
  rule_code: '',
  name: '',
  description: '',
  category: 'failed_login',
  severity: 'high',
  rule_type: 'threshold',
  event_category: 'failed_login',
  event_type: '',
  sequence_follow_up_category: '',
  source_ip: '',
  keyword: '',
  group_by: ['source_ip', 'username'],
  threshold_count: 3,
  time_window_minutes: 15,
  remediation: '',
  mitre_tactic: '',
  mitre_technique: '',
  is_enabled: true,
}

function ruleToForm(rule: DetectionRuleRecord): RuleFormState {
  return {
    rule_code: rule.rule_code,
    name: rule.name,
    description: rule.description,
    category: rule.category,
    severity: rule.severity,
    rule_type: rule.rule_type,
    event_category: rule.conditions.event_category ?? rule.category,
    event_type: rule.conditions.event_type ?? '',
    sequence_follow_up_category: rule.conditions.sequence_follow_up_category ?? '',
    source_ip: rule.conditions.source_ip ?? '',
    keyword: rule.conditions.keyword ?? '',
    group_by: Array.isArray(rule.conditions.group_by) ? rule.conditions.group_by : [],
    threshold_count: rule.threshold_count,
    time_window_minutes: rule.time_window_minutes,
    remediation: rule.remediation,
    mitre_tactic: rule.mitre_tactic ?? '',
    mitre_technique: rule.mitre_technique ?? '',
    is_enabled: rule.is_enabled,
  }
}

export function DetectionRulesPage() {
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('rules:write')
  const canDelete = hasPermission('rules:delete')
  const canRun = hasPermission('detections:run')

  const [rules, setRules] = useState<DetectionRuleRecord[]>([])
  const [runs, setRuns] = useState<DetectionRunRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [banner, setBanner] = useState<string | null>(null)
  const [busyAction, setBusyAction] = useState<string | null>(null)

  const [search, setSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [enabledFilter, setEnabledFilter] = useState('all')
  const [reloadTick, setReloadTick] = useState(0)

  const [modalOpen, setModalOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<DetectionRuleRecord | null>(null)
  const [form, setForm] = useState<RuleFormState>(EMPTY_FORM)
  const [formError, setFormError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  const refresh = useCallback(() => {
    setLoading(true)
    setError(null)
    setReloadTick((t) => t + 1)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    Promise.all([
      fetchDetectionRules(
        {
          severity: severityFilter,
          search,
          isEnabled: enabledFilter,
        },
        controller.signal,
      ),
      fetchDetectionRuns(controller.signal),
    ])
      .then(([ruleList, runList]) => {
        if (controller.signal.aborted) return
        setRules(ruleList)
        setRuns(runList)
        setError(null)
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Unable to load detection rules')
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [severityFilter, enabledFilter, search, reloadTick])

  const openCreateModal = () => {
    setEditingRule(null)
    setForm(EMPTY_FORM)
    setFormError(null)
    setModalOpen(true)
  }

  const openEditModal = (rule: DetectionRuleRecord) => {
    setEditingRule(rule)
    setForm(ruleToForm(rule))
    setFormError(null)
    setModalOpen(true)
  }

  const toggleGroupBy = (field: string) => {
    setForm((prev) => ({
      ...prev,
      group_by: prev.group_by.includes(field)
        ? prev.group_by.filter((f) => f !== field)
        : [...prev.group_by, field],
    }))
  }

  const handleSave = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    setFormError(null)
    setSaving(true)
    try {
      const conditions = {
        event_category: form.event_category || undefined,
        event_type: form.event_type.trim() || undefined,
        sequence_follow_up_category:
          form.rule_type === 'sequence' && form.sequence_follow_up_category
            ? form.sequence_follow_up_category
            : undefined,
        source_ip: form.source_ip.trim() || undefined,
        keyword: form.keyword.trim() || undefined,
        group_by: form.group_by.length > 0 ? form.group_by : undefined,
      }
      if (editingRule) {
        await updateDetectionRule(editingRule.id, {
          name: form.name.trim(),
          description: form.description.trim(),
          category: form.category,
          severity: form.severity,
          rule_type: form.rule_type,
          conditions,
          threshold_count: form.threshold_count,
          time_window_minutes: form.time_window_minutes,
          remediation: form.remediation.trim(),
          mitre_tactic: form.mitre_tactic.trim() || null,
          mitre_technique: form.mitre_technique.trim() || null,
          is_enabled: form.is_enabled,
        })
        setBanner(`Updated detection rule ${editingRule.rule_code}.`)
      } else {
        const created = await createDetectionRule({
          rule_code: form.rule_code.trim().toUpperCase(),
          name: form.name.trim(),
          description: form.description.trim(),
          category: form.category,
          severity: form.severity,
          rule_type: form.rule_type,
          conditions,
          threshold_count: form.threshold_count,
          time_window_minutes: form.time_window_minutes,
          remediation: form.remediation.trim(),
          mitre_tactic: form.mitre_tactic.trim() || null,
          mitre_technique: form.mitre_technique.trim() || null,
          is_enabled: form.is_enabled,
        })
        setBanner(`Created detection rule ${created.rule_code}.`)
      }
      setModalOpen(false)
      refresh()
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to save detection rule')
    } finally {
      setSaving(false)
    }
  }

  const handleToggle = async (rule: DetectionRuleRecord) => {
    setBusyAction(rule.id)
    setError(null)
    try {
      await toggleDetectionRule(rule.id, !rule.is_enabled)
      setBanner(`Rule ${rule.rule_code} ${rule.is_enabled ? 'disabled' : 'enabled'}.`)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to toggle rule')
    } finally {
      setBusyAction(null)
    }
  }

  const handleDelete = async (rule: DetectionRuleRecord) => {
    if (!window.confirm(`Delete detection rule ${rule.rule_code} (${rule.name})?`)) return
    setBusyAction(rule.id)
    setError(null)
    try {
      await deleteDetectionRule(rule.id)
      setBanner(`Deleted rule ${rule.rule_code}.`)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete rule')
    } finally {
      setBusyAction(null)
    }
  }

  const handleSeedDefaults = async () => {
    setBusyAction('seed')
    setError(null)
    try {
      const res = await seedDefaultRules()
      setBanner(`Installed ${res.created} new built-in rule(s). Total rules: ${res.total_rules}.`)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to install default rules')
    } finally {
      setBusyAction(null)
    }
  }

  const handleRunEngine = async (ruleId?: string) => {
    setBusyAction(ruleId ?? 'run-all')
    setError(null)
    try {
      const res = await runDetectionEngine(ruleId ? { rule_id: ruleId } : {})
      setBanner(
        `Detection run ${res.status}: evaluated ${res.events_evaluated} event(s) across ${res.rules_evaluated} rule(s) — created ${res.alerts_created} alert(s), deduplicated ${res.alerts_deduplicated}.`,
      )
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Detection run failed')
    } finally {
      setBusyAction(null)
    }
  }

  const enabledCount = rules.filter((r) => r.is_enabled).length
  const totalRuleAlerts = rules.reduce((sum, r) => sum + r.alert_count, 0)

  const columns: ColumnDef<DetectionRuleRecord>[] = [
    {
      key: 'rule_code',
      header: 'Rule ID',
      sortable: true,
      sortValue: (r) => r.rule_code,
      render: (r) => (
        <span className="font-mono text-xs text-accent-emeraldSoft whitespace-nowrap">
          {r.rule_code}
        </span>
      ),
    },
    {
      key: 'name',
      header: 'Rule Name',
      sortable: true,
      sortValue: (r) => r.name,
      render: (r) => (
        <div>
          <p className="font-medium text-txt-primary">{r.name}</p>
          <p className="text-[11px] text-txt-muted">
            {r.rule_type.replaceAll('_', ' ')} · threshold {r.threshold_count} / {r.time_window_minutes}m
            {r.mitre_technique ? ` · ${r.mitre_technique}` : ''}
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
      key: 'category',
      header: 'Category',
      sortable: true,
      sortValue: (r) => r.category,
      render: (r) => <span className="capitalize text-xs text-txt-secondary whitespace-nowrap">{r.category.replaceAll('_', ' ')}</span>,
    },
    {
      key: 'is_enabled',
      header: 'Status',
      sortable: true,
      sortValue: (r) => (r.is_enabled ? 1 : 0),
      render: (r) => (
        <span
          className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium ${
            r.is_enabled
              ? 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
              : 'border-slate-500/35 bg-slate-500/15 text-slate-300'
          }`}
        >
          <span className={`h-1.5 w-1.5 rounded-full ${r.is_enabled ? 'bg-emerald-400' : 'bg-slate-400'}`} />
          {r.is_enabled ? 'Enabled' : 'Disabled'}
        </span>
      ),
    },
    {
      key: 'alert_count',
      header: 'Alerts',
      sortable: true,
      sortValue: (r) => r.alert_count,
      render: (r) => <span className="font-mono text-xs text-txt-primary">{formatNumber(r.alert_count)}</span>,
    },
    {
      key: 'actions',
      header: 'Actions',
      render: (r) => (
        <div className="flex items-center gap-1.5">
          {canRun && (
            <button
              type="button"
              disabled={busyAction === r.id}
              onClick={(e) => {
                e.stopPropagation()
                void handleRunEngine(r.id)
              }}
              title="Run this rule now"
              className="rounded border border-graphite-border bg-graphite-elevated p-1.5 text-txt-secondary hover:border-emerald-500/40 hover:text-accent-emeraldSoft disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
          {canWrite && (
            <>
              <button
                type="button"
                disabled={busyAction === r.id}
                onClick={(e) => {
                  e.stopPropagation()
                  void handleToggle(r)
                }}
                className="rounded border border-graphite-border bg-graphite-elevated px-2 py-1 text-[11px] font-medium text-txt-secondary hover:border-graphite-borderStrong hover:text-txt-primary disabled:opacity-50"
              >
                {r.is_enabled ? 'Disable' : 'Enable'}
              </button>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation()
                  openEditModal(r)
                }}
                title="Edit rule"
                className="rounded border border-graphite-border bg-graphite-elevated p-1.5 text-txt-secondary hover:text-txt-primary"
              >
                <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </>
          )}
          {canDelete && (
            <button
              type="button"
              disabled={busyAction === r.id}
              onClick={(e) => {
                e.stopPropagation()
                void handleDelete(r)
              }}
              title="Delete rule"
              className="rounded border border-graphite-border bg-graphite-elevated p-1.5 text-red-300/80 hover:border-red-500/40 hover:text-red-200 disabled:opacity-50"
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
        title="Detection Rules"
        description="Configure deterministic detection rules, thresholds, correlation windows, and execute evaluations against normalized security events."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {canWrite && (
              <button
                type="button"
                onClick={() => void handleSeedDefaults()}
                disabled={busyAction === 'seed'}
                className="inline-flex h-9 items-center gap-2 rounded-lg border border-graphite-border bg-graphite-elevated px-3 text-xs font-medium text-txt-primary transition hover:border-graphite-borderStrong disabled:opacity-50"
              >
                <Sparkles className="h-3.5 w-3.5 text-accent-emeraldSoft" aria-hidden="true" />
                Install Defaults
              </button>
            )}
            {canRun && (
              <button
                type="button"
                onClick={() => void handleRunEngine()}
                disabled={busyAction === 'run-all'}
                className="inline-flex h-9 items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 text-xs font-medium text-accent-emeraldSoft transition hover:bg-emerald-500/25 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                {busyAction === 'run-all' ? 'Running…' : 'Run Engine'}
              </button>
            )}
            {canWrite && (
              <button
                type="button"
                onClick={openCreateModal}
                className="inline-flex h-9 items-center gap-2 rounded-lg bg-accent-emerald px-3 text-xs font-medium text-graphite-bg transition hover:bg-accent-emeraldHover"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                Create Rule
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

      {error && <ErrorState title="Detection rules error" description={error} onRetry={refresh} />}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard
          label="Total Rules"
          value={formatNumber(rules.length)}
          timeRangeLabel="Tenant detection catalog"
          icon={ShieldAlert}
        />
        <MetricCard
          label="Enabled Rules"
          value={formatNumber(enabledCount)}
          timeRangeLabel={`${rules.length - enabledCount} disabled`}
          icon={Play}
        />
        <MetricCard
          label="Matched Alerts"
          value={formatNumber(totalRuleAlerts)}
          timeRangeLabel="Across current rule set"
          icon={Sparkles}
        />
        <MetricCard
          label="Recent Runs"
          value={formatNumber(runs.length)}
          timeRangeLabel={runs[0] ? `Last: ${runs[0].status}` : 'No runs yet'}
          icon={RefreshCw}
        />
      </div>

      <FilterBar>
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Search rule ID, name, or category…"
          className="w-full sm:w-72"
        />
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
        >
          <option value="all">All Severities</option>
          {SEVERITY_ORDER.map((sev) => (
            <option key={sev} value={sev} className="capitalize">
              {sev.charAt(0).toUpperCase() + sev.slice(1)}
            </option>
          ))}
        </select>
        <select
          value={enabledFilter}
          onChange={(e) => setEnabledFilter(e.target.value)}
          className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
        >
          <option value="all">All States</option>
          <option value="true">Enabled Only</option>
          <option value="false">Disabled Only</option>
        </select>
      </FilterBar>

      <DataTable
        data={rules}
        columns={columns}
        getRowKey={(r) => r.id}
        pageSize={15}
        emptyTitle={loading ? 'Loading rules…' : 'No detection rules configured'}
        emptyDescription="Create a custom detection rule or click Install Defaults to enable built-in Phase 5 rules."
      />

      <section className="soc-panel p-5">
        <h2 className="text-sm font-semibold text-txt-primary">Recent Detection Engine Runs</h2>
        <p className="mt-0.5 text-xs text-txt-muted">
          Execution audit log for automatic ingestion runs and manual evaluations.
        </p>
        {runs.length === 0 ? (
          <p className="mt-4 text-xs text-txt-muted">No detection runs recorded yet.</p>
        ) : (
          <div className="mt-3 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-graphite-border text-[11px] uppercase tracking-wider text-txt-muted">
                <tr>
                  <th className="py-2 pr-4">Started</th>
                  <th className="py-2 pr-4">Trigger</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2 pr-4">Rules</th>
                  <th className="py-2 pr-4">Events</th>
                  <th className="py-2 pr-4">Created</th>
                  <th className="py-2">Deduplicated</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-graphite-border/60">
                {runs.map((run) => (
                  <tr key={run.id}>
                    <td className="py-2 pr-4 font-mono text-txt-secondary">
                      {formatShortTimestamp(run.started_at)}
                    </td>
                    <td className="py-2 pr-4 text-txt-primary">{run.trigger_type}</td>
                    <td className="py-2 pr-4">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                          run.status === 'completed'
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : 'bg-red-500/15 text-red-300'
                        }`}
                      >
                        {run.status}
                      </span>
                    </td>
                    <td className="py-2 pr-4 font-mono">{run.rules_evaluated}</td>
                    <td className="py-2 pr-4 font-mono">{run.events_evaluated}</td>
                    <td className="py-2 pr-4 font-mono text-accent-emeraldSoft">
                      {run.alerts_created}
                    </td>
                    <td className="py-2 font-mono text-txt-secondary">{run.alerts_deduplicated}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <Modal
        open={modalOpen}
        title={editingRule ? `Edit Rule: ${editingRule.rule_code}` : 'Create Detection Rule'}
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
              <label className="mb-1 block text-xs text-txt-secondary">Rule Code</label>
              <input
                type="text"
                required
                disabled={Boolean(editingRule)}
                pattern="^[A-Za-z0-9_-]+$"
                value={form.rule_code}
                onChange={(e) => setForm({ ...form, rule_code: e.target.value })}
                placeholder="RULE-CUSTOM-001"
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 font-mono text-xs text-txt-primary disabled:opacity-60"
              />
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
            <label className="mb-1 block text-xs text-txt-secondary">Rule Name</label>
            <input
              type="text"
              required
              minLength={3}
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              placeholder="Repeated Failed SSH Logins"
              className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
            />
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

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs text-txt-secondary">Rule Type</label>
              <select
                value={form.rule_type}
                onChange={(e) => setForm({ ...form, rule_type: e.target.value as RuleType })}
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
              >
                <option value="single_event">Single Event</option>
                <option value="threshold">Threshold</option>
                <option value="sequence">Sequence</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-txt-secondary">Threshold Count</label>
              <input
                type="number"
                min={1}
                max={1000}
                value={form.threshold_count}
                onChange={(e) => setForm({ ...form, threshold_count: Number(e.target.value) || 1 })}
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-txt-secondary">Window (minutes)</label>
              <input
                type="number"
                min={1}
                max={1440}
                value={form.time_window_minutes}
                onChange={(e) =>
                  setForm({ ...form, time_window_minutes: Number(e.target.value) || 15 })
                }
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-txt-secondary">Event Category Match</label>
              <select
                value={form.event_category}
                onChange={(e) =>
                  setForm({ ...form, event_category: e.target.value, category: e.target.value })
                }
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
              >
                {CATEGORY_OPTIONS.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat.replaceAll('_', ' ')}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-txt-secondary">Event Type (optional)</label>
              <input
                type="text"
                value={form.event_type}
                onChange={(e) => setForm({ ...form, event_type: e.target.value })}
                placeholder="invalid_password"
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
              />
            </div>
          </div>

          {form.rule_type === 'sequence' && (
            <div>
              <label className="mb-1 block text-xs text-txt-secondary">
                Follow-up Event Category
              </label>
              <select
                value={form.sequence_follow_up_category}
                onChange={(e) => setForm({ ...form, sequence_follow_up_category: e.target.value })}
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
              >
                <option value="">Select follow-up category…</option>
                {CATEGORY_OPTIONS.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat.replaceAll('_', ' ')}
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-txt-secondary">Source IP Filter</label>
              <input
                type="text"
                value={form.source_ip}
                onChange={(e) => setForm({ ...form, source_ip: e.target.value })}
                placeholder="192.0.2.18 (optional)"
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-txt-secondary">Keyword Match</label>
              <input
                type="text"
                value={form.keyword}
                onChange={(e) => setForm({ ...form, keyword: e.target.value })}
                placeholder="optional substring"
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
              />
            </div>
          </div>

          <div>
            <label className="mb-1.5 block text-xs text-txt-secondary">Group / Correlate By</label>
            <div className="flex flex-wrap gap-2">
              {GROUP_BY_OPTIONS.map((field) => (
                <label
                  key={field}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-graphite-border bg-graphite-sidebar px-2.5 py-1 text-[11px] text-txt-secondary"
                >
                  <input
                    type="checkbox"
                    checked={form.group_by.includes(field)}
                    onChange={() => toggleGroupBy(field)}
                    className="accent-emerald-500"
                  />
                  {field}
                </label>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-txt-secondary">MITRE Tactic</label>
              <input
                type="text"
                value={form.mitre_tactic}
                onChange={(e) => setForm({ ...form, mitre_tactic: e.target.value })}
                placeholder="Credential Access"
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-txt-secondary">MITRE Technique</label>
              <input
                type="text"
                value={form.mitre_technique}
                onChange={(e) => setForm({ ...form, mitre_technique: e.target.value })}
                placeholder="T1110"
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs text-txt-secondary">Remediation Guidance</label>
            <textarea
              rows={2}
              value={form.remediation}
              onChange={(e) => setForm({ ...form, remediation: e.target.value })}
              placeholder="Recommended analyst response steps…"
              className="w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 py-2 text-xs text-txt-primary"
            />
          </div>

          <label className="inline-flex items-center gap-2 text-xs text-txt-secondary">
            <input
              type="checkbox"
              checked={form.is_enabled}
              onChange={(e) => setForm({ ...form, is_enabled: e.target.checked })}
              className="accent-emerald-500"
            />
            Rule enabled immediately
          </label>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setModalOpen(false)}
              className="h-9 rounded-lg border border-graphite-border px-4 text-xs text-txt-secondary hover:text-txt-primary"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="h-9 rounded-lg bg-accent-emerald px-4 text-xs font-medium text-graphite-bg hover:bg-accent-emeraldHover disabled:opacity-60"
            >
              {saving ? 'Saving…' : editingRule ? 'Save Changes' : 'Create Rule'}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  )
}
