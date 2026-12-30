import { Activity, AlertTriangle, CheckCircle2, RefreshCw, ShieldCheck } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { PageHeader } from '../components/layout/PageHeader'
import { ErrorState } from '../components/ui/ErrorState'
import { MetricCard } from '../components/ui/MetricCard'
import { useAuth } from '../features/auth/useAuth'
import { formatNumber, formatShortTimestamp } from '../lib/format'
import { executeResponseAction, fetchResponseActions, fetchResponseSummary } from '../services/phase7Api'
import type { ResponseActionRecord, ResponseSummaryRecord } from '../types/phase7'

export function ResponseCenterPage() {
  const { hasPermission } = useAuth()
  const canExecute = hasPermission('response:execute')

  const [summary, setSummary] = useState<ResponseSummaryRecord | null>(null)
  const [actions, setActions] = useState<ResponseActionRecord[]>([])
  const [actionType, setActionType] = useState('block_ip')
  const [targetId, setTargetId] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [banner, setBanner] = useState<string | null>(null)
  const [reloadTick, setReloadTick] = useState(0)

  const refresh = useCallback(() => {
    setError(null)
    setReloadTick((t) => t + 1)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    Promise.all([fetchResponseSummary(controller.signal), fetchResponseActions(controller.signal)])
      .then(([s, a]) => {
        if (controller.signal.aborted) return
        setSummary(s)
        setActions(a)
      })
      .catch((err: unknown) => {
        if (!controller.signal.aborted) setError(err instanceof Error ? err.message : 'Unable to load response operations')
      })
    return () => controller.abort()
  }, [reloadTick])

  const handleDryRun = async () => {
    if (!targetId.trim()) return
    try {
      const res = await executeResponseAction({ action_type: actionType, target_type: 'entity', target_id: targetId.trim(), dry_run: true })
      setBanner(`Dry-run ${res.action_code} completed (${res.status}). No external changes were executed.`)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Dry-run failed')
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Response Operations"
        description="Controlled, allowlisted response execution history, dry-run validation, and external provider integration status."
        actions={
          <button type="button" onClick={refresh} className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-secondary">
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /> Refresh
          </button>
        }
      />

      {summary && !summary.external_provider_configured && (
        <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
          External containment provider is not configured (<code>SOAR_RESPONSE_PROVIDER=none</code>). External actions require both human approval and a configured provider; dry-run validation is available.
        </div>
      )}

      {banner && <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-2 text-xs text-emerald-200">{banner}</div>}
      {error && <ErrorState title="Response error" description={error} onRetry={refresh} />}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard label="Total Actions" value={formatNumber(summary?.total_actions ?? 0)} timeRangeLabel="Recorded runs" icon={Activity} />
        <MetricCard label="Completed" value={formatNumber(summary?.completed ?? 0)} timeRangeLabel="Verified executions" icon={CheckCircle2} />
        <MetricCard label="Pending Approval" value={formatNumber(summary?.pending_approval ?? 0)} timeRangeLabel="Gated actions" icon={ShieldCheck} />
        <MetricCard label="Failed / Unavailable" value={formatNumber((summary?.failed ?? 0) + (summary?.unavailable ?? 0))} timeRangeLabel="Requires review" icon={AlertTriangle} />
      </div>

      {canExecute && (
        <section className="soc-panel flex flex-wrap items-end gap-3 p-5 text-xs">
          <div>
            <label className="mb-1 block text-txt-secondary">Action Type</label>
            <select value={actionType} onChange={(e) => setActionType(e.target.value)} className="h-9 rounded border border-graphite-border bg-graphite-sidebar px-3 text-txt-primary">
              {(summary?.registered_actions ?? []).map((a) => (
                <option key={a.action_type} value={a.action_type}>{a.action_type}</option>
              ))}
            </select>
          </div>
          <div className="min-w-[200px] flex-1">
            <label className="mb-1 block text-txt-secondary">Target ID</label>
            <input value={targetId} onChange={(e) => setTargetId(e.target.value)} placeholder="e.g. 198.51.100.42 or ALT-XXXX" className="h-9 w-full rounded border border-graphite-border bg-graphite-sidebar px-3 font-mono text-txt-primary" />
          </div>
          <button type="button" onClick={() => void handleDryRun()} className="h-9 rounded bg-sky-500/20 px-4 font-medium text-sky-200 border border-sky-500/40">
            Validate (Dry-Run)
          </button>
        </section>
      )}

      <section className="soc-panel p-5">
        <h2 className="text-sm font-semibold text-txt-primary">Action History ({actions.length})</h2>
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-graphite-border text-[11px] uppercase text-txt-muted">
              <tr>
                <th className="py-2 pr-3">Action ID</th>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Target</th>
                <th className="py-2 pr-3">Provider</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-graphite-border/60">
              {actions.map((a) => (
                <tr key={a.id}>
                  <td className="py-2 pr-3 font-mono text-accent-emeraldSoft">{a.action_code}</td>
                  <td className="py-2 pr-3 text-txt-primary">{a.action_type}</td>
                  <td className="py-2 pr-3 font-mono text-txt-secondary">{a.target_id || '—'}</td>
                  <td className="py-2 pr-3 text-txt-secondary">{a.provider}</td>
                  <td className="py-2 pr-3 capitalize text-txt-primary">{a.status.replaceAll('_', ' ')}</td>
                  <td className="py-2 font-mono text-txt-muted">{formatShortTimestamp(a.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}
