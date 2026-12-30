import { useEffect, useState } from 'react'
import { Bot, Plus, Search } from 'lucide-react'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { LoadingSkeleton } from '../components/ui/LoadingSkeleton'
import { useAuth } from '../features/auth/useAuth'
import { createInvestigation, fetchInvestigations } from '../services/phase9Api'
import type { AIInvestigationRecord } from '../types/phase9'

const STATUS_STYLE: Record<string, string> = {
  awaiting_review: 'bg-amber-500/10 text-amber-300',
  completed: 'bg-emerald-500/10 text-emerald-300',
  failed: 'bg-rose-500/10 text-rose-300',
  cancelled: 'bg-obsidian-800 text-slate-400',
  queued: 'bg-sky-500/10 text-sky-300',
  collecting: 'bg-sky-500/10 text-sky-300',
  analyzing: 'bg-sky-500/10 text-sky-300',
}

export function InvestigationsPage() {
  const { hasPermission } = useAuth()
  const canExecute = hasPermission('investigations:execute')

  const [items, setItems] = useState<AIInvestigationRecord[]>([])
  const [statusFilter, setStatusFilter] = useState('all')
  const [sourceType, setSourceType] = useState('alert')
  const [sourceId, setSourceId] = useState('')
  const [title, setTitle] = useState('')
  const [creating, setCreating] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const reload = () => {
    fetchInvestigations(statusFilter)
      .then((res) => {
        setItems(res)
        setError(null)
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load investigations'))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    const ctrl = new AbortController()
    fetchInvestigations(statusFilter, ctrl.signal)
      .then((res) => {
        setItems(res)
        setError(null)
      })
      .catch((err) => {
        if (ctrl.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Failed to load investigations')
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false)
      })
    return () => ctrl.abort()
  }, [statusFilter])

  const handleCreate = async () => {
    if (!sourceId.trim()) return
    setCreating(true)
    setError(null)
    try {
      await createInvestigation({
        title: title.trim() || undefined,
        source_type: sourceType,
        source_id: sourceId.trim(),
        auto_run: true,
      })
      setTitle('')
      setSourceId('')
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start investigation')
    } finally {
      setCreating(false)
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Autonomous Investigations"
        description="Bounded, evidence-driven investigation engine across alerts, incidents, threat indicators, entities, and saved hunts."
      />

      {error && <ErrorState description={error} />}

      {canExecute && (
        <div className="soc-panel flex flex-wrap items-end gap-3 p-4">
          <div>
            <label className="mb-1 block text-xs text-slate-400">Source Type</label>
            <select
              value={sourceType}
              onChange={(e) => setSourceType(e.target.value)}
              className="rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="alert">Security Alert</option>
              <option value="incident">Security Incident</option>
              <option value="indicator">Threat Indicator</option>
              <option value="entity">Security Entity</option>
              <option value="saved_query">Saved Hunt</option>
            </select>
          </div>
          <div className="min-w-[180px]">
            <label className="mb-1 block text-xs text-slate-400">Source ID / Code</label>
            <input
              type="text"
              value={sourceId}
              onChange={(e) => setSourceId(e.target.value)}
              placeholder="e.g. ALT-2026-..."
              className="w-full rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200"
            />
          </div>
          <div className="min-w-[220px] flex-1">
            <label className="mb-1 block text-xs text-slate-400">Title (optional)</label>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Investigation title"
              className="w-full rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200"
            />
          </div>
          <button
            type="button"
            onClick={handleCreate}
            disabled={creating || !sourceId.trim()}
            className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" /> {creating ? 'Running…' : 'Launch Investigation'}
          </button>
        </div>
      )}

      <div className="flex items-center gap-2 text-xs">
        <Search className="h-3.5 w-3.5 text-slate-500" />
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1 text-xs text-slate-200"
        >
          <option value="all">All statuses</option>
          <option value="awaiting_review">Awaiting Review</option>
          <option value="completed">Completed</option>
          <option value="queued">Queued</option>
          <option value="failed">Failed</option>
          <option value="cancelled">Cancelled</option>
        </select>
      </div>

      {loading && items.length === 0 ? (
        <LoadingSkeleton className="h-48 w-full" />
      ) : items.length === 0 ? (
        <EmptyState
          icon={Bot}
          title="No investigations yet"
          description="Launch an evidence-backed investigation from an alert, incident, indicator, or entity."
        />
      ) : (
        <div className="soc-panel overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border-subtle text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Code</th>
                <th className="px-4 py-3 font-medium">Title</th>
                <th className="px-4 py-3 font-medium">Scope</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Confidence</th>
                <th className="px-4 py-3 font-medium text-right">Open</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {items.map((inv) => (
                <tr key={inv.id} className="hover:bg-obsidian-800/50">
                  <td className="px-4 py-3 font-mono text-emerald-300">{inv.investigation_code}</td>
                  <td className="px-4 py-3 text-slate-200">{inv.title}</td>
                  <td className="px-4 py-3 font-mono text-slate-400">
                    {inv.source_type}: {inv.source_id}
                  </td>
                  <td className="px-4 py-3">
                    <span className={`rounded px-2 py-0.5 text-[10px] uppercase ${STATUS_STYLE[inv.status] ?? 'bg-obsidian-800 text-slate-400'}`}>
                      {inv.status.replace(/_/g, ' ')}
                    </span>
                  </td>
                  <td className="px-4 py-3 uppercase text-slate-400">{inv.confidence_level}</td>
                  <td className="px-4 py-3 text-right">
                    <Link to={`/investigations/${inv.investigation_code}`} className="font-medium text-emerald-300 hover:underline">
                      Inspect →
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
