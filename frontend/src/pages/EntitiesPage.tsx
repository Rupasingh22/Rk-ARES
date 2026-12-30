import { useEffect, useState } from 'react'
import { Network, RefreshCw, Search } from 'lucide-react'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { LoadingSkeleton } from '../components/ui/LoadingSkeleton'
import { fetchEntities, syncEntities } from '../services/phase8Api'
import type { SecurityEntityRecord } from '../types/phase8'

const ENTITY_TYPES = ['all', 'ip', 'domain', 'user', 'hostname', 'process', 'hash', 'indicator']

export function EntitiesPage() {
  const [entityType, setEntityType] = useState('all')
  const [search, setSearch] = useState('')
  const [items, setItems] = useState<SecurityEntityRecord[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [syncing, setSyncing] = useState(false)
  const [syncNote, setSyncNote] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const load = (signal?: AbortSignal) => {
    setLoading(true)
    setError(null)
    fetchEntities({ entity_type: entityType, search }, signal)
      .then((res) => {
        setItems(res.items)
        setTotal(res.total)
      })
      .catch((err) => {
        if (signal?.aborted) return
        setError(err instanceof Error ? err.message : 'Failed to load entities')
      })
      .finally(() => {
        if (!signal?.aborted) setLoading(false)
      })
  }

  useEffect(() => {
    const ctrl = new AbortController()
    fetchEntities({ entity_type: entityType, search }, ctrl.signal)
      .then((res) => {
        setItems(res.items)
        setTotal(res.total)
        setError(null)
      })
      .catch((err) => {
        if (ctrl.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Failed to load entities')
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false)
      })
    return () => ctrl.abort()
  }, [entityType, search])

  const handleSync = async () => {
    setSyncing(true)
    setSyncNote(null)
    setError(null)
    try {
      const res = await syncEntities()
      setSyncNote(`Synced ${res.entities_processed} entities and ${res.edges_created} new observed relationships.`)
      load()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Entity sync failed')
    } finally {
      setSyncing(false)
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Entity Intelligence"
        description="Explore IPs, domains, users, hostnames, processes, file hashes, and indicators derived from observed security records."
        actions={
          <button
            type="button"
            onClick={handleSync}
            disabled={syncing}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${syncing ? 'animate-spin' : ''}`} />
            {syncing ? 'Correlating…' : 'Sync from Records'}
          </button>
        }
      />

      {syncNote && (
        <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300">
          {syncNote}
        </div>
      )}
      {error && <ErrorState description={error} />}

      <div className="soc-panel flex flex-wrap items-center gap-3 p-4">
        <div className="relative min-w-[220px] flex-1">
          <Search className="absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search entity value..."
            className="w-full rounded-md border border-border-default bg-obsidian-900 py-1.5 pl-8 pr-3 text-xs text-slate-200"
          />
        </div>
        <select
          value={entityType}
          onChange={(e) => setEntityType(e.target.value)}
          className="rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200"
        >
          {ENTITY_TYPES.map((t) => (
            <option key={t} value={t}>{t === 'all' ? 'All types' : t.toUpperCase()}</option>
          ))}
        </select>
        <span className="text-xs text-slate-400">{total} entities</span>
      </div>

      {loading ? (
        <LoadingSkeleton className="h-48 w-full" />
      ) : items.length === 0 ? (
        <EmptyState
          icon={Network}
          title="No entities indexed yet"
          description="Click 'Sync from Records' to extract observed entities and relationships from your tenant's events, alerts, and threat indicators."
        />
      ) : (
        <div className="soc-panel overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border-subtle text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Type</th>
                <th className="px-4 py-3 font-medium">Entity Value</th>
                <th className="px-4 py-3 font-medium">Risk Score</th>
                <th className="px-4 py-3 font-medium">First Seen</th>
                <th className="px-4 py-3 font-medium">Last Seen</th>
                <th className="px-4 py-3 font-medium text-right">Explore</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {items.map((e) => (
                <tr key={e.id} className="hover:bg-obsidian-800/50">
                  <td className="px-4 py-3">
                    <span className="rounded bg-obsidian-800 px-2 py-0.5 text-[10px] font-semibold uppercase text-emerald-300">
                      {e.entity_type}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-200">{e.value}</td>
                  <td className="px-4 py-3 font-mono text-slate-300">{e.risk_score ?? '—'}</td>
                  <td className="px-4 py-3 text-slate-400">{e.first_seen_at ? new Date(e.first_seen_at).toLocaleString() : '—'}</td>
                  <td className="px-4 py-3 text-slate-400">{e.last_seen_at ? new Date(e.last_seen_at).toLocaleString() : '—'}</td>
                  <td className="px-4 py-3 text-right">
                    <Link to={`/entities/${e.id}`} className="font-medium text-emerald-300 hover:underline">
                      View Graph →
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
