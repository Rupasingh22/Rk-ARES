import { useEffect, useState } from 'react'
import { Bookmark, Download, History, Play, Plus, Search, Trash2 } from 'lucide-react'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { useAuth } from '../features/auth/useAuth'
import {
  createSavedQuery,
  deleteSavedQuery,
  downloadHuntingCsv,
  executeSavedQuery,
  fetchHuntingHistory,
  fetchHuntingSchema,
  fetchSavedQueries,
  runHuntingSearch,
} from '../services/phase8Api'
import type {
  HuntingFilter,
  HuntingHistoryItem,
  HuntingSchema,
  HuntingSearchResponse,
  SavedHuntingQuery,
} from '../types/phase8'

export function ThreatHuntingPage() {
  const { hasPermission } = useAuth()
  const canExecute = hasPermission('hunting:execute')
  const canManage = hasPermission('hunting:manage')
  const canExport = hasPermission('reports:export') && canExecute

  const [schema, setSchema] = useState<HuntingSchema | null>(null)
  const [targetType, setTargetType] = useState('events')
  const [filters, setFilters] = useState<HuntingFilter[]>([])
  const [result, setResult] = useState<HuntingSearchResponse | null>(null)
  const [saved, setSaved] = useState<SavedHuntingQuery[]>([])
  const [history, setHistory] = useState<HuntingHistoryItem[]>([])
  const [queryName, setQueryName] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [running, setRunning] = useState(false)

  const reloadSideLists = () => {
    fetchSavedQueries().then(setSaved).catch(() => {})
    fetchHuntingHistory().then(setHistory).catch(() => {})
  }

  useEffect(() => {
    fetchHuntingSchema().then(setSchema).catch((err) => setError(err instanceof Error ? err.message : 'Schema failed'))
    reloadSideLists()
  }, [])

  const allowedFields = schema?.targets[targetType]?.fields ?? []
  const operators = schema?.operators ?? ['equals', 'not_equals', 'contains', 'starts_with', 'in', 'greater_than', 'less_than']

  const addFilter = () => {
    if (!allowedFields.length) return
    setFilters((prev) => [...prev, { field: allowedFields[0], operator: 'equals', value: '' }])
  }

  const updateFilter = (idx: number, patch: Partial<HuntingFilter>) => {
    setFilters((prev) => prev.map((f, i) => (i === idx ? { ...f, ...patch } : f)))
  }

  const removeFilter = (idx: number) => {
    setFilters((prev) => prev.filter((_, i) => i !== idx))
  }

  const handleRun = async (page = 1) => {
    setRunning(true)
    setError(null)
    try {
      const cleaned = filters.filter((f) => String(f.value).trim() !== '')
      const res = await runHuntingSearch({ target_type: targetType, filters: cleaned, page, page_size: 25 })
      setResult(res)
      reloadSideLists()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Query failed')
    } finally {
      setRunning(false)
    }
  }

  const handleSave = async () => {
    if (!queryName.trim()) return
    setError(null)
    try {
      const cleaned = filters.filter((f) => String(f.value).trim() !== '')
      await createSavedQuery({
        name: queryName.trim(),
        description: '',
        target_type: targetType,
        filters: cleaned,
        sort_by: schema?.targets[targetType]?.default_sort ?? 'event_timestamp',
        sort_dir: 'desc',
      })
      setQueryName('')
      reloadSideLists()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save query')
    }
  }

  const handleExport = async () => {
    setError(null)
    try {
      const cleaned = filters.filter((f) => String(f.value).trim() !== '')
      await downloadHuntingCsv({ target_type: targetType, filters: cleaned })
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed')
    }
  }

  const handleRunSaved = async (q: SavedHuntingQuery) => {
    setTargetType(q.target_type)
    setFilters(q.filters)
    setRunning(true)
    setError(null)
    try {
      const res = await executeSavedQuery(q.id)
      setResult(res)
      reloadSideLists()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Execution failed')
    } finally {
      setRunning(false)
    }
  }

  const handleDeleteSaved = async (id: string) => {
    try {
      await deleteSavedQuery(id)
      reloadSideLists()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delete failed')
    }
  }

  const columns = result?.items.length ? Object.keys(result.items[0]).filter((k) => k !== 'id') : []

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Hunting Workspace"
        description="Safe, parameterized structured query builder across normalized events, alerts, threat indicators, and incidents."
        actions={
          canExport && (
            <button
              type="button"
              onClick={handleExport}
              className="inline-flex items-center gap-1.5 rounded-lg border border-border-default bg-obsidian-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-500/40"
            >
              <Download className="h-3.5 w-3.5" />
              Export CSV
            </button>
          )
        }
      />

      {error && <ErrorState description={error} />}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <div className="soc-panel space-y-4 p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <label className="text-xs font-medium text-slate-400">Target:</label>
                <select
                  value={targetType}
                  onChange={(e) => {
                    setTargetType(e.target.value)
                    setFilters([])
                    setResult(null)
                  }}
                  className="rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200"
                >
                  <option value="events">Security Events</option>
                  <option value="alerts">Security Alerts</option>
                  <option value="indicators">Threat Indicators</option>
                  <option value="incidents">Security Incidents</option>
                </select>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={addFilter}
                  disabled={!schema || filters.length >= (schema?.max_filters ?? 10)}
                  className="inline-flex items-center gap-1 rounded-md border border-border-default bg-obsidian-800 px-2.5 py-1.5 text-xs text-slate-200 hover:border-emerald-500/40 disabled:opacity-50"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add Filter
                </button>
                {canExecute && (
                  <button
                    type="button"
                    onClick={() => handleRun(1)}
                    disabled={running}
                    className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                  >
                    <Search className="h-3.5 w-3.5" />
                    {running ? 'Running…' : 'Execute Hunt'}
                  </button>
                )}
              </div>
            </div>

            {filters.length === 0 ? (
              <p className="text-xs text-slate-500">
                No filters added. Running the query returns the most recent tenant-scoped {targetType}.
              </p>
            ) : (
              <div className="space-y-2">
                {filters.map((f, idx) => (
                  <div key={idx} className="flex flex-wrap items-center gap-2">
                    <select
                      value={f.field}
                      onChange={(e) => updateFilter(idx, { field: e.target.value })}
                      className="rounded-md border border-border-default bg-obsidian-900 px-2 py-1 text-xs text-slate-200"
                    >
                      {allowedFields.map((fld) => (
                        <option key={fld} value={fld}>{fld}</option>
                      ))}
                    </select>
                    <select
                      value={f.operator}
                      onChange={(e) => updateFilter(idx, { operator: e.target.value })}
                      className="rounded-md border border-border-default bg-obsidian-900 px-2 py-1 text-xs text-slate-200"
                    >
                      {operators.map((op) => (
                        <option key={op} value={op}>{op}</option>
                      ))}
                    </select>
                    <input
                      type="text"
                      value={Array.isArray(f.value) ? f.value.join(',') : String(f.value)}
                      onChange={(e) => updateFilter(idx, { value: e.target.value })}
                      placeholder={f.operator === 'in' ? 'val1,val2,...' : 'value'}
                      className="min-w-[180px] flex-1 rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1 text-xs text-slate-200"
                    />
                    <button
                      type="button"
                      onClick={() => removeFilter(idx)}
                      className="rounded p-1 text-slate-500 hover:text-rose-400"
                      aria-label="Remove filter"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}

            {canManage && (
              <div className="flex items-center gap-2 border-t border-border-subtle pt-3">
                <input
                  type="text"
                  value={queryName}
                  onChange={(e) => setQueryName(e.target.value)}
                  placeholder="Save current query as..."
                  className="flex-1 rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200"
                />
                <button
                  type="button"
                  onClick={handleSave}
                  disabled={!queryName.trim()}
                  className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 disabled:opacity-50"
                >
                  <Bookmark className="h-3.5 w-3.5" />
                  Save Query
                </button>
              </div>
            )}
          </div>

          <div className="soc-panel p-4">
            <div className="mb-3 flex items-center justify-between text-xs text-slate-400">
              <span className="font-semibold text-slate-200">Results</span>
              {result && (
                <span>
                  {result.total} match(es) · {result.duration_ms}ms · page {result.page}
                </span>
              )}
            </div>
            {!result ? (
              <EmptyState title="Execute a hunting query" description="Build structured filters above or run a saved query to inspect matching records." />
            ) : result.items.length === 0 ? (
              <EmptyState title="No matching records" description="Adjust your filters or target type and re-run the hunt." />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border-subtle text-[11px] uppercase text-slate-400">
                    <tr>
                      {columns.slice(0, 8).map((c) => (
                        <th key={c} className="px-2 py-2 font-medium">{c.replace(/_/g, ' ')}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle">
                    {result.items.map((row, rIdx) => (
                      <tr key={String(row.id ?? rIdx)} className="hover:bg-obsidian-800/50">
                        {columns.slice(0, 8).map((c) => (
                          <td key={c} className="max-w-[200px] truncate px-2 py-2 font-mono text-slate-300">
                            {row[c] === null || row[c] === undefined ? '—' : String(row[c])}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

        <div className="space-y-4">
          <div className="soc-panel p-4">
            <h3 className="mb-3 flex items-center gap-1.5 text-sm font-semibold text-slate-200">
              <Bookmark className="h-4 w-4 text-emerald-400" />
              Saved Queries ({saved.length})
            </h3>
            {saved.length === 0 ? (
              <p className="text-xs text-slate-500">No saved queries yet.</p>
            ) : (
              <ul className="space-y-2 text-xs">
                {saved.map((q) => (
                  <li key={q.id} className="rounded border border-border-subtle bg-obsidian-950/60 p-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-medium text-slate-200">{q.name}</span>
                      <span className="text-[10px] uppercase text-emerald-300">{q.target_type}</span>
                    </div>
                    <div className="mt-2 flex items-center gap-2">
                      {canExecute && (
                        <button
                          type="button"
                          onClick={() => handleRunSaved(q)}
                          className="inline-flex items-center gap-1 rounded bg-emerald-500/10 px-2 py-0.5 text-[11px] text-emerald-300 hover:bg-emerald-500/20"
                        >
                          <Play className="h-3 w-3" /> Run
                        </button>
                      )}
                      {canManage && (
                        <button
                          type="button"
                          onClick={() => handleDeleteSaved(q.id)}
                          className="inline-flex items-center gap-1 rounded bg-rose-500/10 px-2 py-0.5 text-[11px] text-rose-300 hover:bg-rose-500/20"
                        >
                          <Trash2 className="h-3 w-3" /> Delete
                        </button>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="soc-panel p-4">
            <h3 className="mb-3 flex items-center gap-1.5 text-sm font-semibold text-slate-200">
              <History className="h-4 w-4 text-slate-400" />
              Execution History
            </h3>
            {history.length === 0 ? (
              <p className="text-xs text-slate-500">No executions logged yet.</p>
            ) : (
              <ul className="space-y-2 text-xs">
                {history.slice(0, 12).map((h) => (
                  <li key={h.id} className="flex items-center justify-between border-b border-border-subtle pb-1.5">
                    <div>
                      <span className="font-medium uppercase text-slate-300">{h.target_type}</span>
                      <span className="ml-2 text-slate-500">{h.filters.length} filter(s)</span>
                    </div>
                    <span className="font-mono text-emerald-300">{h.result_count} ({h.duration_ms}ms)</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
