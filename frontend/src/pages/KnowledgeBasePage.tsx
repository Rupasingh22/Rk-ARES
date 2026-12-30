import { useEffect, useState } from 'react'
import { Archive, BookOpen, CheckCircle2, Plus, Search } from 'lucide-react'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { useAuth } from '../features/auth/useAuth'
import { createKnowledge, fetchKnowledge, reviewKnowledge } from '../services/phase9Api'
import type { AIKnowledgeEntryRecord } from '../types/phase9'

export function KnowledgeBasePage() {
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('knowledge:write')
  const canReview = hasPermission('knowledge:review')

  const [entries, setEntries] = useState<AIKnowledgeEntryRecord[]>([])
  const [search, setSearch] = useState('')
  const [title, setTitle] = useState('')
  const [summary, setSummary] = useState('')
  const [lessons, setLessons] = useState('')
  const [error, setError] = useState<string | null>(null)

  const reload = () => {
    fetchKnowledge({ search }).then(setEntries).catch(() => {})
  }

  useEffect(() => {
    const ctrl = new AbortController()
    fetchKnowledge({ search }, ctrl.signal)
      .then((res) => {
        setEntries(res)
        setError(null)
      })
      .catch((err) => {
        if (ctrl.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Failed to load knowledge base')
      })
    return () => ctrl.abort()
  }, [search])

  const handleCreate = async () => {
    if (!title.trim() || !summary.trim()) return
    setError(null)
    try {
      await createKnowledge({ title: title.trim(), summary: summary.trim(), lessons_learned: lessons.trim() })
      setTitle('')
      setSummary('')
      setLessons('')
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save entry')
    }
  }

  const handleReview = async (id: string, status: string) => {
    try {
      await reviewKnowledge(id, status)
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Review failed')
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Investigation Knowledge Base"
        description="Tenant-scoped repository of analyst-reviewed investigation summaries and lessons learned."
      />

      {error && <ErrorState description={error} />}

      {canWrite && (
        <div className="soc-panel space-y-3 p-4">
          <p className="text-xs font-semibold text-slate-200">Save Investigation Knowledge (starts as Draft)</p>
          <input
            type="text"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Title"
            className="w-full rounded-md border border-border-default bg-obsidian-900 px-3 py-1.5 text-xs text-slate-200"
          />
          <textarea
            value={summary}
            onChange={(e) => setSummary(e.target.value)}
            placeholder="Summary of verified findings..."
            rows={2}
            className="w-full rounded-md border border-border-default bg-obsidian-900 px-3 py-1.5 text-xs text-slate-200"
          />
          <textarea
            value={lessons}
            onChange={(e) => setLessons(e.target.value)}
            placeholder="Lessons learned (optional)"
            rows={2}
            className="w-full rounded-md border border-border-default bg-obsidian-900 px-3 py-1.5 text-xs text-slate-200"
          />
          <button
            type="button"
            onClick={handleCreate}
            disabled={!title.trim() || !summary.trim()}
            className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" /> Save Draft Entry
          </button>
        </div>
      )}

      <div className="relative max-w-md">
        <Search className="absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search knowledge base..."
          className="w-full rounded-md border border-border-default bg-obsidian-900 py-1.5 pl-8 pr-3 text-xs text-slate-200"
        />
      </div>

      {entries.length === 0 ? (
        <EmptyState icon={BookOpen} title="No knowledge entries yet" description="Save verified findings from completed investigations." />
      ) : (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          {entries.map((k) => (
            <div key={k.id} className="soc-panel p-4 text-xs">
              <div className="flex items-center justify-between gap-2">
                <h3 className="font-semibold text-slate-200">{k.title}</h3>
                <span className="rounded bg-obsidian-800 px-2 py-0.5 text-[10px] uppercase text-emerald-300">
                  {k.review_status}
                </span>
              </div>
              <p className="mt-2 text-slate-300">{k.summary}</p>
              {k.lessons_learned && (
                <p className="mt-2 border-t border-border-subtle pt-2 text-slate-400">
                  <strong className="text-slate-300">Lessons:</strong> {k.lessons_learned}
                </p>
              )}
              {canReview && k.review_status !== 'archived' && (
                <div className="mt-3 flex items-center gap-2">
                  {k.review_status === 'draft' && (
                    <button
                      type="button"
                      onClick={() => handleReview(k.id, 'approved')}
                      className="inline-flex items-center gap-1 rounded bg-emerald-500/15 px-2 py-0.5 text-[11px] text-emerald-300"
                    >
                      <CheckCircle2 className="h-3 w-3" /> Approve
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => handleReview(k.id, 'archived')}
                    className="inline-flex items-center gap-1 rounded bg-obsidian-800 px-2 py-0.5 text-[11px] text-slate-300"
                  >
                    <Archive className="h-3 w-3" /> Archive
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
