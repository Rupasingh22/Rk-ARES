import { useEffect, useState } from 'react'
import { ArrowLeft, Check, X } from 'lucide-react'
import { Link, useParams } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { LoadingSkeleton } from '../components/ui/LoadingSkeleton'
import { useAuth } from '../features/auth/useAuth'
import {
  cancelInvestigation,
  fetchInvestigationDetail,
  reviewRecommendation,
} from '../services/phase9Api'
import type { AIInvestigationDetailResponse } from '../types/phase9'

export function InvestigationDetailPage() {
  const { investigationId } = useParams<{ investigationId: string }>()
  const { hasPermission } = useAuth()
  const canReview = hasPermission('investigations:review')
  const canCancel = hasPermission('investigations:cancel')

  const [detail, setDetail] = useState<AIInvestigationDetailResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const reload = () => {
    if (!investigationId) return
    fetchInvestigationDetail(investigationId)
      .then((d) => {
        setDetail(d)
        setError(null)
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load investigation'))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    if (!investigationId) return
    const ctrl = new AbortController()
    fetchInvestigationDetail(investigationId, ctrl.signal)
      .then((d) => {
        setDetail(d)
        setError(null)
      })
      .catch((err) => {
        if (ctrl.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Failed to load investigation')
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false)
      })
    return () => ctrl.abort()
  }, [investigationId])

  const handleReview = async (recId: string, status: string) => {
    try {
      await reviewRecommendation(recId, status, `Analyst marked ${status}`)
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Review failed')
    }
  }

  const handleCancel = async () => {
    if (!detail) return
    try {
      await cancelInvestigation(detail.investigation.id)
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cancel failed')
    }
  }

  if (loading && !detail) return <LoadingSkeleton className="h-48 w-full" />
  if (error) return <ErrorState description={error} />
  if (!detail) return <EmptyState title="Investigation not found" description="No matching investigation in your tenant." />

  const inv = detail.investigation

  return (
    <div className="space-y-6">
      <Link to="/investigations" className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-emerald-300">
        <ArrowLeft className="h-3.5 w-3.5" /> Back to Investigations
      </Link>

      <PageHeader
        title={`${inv.investigation_code}: ${inv.title}`}
        description={`Scope: ${inv.source_type}:${inv.source_id} · Status: ${inv.status.replace(/_/g, ' ')} · Confidence: ${inv.confidence_level}`}
        actions={
          canCancel && !['completed', 'cancelled', 'failed'].includes(inv.status) && (
            <button
              type="button"
              onClick={handleCancel}
              className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs text-rose-300"
            >
              Cancel Investigation
            </button>
          )
        }
      />

      <div className="soc-panel p-4 text-xs">
        <h3 className="mb-2 text-sm font-semibold text-slate-200">Investigation Summary</h3>
        <p className="text-slate-300">{inv.summary || 'No summary generated.'}</p>
        {inv.attack_techniques.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-1.5">
            {inv.attack_techniques.map((t) => (
              <span key={t} className="rounded bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                {t}
              </span>
            ))}
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="soc-panel p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Findings & Hypotheses ({detail.findings.length})</h3>
          <ul className="space-y-2.5 text-xs">
            {detail.findings.map((f) => (
              <li key={f.id} className="rounded border border-border-subtle bg-obsidian-950/60 p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-200">{f.title}</span>
                  <span className="rounded bg-obsidian-800 px-1.5 py-0.5 text-[10px] uppercase text-emerald-300">
                    {f.classification.replace(/_/g, ' ')}
                  </span>
                </div>
                <p className="mt-1 text-slate-300">{f.statement}</p>
                <p className="mt-1 text-[10px] text-slate-500">
                  {f.is_ai_generated ? 'AI Hypothesis' : 'Deterministic Observation'} · Confidence: {f.confidence}%
                </p>
              </li>
            ))}
          </ul>
        </div>

        <div className="soc-panel p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Recommendations ({detail.recommendations.length})</h3>
          {detail.recommendations.length === 0 ? (
            <p className="text-xs text-slate-500">No recommendations generated.</p>
          ) : (
            <ul className="space-y-2.5 text-xs">
              {detail.recommendations.map((r) => (
                <li key={r.id} className="rounded border border-border-subtle bg-obsidian-950/60 p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="uppercase text-[10px] font-semibold text-amber-300">{r.category.replace(/_/g, ' ')}</span>
                    <span className="uppercase text-[10px] text-slate-400">{r.review_status}</span>
                  </div>
                  <p className="mt-1 text-slate-200">{r.description}</p>
                  <p className="mt-1 text-[11px] text-slate-400">{r.reasoning_summary}</p>
                  {canReview && r.review_status === 'pending' && (
                    <div className="mt-2 flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => handleReview(r.id, 'accepted')}
                        className="inline-flex items-center gap-1 rounded bg-emerald-500/15 px-2 py-0.5 text-[11px] text-emerald-300"
                      >
                        <Check className="h-3 w-3" /> Accept
                      </button>
                      <button
                        type="button"
                        onClick={() => handleReview(r.id, 'rejected')}
                        className="inline-flex items-center gap-1 rounded bg-rose-500/15 px-2 py-0.5 text-[11px] text-rose-300"
                      >
                        <X className="h-3 w-3" /> Reject
                      </button>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="soc-panel p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Collected Evidence ({detail.evidence.length})</h3>
          {detail.evidence.length === 0 ? (
            <p className="text-xs text-slate-500">No evidence collected.</p>
          ) : (
            <ul className="space-y-2 text-xs">
              {detail.evidence.map((e) => (
                <li key={e.id} className="border-b border-border-subtle pb-2">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-emerald-300">{e.evidence_type}: {e.source_id}</span>
                    <span className="text-[10px] text-slate-500">Relevance {e.relevance_score}%</span>
                  </div>
                  <p className="text-slate-300">{e.source_label}</p>
                  <p className="text-[11px] text-slate-500">{e.summary}</p>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="soc-panel p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Execution Steps ({detail.steps.length})</h3>
          <ul className="space-y-1.5 text-xs">
            {detail.steps.map((s) => (
              <li key={s.id} className="flex items-start justify-between gap-2 border-b border-border-subtle pb-1.5">
                <div>
                  <span className="font-mono text-slate-300">{s.step_index}. {s.step_name}</span>
                  <p className="text-[11px] text-slate-500">{s.detail}</p>
                </div>
                <span className="shrink-0 text-[10px] uppercase text-emerald-300">{s.status}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  )
}
