import { useEffect, useState } from 'react'
import { Activity, CheckCircle2, Play, ShieldCheck, Sparkles } from 'lucide-react'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { LoadingSkeleton } from '../components/ui/LoadingSkeleton'
import { MetricCard } from '../components/ui/MetricCard'
import { useAuth } from '../features/auth/useAuth'
import { fetchAIQuality, runAIEvaluation } from '../services/phase9Api'
import type { AIQualityResponse } from '../types/phase9'

export function AIQualityPage() {
  const { hasPermission } = useAuth()
  const canManage = hasPermission('ai_quality:manage')

  const [data, setData] = useState<AIQualityResponse | null>(null)
  const [running, setRunning] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const reload = () => {
    fetchAIQuality()
      .then((res) => {
        setData(res)
        setError(null)
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load AI quality'))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    const ctrl = new AbortController()
    fetchAIQuality(ctrl.signal)
      .then((res) => {
        setData(res)
        setError(null)
      })
      .catch((err) => {
        if (ctrl.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Failed to load AI quality')
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false)
      })
    return () => ctrl.abort()
  }, [])

  const handleEvaluate = async () => {
    setRunning(true)
    setError(null)
    try {
      await runAIEvaluation()
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Evaluation failed')
    } finally {
      setRunning(false)
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="AI Quality & Guardrails"
        description="Real provider health, usage metrics, analyst feedback rates, and synthetic security guardrail evaluation runs."
        actions={
          canManage && (
            <button
              type="button"
              onClick={handleEvaluate}
              disabled={running}
              className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" /> {running ? 'Evaluating…' : 'Run Guardrail Eval'}
            </button>
          )
        }
      />

      {error && <ErrorState description={error} />}
      {loading && !data && <LoadingSkeleton className="h-48 w-full" />}

      {data && (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard
              label="Provider Status"
              value={data.provider_status.configured ? 'Configured' : 'Unconfigured'}
              timeRangeLabel={data.provider_status.provider}
              icon={Sparkles}
              accentClass={
                data.provider_status.configured
                  ? 'text-emerald-300 bg-emerald-500/10 border-emerald-500/20'
                  : 'text-amber-300 bg-amber-500/10 border-amber-500/20'
              }
            />
            <MetricCard
              label="Investigation Completion"
              value={data.investigations.completion_rate === null ? '—' : `${data.investigations.completion_rate}%`}
              timeRangeLabel={`${data.investigations.completed_or_review}/${data.investigations.total}`}
              icon={CheckCircle2}
            />
            <MetricCard
              label="Provider Success Rate"
              value={data.provider_usage.success_rate === null ? '—' : `${data.provider_usage.success_rate}%`}
              timeRangeLabel={`${data.provider_usage.total_requests} requests`}
              icon={Activity}
              helperText={`${data.provider_usage.total_redactions} redactions`}
            />
            <MetricCard
              label="Recommendation Acceptance"
              value={data.analyst_feedback.acceptance_rate === null ? '—' : `${data.analyst_feedback.acceptance_rate}%`}
              timeRangeLabel={`${data.analyst_feedback.reviewed_count} reviewed`}
              icon={ShieldCheck}
            />
          </div>

          <div className="soc-panel p-4">
            <h3 className="mb-3 text-sm font-semibold text-slate-200">Synthetic Guardrail Evaluations</h3>
            {data.recent_evaluations.length === 0 ? (
              <EmptyState title="No evaluations run yet" description="Click 'Run Guardrail Eval' to verify prompt-injection defense, secret redaction, and schema validation." />
            ) : (
              <ul className="space-y-2 text-xs">
                {data.recent_evaluations.map((ev) => (
                  <li key={ev.id} className="flex items-center justify-between border-b border-border-subtle pb-2">
                    <div>
                      <span className="font-mono text-emerald-300">{ev.dataset_name}</span>
                      <span className="ml-2 text-slate-500">{new Date(ev.created_at).toLocaleString()}</span>
                    </div>
                    <span className="font-mono text-slate-200">
                      {ev.passed_cases}/{ev.total_cases} passed
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      )}
    </div>
  )
}
