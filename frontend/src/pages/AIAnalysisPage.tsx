import { Bot, CheckCircle2, RefreshCw, ShieldAlert, XCircle } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { ErrorState } from '../components/ui/ErrorState'
import { useAuth } from '../features/auth/useAuth'
import { formatShortTimestamp } from '../lib/format'
import { fetchAlerts } from '../services/detectionsApi'
import {
  fetchAIAnalyses,
  fetchAIProviderStatus,
  requestAIAnalysis,
  reviewAIAnalysis,
} from '../services/phase6Api'
import type { AlertSummaryRecord } from '../types/detections'
import type { AIAnalysisRecord, AIProviderStatusResponse } from '../types/phase6'

export function AIAnalysisPage() {
  const { hasPermission } = useAuth()
  const canAnalyze = hasPermission('assistant:use')
  const canReview = hasPermission('alerts:write')

  const [status, setStatus] = useState<AIProviderStatusResponse | null>(null)
  const [analyses, setAnalyses] = useState<AIAnalysisRecord[]>([])
  const [alerts, setAlerts] = useState<AlertSummaryRecord[]>([])
  const [selectedAlertCode, setSelectedAlertCode] = useState('')
  const [loading, setLoading] = useState(true)
  const [running, setRunning] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [banner, setBanner] = useState<string | null>(null)
  const [reloadTick, setReloadTick] = useState(0)

  const refresh = useCallback(() => {
    setLoading(true)
    setError(null)
    setReloadTick((t) => t + 1)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    Promise.all([
      fetchAIProviderStatus(controller.signal),
      fetchAIAnalyses(undefined, controller.signal),
      fetchAlerts({ pageSize: 50 }, controller.signal),
    ])
      .then(([statusResp, listResp, alertResp]) => {
        if (controller.signal.aborted) return
        setStatus(statusResp)
        setAnalyses(listResp)
        setAlerts(alertResp.items)
        if (!selectedAlertCode && alertResp.items.length > 0) {
          setSelectedAlertCode(alertResp.items[0].alert_code)
        }
        setError(null)
      })
      .catch((err: unknown) => {
        if (!controller.signal.aborted) {
          setError(err instanceof Error ? err.message : 'Unable to load AI analysis workspace')
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reloadTick])

  const handleRun = async () => {
    if (!selectedAlertCode) return
    setRunning(true)
    setError(null)
    setBanner(null)
    try {
      const res = await requestAIAnalysis(selectedAlertCode)
      if (res.status === 'unavailable') {
        setBanner(res.raw_error || 'No AI provider is configured.')
      } else if (res.status === 'failed') {
        setError(res.raw_error || 'AI provider request failed.')
      } else {
        setBanner(`Analysis completed for ${selectedAlertCode} (confidence: ${res.confidence_score ?? 'n/a'}%).`)
      }
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'AI analysis request failed')
    } finally {
      setRunning(false)
    }
  }

  const handleReview = async (id: string, decision: 'approved' | 'rejected') => {
    try {
      await reviewAIAnalysis(id, decision)
      setBanner(`Marked AI analysis as ${decision}.`)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Review update failed')
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="AI Threat Analysis"
        description="Advisory-only structured AI investigation enrichment for alerts. Telemetry is redacted before external processing, and all recommendations require human analyst approval."
        actions={
          <button
            type="button"
            onClick={refresh}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-secondary hover:text-txt-primary"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </button>
        }
      />

      {status && (
        <div
          className={`rounded-lg border px-4 py-3 text-xs ${
            status.configured
              ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-200'
              : 'border-amber-500/35 bg-amber-500/10 text-amber-200'
          }`}
        >
          <span className="font-semibold">
            Provider status: {status.configured ? `Connected (${status.provider} / ${status.model})` : 'Not Configured'}
          </span>{' '}
          — {status.message}
        </div>
      )}

      {banner && (
        <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          {banner}
        </div>
      )}
      {error && <ErrorState title="AI analysis error" description={error} onRetry={refresh} />}

      {canAnalyze && (
        <section className="soc-panel flex flex-wrap items-end gap-3 p-5">
          <div className="min-w-[240px] flex-1">
            <label className="mb-1 block text-xs font-medium text-txt-secondary">
              Select Alert to Analyze
            </label>
            <select
              value={selectedAlertCode}
              onChange={(e) => setSelectedAlertCode(e.target.value)}
              className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
            >
              {alerts.length === 0 && <option value="">No alerts available</option>}
              {alerts.map((a) => (
                <option key={a.id} value={a.alert_code}>
                  {a.alert_code} — {a.title} ({a.severity})
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            disabled={running || !selectedAlertCode}
            onClick={() => void handleRun()}
            className="inline-flex h-9 items-center gap-2 rounded-lg bg-accent-emerald px-4 text-xs font-medium text-graphite-bg hover:bg-accent-emeraldHover disabled:opacity-60"
          >
            <Bot className="h-3.5 w-3.5" aria-hidden="true" />
            {running ? 'Analyzing…' : 'Analyze Selected Alert'}
          </button>
        </section>
      )}

      <section className="space-y-4">
        <h2 className="text-sm font-semibold text-txt-primary">
          Analysis History ({analyses.length})
        </h2>
        {!loading && analyses.length === 0 ? (
          <div className="soc-panel p-6 text-center text-xs text-txt-muted">
            No AI threat analyses recorded yet. Select an alert above to request advisory analysis.
          </div>
        ) : (
          analyses.map((a) => (
            <article key={a.id} className="soc-panel space-y-3 p-5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  {a.alert_code && (
                    <Link
                      to={`/alerts/${a.alert_code}`}
                      className="font-mono text-accent-emeraldSoft hover:underline"
                    >
                      {a.alert_code}
                    </Link>
                  )}
                  <span className="font-medium text-txt-primary">{a.alert_title ?? 'Alert'}</span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                      a.status === 'completed'
                        ? 'bg-emerald-500/15 text-emerald-300'
                        : a.status === 'unavailable'
                          ? 'bg-amber-500/15 text-amber-300'
                          : 'bg-red-500/15 text-red-300'
                    }`}
                  >
                    {a.status}
                  </span>
                  {a.confidence_score !== null && (
                    <span className="rounded-full border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[11px] text-sky-300">
                      AI Confidence: {a.confidence_score}%
                    </span>
                  )}
                </div>
                <span className="font-mono text-[11px] text-txt-muted">
                  {a.provider}{a.model ? ` / ${a.model}` : ''} · {a.redaction_count} redacted · {formatShortTimestamp(a.created_at)}
                </span>
              </div>

              {a.status !== 'completed' ? (
                <p className="text-amber-200/90">{a.raw_error}</p>
              ) : (
                <div className="space-y-3">
                  <p className="leading-relaxed text-txt-secondary">{a.threat_summary}</p>
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    <div>
                      <p className="font-semibold text-txt-primary">Evidence</p>
                      <ul className="mt-1 list-disc space-y-0.5 pl-4 text-txt-secondary">
                        {a.evidence.map((e, i) => (
                          <li key={i}>{e}</li>
                        ))}
                      </ul>
                    </div>
                    <div>
                      <p className="font-semibold text-txt-primary">Recommended Investigation Steps</p>
                      <ul className="mt-1 list-disc space-y-0.5 pl-4 text-txt-secondary">
                        {a.recommended_investigation_steps.map((s, i) => (
                          <li key={i}>{s}</li>
                        ))}
                      </ul>
                    </div>
                    <div>
                      <p className="font-semibold text-txt-primary">Recommended Remediation (Advisory)</p>
                      <ul className="mt-1 list-disc space-y-0.5 pl-4 text-txt-secondary">
                        {a.recommended_remediation_actions.map((s, i) => (
                          <li key={i}>{s}</li>
                        ))}
                      </ul>
                    </div>
                    <div>
                      <p className="font-semibold text-txt-primary">Uncertainties & Missing Evidence</p>
                      <ul className="mt-1 list-disc space-y-0.5 pl-4 text-txt-secondary">
                        {[...a.missing_evidence, ...a.uncertainties].map((s, i) => (
                          <li key={i}>{s}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-graphite-border pt-2.5">
                    <span className="inline-flex items-center gap-1 text-[11px] text-txt-muted">
                      <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                      Analyst Review Status: <strong className="text-txt-primary">{a.review_status.replaceAll('_', ' ')}</strong>
                    </span>
                    {canReview && (
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => void handleReview(a.id, 'approved')}
                          className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-[11px] text-emerald-300 hover:bg-emerald-500/25"
                        >
                          <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                          Approve
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleReview(a.id, 'rejected')}
                          className="inline-flex items-center gap-1 rounded border border-red-500/40 bg-red-500/15 px-2.5 py-1 text-[11px] text-red-300 hover:bg-red-500/25"
                        >
                          <XCircle className="h-3 w-3" aria-hidden="true" />
                          Reject
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </article>
          ))
        )}
      </section>
    </div>
  )
}
