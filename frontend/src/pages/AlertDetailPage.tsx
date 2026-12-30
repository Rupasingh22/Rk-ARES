import {
  ArrowLeft,
  Bot,
  CheckCircle2,
  Clock,
  Gauge,
  MessageSquarePlus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  XCircle,
} from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link, useParams } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { ErrorState } from '../components/ui/ErrorState'
import { SeverityBadge } from '../components/ui/SeverityBadge'
import { useAuth } from '../features/auth/useAuth'
import { formatShortTimestamp } from '../lib/format'
import {
  addAlertNote,
  assignAlert,
  fetchAlertDetail,
  fetchAssignableUsers,
  updateAlertStatus,
} from '../services/detectionsApi'
import {
  fetchAIAnalyses,
  fetchAIProviderStatus,
  fetchAlertRisk,
  recalculateAlertRisk,
  requestAIAnalysis,
  reviewAIAnalysis,
} from '../services/phase6Api'
import type {
  AlertDetailRecord,
  AssignableUserRecord,
  ManagedAlertStatus,
} from '../types/detections'
import type {
  AIAnalysisRecord,
  AIProviderStatusResponse,
  AlertRiskDetailResponse,
} from '../types/phase6'
import { ManagedAlertStatusBadge } from './AlertsPage'

const STATUS_ACTIONS: Array<{ status: ManagedAlertStatus; label: string }> = [
  { status: 'acknowledged', label: 'Acknowledge' },
  { status: 'investigating', label: 'Investigate' },
  { status: 'resolved', label: 'Resolve' },
  { status: 'false_positive', label: 'False Positive' },
]

export function AlertDetailPage() {
  const { alertId } = useParams<{ alertId: string }>()
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('alerts:write')
  const canAssign = hasPermission('alerts:assign')
  const canReadRisk = hasPermission('risk:read')
  const canRecalcRisk = hasPermission('risk:recalculate')
  const canUseAI = hasPermission('assistant:use')

  const [alert, setAlert] = useState<AlertDetailRecord | null>(null)
  const [users, setUsers] = useState<AssignableUserRecord[]>([])
  const [riskDetail, setRiskDetail] = useState<AlertRiskDetailResponse | null>(null)
  const [aiStatus, setAIStatus] = useState<AIProviderStatusResponse | null>(null)
  const [aiAnalyses, setAIAnalyses] = useState<AIAnalysisRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)

  const [statusReason, setStatusReason] = useState('')
  const [noteContent, setNoteContent] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [runningAI, setRunningAI] = useState(false)
  const [recalcLoading, setRecalcLoading] = useState(false)
  const [reloadTick, setReloadTick] = useState(0)

  const refresh = useCallback(() => {
    setLoading(true)
    setError(null)
    setReloadTick((t) => t + 1)
  }, [])

  useEffect(() => {
    if (!alertId) return
    const controller = new AbortController()
    const tasks: Array<Promise<unknown>> = [
      fetchAlertDetail(alertId, controller.signal).then((detail) => {
        if (!controller.signal.aborted) setAlert(detail)
      }),
      fetchAIProviderStatus(controller.signal)
        .then((st) => {
          if (!controller.signal.aborted) setAIStatus(st)
        })
        .catch(() => {
          // Non-fatal if status check is unavailable
        }),
      fetchAIAnalyses(alertId, controller.signal)
        .then((list) => {
          if (!controller.signal.aborted) setAIAnalyses(list)
        })
        .catch(() => {
          // Non-fatal
        }),
    ]
    if (canReadRisk) {
      tasks.push(
        fetchAlertRisk(alertId, controller.signal)
          .then((rd) => {
            if (!controller.signal.aborted) setRiskDetail(rd)
          })
          .catch(() => {
            // Non-fatal
          }),
      )
    }
    if (canAssign) {
      tasks.push(
        fetchAssignableUsers(controller.signal).then((list) => {
          if (!controller.signal.aborted) setUsers(list)
        }),
      )
    }
    Promise.all(tasks)
      .catch((err: unknown) => {
        if (!controller.signal.aborted) {
          setError(err instanceof Error ? err.message : 'Unable to load alert detail')
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [alertId, canAssign, canReadRisk, reloadTick])

  const handleRecalculateRisk = async () => {
    if (!alert) return
    setRecalcLoading(true)
    setError(null)
    setMessage(null)
    try {
      const updated = await recalculateAlertRisk(alert.alert_code)
      setMessage(`Risk score recalculated: ${updated.score}/100 (${updated.risk_level}).`)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to recalculate risk score')
    } finally {
      setRecalcLoading(false)
    }
  }

  const handleRunAIAnalysis = async () => {
    if (!alert) return
    setRunningAI(true)
    setError(null)
    setMessage(null)
    try {
      const res = await requestAIAnalysis(alert.alert_code)
      if (res.status === 'unavailable') {
        setMessage(res.raw_error || 'No AI provider is configured.')
      } else if (res.status === 'failed') {
        setError(res.raw_error || 'AI provider request failed.')
      } else {
        setMessage(
          `AI investigation analysis completed (AI confidence: ${res.confidence_score ?? 'n/a'}%). Analyst review required.`,
        )
      }
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'AI analysis request failed')
    } finally {
      setRunningAI(false)
    }
  }

  const handleReviewAI = async (analysisId: string, decision: 'approved' | 'rejected') => {
    setError(null)
    setMessage(null)
    try {
      await reviewAIAnalysis(analysisId, decision)
      setMessage(`AI analysis marked as ${decision}.`)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update review status')
    }
  }

  const handleStatusChange = async (nextStatus: ManagedAlertStatus) => {
    if (!alert) return
    setSubmitting(true)
    setError(null)
    setMessage(null)
    try {
      await updateAlertStatus(alert.alert_code, nextStatus, statusReason)
      setStatusReason('')
      setMessage(`Alert status updated to ${nextStatus.replaceAll('_', ' ')}.`)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update status')
    } finally {
      setSubmitting(false)
    }
  }

  const handleAssign = async (userId: string) => {
    if (!alert) return
    setSubmitting(true)
    setError(null)
    setMessage(null)
    try {
      await assignAlert(alert.alert_code, userId || null)
      setMessage(userId ? 'Alert assignment updated.' : 'Alert unassigned.')
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to assign alert')
    } finally {
      setSubmitting(false)
    }
  }

  const handleAddNote = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (!alert || !noteContent.trim()) return
    setSubmitting(true)
    setError(null)
    setMessage(null)
    try {
      await addAlertNote(alert.alert_code, noteContent.trim())
      setNoteContent('')
      setMessage('Investigation note added.')
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add note')
    } finally {
      setSubmitting(false)
    }
  }

  if (loading && !alert) {
    return (
      <div className="space-y-4">
        <div className="h-8 w-64 animate-pulse rounded bg-graphite-elevated" />
        <div className="h-48 animate-pulse rounded-xl bg-graphite-panel" />
      </div>
    )
  }

  if (error && !alert) {
    return <ErrorState title="Alert unavailable" description={error} onRetry={refresh} />
  }

  if (!alert) return null

  return (
    <div className="space-y-6">
      <div>
        <Link
          to="/alerts"
          className="inline-flex items-center gap-1.5 text-xs text-txt-secondary hover:text-accent-emeraldSoft"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          Back to Alerts
        </Link>
      </div>

      <PageHeader
        title={`${alert.alert_code} — ${alert.title}`}
        description={`${alert.rule_code ?? 'RULE'} · ${alert.rule_name}${alert.is_synthetic ? ' · Simulated detection' : ''}`}
        actions={
          <div className="flex items-center gap-2">
            <SeverityBadge severity={alert.severity} />
            <ManagedAlertStatusBadge status={alert.status} />
            <button
              type="button"
              onClick={refresh}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-graphite-border bg-graphite-sidebar px-2.5 text-xs text-txt-secondary hover:text-txt-primary"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        }
      />

      {message && (
        <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          {message}
        </div>
      )}
      {error && <ErrorState title="Action failed" description={error} onRetry={refresh} />}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <section className="soc-panel space-y-4 p-5">
            <h2 className="text-sm font-semibold text-txt-primary">Alert Summary</h2>
            <p className="text-xs leading-relaxed text-txt-secondary">{alert.description}</p>

            <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-3">
              <div>
                <p className="text-[11px] uppercase tracking-wider text-txt-muted">Source IP</p>
                <p className="mt-0.5 font-mono text-txt-primary">{alert.source_ip ?? '—'}</p>
              </div>
              <div>
                <p className="text-[11px] uppercase tracking-wider text-txt-muted">User</p>
                <p className="mt-0.5 font-mono text-txt-primary">{alert.username ?? '—'}</p>
              </div>
              <div>
                <p className="text-[11px] uppercase tracking-wider text-txt-muted">Host</p>
                <p className="mt-0.5 font-mono text-txt-primary">{alert.hostname ?? '—'}</p>
              </div>
              <div>
                <p className="text-[11px] uppercase tracking-wider text-txt-muted">Category</p>
                <p className="mt-0.5 capitalize text-txt-primary">
                  {alert.category.replaceAll('_', ' ')}
                </p>
              </div>
              <div>
                <p className="text-[11px] uppercase tracking-wider text-txt-muted">MITRE</p>
                <p className="mt-0.5 font-mono text-accent-emeraldSoft">
                  {alert.mitre_technique ?? '—'}
                </p>
              </div>
              <div>
                <p className="text-[11px] uppercase tracking-wider text-txt-muted">Events</p>
                <p className="mt-0.5 font-mono text-txt-primary">{alert.event_count}</p>
              </div>
            </div>

            {alert.remediation && (
              <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/5 p-3">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-accent-emeraldSoft">
                  <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  Remediation Guidance
                </div>
                <p className="mt-1 text-xs text-txt-secondary">{alert.remediation}</p>
              </div>
            )}
          </section>

          <section className="soc-panel p-5">
            <h2 className="text-sm font-semibold text-txt-primary">
              Related Security Events ({alert.related_events.length})
            </h2>
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-graphite-border text-[11px] uppercase tracking-wider text-txt-muted">
                  <tr>
                    <th className="py-2 pr-3">Event ID</th>
                    <th className="py-2 pr-3">Category / Type</th>
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3">Source IP</th>
                    <th className="py-2 pr-3">User</th>
                    <th className="py-2">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-graphite-border/60">
                  {alert.related_events.map((evt) => (
                    <tr key={evt.id}>
                      <td className="py-2 pr-3 font-mono text-accent-emeraldSoft">{evt.event_id}</td>
                      <td className="py-2 pr-3 text-txt-primary">
                        {evt.event_category} / {evt.event_type}
                      </td>
                      <td className="py-2 pr-3">
                        <SeverityBadge severity={evt.severity} />
                      </td>
                      <td className="py-2 pr-3 font-mono text-txt-secondary">
                        {evt.source_ip ?? '—'}
                      </td>
                      <td className="py-2 pr-3 font-mono text-txt-secondary">
                        {evt.username ?? '—'}
                      </td>
                      <td className="py-2 font-mono text-txt-secondary">
                        {formatShortTimestamp(evt.event_timestamp)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="soc-panel space-y-4 p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Bot className="h-4 w-4 text-accent-emeraldSoft" aria-hidden="true" />
                <h2 className="text-sm font-semibold text-txt-primary">
                  AI-Assisted Investigation (Advisory Only)
                </h2>
              </div>
              {canUseAI && (
                <button
                  type="button"
                  disabled={runningAI}
                  onClick={() => void handleRunAIAnalysis()}
                  className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-accent-emerald px-3 text-xs font-medium text-graphite-bg hover:bg-accent-emeraldHover disabled:opacity-60"
                >
                  <Bot className="h-3.5 w-3.5" aria-hidden="true" />
                  {runningAI ? 'Analyzing…' : 'Analyze Alert'}
                </button>
              )}
            </div>

            {aiStatus && !aiStatus.configured && (
              <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                <span className="font-semibold">AI Provider Not Configured:</span>{' '}
                {aiStatus.message}
              </div>
            )}

            <p className="text-[11px] text-txt-muted">
              Telemetry is redacted before external AI processing. AI output is untrusted advisory text and never executes automated security actions. Human analyst review is required.
            </p>

            {aiAnalyses.length === 0 ? (
              <p className="text-xs text-txt-muted">
                No AI investigation records for this alert yet.
              </p>
            ) : (
              <div className="space-y-3">
                {aiAnalyses.map((analysis) => (
                  <article
                    key={analysis.id}
                    className="space-y-2.5 rounded-lg border border-graphite-border bg-graphite-sidebar p-3.5 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                            analysis.status === 'completed'
                              ? 'bg-emerald-500/15 text-emerald-300'
                              : analysis.status === 'unavailable'
                                ? 'bg-amber-500/15 text-amber-300'
                                : 'bg-red-500/15 text-red-300'
                          }`}
                        >
                          {analysis.status}
                        </span>
                        {analysis.confidence_score !== null && (
                          <span className="rounded-full border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[11px] text-sky-300">
                            AI Confidence: {analysis.confidence_score}%
                          </span>
                        )}
                      </div>
                      <span className="font-mono text-[11px] text-txt-muted">
                        {analysis.provider}
                        {analysis.model ? ` / ${analysis.model}` : ''} · {analysis.redaction_count} redacted ·{' '}
                        {formatShortTimestamp(analysis.created_at)}
                      </span>
                    </div>

                    {analysis.status !== 'completed' ? (
                      <p className="text-amber-200/90">{analysis.raw_error}</p>
                    ) : (
                      <div className="space-y-2.5">
                        <p className="leading-relaxed text-txt-secondary">
                          {analysis.threat_summary}
                        </p>
                        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                          <div>
                            <p className="font-semibold text-txt-primary">Evidence</p>
                            <ul className="mt-1 list-disc space-y-0.5 pl-4 text-txt-secondary">
                              {analysis.evidence.map((e, i) => (
                                <li key={i}>{e}</li>
                              ))}
                            </ul>
                          </div>
                          <div>
                            <p className="font-semibold text-txt-primary">Missing Evidence & Uncertainties</p>
                            <ul className="mt-1 list-disc space-y-0.5 pl-4 text-txt-secondary">
                              {[...analysis.missing_evidence, ...analysis.uncertainties].map((u, i) => (
                                <li key={i}>{u}</li>
                              ))}
                            </ul>
                          </div>
                          <div>
                            <p className="font-semibold text-txt-primary">Investigation Steps</p>
                            <ul className="mt-1 list-disc space-y-0.5 pl-4 text-txt-secondary">
                              {analysis.recommended_investigation_steps.map((s, i) => (
                                <li key={i}>{s}</li>
                              ))}
                            </ul>
                          </div>
                          <div>
                            <p className="font-semibold text-txt-primary">Containment & Remediation</p>
                            <ul className="mt-1 list-disc space-y-0.5 pl-4 text-txt-secondary">
                              {analysis.recommended_remediation_actions.map((r, i) => (
                                <li key={i}>{r}</li>
                              ))}
                            </ul>
                          </div>
                        </div>
                        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-graphite-border pt-2">
                          <span className="inline-flex items-center gap-1 text-[11px] text-txt-muted">
                            <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                            Review status:{' '}
                            <strong className="text-txt-primary">
                              {analysis.review_status.replaceAll('_', ' ')}
                            </strong>
                          </span>
                          {canWrite && (
                            <div className="flex items-center gap-2">
                              <button
                                type="button"
                                onClick={() => void handleReviewAI(analysis.id, 'approved')}
                                className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-[11px] text-emerald-300 hover:bg-emerald-500/25"
                              >
                                <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                                Approve
                              </button>
                              <button
                                type="button"
                                onClick={() => void handleReviewAI(analysis.id, 'rejected')}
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
                ))}
              </div>
            )}
          </section>

          <section className="soc-panel space-y-4 p-5">
            <h2 className="text-sm font-semibold text-txt-primary">
              Analyst Investigation Notes ({alert.notes.length})
            </h2>
            {canWrite && (
              <form onSubmit={(e) => void handleAddNote(e)} className="space-y-2">
                <textarea
                  rows={3}
                  required
                  value={noteContent}
                  onChange={(e) => setNoteContent(e.target.value)}
                  placeholder="Document triage findings, evidence, or containment steps…"
                  className="w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 py-2 text-xs text-txt-primary placeholder:text-txt-muted"
                />
                <button
                  type="submit"
                  disabled={submitting || !noteContent.trim()}
                  className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-accent-emerald px-3 text-xs font-medium text-graphite-bg hover:bg-accent-emeraldHover disabled:opacity-60"
                >
                  <MessageSquarePlus className="h-3.5 w-3.5" aria-hidden="true" />
                  Add Note
                </button>
              </form>
            )}
            <div className="space-y-2.5">
              {alert.notes.length === 0 ? (
                <p className="text-xs text-txt-muted">No investigation notes yet.</p>
              ) : (
                alert.notes.map((note) => (
                  <div
                    key={note.id}
                    className="rounded-lg border border-graphite-border bg-graphite-sidebar p-3"
                  >
                    <div className="flex items-center justify-between text-[11px] text-txt-muted">
                      <span className="font-medium text-txt-primary">
                        {note.author_name} ({note.author_email})
                      </span>
                      <span className="font-mono">{formatShortTimestamp(note.created_at)}</span>
                    </div>
                    <p className="mt-1.5 whitespace-pre-wrap text-xs text-txt-secondary">
                      {note.content}
                    </p>
                  </div>
                ))
              )}
            </div>
          </section>
        </div>

        <div className="space-y-4">
          {canReadRisk && (
            <section className="soc-panel space-y-3 p-5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-sm font-semibold text-txt-primary">
                  <Gauge className="h-4 w-4 text-accent-emeraldSoft" aria-hidden="true" />
                  Deterministic Risk Score
                </div>
                {canRecalcRisk && (
                  <button
                    type="button"
                    disabled={recalcLoading}
                    onClick={() => void handleRecalculateRisk()}
                    className="rounded border border-graphite-border bg-graphite-elevated px-2.5 py-1 text-[11px] text-txt-secondary hover:border-emerald-500/40 hover:text-accent-emeraldSoft disabled:opacity-50"
                  >
                    {recalcLoading ? 'Scoring…' : 'Recalculate'}
                  </button>
                )}
              </div>

              {riskDetail?.current ? (
                <div className="space-y-2.5 text-xs">
                  <div className="flex items-baseline justify-between">
                    <span className="font-mono text-2xl font-semibold text-txt-primary">
                      {riskDetail.current.score}
                      <span className="text-xs font-normal text-txt-muted">/100</span>
                    </span>
                    <SeverityBadge severity={riskDetail.current.risk_level} />
                  </div>
                  {riskDetail.current.ai_confidence_score !== null && (
                    <p className="text-[11px] text-sky-300">
                      Separate AI Confidence: {riskDetail.current.ai_confidence_score}%
                    </p>
                  )}
                  <div className="space-y-1.5 border-t border-graphite-border pt-2">
                    {riskDetail.current.factors.map((f) => (
                      <div key={f.factor} className="space-y-0.5">
                        <div className="flex items-center justify-between text-[11px]">
                          <span className="capitalize text-txt-primary">
                            {f.factor.replaceAll('_', ' ')}
                          </span>
                          <span className="font-mono text-accent-emeraldSoft">
                            +{f.contribution}/{f.max_points}
                          </span>
                        </div>
                        <p className="text-[11px] text-txt-muted">{f.explanation}</p>
                      </div>
                    ))}
                  </div>
                  <p className="text-[10px] text-txt-muted">
                    Calculated {formatShortTimestamp(riskDetail.current.calculated_at)} ·{' '}
                    {riskDetail.history.length} historical record(s)
                  </p>
                </div>
              ) : (
                <p className="text-xs text-txt-muted">
                  No risk score calculated yet.{canRecalcRisk ? ' Click Recalculate to score this alert.' : ''}
                </p>
              )}
            </section>
          )}

          <section className="soc-panel space-y-3 p-5">
            <h2 className="text-sm font-semibold text-txt-primary">Triage & Status</h2>
            {canWrite ? (
              <>
                <input
                  type="text"
                  value={statusReason}
                  onChange={(e) => setStatusReason(e.target.value)}
                  placeholder="Optional transition reason…"
                  className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
                />
                <div className="grid grid-cols-2 gap-2">
                  {STATUS_ACTIONS.map((item) => (
                    <button
                      key={item.status}
                      type="button"
                      disabled={submitting || alert.status === item.status}
                      onClick={() => void handleStatusChange(item.status)}
                      className="h-8 rounded-lg border border-graphite-border bg-graphite-elevated text-xs font-medium text-txt-primary transition hover:border-emerald-500/40 hover:text-accent-emeraldSoft disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      {item.label}
                    </button>
                  ))}
                </div>
              </>
            ) : (
              <p className="text-xs text-txt-muted">Read-only access to alert status.</p>
            )}
          </section>

          <section className="soc-panel space-y-3 p-5">
            <div className="flex items-center gap-1.5 text-sm font-semibold text-txt-primary">
              <UserCheck className="h-4 w-4 text-accent-emeraldSoft" aria-hidden="true" />
              Assignment
            </div>
            <p className="text-xs text-txt-secondary">
              Current owner:{' '}
              <span className="font-medium text-txt-primary">
                {alert.assigned_to_email ?? 'Unassigned'}
              </span>
            </p>
            {canAssign && (
              <select
                value={alert.assigned_to_user_id ?? ''}
                disabled={submitting}
                onChange={(e) => void handleAssign(e.target.value)}
                className="h-9 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary"
              >
                <option value="">Unassigned</option>
                {users.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.full_name} ({u.email})
                  </option>
                ))}
              </select>
            )}
          </section>

          <section className="soc-panel space-y-2.5 p-5">
            <div className="flex items-center gap-1.5 text-sm font-semibold text-txt-primary">
              <Clock className="h-4 w-4 text-accent-emeraldSoft" aria-hidden="true" />
              Alert History
            </div>
            <div className="space-y-2">
              {alert.history.map((h) => (
                <div
                  key={h.id}
                  className="border-l-2 border-emerald-500/40 pl-3 text-xs"
                >
                  <p className="font-medium text-txt-primary">{h.detail}</p>
                  <p className="text-[11px] text-txt-muted">
                    {h.actor_email ?? 'system'} · {formatShortTimestamp(h.created_at)}
                  </p>
                </div>
              ))}
            </div>
          </section>
        </div>
      </div>
    </div>
  )
}
