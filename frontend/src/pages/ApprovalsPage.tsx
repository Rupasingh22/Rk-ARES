import { CheckCircle2, RefreshCw, ShieldCheck, XCircle } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { PageHeader } from '../components/layout/PageHeader'
import { ErrorState } from '../components/ui/ErrorState'
import { SeverityBadge } from '../components/ui/SeverityBadge'
import { useAuth } from '../features/auth/useAuth'
import { formatShortTimestamp } from '../lib/format'
import { approveRequest, fetchApprovals, rejectRequest } from '../services/phase7Api'
import type { ApprovalRequestRecord } from '../types/phase7'

export function ApprovalsPage() {
  const { hasPermission } = useAuth()
  const canApprove = hasPermission('approvals:approve')
  const canReject = hasPermission('approvals:reject')

  const [statusFilter, setStatusFilter] = useState('all')
  const [items, setItems] = useState<ApprovalRequestRecord[]>([])
  const [error, setError] = useState<string | null>(null)
  const [banner, setBanner] = useState<string | null>(null)
  const [reloadTick, setReloadTick] = useState(0)

  const refresh = useCallback(() => {
    setError(null)
    setReloadTick((t) => t + 1)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    fetchApprovals(statusFilter, controller.signal)
      .then((rows) => { if (!controller.signal.aborted) setItems(rows) })
      .catch((err: unknown) => { if (!controller.signal.aborted) setError(err instanceof Error ? err.message : 'Unable to load approvals') })
    return () => controller.abort()
  }, [statusFilter, reloadTick])

  const handleApprove = async (req: ApprovalRequestRecord) => {
    try {
      await approveRequest(req.approval_code, 'Approved via Approval Center')
      setBanner(`Approved ${req.approval_code}.`)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Approval failed')
    }
  }

  const handleReject = async (req: ApprovalRequestRecord) => {
    const reason = window.prompt('Enter rejection reason:')
    if (!reason?.trim()) return
    try {
      await rejectRequest(req.approval_code, reason.trim())
      setBanner(`Rejected ${req.approval_code}.`)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Rejection failed')
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Approval Center"
        description="Mandatory human approval gate for sensitive response actions with expiration and separation-of-duties enforcement."
        actions={
          <div className="flex items-center gap-2">
            <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="h-9 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-primary">
              <option value="all">All Requests</option>
              <option value="pending">Pending</option>
              <option value="approved">Approved</option>
              <option value="rejected">Rejected</option>
              <option value="expired">Expired</option>
              <option value="executed">Executed</option>
            </select>
            <button type="button" onClick={refresh} className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-secondary">
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /> Refresh
            </button>
          </div>
        }
      />

      {banner && <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-2 text-xs text-emerald-200">{banner}</div>}
      {error && <ErrorState title="Approval error" description={error} onRetry={refresh} />}

      <section className="space-y-3">
        {items.length === 0 ? (
          <div className="soc-panel p-6 text-center text-xs text-txt-muted">No approval requests match the selected filter.</div>
        ) : items.map((req) => (
          <article key={req.id} className="soc-panel space-y-2.5 p-5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-accent-emeraldSoft" aria-hidden="true" />
                <span className="font-mono text-accent-emeraldSoft">{req.approval_code}</span>
                <span className="font-semibold text-txt-primary">{req.action_type}</span>
                <SeverityBadge severity={req.risk_level} />
                <span className="rounded-full border border-graphite-border bg-graphite-elevated px-2 py-0.5 text-[11px] capitalize text-txt-primary">{req.status}</span>
              </div>
              <span className="font-mono text-[11px] text-txt-muted">Expires: {formatShortTimestamp(req.expires_at)}</span>
            </div>
            <p className="text-txt-secondary">Target: <span className="font-mono text-txt-primary">{req.target_type} / {req.target_id}</span></p>
            <p className="text-txt-secondary">{req.reason}</p>
            <p className="text-[11px] text-txt-muted">
              Requested by: {req.requested_by_email}
              {req.decided_by_email ? ` · Decided by: ${req.decided_by_email}` : ''}
              {req.decision_comment ? ` · "${req.decision_comment}"` : ''}
            </p>
            {req.status === 'pending' && (
              <div className="flex items-center gap-2 pt-1">
                {canApprove && (
                  <button type="button" onClick={() => void handleApprove(req)} className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-3 py-1 text-emerald-300 hover:bg-emerald-500/25">
                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" /> Approve
                  </button>
                )}
                {canReject && (
                  <button type="button" onClick={() => void handleReject(req)} className="inline-flex items-center gap-1 rounded border border-red-500/40 bg-red-500/15 px-3 py-1 text-red-300 hover:bg-red-500/25">
                    <XCircle className="h-3.5 w-3.5" aria-hidden="true" /> Reject
                  </button>
                )}
              </div>
            )}
          </article>
        ))}
      </section>
    </div>
  )
}
