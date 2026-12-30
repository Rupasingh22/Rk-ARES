import { useEffect, useState } from 'react'
import { FileCheck2, Plus } from 'lucide-react'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { useAuth } from '../features/auth/useAuth'
import { createRiskAcceptance, decideRiskAcceptance, fetchRiskAcceptances } from '../services/phase10Api'
import type { RiskAcceptanceRecord } from '../types/phase10'

export function RiskAcceptancePage() {
  const { hasPermission } = useAuth()
  const canRequest = hasPermission('risk_acceptance:request')
  const canApprove = hasPermission('risk_acceptance:approve')
  const [items, setItems] = useState<RiskAcceptanceRecord[]>([])
  const [title, setTitle] = useState('')
  const [justification, setJustification] = useState('')
  const [owner, setOwner] = useState('')
  const [error, setError] = useState<string | null>(null)

  const reload = () => {
    fetchRiskAcceptances().then(setItems).catch(() => {})
  }

  useEffect(() => {
    const ctrl = new AbortController()
    fetchRiskAcceptances(ctrl.signal).then(setItems).catch(() => {})
    return () => ctrl.abort()
  }, [])

  const handleRequest = async () => {
    if (!title.trim() || !justification.trim() || !owner.trim()) return
    setError(null)
    try {
      await createRiskAcceptance({
        title: title.trim(),
        business_justification: justification.trim(),
        risk_owner_email: owner.trim(),
        expires_days: 30,
      })
      setTitle('')
      setJustification('')
      setOwner('')
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Request failed')
    }
  }

  const handleDecide = async (id: string, decision: 'approve' | 'reject' | 'revoke') => {
    setError(null)
    try {
      await decideRiskAcceptance(id, decision, `Decision: ${decision}`)
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Decision failed')
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Risk Acceptance" description="Formal risk acceptance workflow with mandatory separation of duties, automatic expiration, and immutable audit history." />
      {error && <ErrorState description={error} />}
      {canRequest && (
        <div className="soc-panel space-y-2 p-4">
          <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Request title" className="w-full rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200" />
          <input value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="Risk owner email" className="w-full rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200" />
          <textarea value={justification} onChange={(e) => setJustification(e.target.value)} placeholder="Business justification" rows={2} className="w-full rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200" />
          <button type="button" onClick={handleRequest} disabled={!title.trim() || !justification.trim() || !owner.trim()} className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50">
            <Plus className="h-3.5 w-3.5" /> Submit Request
          </button>
        </div>
      )}
      {items.length === 0 ? (
        <EmptyState icon={FileCheck2} title="No risk acceptance requests" description="Requests appear here when submitted for formal review." />
      ) : (
        <div className="soc-panel overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border-subtle text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Code</th>
                <th className="px-4 py-3 font-medium">Title</th>
                <th className="px-4 py-3 font-medium">Requester</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium text-right">Review</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {items.map((r) => (
                <tr key={r.id}>
                  <td className="px-4 py-3 font-mono text-emerald-300">{r.acceptance_code}</td>
                  <td className="px-4 py-3 text-slate-200">{r.title}</td>
                  <td className="px-4 py-3 text-slate-400">{r.requested_by_email}</td>
                  <td className="px-4 py-3 uppercase text-slate-300">{r.status}</td>
                  <td className="px-4 py-3 text-right">
                    {canApprove && r.status === 'pending' && (
                      <div className="inline-flex gap-1.5">
                        <button type="button" onClick={() => handleDecide(r.id, 'approve')} className="rounded bg-emerald-500/15 px-2 py-0.5 text-[11px] text-emerald-300">Approve</button>
                        <button type="button" onClick={() => handleDecide(r.id, 'reject')} className="rounded bg-rose-500/15 px-2 py-0.5 text-[11px] text-rose-300">Reject</button>
                      </div>
                    )}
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
