import { ArrowLeft, Clock, Link2, MessageSquarePlus, Paperclip, RefreshCw, UserCheck } from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link, useParams } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { ErrorState } from '../components/ui/ErrorState'
import { SeverityBadge } from '../components/ui/SeverityBadge'
import { useAuth } from '../features/auth/useAuth'
import { formatShortTimestamp } from '../lib/format'
import { fetchAssignableUsers } from '../services/detectionsApi'
import {
  addIncidentEvidence,
  addIncidentNote,
  assignIncident,
  fetchIncidentDetail,
  linkAlertToIncident,
  updateIncidentStatus,
} from '../services/phase7Api'
import type { AssignableUserRecord } from '../types/detections'
import type { IncidentDetailRecord, IncidentStatus } from '../types/phase7'

const STATUS_LIST: IncidentStatus[] = ['new', 'triage', 'investigating', 'containment', 'eradication', 'recovery', 'resolved', 'closed']

export function IncidentDetailPage() {
  const { incidentId } = useParams<{ incidentId: string }>()
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('incidents:write')
  const canAssign = hasPermission('incidents:assign')
  const canClose = hasPermission('incidents:close')

  const [incident, setIncident] = useState<IncidentDetailRecord | null>(null)
  const [users, setUsers] = useState<AssignableUserRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [banner, setBanner] = useState<string | null>(null)
  const [note, setNote] = useState('')
  const [alertRef, setAlertRef] = useState('')
  const [evLabel, setEvLabel] = useState('')
  const [evRef, setEvRef] = useState('')
  const [reloadTick, setReloadTick] = useState(0)

  const refresh = useCallback(() => {
    setLoading(true)
    setError(null)
    setReloadTick((t) => t + 1)
  }, [])

  useEffect(() => {
    if (!incidentId) return
    const controller = new AbortController()
    const tasks: Array<Promise<unknown>> = [
      fetchIncidentDetail(incidentId, controller.signal).then((d) => {
        if (!controller.signal.aborted) setIncident(d)
      }),
    ]
    if (canAssign) {
      tasks.push(fetchAssignableUsers(controller.signal).then((u) => { if (!controller.signal.aborted) setUsers(u) }))
    }
    Promise.all(tasks)
      .catch((err: unknown) => { if (!controller.signal.aborted) setError(err instanceof Error ? err.message : 'Unable to load incident') })
      .finally(() => { if (!controller.signal.aborted) setLoading(false) })
    return () => controller.abort()
  }, [incidentId, canAssign, reloadTick])

  const handleStatus = async (s: IncidentStatus) => {
    if (!incident) return
    try {
      await updateIncidentStatus(incident.incident_code, s)
      setBanner(`Status updated to ${s}.`)
      refresh()
    } catch (err) { setError(err instanceof Error ? err.message : 'Status update failed') }
  }

  const handleAssign = async (userId: string) => {
    if (!incident) return
    try {
      await assignIncident(incident.incident_code, userId || null)
      setBanner('Incident assignment updated.')
      refresh()
    } catch (err) { setError(err instanceof Error ? err.message : 'Assignment failed') }
  }

  const handleNote = async (e: FormEvent) => {
    e.preventDefault()
    if (!incident || !note.trim()) return
    try {
      await addIncidentNote(incident.incident_code, note.trim())
      setNote('')
      setBanner('Note added.')
      refresh()
    } catch (err) { setError(err instanceof Error ? err.message : 'Note failed') }
  }

  const handleLinkAlert = async (e: FormEvent) => {
    e.preventDefault()
    if (!incident || !alertRef.trim()) return
    try {
      await linkAlertToIncident(incident.incident_code, alertRef.trim())
      setAlertRef('')
      setBanner('Alert linked.')
      refresh()
    } catch (err) { setError(err instanceof Error ? err.message : 'Link failed') }
  }

  const handleEvidence = async (e: FormEvent) => {
    e.preventDefault()
    if (!incident || !evLabel.trim() || !evRef.trim()) return
    try {
      await addIncidentEvidence(incident.incident_code, { label: evLabel.trim(), reference: evRef.trim(), evidence_type: 'artifact' })
      setEvLabel('')
      setEvRef('')
      setBanner('Evidence reference added.')
      refresh()
    } catch (err) { setError(err instanceof Error ? err.message : 'Evidence add failed') }
  }

  if (loading && !incident) return <div className="h-48 animate-pulse rounded-xl bg-graphite-panel" />
  if (error && !incident) return <ErrorState title="Incident unavailable" description={error} onRetry={refresh} />
  if (!incident) return null

  return (
    <div className="space-y-6">
      <Link to="/incidents" className="inline-flex items-center gap-1.5 text-xs text-txt-secondary hover:text-accent-emeraldSoft">
        <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
        Back to Incidents
      </Link>

      <PageHeader
        title={`${incident.incident_code} — ${incident.title}`}
        description={`Category: ${incident.category} · Priority: ${incident.priority.toUpperCase()}`}
        actions={
          <div className="flex items-center gap-2">
            <SeverityBadge severity={incident.severity} />
            <span className="rounded-full border border-graphite-border bg-graphite-elevated px-2.5 py-1 text-xs capitalize text-txt-primary">{incident.status}</span>
            <button type="button" onClick={refresh} className="inline-flex h-8 items-center rounded-lg border border-graphite-border bg-graphite-sidebar px-2.5 text-xs text-txt-secondary">
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        }
      />

      {banner && <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-2 text-xs text-emerald-200">{banner}</div>}
      {error && <ErrorState title="Action failed" description={error} onRetry={refresh} />}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <section className="soc-panel space-y-3 p-5 text-xs">
            <h2 className="text-sm font-semibold text-txt-primary">Overview</h2>
            <p className="text-txt-secondary">{incident.description || 'No description provided.'}</p>
          </section>

          <section className="soc-panel space-y-3 p-5 text-xs">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-txt-primary">Related Alerts ({incident.related_alerts.length})</h2>
              {canWrite && (
                <form onSubmit={(e) => void handleLinkAlert(e)} className="flex items-center gap-2">
                  <input value={alertRef} onChange={(e) => setAlertRef(e.target.value)} placeholder="ALT-XXXX" className="h-8 rounded border border-graphite-border bg-graphite-sidebar px-2 font-mono text-xs text-txt-primary" />
                  <button type="submit" className="inline-flex h-8 items-center gap-1 rounded bg-graphite-elevated px-2.5 text-xs text-accent-emeraldSoft">
                    <Link2 className="h-3 w-3" aria-hidden="true" /> Link
                  </button>
                </form>
              )}
            </div>
            {incident.related_alerts.length === 0 ? <p className="text-txt-muted">No alerts linked yet.</p> : (
              <ul className="space-y-2">
                {incident.related_alerts.map((a) => (
                  <li key={a.id} className="flex items-center justify-between rounded border border-graphite-border bg-graphite-sidebar p-2.5">
                    <div>
                      <Link to={`/alerts/${a.alert_code}`} className="font-mono text-accent-emeraldSoft hover:underline">{a.alert_code}</Link>
                      <span className="ml-2 text-txt-primary">{a.title}</span>
                    </div>
                    <SeverityBadge severity={a.severity} />
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="soc-panel space-y-3 p-5 text-xs">
            <h2 className="flex items-center gap-1.5 text-sm font-semibold text-txt-primary">
              <Paperclip className="h-4 w-4 text-accent-emeraldSoft" aria-hidden="true" /> Evidence References ({incident.evidence_refs.length})
            </h2>
            {canWrite && (
              <form onSubmit={(e) => void handleEvidence(e)} className="flex flex-wrap gap-2">
                <input value={evLabel} onChange={(e) => setEvLabel(e.target.value)} placeholder="Label" className="h-8 flex-1 rounded border border-graphite-border bg-graphite-sidebar px-2 text-txt-primary" />
                <input value={evRef} onChange={(e) => setEvRef(e.target.value)} placeholder="Hash / URL / Artifact ID" className="h-8 flex-1 rounded border border-graphite-border bg-graphite-sidebar px-2 font-mono text-txt-primary" />
                <button type="submit" className="h-8 rounded bg-graphite-elevated px-3 text-accent-emeraldSoft">Add</button>
              </form>
            )}
            {incident.evidence_refs.map((ev, i) => (
              <div key={i} className="rounded border border-graphite-border bg-graphite-sidebar p-2">
                <span className="font-medium text-txt-primary">{ev.label}:</span>{' '}
                <span className="font-mono text-txt-secondary">{ev.reference}</span>
              </div>
            ))}
          </section>

          <section className="soc-panel space-y-3 p-5 text-xs">
            <h2 className="text-sm font-semibold text-txt-primary">Investigation Notes ({incident.notes.length})</h2>
            {canWrite && (
              <form onSubmit={(e) => void handleNote(e)} className="space-y-2">
                <textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add investigation findings…" className="w-full rounded border border-graphite-border bg-graphite-sidebar p-2 text-txt-primary" />
                <button type="submit" className="inline-flex h-8 items-center gap-1.5 rounded bg-accent-emerald px-3 font-medium text-graphite-bg">
                  <MessageSquarePlus className="h-3.5 w-3.5" aria-hidden="true" /> Add Note
                </button>
              </form>
            )}
            {incident.notes.map((n) => (
              <div key={n.id} className="rounded border border-graphite-border bg-graphite-sidebar p-2.5">
                <div className="flex justify-between text-[11px] text-txt-muted">
                  <span className="font-medium text-txt-primary">{n.author_name}</span>
                  <span className="font-mono">{formatShortTimestamp(n.created_at)}</span>
                </div>
                <p className="mt-1 text-txt-secondary">{n.content}</p>
              </div>
            ))}
          </section>
        </div>

        <div className="space-y-4">
          <section className="soc-panel space-y-3 p-5">
            <h2 className="text-sm font-semibold text-txt-primary">Lifecycle Status</h2>
            {canWrite ? (
              <div className="grid grid-cols-2 gap-1.5">
                {STATUS_LIST.map((s) => (
                  <button
                    key={s}
                    type="button"
                    disabled={incident.status === s || (s === 'closed' && !canClose)}
                    onClick={() => void handleStatus(s)}
                    className="h-8 rounded border border-graphite-border bg-graphite-elevated text-xs capitalize text-txt-primary hover:border-emerald-500/40 disabled:opacity-40"
                  >
                    {s}
                  </button>
                ))}
              </div>
            ) : <p className="text-xs text-txt-muted">Read-only access.</p>}
          </section>

          <section className="soc-panel space-y-2 p-5 text-xs">
            <div className="flex items-center gap-1.5 text-sm font-semibold text-txt-primary">
              <UserCheck className="h-4 w-4 text-accent-emeraldSoft" aria-hidden="true" /> Owner
            </div>
            <p className="text-txt-secondary">{incident.assigned_to_email ?? 'Unassigned'}</p>
            {canAssign && (
              <select value={incident.assigned_to_user_id ?? ''} onChange={(e) => void handleAssign(e.target.value)} className="h-9 w-full rounded border border-graphite-border bg-graphite-sidebar px-2 text-txt-primary">
                <option value="">Unassigned</option>
                {users.map((u) => <option key={u.id} value={u.id}>{u.full_name} ({u.email})</option>)}
              </select>
            )}
          </section>

          <section className="soc-panel space-y-2 p-5 text-xs">
            <div className="flex items-center gap-1.5 text-sm font-semibold text-txt-primary">
              <Clock className="h-4 w-4 text-accent-emeraldSoft" aria-hidden="true" /> Timeline
            </div>
            {incident.history.map((h) => (
              <div key={h.id} className="border-l-2 border-emerald-500/40 pl-2.5">
                <p className="text-txt-primary">{h.detail}</p>
                <p className="text-[11px] text-txt-muted">{h.actor_email ?? 'system'} · {formatShortTimestamp(h.created_at)}</p>
              </div>
            ))}
          </section>
        </div>
      </div>
    </div>
  )
}
