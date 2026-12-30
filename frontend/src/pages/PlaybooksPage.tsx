import { Play, Plus, RefreshCw, Workflow } from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { PageHeader } from '../components/layout/PageHeader'
import { ErrorState } from '../components/ui/ErrorState'
import { Modal } from '../components/ui/Modal'
import { useAuth } from '../features/auth/useAuth'
import { formatShortTimestamp } from '../lib/format'
import {
  createPlaybook,
  executePlaybook,
  fetchPlaybookExecutions,
  fetchPlaybooks,
  updatePlaybook,
} from '../services/phase7Api'
import type { PlaybookExecutionRecord, PlaybookRecord } from '../types/phase7'

export function PlaybooksPage() {
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('playbooks:write')
  const canExec = hasPermission('playbooks:execute')

  const [playbooks, setPlaybooks] = useState<PlaybookRecord[]>([])
  const [executions, setExecutions] = useState<PlaybookExecutionRecord[]>([])
  const [error, setError] = useState<string | null>(null)
  const [banner, setBanner] = useState<string | null>(null)
  const [modalOpen, setModalOpen] = useState(false)
  const [code, setCode] = useState('PB-TRIAGE-01')
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [triggerType, setTriggerType] = useState('manual')
  const [actionType, setActionType] = useState('create_incident')
  const [requiresApproval, setRequiresApproval] = useState(false)
  const [reloadTick, setReloadTick] = useState(0)

  const refresh = useCallback(() => {
    setError(null)
    setReloadTick((t) => t + 1)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    Promise.all([fetchPlaybooks(controller.signal), fetchPlaybookExecutions(controller.signal)])
      .then(([pbs, exs]) => {
        if (controller.signal.aborted) return
        setPlaybooks(pbs)
        setExecutions(exs)
      })
      .catch((err: unknown) => {
        if (!controller.signal.aborted) setError(err instanceof Error ? err.message : 'Unable to load playbooks')
      })
    return () => controller.abort()
  }, [reloadTick])

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault()
    try {
      await createPlaybook({
        playbook_code: code,
        name,
        description,
        trigger_type: triggerType,
        trigger_severities: [],
        trigger_categories: [],
        steps: [{ name: `Step 1: ${actionType}`, action_type: actionType, parameters: {} }],
        requires_approval: requiresApproval,
        timeout_seconds: 30,
        max_retries: 1,
      })
      setModalOpen(false)
      setName('')
      setDescription('')
      setBanner(`Playbook ${code} created.`)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Create failed')
    }
  }

  const handleToggle = async (pb: PlaybookRecord) => {
    try {
      await updatePlaybook(pb.id, { is_enabled: !pb.is_enabled })
      setBanner(`${pb.playbook_code} ${!pb.is_enabled ? 'enabled' : 'disabled'}.`)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Toggle failed')
    }
  }

  const handleRun = async (pb: PlaybookRecord, dryRun: boolean) => {
    try {
      const ex = await executePlaybook(pb.id, { dry_run: dryRun, trigger_entity_type: 'manual' })
      setBanner(`Execution ${ex.execution_code} (${dryRun ? 'dry-run' : 'live'}) finished with status: ${ex.status}.`)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Execution failed')
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="SOAR Playbooks"
        description="Versioned, allowlisted automation playbooks with approval gates, retries, timeouts, and execution history."
        actions={
          <div className="flex items-center gap-2">
            {canWrite && (
              <button type="button" onClick={() => setModalOpen(true)} className="inline-flex h-9 items-center gap-2 rounded-lg bg-accent-emerald px-3 text-xs font-medium text-graphite-bg">
                <Plus className="h-3.5 w-3.5" aria-hidden="true" /> Create Playbook
              </button>
            )}
            <button type="button" onClick={refresh} className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-secondary">
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /> Refresh
            </button>
          </div>
        }
      />

      {banner && <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-2 text-xs text-emerald-200">{banner}</div>}
      {error && <ErrorState title="Playbook error" description={error} onRetry={refresh} />}

      <section className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {playbooks.length === 0 ? (
          <div className="soc-panel col-span-full p-6 text-center text-xs text-txt-muted">No SOAR playbooks defined yet.</div>
        ) : playbooks.map((pb) => (
          <article key={pb.id} className="soc-panel space-y-3 p-5 text-xs">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Workflow className="h-4 w-4 text-accent-emeraldSoft" aria-hidden="true" />
                <span className="font-mono text-accent-emeraldSoft">{pb.playbook_code}</span>
                <span className="rounded bg-graphite-elevated px-1.5 py-0.5 text-[10px] text-txt-muted">v{pb.version}</span>
              </div>
              <span className={`rounded-full px-2 py-0.5 text-[11px] ${pb.is_enabled ? 'bg-emerald-500/15 text-emerald-300' : 'bg-slate-500/15 text-slate-300'}`}>
                {pb.is_enabled ? 'Enabled' : 'Disabled'}
              </span>
            </div>
            <h3 className="text-sm font-semibold text-txt-primary">{pb.name}</h3>
            <p className="text-txt-secondary">{pb.description || 'No description.'}</p>
            <p className="text-[11px] text-txt-muted">
              Trigger: {pb.trigger_type} · Steps: {pb.steps.length} · Approval: {pb.requires_approval ? 'Required' : 'Step-level'} · Timeout: {pb.timeout_seconds}s
            </p>
            <div className="flex flex-wrap gap-2 pt-1">
              {canExec && (
                <>
                  <button type="button" onClick={() => void handleRun(pb, true)} className="rounded border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-sky-300">Dry-Run</button>
                  <button type="button" onClick={() => void handleRun(pb, false)} className="inline-flex items-center gap-1 rounded bg-accent-emerald px-2.5 py-1 font-medium text-graphite-bg">
                    <Play className="h-3 w-3" aria-hidden="true" /> Execute
                  </button>
                </>
              )}
              {canWrite && (
                <button type="button" onClick={() => void handleToggle(pb)} className="rounded border border-graphite-border bg-graphite-elevated px-2.5 py-1 text-txt-secondary">
                  {pb.is_enabled ? 'Disable' : 'Enable'}
                </button>
              )}
            </div>
          </article>
        ))}
      </section>

      <section className="soc-panel p-5">
        <h2 className="text-sm font-semibold text-txt-primary">Execution History ({executions.length})</h2>
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-graphite-border text-[11px] uppercase text-txt-muted">
              <tr>
                <th className="py-2 pr-3">Run ID</th>
                <th className="py-2 pr-3">Playbook</th>
                <th className="py-2 pr-3">Mode</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Steps</th>
                <th className="py-2">Started</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-graphite-border/60">
              {executions.map((ex) => (
                <tr key={ex.id}>
                  <td className="py-2 pr-3 font-mono text-accent-emeraldSoft">{ex.execution_code}</td>
                  <td className="py-2 pr-3 text-txt-primary">{ex.playbook_code ?? ex.playbook_id} v{ex.playbook_version}</td>
                  <td className="py-2 pr-3 text-txt-secondary">{ex.dry_run ? 'Dry-Run' : 'Live'}</td>
                  <td className="py-2 pr-3 capitalize text-txt-primary">{ex.status.replaceAll('_', ' ')}</td>
                  <td className="py-2 pr-3 text-txt-secondary">{ex.steps.length}</td>
                  <td className="py-2 font-mono text-txt-muted">{formatShortTimestamp(ex.started_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <Modal open={modalOpen} title="Create SOAR Playbook" onClose={() => setModalOpen(false)}>
        <form onSubmit={(e) => void handleCreate(e)} className="space-y-3 text-xs">
          <input required value={code} onChange={(e) => setCode(e.target.value)} placeholder="Playbook code" className="h-9 w-full rounded border border-graphite-border bg-graphite-sidebar px-3 font-mono text-txt-primary" />
          <input required value={name} onChange={(e) => setName(e.target.value)} placeholder="Playbook name" className="h-9 w-full rounded border border-graphite-border bg-graphite-sidebar px-3 text-txt-primary" />
          <textarea rows={2} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Description" className="w-full rounded border border-graphite-border bg-graphite-sidebar px-3 py-2 text-txt-primary" />
          <div className="grid grid-cols-2 gap-2">
            <select value={triggerType} onChange={(e) => setTriggerType(e.target.value)} className="h-9 rounded border border-graphite-border bg-graphite-sidebar px-2 text-txt-primary">
              <option value="manual">Manual Trigger</option>
              <option value="alert">Alert Trigger</option>
              <option value="event">Event Trigger</option>
              <option value="incident">Incident Trigger</option>
            </select>
            <select value={actionType} onChange={(e) => setActionType(e.target.value)} className="h-9 rounded border border-graphite-border bg-graphite-sidebar px-2 text-txt-primary">
              <option value="create_incident">Create Incident</option>
              <option value="recalculate_risk_score">Recalculate Risk Score</option>
              <option value="request_approval">Request Analyst Approval</option>
              <option value="block_ip">Block IP (Approval + Provider)</option>
              <option value="isolate_endpoint">Isolate Endpoint (Approval + Provider)</option>
            </select>
          </div>
          <label className="inline-flex items-center gap-2 text-txt-secondary">
            <input type="checkbox" checked={requiresApproval} onChange={(e) => setRequiresApproval(e.target.checked)} className="accent-emerald-500" />
            Require human approval before execution
          </label>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setModalOpen(false)} className="h-9 rounded border border-graphite-border px-4 text-txt-secondary">Cancel</button>
            <button type="submit" className="h-9 rounded bg-accent-emerald px-4 font-medium text-graphite-bg">Create</button>
          </div>
        </form>
      </Modal>
    </div>
  )
}
