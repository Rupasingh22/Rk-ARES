import { useEffect, useState } from 'react'
import { Check, Plus, Wrench } from 'lucide-react'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { useAuth } from '../features/auth/useAuth'
import { createRemediationTask, fetchRemediationTasks, verifyRemediationTask } from '../services/phase10Api'
import type { RemediationTaskRecord } from '../types/phase10'

export function RemediationPage() {
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('remediation:write')
  const canVerify = hasPermission('remediation:verify')
  const [tasks, setTasks] = useState<RemediationTaskRecord[]>([])
  const [title, setTitle] = useState('')
  const [priority, setPriority] = useState('medium')
  const [error, setError] = useState<string | null>(null)

  const reload = () => {
    fetchRemediationTasks().then(setTasks).catch(() => {})
  }

  useEffect(() => {
    const ctrl = new AbortController()
    fetchRemediationTasks(undefined, ctrl.signal).then(setTasks).catch(() => {})
    return () => ctrl.abort()
  }, [])

  const handleCreate = async () => {
    if (!title.trim()) return
    setError(null)
    try {
      await createRemediationTask({ title: title.trim(), priority })
      setTitle('')
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create task')
    }
  }

  const handleVerify = async (id: string) => {
    try {
      await verifyRemediationTask(id, 'Verified by authorized analyst via RK-ARES console')
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed')
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Remediation Management" description="Track remediation tasks, overdue SLAs, and evidence-backed analyst verification." />
      {error && <ErrorState description={error} />}
      {canWrite && (
        <div className="soc-panel flex flex-wrap items-center gap-2 p-4">
          <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Remediation task title" className="min-w-[220px] flex-1 rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200" />
          <select value={priority} onChange={(e) => setPriority(e.target.value)} className="rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200">
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
          <button type="button" onClick={handleCreate} disabled={!title.trim()} className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50">
            <Plus className="h-3.5 w-3.5" /> Create Task
          </button>
        </div>
      )}
      {tasks.length === 0 ? (
        <EmptyState icon={Wrench} title="No remediation tasks" description="Create tasks to track patching and hardening actions." />
      ) : (
        <div className="soc-panel overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border-subtle text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Code</th>
                <th className="px-4 py-3 font-medium">Title</th>
                <th className="px-4 py-3 font-medium">Priority</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {tasks.map((t) => (
                <tr key={t.id}>
                  <td className="px-4 py-3 font-mono text-emerald-300">{t.task_code}</td>
                  <td className="px-4 py-3 text-slate-200">{t.title}</td>
                  <td className="px-4 py-3 uppercase text-slate-300">{t.priority}</td>
                  <td className="px-4 py-3 uppercase text-slate-400">{t.status.replace(/_/g, ' ')}</td>
                  <td className="px-4 py-3 text-right">
                    {canVerify && t.status !== 'completed' && (
                      <button type="button" onClick={() => handleVerify(t.id)} className="inline-flex items-center gap-1 rounded bg-emerald-500/15 px-2 py-0.5 text-[11px] text-emerald-300">
                        <Check className="h-3 w-3" /> Verify
                      </button>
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
