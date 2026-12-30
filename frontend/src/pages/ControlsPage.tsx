import { useEffect, useState } from 'react'
import { CheckSquare, Plus } from 'lucide-react'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { useAuth } from '../features/auth/useAuth'
import { assessControl, bootstrapControls, fetchControls } from '../services/phase10Api'
import type { SecurityControlRecord } from '../types/phase10'

export function ControlsPage() {
  const { hasPermission } = useAuth()
  const canManage = hasPermission('controls:manage')
  const canAssess = hasPermission('controls:assess')
  const [controls, setControls] = useState<SecurityControlRecord[]>([])
  const [error, setError] = useState<string | null>(null)

  const reload = () => {
    fetchControls().then(setControls).catch(() => {})
  }

  useEffect(() => {
    const ctrl = new AbortController()
    fetchControls(ctrl.signal).then(setControls).catch(() => {})
    return () => ctrl.abort()
  }, [])

  const handleBootstrap = async () => {
    setError(null)
    try {
      await bootstrapControls()
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Bootstrap failed')
    }
  }

  const handleAssess = async (id: string, status: string) => {
    try {
      await assessControl(id, status, 'Assessed via RK-ARES Controls Console')
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Assessment failed')
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Controls"
        description="Curated, validated subset of NIST CSF 2.0 and CIS Controls v8. Subset coverage only — does not claim official certification."
        actions={
          canManage && (
            <button type="button" onClick={handleBootstrap} className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white">
              <Plus className="h-3.5 w-3.5" /> Initialize Catalog
            </button>
          )
        }
      />
      {error && <ErrorState description={error} />}
      {controls.length === 0 ? (
        <EmptyState icon={CheckSquare} title="No control catalog initialized" description="Click 'Initialize Catalog' to load the curated NIST CSF 2.0 and CIS v8 subset." />
      ) : (
        <div className="soc-panel overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border-subtle text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Ref</th>
                <th className="px-4 py-3 font-medium">Family / Title</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium text-right">Assess</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {controls.map((c) => (
                <tr key={c.id}>
                  <td className="px-4 py-3 font-mono text-emerald-300">{c.control_ref}</td>
                  <td className="px-4 py-3">
                    <p className="text-slate-200">{c.title}</p>
                    <p className="text-[11px] text-slate-500">{c.family}</p>
                  </td>
                  <td className="px-4 py-3 uppercase text-slate-300">{c.implementation_status.replace(/_/g, ' ')}</td>
                  <td className="px-4 py-3 text-right">
                    {canAssess && (
                      <select
                        value={c.implementation_status}
                        onChange={(e) => handleAssess(c.id, e.target.value)}
                        className="rounded border border-border-default bg-obsidian-900 px-2 py-1 text-[11px] text-slate-200"
                      >
                        <option value="not_assessed">Not Assessed</option>
                        <option value="implemented">Implemented</option>
                        <option value="partially_implemented">Partially Implemented</option>
                        <option value="not_implemented">Not Implemented</option>
                        <option value="not_applicable">Not Applicable</option>
                      </select>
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
