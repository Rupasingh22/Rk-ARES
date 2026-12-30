import { useEffect, useState } from 'react'
import { Plus, ShieldAlert } from 'lucide-react'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { useAuth } from '../features/auth/useAuth'
import { createVulnerability, fetchVulnProviderStatus, fetchVulnerabilities } from '../services/phase10Api'
import type { VulnerabilityRecord } from '../types/phase10'

export function VulnerabilitiesPage() {
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('vulnerabilities:write')

  const [items, setItems] = useState<VulnerabilityRecord[]>([])
  const [providerNote, setProviderNote] = useState('')
  const [title, setTitle] = useState('')
  const [cveId, setCveId] = useState('')
  const [severity, setSeverity] = useState('high')
  const [error, setError] = useState<string | null>(null)

  const reload = () => {
    fetchVulnerabilities().then((r) => setItems(r.items)).catch(() => {})
  }

  useEffect(() => {
    const ctrl = new AbortController()
    fetchVulnerabilities({}, ctrl.signal).then((r) => setItems(r.items)).catch(() => {})
    fetchVulnProviderStatus(ctrl.signal).then((p) => setProviderNote(p.note)).catch(() => {})
    return () => ctrl.abort()
  }, [])

  const handleCreate = async () => {
    if (!title.trim()) return
    setError(null)
    try {
      await createVulnerability({
        title: title.trim(),
        cve_id: cveId.trim() || undefined,
        severity,
      })
      setTitle('')
      setCveId('')
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register vulnerability')
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Vulnerability Management" description="Track analyst-entered and imported vulnerabilities with CVE deduplication and lifecycle audit history." />
      {providerNote && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-2 text-xs text-amber-200">{providerNote}</div>
      )}
      {error && <ErrorState description={error} />}
      {canWrite && (
        <div className="soc-panel flex flex-wrap items-end gap-2 p-4">
          <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Vulnerability title" className="min-w-[200px] flex-1 rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200" />
          <input value={cveId} onChange={(e) => setCveId(e.target.value)} placeholder="CVE ID (optional)" className="rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200" />
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200">
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
          <button type="button" onClick={handleCreate} disabled={!title.trim()} className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50">
            <Plus className="h-3.5 w-3.5" /> Register
          </button>
        </div>
      )}
      {items.length === 0 ? (
        <EmptyState icon={ShieldAlert} title="No vulnerabilities registered" description="Register vulnerabilities manually or import verified records." />
      ) : (
        <div className="soc-panel overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border-subtle text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Code / CVE</th>
                <th className="px-4 py-3 font-medium">Title</th>
                <th className="px-4 py-3 font-medium">Severity</th>
                <th className="px-4 py-3 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {items.map((v) => (
                <tr key={v.id} className="hover:bg-obsidian-800/40">
                  <td className="px-4 py-3 font-mono text-emerald-300">
                    <Link to={`/vulnerabilities/${v.vuln_code}`} className="hover:underline">{v.cve_id || v.vuln_code}</Link>
                  </td>
                  <td className="px-4 py-3 text-slate-200">{v.title}</td>
                  <td className="px-4 py-3 uppercase text-slate-300">{v.severity}</td>
                  <td className="px-4 py-3 uppercase text-slate-400">{v.status.replace(/_/g, ' ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
