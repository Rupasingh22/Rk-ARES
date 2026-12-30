import { useEffect, useState } from 'react'
import { Plus, Radar, ServerCog } from 'lucide-react'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { useAuth } from '../features/auth/useAuth'
import {
  createAsset,
  fetchAssets,
  fetchDiscoveryCandidates,
  reviewDiscoveryCandidate,
  runPassiveDiscovery,
} from '../services/phase10Api'
import type { DiscoveryCandidateRecord, ManagedAssetRecord } from '../types/phase10'

export function AssetsPage() {
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('assets:write')
  const canReview = hasPermission('discovery:review')

  const [assets, setAssets] = useState<ManagedAssetRecord[]>([])
  const [candidates, setCandidates] = useState<DiscoveryCandidateRecord[]>([])
  const [name, setName] = useState('')
  const [hostname, setHostname] = useState('')
  const [ip, setIp] = useState('')
  const [criticality, setCriticality] = useState('medium')
  const [error, setError] = useState<string | null>(null)

  const reload = () => {
    fetchAssets().then((r) => setAssets(r.items)).catch(() => {})
    fetchDiscoveryCandidates().then(setCandidates).catch(() => {})
  }

  useEffect(() => {
    const ctrl = new AbortController()
    fetchAssets({}, ctrl.signal).then((r) => setAssets(r.items)).catch(() => {})
    fetchDiscoveryCandidates(ctrl.signal).then(setCandidates).catch(() => {})
    return () => ctrl.abort()
  }, [])

  const handleCreate = async () => {
    if (!name.trim()) return
    setError(null)
    try {
      await createAsset({
        name: name.trim(),
        asset_type: 'server',
        hostname: hostname.trim() || undefined,
        ip_address: ip.trim() || undefined,
        criticality,
      })
      setName('')
      setHostname('')
      setIp('')
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create asset')
    }
  }

  const handleDiscover = async () => {
    setError(null)
    try {
      await runPassiveDiscovery()
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passive discovery failed')
    }
  }

  const handleDecision = async (id: string, decision: 'approve' | 'reject') => {
    try {
      await reviewDiscoveryCandidate(id, decision)
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Review failed')
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Assets & Identities"
        description="Enterprise managed asset inventory with passive telemetry discovery and analyst reconciliation (no active scanning)."
        actions={
          canReview && (
            <button
              type="button"
              onClick={handleDiscover}
              className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300"
            >
              <Radar className="h-3.5 w-3.5" /> Run Passive Discovery
            </button>
          )
        }
      />

      {error && <ErrorState description={error} />}

      {canWrite && (
        <div className="soc-panel flex flex-wrap items-end gap-2 p-4">
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Asset name" className="min-w-[160px] flex-1 rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200" />
          <input value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="Hostname" className="rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200" />
          <input value={ip} onChange={(e) => setIp(e.target.value)} placeholder="IP address" className="rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200" />
          <select value={criticality} onChange={(e) => setCriticality(e.target.value)} className="rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200">
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
          <button type="button" onClick={handleCreate} disabled={!name.trim()} className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50">
            <Plus className="h-3.5 w-3.5" /> Add Asset
          </button>
        </div>
      )}

      {assets.length === 0 ? (
        <EmptyState icon={ServerCog} title="No managed assets yet" description="Register an asset manually or run passive discovery from existing telemetry." />
      ) : (
        <div className="soc-panel overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border-subtle text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Ref</th>
                <th className="px-4 py-3 font-medium">Name</th>
                <th className="px-4 py-3 font-medium">Hostname / IP</th>
                <th className="px-4 py-3 font-medium">Criticality</th>
                <th className="px-4 py-3 font-medium">Verified</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {assets.map((a) => (
                <tr key={a.id} className="hover:bg-obsidian-800/40">
                  <td className="px-4 py-3 font-mono text-emerald-300">
                    <Link to={`/assets/${a.asset_ref}`} className="hover:underline">{a.asset_ref}</Link>
                  </td>
                  <td className="px-4 py-3 text-slate-200">{a.name}</td>
                  <td className="px-4 py-3 font-mono text-slate-400">{a.hostname || '—'} / {a.ip_address || '—'}</td>
                  <td className="px-4 py-3 uppercase text-slate-300">{a.criticality}</td>
                  <td className="px-4 py-3 text-xs">{a.is_verified ? 'Verified' : 'Unverified'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {candidates.filter((c) => c.status === 'pending').length > 0 && (
        <div className="soc-panel p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Pending Discovery Candidates</h3>
          <ul className="space-y-2 text-xs">
            {candidates.filter((c) => c.status === 'pending').map((c) => (
              <li key={c.id} className="flex items-center justify-between gap-2 border-b border-border-subtle pb-2">
                <span className="font-mono text-slate-200">
                  {c.identifier_type}: {c.identifier_value} ({c.observation_count} obs)
                </span>
                {canReview && (
                  <div className="flex gap-2">
                    <button type="button" onClick={() => handleDecision(c.id, 'approve')} className="rounded bg-emerald-500/15 px-2 py-0.5 text-[11px] text-emerald-300">Approve</button>
                    <button type="button" onClick={() => handleDecision(c.id, 'reject')} className="rounded bg-rose-500/15 px-2 py-0.5 text-[11px] text-rose-300">Reject</button>
                  </div>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}
