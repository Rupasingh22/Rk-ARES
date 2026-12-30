import { useEffect, useState } from 'react'
import { Gauge, RefreshCw } from 'lucide-react'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { useAuth } from '../features/auth/useAuth'
import { fetchExposureScores, recalculateAllExposure } from '../services/phase10Api'
import type { ExposureScoreRecord } from '../types/phase10'

export function ExposurePage() {
  const { hasPermission } = useAuth()
  const canRecalc = hasPermission('exposure:recalculate')
  const [scores, setScores] = useState<ExposureScoreRecord[]>([])
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const reload = () => {
    fetchExposureScores().then(setScores).catch(() => {})
  }

  useEffect(() => {
    const ctrl = new AbortController()
    fetchExposureScores(ctrl.signal).then(setScores).catch(() => {})
    return () => ctrl.abort()
  }, [])

  const handleRecalc = async () => {
    setBusy(true)
    setError(null)
    try {
      await recalculateAllExposure()
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Recalculation failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Exposure Intelligence"
        description="Deterministic, explainable asset exposure scores (0-100) clearly distinguishing missing data from low risk."
        actions={
          canRecalc && (
            <button type="button" onClick={handleRecalc} disabled={busy} className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50">
              <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} /> Recalculate All
            </button>
          )
        }
      />
      {error && <ErrorState description={error} />}
      {scores.length === 0 ? (
        <EmptyState icon={Gauge} title="No exposure scores calculated" description="Click 'Recalculate All' to score managed assets." />
      ) : (
        <div className="soc-panel overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border-subtle text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3 font-medium">Asset</th>
                <th className="px-4 py-3 font-medium">Score</th>
                <th className="px-4 py-3 font-medium">Level</th>
                <th className="px-4 py-3 font-medium">Missing Data Notes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {scores.map((s) => (
                <tr key={s.asset_id}>
                  <td className="px-4 py-3"><Link to={`/assets/${s.asset_ref}`} className="text-emerald-300 hover:underline">{s.asset_ref} — {s.asset_name}</Link></td>
                  <td className="px-4 py-3 font-mono text-slate-100">{s.score}/100</td>
                  <td className="px-4 py-3 uppercase text-slate-300">{s.exposure_level}</td>
                  <td className="px-4 py-3 text-slate-400">{s.missing_data_notes.join(' ') || 'None'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
