import { useEffect, useState } from 'react'
import { AlertTriangle, CheckSquare, FileCheck2, Gauge, ServerCog, ShieldAlert, Wrench } from 'lucide-react'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { LoadingSkeleton } from '../components/ui/LoadingSkeleton'
import { MetricCard } from '../components/ui/MetricCard'
import { fetchPosture } from '../services/phase10Api'
import type { PostureDashboardResponse } from '../types/phase10'

export function PostureDashboardPage() {
  const [data, setData] = useState<PostureDashboardResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const ctrl = new AbortController()
    fetchPosture(ctrl.signal)
      .then((res) => {
        setData(res)
        setError(null)
      })
      .catch((err) => {
        if (ctrl.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Failed to load posture dashboard')
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false)
      })
    return () => ctrl.abort()
  }, [])

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Posture Dashboard"
        description="Executive, database-backed view of managed assets, open vulnerabilities, exposure scores, remediation, risk acceptances, and control assessments."
      />
      {error && <ErrorState description={error} />}
      {loading && !data && <LoadingSkeleton className="h-48 w-full" />}
      {data && (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard label="Managed Assets" value={data.kpis.total_assets} timeRangeLabel={`${data.kpis.critical_assets} critical`} icon={ServerCog} accentClass="text-emerald-300 bg-emerald-500/10 border-emerald-500/20" />
            <MetricCard label="Open Vulnerabilities" value={data.kpis.open_vulnerabilities} timeRangeLabel={`${data.kpis.critical_vulnerabilities} critical`} icon={ShieldAlert} accentClass="text-amber-300 bg-amber-500/10 border-amber-500/20" />
            <MetricCard label="Known Exploited" value={data.kpis.known_exploited_vulnerabilities} timeRangeLabel="Verified records" icon={AlertTriangle} accentClass="text-rose-300 bg-rose-500/10 border-rose-500/20" />
            <MetricCard label="Overdue Remediation" value={data.kpis.overdue_remediation_tasks} timeRangeLabel={data.kpis.remediation_completion_rate === null ? 'No tasks' : `${data.kpis.remediation_completion_rate}% done`} icon={Wrench} />
            <MetricCard label="Active Risk Acceptances" value={data.kpis.active_risk_acceptances} timeRangeLabel="Non-expired" icon={FileCheck2} />
            <MetricCard label="Control Coverage" value={data.kpis.control_assessment_coverage_pct === null ? '—' : `${data.kpis.control_assessment_coverage_pct}%`} timeRangeLabel={`${data.kpis.controls_assessed}/${data.kpis.controls_total} assessed`} icon={CheckSquare} accentClass="text-emerald-300 bg-emerald-500/10 border-emerald-500/20" />
            <MetricCard label="Assets w/ Vulns" value={data.kpis.assets_with_vulnerabilities} timeRangeLabel="Linked records" icon={Gauge} />
          </div>

          <div className="soc-panel p-4">
            <h3 className="mb-3 text-sm font-semibold text-slate-200">Top Exposed Assets</h3>
            {data.top_exposed_assets.length === 0 ? (
              <EmptyState title="No exposure scores calculated yet" description="Add managed assets and run exposure recalculation to rank asset exposure." />
            ) : (
              <ul className="space-y-2 text-xs">
                {data.top_exposed_assets.map((a) => (
                  <li key={a.asset_id} className="flex items-center justify-between border-b border-border-subtle pb-2">
                    <Link to={`/assets/${a.asset_ref}`} className="font-medium text-emerald-300 hover:underline">
                      <span className="font-mono">{a.asset_ref}</span> — {a.name}
                    </Link>
                    <span className="font-mono text-slate-200">
                      {a.score}/100 ({a.exposure_level})
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      )}
    </div>
  )
}
