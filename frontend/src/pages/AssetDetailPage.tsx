import { useEffect, useState } from 'react'
import { ArrowLeft } from 'lucide-react'
import { Link, useParams } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { LoadingSkeleton } from '../components/ui/LoadingSkeleton'
import { fetchAssetDetail } from '../services/phase10Api'
import type { ManagedAssetRecord } from '../types/phase10'

export function AssetDetailPage() {
  const { assetId } = useParams<{ assetId: string }>()
  const [data, setData] = useState<{
    asset: ManagedAssetRecord
    vulnerabilities: Array<{ id: string; vuln_code: string; cve_id: string | null; title: string; severity: string; status: string }>
    alerts: Array<{ id: string; alert_code: string; title: string; severity: string; status: string }>
    observations: Array<{ id: string; source_type: string; observed_hostname: string | null; observed_ip: string | null; observed_at: string | null }>
  } | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!assetId) return
    const ctrl = new AbortController()
    fetchAssetDetail(assetId, ctrl.signal)
      .then((res) => {
        setData(res)
        setError(null)
      })
      .catch((err) => {
        if (ctrl.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Failed to load asset')
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false)
      })
    return () => ctrl.abort()
  }, [assetId])

  if (loading && !data) return <LoadingSkeleton className="h-48 w-full" />
  if (error) return <ErrorState description={error} />
  if (!data) return <EmptyState title="Asset not found" description="No matching asset in your tenant." />

  return (
    <div className="space-y-6">
      <Link to="/assets" className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-emerald-300">
        <ArrowLeft className="h-3.5 w-3.5" /> Back to Assets
      </Link>
      <PageHeader
        title={`${data.asset.asset_ref}: ${data.asset.name}`}
        description={`Type: ${data.asset.asset_type} · Criticality: ${data.asset.criticality} · Status: ${data.asset.status}`}
      />
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="soc-panel p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Linked Vulnerabilities ({data.vulnerabilities.length})</h3>
          {data.vulnerabilities.length === 0 ? <p className="text-xs text-slate-500">No linked vulnerabilities.</p> : (
            <ul className="space-y-2 text-xs">
              {data.vulnerabilities.map((v) => (
                <li key={v.id} className="flex justify-between border-b border-border-subtle pb-1.5">
                  <Link to={`/vulnerabilities/${v.vuln_code}`} className="text-emerald-300 hover:underline">{v.cve_id || v.vuln_code} — {v.title}</Link>
                  <span className="uppercase text-slate-400">{v.severity}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div className="soc-panel p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Related Alerts ({data.alerts.length})</h3>
          {data.alerts.length === 0 ? <p className="text-xs text-slate-500">No matching alerts.</p> : (
            <ul className="space-y-2 text-xs">
              {data.alerts.map((a) => (
                <li key={a.id} className="flex justify-between border-b border-border-subtle pb-1.5">
                  <Link to={`/alerts/${a.alert_code}`} className="text-emerald-300 hover:underline">{a.alert_code} — {a.title}</Link>
                  <span className="uppercase text-slate-400">{a.severity}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  )
}
