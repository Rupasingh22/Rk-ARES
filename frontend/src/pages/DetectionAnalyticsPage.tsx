import { useEffect, useState } from 'react'
import { BarChart3, CheckCircle2, Clock, ShieldAlert } from 'lucide-react'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { LoadingSkeleton } from '../components/ui/LoadingSkeleton'
import { MetricCard } from '../components/ui/MetricCard'
import { fetchDetectionAnalytics } from '../services/phase8Api'
import type { DetectionAnalyticsResponse } from '../types/phase8'

export function DetectionAnalyticsPage() {
  const [range, setRange] = useState('30d')
  const [data, setData] = useState<DetectionAnalyticsResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const ctrl = new AbortController()
    fetchDetectionAnalytics(range, ctrl.signal)
      .then((res) => {
        setData(res)
        setError(null)
      })
      .catch((err) => {
        if (ctrl.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Failed to load detection analytics')
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false)
      })
    return () => ctrl.abort()
  }, [range])

  return (
    <div className="space-y-6">
      <PageHeader
        title="Detection Analytics"
        description="Measured rule trigger frequency, false-positive rate, resolution rate, deduplication statistics, and effectiveness indicators."
        actions={
          <div className="inline-flex rounded-lg border border-border-default bg-obsidian-900 p-0.5">
            {['24h', '7d', '30d'].map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => setRange(r)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium ${
                  range === r ? 'bg-emerald-500/20 text-emerald-300' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {r.toUpperCase()}
              </button>
            ))}
          </div>
        }
      />

      {error && <ErrorState description={error} />}
      {loading && !data && <LoadingSkeleton className="h-48 w-full" />}

      {data && (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard label="Enabled Rules" value={`${data.summary.enabled_rules}/${data.summary.total_rules}`} timeRangeLabel="Configured" icon={ShieldAlert} accentClass="text-emerald-300 bg-emerald-500/10 border-emerald-500/20" />
            <MetricCard label="False-Positive Rate" value={data.summary.false_positive_rate === null ? '—' : `${data.summary.false_positive_rate}%`} timeRangeLabel={`Last ${range}`} icon={BarChart3} helperText="Measured" />
            <MetricCard label="Alert Resolution Rate" value={data.summary.resolution_rate === null ? '—' : `${data.summary.resolution_rate}%`} timeRangeLabel={`Last ${range}`} icon={CheckCircle2} helperText="Measured" />
            <MetricCard label="Avg Investigation" value={data.summary.avg_investigation_minutes === null ? '—' : `${data.summary.avg_investigation_minutes}m`} timeRangeLabel={`Last ${range}`} icon={Clock} helperText={`${data.summary.alerts_deduplicated} deduped`} />
          </div>

          <div className="soc-panel p-4">
            <h3 className="mb-3 text-sm font-semibold text-slate-200">Detection Activity Trend</h3>
            {data.detection_trends.length === 0 ? (
              <EmptyState title="No detection alerts in window" description="Run detections to populate rule trend data." />
            ) : (
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={data.detection_trends}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
                    <XAxis dataKey="bucket" stroke="#94a3b8" fontSize={11} />
                    <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                    <Tooltip contentStyle={{ backgroundColor: '#111827', borderColor: '#374151', color: '#e2e8f0' }} />
                    <Area type="monotone" dataKey="count" stroke="#10b981" fill="#10b981" fillOpacity={0.2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>

          <div className="soc-panel overflow-x-auto p-4">
            <h3 className="mb-3 text-sm font-semibold text-slate-200">Rule Effectiveness Table</h3>
            {data.rule_metrics.length === 0 ? (
              <EmptyState title="No detection rules configured" description="Create detection rules to track effectiveness metrics." />
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border-subtle text-[11px] uppercase text-slate-400">
                  <tr>
                    <th className="px-2 py-2 font-medium">Rule</th>
                    <th className="px-2 py-2 font-medium">Alerts</th>
                    <th className="px-2 py-2 font-medium">FP Rate</th>
                    <th className="px-2 py-2 font-medium">Resolution Rate</th>
                    <th className="px-2 py-2 font-medium">Avg Inv.</th>
                    <th className="px-2 py-2 font-medium">MITRE</th>
                    <th className="px-2 py-2 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle">
                  {data.rule_metrics.map((rm) => (
                    <tr key={rm.rule_id} className="hover:bg-obsidian-800/40">
                      <td className="px-2 py-2.5">
                        <Link to="/rules" className="font-medium text-emerald-300 hover:underline">{rm.rule_name}</Link>
                        <p className="font-mono text-[10px] text-slate-500">{rm.rule_code}</p>
                      </td>
                      <td className="px-2 py-2.5 font-mono text-slate-200">{rm.alerts_generated}</td>
                      <td className="px-2 py-2.5 font-mono text-slate-300">{rm.false_positive_rate === null ? '—' : `${rm.false_positive_rate}%`}</td>
                      <td className="px-2 py-2.5 font-mono text-slate-300">{rm.resolution_rate === null ? '—' : `${rm.resolution_rate}%`}</td>
                      <td className="px-2 py-2.5 font-mono text-slate-300">{rm.avg_investigation_minutes === null ? '—' : `${rm.avg_investigation_minutes}m`}</td>
                      <td className="px-2 py-2.5 font-mono text-slate-400">{rm.mitre_technique ?? '—'}</td>
                      <td className="px-2 py-2.5">
                        <span className={`rounded px-2 py-0.5 text-[10px] uppercase ${
                          rm.effectiveness_status === 'effective'
                            ? 'bg-emerald-500/10 text-emerald-300'
                            : rm.effectiveness_status === 'noisy'
                              ? 'bg-amber-500/10 text-amber-300'
                              : 'bg-obsidian-800 text-slate-400'
                        }`}>
                          {rm.effectiveness_status.replace(/_/g, ' ')}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </>
      )}
    </div>
  )
}
