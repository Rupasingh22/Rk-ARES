import { useEffect, useState } from 'react'
import { AlertTriangle, CheckCircle2, Layers, Shield } from 'lucide-react'
import { PageHeader } from '../components/layout/PageHeader'
import { ErrorState } from '../components/ui/ErrorState'
import { LoadingSkeleton } from '../components/ui/LoadingSkeleton'
import { MetricCard } from '../components/ui/MetricCard'
import { fetchAttackCoverage } from '../services/phase8Api'
import type { AttackCoverageResponse } from '../types/phase8'

const STATUS_STYLE: Record<string, string> = {
  covered_and_observed: 'border-emerald-500/50 bg-emerald-500/15 text-emerald-200',
  covered: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  observed_gap: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  gap: 'border-border-subtle bg-obsidian-950/60 text-slate-400',
}

export function AttackCoveragePage() {
  const [data, setData] = useState<AttackCoverageResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const ctrl = new AbortController()
    fetchAttackCoverage(ctrl.signal)
      .then(setData)
      .catch((err) => {
        if (ctrl.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Failed to load ATT&CK coverage')
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false)
      })
    return () => ctrl.abort()
  }, [])

  return (
    <div className="space-y-6">
      <PageHeader
        title="MITRE ATT&CK Coverage"
        description={data?.catalog_version ?? 'Validated local subset of MITRE ATT&CK tactics and techniques.'}
      />

      {error && <ErrorState description={error} />}
      {loading && !data && <LoadingSkeleton className="h-48 w-full" />}

      {data && (
        <>
          <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
            {data.scope_note}
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard label="Catalog Subset" value={data.summary.total_catalog_techniques} timeRangeLabel="Validated techniques" icon={Layers} />
            <MetricCard label="Configured Coverage" value={`${data.summary.subset_coverage_pct}%`} timeRangeLabel={`${data.summary.configured_covered_techniques} covered`} icon={CheckCircle2} accentClass="text-emerald-300 bg-emerald-500/10 border-emerald-500/20" />
            <MetricCard label="Observed Activity" value={data.summary.observed_active_techniques} timeRangeLabel="Alerts / incidents" icon={Shield} />
            <MetricCard label="Unmapped Rules" value={data.summary.unmapped_rules_count} timeRangeLabel={`${data.summary.coverage_gaps} gaps`} icon={AlertTriangle} accentClass="text-amber-300 bg-amber-500/10 border-amber-500/20" />
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {data.tactics.map((tac) => (
              <div key={tac.tactic_id} className="soc-panel p-4">
                <div className="mb-3 flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-200">{tac.name}</h3>
                  <span className="font-mono text-[10px] text-slate-500">{tac.tactic_id}</span>
                </div>
                <div className="space-y-2">
                  {tac.techniques.map((tech) => (
                    <div
                      key={tech.technique_id}
                      className={`rounded border p-2.5 text-xs ${STATUS_STYLE[tech.status] ?? STATUS_STYLE.gap}`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold">{tech.technique_id}</span>
                        <span className="text-[10px] uppercase">{tech.status.replace(/_/g, ' ')}</span>
                      </div>
                      <p className="mt-0.5 font-medium">{tech.name}</p>
                      <p className="mt-1 text-[11px] opacity-80">
                        Rules: {tech.configured_rule_count} · Alerts: {tech.observed_alert_count} · Incidents: {tech.observed_incident_count}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>

          {data.unmapped_rules.length > 0 && (
            <div className="soc-panel p-4">
              <h3 className="mb-3 text-sm font-semibold text-amber-300">
                Unmapped Detection Rules ({data.unmapped_rules.length})
              </h3>
              <ul className="space-y-1.5 text-xs">
                {data.unmapped_rules.map((r) => (
                  <li key={r.id} className="flex items-center justify-between border-b border-border-subtle pb-1.5">
                    <span className="text-slate-200">
                      <span className="font-mono text-slate-400">{r.rule_code}</span> — {r.name}
                    </span>
                    <span className="font-mono text-[11px] text-slate-500">{r.raw_mitre_technique || 'No technique'}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
    </div>
  )
}
