import { Activity, AlertTriangle, Gauge, RefreshCw, ShieldAlert } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { ChartContainer } from '../components/charts/ChartContainer'
import { PageHeader } from '../components/layout/PageHeader'
import { DataTable, type ColumnDef } from '../components/tables/DataTable'
import { ErrorState } from '../components/ui/ErrorState'
import { MetricCard } from '../components/ui/MetricCard'
import { SeverityBadge } from '../components/ui/SeverityBadge'
import { useAuth } from '../features/auth/useAuth'
import { formatNumber } from '../lib/format'
import { fetchRiskOverview, recalculateAllRiskScores } from '../services/phase6Api'
import type { HighestRiskAlertItem, RiskOverviewResponse } from '../types/phase6'

const RISK_COLORS: Record<string, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  low: '#38bdf8',
}

export function RiskAnalysisPage() {
  const navigate = useNavigate()
  const { hasPermission } = useAuth()
  const canRecalc = hasPermission('risk:recalculate')

  const [overview, setOverview] = useState<RiskOverviewResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [banner, setBanner] = useState<string | null>(null)
  const [recalculating, setRecalculating] = useState(false)
  const [reloadTick, setReloadTick] = useState(0)

  const refresh = useCallback(() => {
    setLoading(true)
    setError(null)
    setReloadTick((t) => t + 1)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    fetchRiskOverview(7, controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) {
          setOverview(data)
          setError(null)
        }
      })
      .catch((err: unknown) => {
        if (!controller.signal.aborted) {
          setError(err instanceof Error ? err.message : 'Unable to load risk overview')
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [reloadTick])

  const handleRecalculate = async () => {
    setRecalculating(true)
    setError(null)
    try {
      const res = await recalculateAllRiskScores()
      setBanner(`Recalculated deterministic risk scores for ${res.alerts_scored} alert(s).`)
      refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Risk recalculation failed')
    } finally {
      setRecalculating(false)
    }
  }

  const distData = ['critical', 'high', 'medium', 'low'].map((level) => ({
    level: level.charAt(0).toUpperCase() + level.slice(1),
    count: overview?.distribution[level] ?? 0,
    color: RISK_COLORS[level],
  }))

  const columns: ColumnDef<HighestRiskAlertItem>[] = [
    {
      key: 'alert_code',
      header: 'Alert ID',
      sortable: true,
      sortValue: (r) => r.alert_code,
      render: (r) => <span className="font-mono text-xs text-accent-emeraldSoft">{r.alert_code}</span>,
    },
    {
      key: 'title',
      header: 'Alert',
      sortable: true,
      sortValue: (r) => r.title,
      render: (r) => (
        <div>
          <p className="font-medium text-txt-primary">{r.title}</p>
          <p className="text-[11px] text-txt-muted">
            {r.ti_match_count} TI match(es)
            {r.ai_confidence_score !== null ? ` · AI confidence: ${r.ai_confidence_score}%` : ''}
          </p>
        </div>
      ),
    },
    {
      key: 'score',
      header: 'Risk Score',
      sortable: true,
      sortValue: (r) => r.score,
      render: (r) => (
        <span className="font-mono text-sm font-semibold" style={{ color: RISK_COLORS[r.risk_level] }}>
          {r.score}/100
        </span>
      ),
    },
    {
      key: 'risk_level',
      header: 'Category',
      render: (r) => <SeverityBadge severity={r.risk_level} />,
    },
    {
      key: 'factors',
      header: 'Top Factor',
      render: (r) => {
        const top = [...r.factors].sort((a, b) => b.contribution - a.contribution)[0]
        return (
          <span className="text-xs text-txt-secondary">
            {top ? `${top.factor.replaceAll('_', ' ')} (+${top.contribution})` : '—'}
          </span>
        )
      },
    },
  ]

  return (
    <div className="space-y-6">
      <PageHeader
        title="Risk Analysis"
        description="Deterministic, explainable alert risk scores (0–100) separated from AI confidence. Recalculate to incorporate new threat intel matches and recurrence."
        actions={
          <div className="flex items-center gap-2">
            {canRecalc && (
              <button
                type="button"
                onClick={() => void handleRecalculate()}
                disabled={recalculating}
                className="inline-flex h-9 items-center gap-2 rounded-lg bg-accent-emerald px-3 text-xs font-medium text-graphite-bg hover:bg-accent-emeraldHover disabled:opacity-60"
              >
                <Gauge className="h-3.5 w-3.5" aria-hidden="true" />
                {recalculating ? 'Recalculating…' : 'Recalculate All'}
              </button>
            )}
            <button
              type="button"
              onClick={refresh}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-xs text-txt-secondary hover:text-txt-primary"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              Refresh
            </button>
          </div>
        }
      />

      {banner && (
        <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          {banner}
        </div>
      )}
      {error && <ErrorState title="Risk analysis error" description={error} onRetry={refresh} />}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard
          label="Scored Alerts"
          value={formatNumber(overview?.scored_alerts ?? 0)}
          timeRangeLabel="Deterministic 0–100"
          icon={Activity}
        />
        <MetricCard
          label="Average Score"
          value={overview ? `${overview.average_score}` : '0'}
          timeRangeLabel="Tenant mean risk"
          icon={Gauge}
        />
        <MetricCard
          label="Critical Risk"
          value={formatNumber(overview?.distribution.critical ?? 0)}
          timeRangeLabel="Score ≥ 75"
          icon={ShieldAlert}
        />
        <MetricCard
          label="High Risk"
          value={formatNumber(overview?.distribution.high ?? 0)}
          timeRangeLabel="Score 55–74"
          icon={AlertTriangle}
        />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <ChartContainer title="Risk Distribution" subtitle="Alerts by deterministic risk level">
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={distData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#28303b" />
                <XAxis dataKey="level" stroke="#8b95a5" fontSize={11} />
                <YAxis stroke="#8b95a5" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#11161d', borderColor: '#28303b', fontSize: '12px' }}
                />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {distData.map((d) => (
                    <Cell key={d.level} fill={d.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </ChartContainer>

        <ChartContainer title="Risk Score Trend (7 days)" subtitle="Average calculated risk score">
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={overview?.trends ?? []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#28303b" />
                <XAxis dataKey="bucket" stroke="#8b95a5" fontSize={11} />
                <YAxis domain={[0, 100]} stroke="#8b95a5" fontSize={11} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#11161d', borderColor: '#28303b', fontSize: '12px' }}
                />
                <Line type="monotone" dataKey="average_score" stroke="#10b981" strokeWidth={2} name="Avg Score" />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </ChartContainer>
      </div>

      <DataTable
        data={overview?.highest_risk_alerts ?? []}
        columns={columns}
        getRowKey={(r) => r.alert_id}
        pageSize={10}
        onRowClick={(r) => navigate(`/alerts/${r.alert_code}`)}
        emptyTitle={loading ? 'Loading risk scores…' : 'No risk scores calculated yet'}
        emptyDescription="Click Recalculate All to compute deterministic risk scores for existing security alerts."
      />
    </div>
  )
}
