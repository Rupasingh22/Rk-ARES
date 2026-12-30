import { useEffect, useState } from 'react'
import { ArrowLeft, Network } from 'lucide-react'
import { Link, useParams } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { LoadingSkeleton } from '../components/ui/LoadingSkeleton'
import { fetchEntityDetail, fetchEntityGraph } from '../services/phase8Api'
import type { EntityDetailResponse, EntityGraphResponse } from '../types/phase8'

export function EntityDetailPage() {
  const { entityId } = useParams<{ entityId: string }>()
  const [detail, setDetail] = useState<EntityDetailResponse | null>(null)
  const [graph, setGraph] = useState<EntityGraphResponse | null>(null)
  const [depth, setDepth] = useState(2)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!entityId) return
    const ctrl = new AbortController()
    Promise.all([
      fetchEntityDetail(entityId, ctrl.signal),
      fetchEntityGraph(entityId, depth, ctrl.signal),
    ])
      .then(([d, g]) => {
        setDetail(d)
        setGraph(g)
        setError(null)
      })
      .catch((err) => {
        if (ctrl.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Failed to load entity')
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false)
      })
    return () => ctrl.abort()
  }, [entityId, depth])

  if (loading && !detail) return <LoadingSkeleton className="h-48 w-full" />
  if (error) return <ErrorState description={error} />
  if (!detail) return <EmptyState title="Entity not found" description="The requested entity does not exist in your tenant." />

  // Circular layout for bounded interactive SVG graph
  const nodes = graph?.nodes ?? []
  const edges = graph?.edges ?? []
  const cx = 320
  const cy = 170
  const posMap = new Map<string, { x: number; y: number }>()
  const others = nodes.filter((n) => !n.is_root)
  for (const n of nodes) {
    if (n.is_root) posMap.set(n.id, { x: cx, y: cy })
  }
  others.forEach((n, idx) => {
    const angle = (2 * Math.PI * idx) / Math.max(others.length, 1)
    const r = idx % 2 === 0 ? 125 : 95
    posMap.set(n.id, { x: cx + r * Math.cos(angle), y: cy + r * Math.sin(angle) })
  })

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-2 text-xs text-slate-400">
        <Link to="/entities" className="inline-flex items-center gap-1 hover:text-emerald-300">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Entities
        </Link>
      </div>

      <PageHeader
        title={detail.entity.value}
        description={`Entity type: ${detail.entity.entity_type.toUpperCase()} · Risk Score: ${detail.entity.risk_score ?? 'Unscored'}`}
        actions={
          <select
            value={depth}
            onChange={(e) => setDepth(Number(e.target.value))}
            className="rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value={1}>Depth 1</option>
            <option value={2}>Depth 2</option>
            <option value={3}>Depth 3</option>
          </select>
        }
      />

      <div className="soc-panel p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-1.5 text-sm font-semibold text-slate-200">
            <Network className="h-4 w-4 text-emerald-400" />
            Relationship Graph ({nodes.length} nodes, {edges.length} edges)
          </h3>
          <div className="flex items-center gap-3 text-[11px] text-slate-400">
            <span className="inline-flex items-center gap-1"><span className="inline-block h-0.5 w-4 bg-emerald-400" /> Observed</span>
            <span className="inline-flex items-center gap-1"><span className="inline-block h-0.5 w-4 border-t border-dashed border-amber-400" /> AI Hypothesis</span>
          </div>
        </div>
        {edges.length === 0 ? (
          <EmptyState title="No observed relationships" description="Sync entities after ingesting correlated events to view relationships." />
        ) : (
          <svg viewBox="0 0 640 340" className="h-[320px] w-full rounded-lg border border-border-subtle bg-obsidian-950/60">
            {edges.map((edge) => {
              const p1 = posMap.get(edge.source)
              const p2 = posMap.get(edge.target)
              if (!p1 || !p2) return null
              return (
                <line
                  key={edge.id}
                  x1={p1.x}
                  y1={p1.y}
                  x2={p2.x}
                  y2={p2.y}
                  stroke={edge.is_hypothesis ? '#f59e0b' : '#10b981'}
                  strokeOpacity={0.65}
                  strokeWidth={1.5}
                  strokeDasharray={edge.is_hypothesis ? '5 4' : undefined}
                />
              )
            })}
            {nodes.map((n) => {
              const p = posMap.get(n.id)
              if (!p) return null
              return (
                <g key={n.id}>
                  <circle
                    cx={p.x}
                    cy={p.y}
                    r={n.is_root ? 18 : 12}
                    fill={n.is_root ? '#10b981' : '#1e293b'}
                    stroke={n.is_root ? '#a7f3d0' : '#34d399'}
                    strokeWidth={n.is_root ? 2.5 : 1.5}
                  />
                  <text
                    x={p.x}
                    y={p.y + (n.is_root ? 32 : 24)}
                    textAnchor="middle"
                    fill="#e2e8f0"
                    fontSize={10}
                    className="font-mono"
                  >
                    {n.label.length > 22 ? `${n.label.slice(0, 20)}…` : n.label}
                  </text>
                </g>
              )
            })}
          </svg>
        )}
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="soc-panel p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Related Alerts ({detail.related_alerts.length})</h3>
          {detail.related_alerts.length === 0 ? (
            <p className="text-xs text-slate-500">No related alerts.</p>
          ) : (
            <ul className="space-y-2 text-xs">
              {detail.related_alerts.map((a) => (
                <li key={a.id} className="flex items-center justify-between border-b border-border-subtle pb-1.5">
                  <div className="min-w-0">
                    <Link to={`/alerts/${a.alert_code}`} className="font-mono text-emerald-300 hover:underline">{a.alert_code}</Link>
                    <p className="truncate text-slate-300">{a.title}</p>
                  </div>
                  <span className="uppercase text-slate-400">{a.severity}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="soc-panel p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Related Incidents ({detail.related_incidents.length})</h3>
          {detail.related_incidents.length === 0 ? (
            <p className="text-xs text-slate-500">No related incidents.</p>
          ) : (
            <ul className="space-y-2 text-xs">
              {detail.related_incidents.map((i) => (
                <li key={i.id} className="flex items-center justify-between border-b border-border-subtle pb-1.5">
                  <div className="min-w-0">
                    <Link to={`/incidents/${i.incident_code}`} className="font-mono text-emerald-300 hover:underline">{i.incident_code}</Link>
                    <p className="truncate text-slate-300">{i.title}</p>
                  </div>
                  <span className="uppercase text-slate-400">{i.status}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="soc-panel p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Related Events ({detail.related_events.length})</h3>
          {detail.related_events.length === 0 ? (
            <p className="text-xs text-slate-500">No related events.</p>
          ) : (
            <ul className="space-y-2 text-xs">
              {detail.related_events.map((e) => (
                <li key={e.id} className="flex items-center justify-between border-b border-border-subtle pb-1.5">
                  <span className="truncate text-slate-300">{e.event_category}: {e.event_type}</span>
                  <span className="font-mono text-slate-500">{e.severity}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="soc-panel p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Relationship History ({detail.relationships.length})</h3>
          {detail.relationships.length === 0 ? (
            <p className="text-xs text-slate-500">No relationships recorded.</p>
          ) : (
            <ul className="space-y-2 text-xs">
              {detail.relationships.map((r) => (
                <li key={r.id} className="flex items-center justify-between gap-2 border-b border-border-subtle pb-1.5">
                  <div className="min-w-0">
                    <Link to={`/entities/${r.other_entity_id}`} className="font-mono text-emerald-300 hover:underline">
                      {r.other_entity_value}
                    </Link>
                    <p className="text-[11px] text-slate-500">{r.relationship_type} ({r.source_record_type})</p>
                  </div>
                  <span className="rounded px-1.5 py-0.5 text-[10px] uppercase bg-emerald-500/10 text-emerald-300">
                    {r.is_hypothesis ? 'Hypothesis' : 'Observed'}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  )
}
