import { Radio, Server } from 'lucide-react'
import { StatusBadge } from '../../components/ui/StatusBadge'
import { SYNTHETIC_REFERENCE_TIME } from '../../data/fixtures'
import { formatNumber, formatRelativeAge } from '../../lib/format'
import type { BackendConnectionState, DataSource } from '../../types/security'

interface SourceHealthPanelProps {
  sources: DataSource[]
  backendState: BackendConnectionState
  backendVersion?: string
}

export function SourceHealthPanel({
  sources,
  backendState,
  backendVersion,
}: SourceHealthPanelProps) {
  return (
    <section className="soc-panel flex flex-col p-5">
      <header className="mb-4 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">Source Health</h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Simulated telemetry sources (distinct from backend API health)
          </p>
        </div>
        <span className="inline-flex items-center gap-1 rounded-full border border-violet-500/30 bg-violet-500/10 px-2 py-0.5 text-[10px] font-medium text-violet-200">
          Simulated
        </span>
      </header>

      <ul className="space-y-2.5">
        {sources.map((source) => (
          <li
            key={source.id}
            className="rounded-lg border border-border-subtle bg-obsidian-900/60 p-3 transition hover:border-border-default"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <p className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                  <Radio className="h-3.5 w-3.5 text-accent-cyan shrink-0" aria-hidden="true" />
                  <span className="truncate">{source.name}</span>
                </p>
                <p className="mt-1 text-[11px] text-slate-400">{source.description}</p>
              </div>
              <StatusBadge status={source.status} />
            </div>

            <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-border-subtle pt-2 text-[11px] text-slate-500">
              <span>
                Last event:{' '}
                <strong className="font-medium text-slate-300">
                  {formatRelativeAge(source.lastEventAt, SYNTHETIC_REFERENCE_TIME)}
                </strong>
              </span>
              <span className="font-mono text-slate-400">
                {formatNumber(source.eventsPerMinute)} ev/m
              </span>
            </div>
          </li>
        ))}
      </ul>

      {/* Explicitly separate actual backend API health */}
      <div className="mt-4 rounded-lg border border-border-default bg-obsidian-950/70 p-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-200">
            <Server className="h-3.5 w-3.5 text-accent-blue shrink-0" aria-hidden="true" />
            <span>Actual Backend API</span>
          </div>
          <span
            className={
              backendState === 'connected'
                ? 'text-xs font-medium text-emerald-300'
                : backendState === 'checking'
                  ? 'text-xs font-medium text-amber-300'
                  : 'text-xs font-medium text-red-300'
            }
          >
            {backendState === 'connected'
              ? `Connected${backendVersion ? ` (v${backendVersion})` : ''}`
              : backendState === 'checking'
                ? 'Checking…'
                : 'Disconnected'}
          </span>
        </div>
        <p className="mt-1 font-mono text-[11px] text-slate-500">GET /api/v1/health</p>
      </div>
    </section>
  )
}
