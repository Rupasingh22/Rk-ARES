import { TrendingDown, TrendingUp, Minus, type LucideIcon } from 'lucide-react'
import { cn } from '../../lib/cn'

export interface MetricCardProps {
  label: string
  value: string | number
  timeRangeLabel: string
  icon: LucideIcon
  trend?: string
  trendDirection?: 'up' | 'down' | 'neutral'
  helperText?: string
  accentClass?: string
  onClick?: () => void
}

export function MetricCard({
  label,
  value,
  timeRangeLabel,
  icon: Icon,
  trend,
  trendDirection = 'neutral',
  helperText,
  accentClass = 'text-accent-cyan bg-cyan-500/10 border-cyan-500/20',
  onClick,
}: MetricCardProps) {
  const TrendIcon =
    trendDirection === 'up' ? TrendingUp : trendDirection === 'down' ? TrendingDown : Minus

  const trendColor =
    trendDirection === 'up'
      ? 'text-sky-300'
      : trendDirection === 'down'
        ? 'text-emerald-300'
        : 'text-slate-400'

  const interactive = Boolean(onClick)
  const Element = interactive ? 'button' : 'div'

  return (
    <Element
      type={interactive ? 'button' : undefined}
      onClick={onClick}
      className={cn(
        'soc-panel w-full p-4 text-left transition-colors duration-150',
        interactive && 'cursor-pointer hover:border-border-strong hover:bg-obsidian-800/90',
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400 truncate">
            {label}
          </p>
          <p className="mt-2 text-2xl font-semibold tracking-tight text-slate-100 tabular-nums">
            {value}
          </p>
        </div>
        <div
          className={cn(
            'flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border',
            accentClass,
          )}
          aria-hidden="true"
        >
          <Icon className="h-4 w-4" />
        </div>
      </div>

      <div className="mt-3 flex items-center justify-between gap-2 text-xs">
        <span className="text-slate-500">{timeRangeLabel}</span>
        {trend ? (
          <span className={cn('inline-flex items-center gap-1 font-medium', trendColor)}>
            <TrendIcon className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{trend}</span>
          </span>
        ) : helperText ? (
          <span className="text-slate-400 truncate">{helperText}</span>
        ) : null}
      </div>
    </Element>
  )
}
