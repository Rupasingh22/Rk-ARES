import { cn } from '../../lib/cn'
import type { AlertStatus, IncidentStatus, SourceStatus } from '../../types/security'

type AnyStatus = AlertStatus | IncidentStatus | SourceStatus

const STATUS_STYLES: Record<AnyStatus, { label: string; classes: string; dot: string }> = {
  new: {
    label: 'New',
    classes: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
    dot: 'bg-sky-400',
  },
  investigating: {
    label: 'Investigating',
    classes: 'bg-violet-500/15 text-violet-300 border-violet-500/35',
    dot: 'bg-violet-400',
  },
  contained: {
    label: 'Contained',
    classes: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
    dot: 'bg-amber-400',
  },
  resolved: {
    label: 'Resolved',
    classes: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
    dot: 'bg-emerald-400',
  },
  open: {
    label: 'Open',
    classes: 'bg-red-500/15 text-red-300 border-red-500/35',
    dot: 'bg-red-400',
  },
  triaging: {
    label: 'Triaging',
    classes: 'bg-orange-500/15 text-orange-300 border-orange-500/35',
    dot: 'bg-orange-400',
  },
  mitigated: {
    label: 'Mitigated',
    classes: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35',
    dot: 'bg-cyan-400',
  },
  closed: {
    label: 'Closed',
    classes: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
    dot: 'bg-slate-400',
  },
  healthy: {
    label: 'Healthy',
    classes: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
    dot: 'bg-emerald-400',
  },
  degraded: {
    label: 'Degraded',
    classes: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
    dot: 'bg-amber-400',
  },
  offline: {
    label: 'Offline',
    classes: 'bg-red-500/15 text-red-300 border-red-500/35',
    dot: 'bg-red-400',
  },
}

interface StatusBadgeProps {
  status: AnyStatus
  className?: string
}

export function StatusBadge({ status, className }: StatusBadgeProps) {
  const style = STATUS_STYLES[status]
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium whitespace-nowrap',
        style.classes,
        className,
      )}
    >
      <span className={cn('h-1.5 w-1.5 rounded-full shrink-0', style.dot)} aria-hidden="true" />
      <span>{style.label}</span>
    </span>
  )
}
