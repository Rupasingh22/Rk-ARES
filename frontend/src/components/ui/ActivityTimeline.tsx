import {
  Activity,
  BellRing,
  FileText,
  FolderKanban,
  type LucideIcon,
} from 'lucide-react'
import { SYNTHETIC_REFERENCE_TIME } from '../../data/fixtures'
import { cn } from '../../lib/cn'
import { formatRelativeAge } from '../../lib/format'
import type { ActivityEvent } from '../../types/security'
import { SeverityBadge } from './SeverityBadge'

const TYPE_META: Record<
  ActivityEvent['type'],
  { icon: LucideIcon; colorClass: string }
> = {
  alert_created: {
    icon: BellRing,
    colorClass: 'border-red-500/35 bg-red-500/10 text-red-300',
  },
  incident_updated: {
    icon: FolderKanban,
    colorClass: 'border-sky-500/35 bg-sky-500/10 text-sky-300',
  },
  analyst_note: {
    icon: FileText,
    colorClass: 'border-violet-500/35 bg-violet-500/10 text-violet-300',
  },
  source_status: {
    icon: Activity,
    colorClass: 'border-amber-500/35 bg-amber-500/10 text-amber-300',
  },
}

interface ActivityTimelineProps {
  items: ActivityEvent[]
  className?: string
}

export function ActivityTimeline({ items, className }: ActivityTimelineProps) {
  return (
    <ol className={cn('relative space-y-4', className)} aria-label="Recent activity timeline">
      {items.map((item, index) => {
        const meta = TYPE_META[item.type]
        const Icon = meta.icon
        const isLast = index === items.length - 1
        return (
          <li key={item.id} className="relative flex gap-3 pb-1">
            {!isLast && (
              <span
                className="absolute left-4 top-9 bottom-0 w-px bg-border-subtle"
                aria-hidden="true"
              />
            )}
            <div
              className={cn(
                'relative z-10 flex h-8 w-8 shrink-0 items-center justify-center rounded-full border',
                meta.colorClass,
              )}
              aria-hidden="true"
            >
              <Icon className="h-3.5 w-3.5" />
            </div>
            <div className="min-w-0 flex-1 pt-0.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-sm font-medium text-slate-200">{item.title}</p>
                <span className="text-xs text-slate-500 whitespace-nowrap">
                  {formatRelativeAge(item.timestamp, SYNTHETIC_REFERENCE_TIME)}
                </span>
              </div>
              <p className="mt-0.5 text-xs text-slate-400">{item.detail}</p>
              <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-slate-500">
                <span>{item.actor}</span>
                {item.severity && <SeverityBadge severity={item.severity} />}
              </div>
            </div>
          </li>
        )
      })}
    </ol>
  )
}
