import { TIME_RANGE_OPTIONS } from '../../data/fixtures'
import { cn } from '../../lib/cn'
import type { TimeRange } from '../../types/security'

interface TimeRangeSelectorProps {
  value: TimeRange
  onChange: (value: TimeRange) => void
  className?: string
}

export function TimeRangeSelector({
  value,
  onChange,
  className,
}: TimeRangeSelectorProps) {
  return (
    <div
      className={cn(
        'inline-flex items-center rounded-lg border border-border-default bg-obsidian-900/90 p-0.5',
        className,
      )}
      role="group"
      aria-label="Select time range"
    >
      {TIME_RANGE_OPTIONS.map((option) => {
        const active = option.value === value
        return (
          <button
            key={option.value}
            type="button"
            onClick={() => onChange(option.value)}
            aria-pressed={active}
            className={cn(
              'rounded-md px-3 py-1.5 text-xs font-medium transition whitespace-nowrap',
              active
                ? 'bg-accent-blue/20 text-sky-200 border border-sky-500/40'
                : 'border border-transparent text-slate-400 hover:text-slate-100',
            )}
          >
            {option.shortLabel}
          </button>
        )
      })}
    </div>
  )
}
