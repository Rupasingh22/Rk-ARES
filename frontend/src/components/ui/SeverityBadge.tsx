import { SEVERITY_META } from '../../data/fixtures'
import { cn } from '../../lib/cn'
import type { Severity } from '../../types/security'

interface SeverityBadgeProps {
  severity: Severity
  className?: string
}

export function SeverityBadge({ severity, className }: SeverityBadgeProps) {
  const meta = SEVERITY_META[severity]
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium whitespace-nowrap',
        meta.bgClass,
        meta.textClass,
        meta.borderClass,
        className,
      )}
    >
      <span
        className="h-1.5 w-1.5 rounded-full shrink-0"
        style={{ backgroundColor: meta.color }}
        aria-hidden="true"
      />
      <span>{meta.label}</span>
    </span>
  )
}
