import { FlaskConical } from 'lucide-react'
import { cn } from '../../lib/cn'

interface DemoDataBannerProps {
  className?: string
  label?: string
}

export function DemoDataBanner({
  className,
  label = 'Synthetic Demo Data',
}: DemoDataBannerProps) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full border border-violet-500/30 bg-violet-500/10 px-2.5 py-1 text-xs font-medium text-violet-200 whitespace-nowrap',
        className,
      )}
      title="Displayed security metrics, alerts, and sources are fictional sample fixtures for Phase 2 preview."
    >
      <FlaskConical className="h-3.5 w-3.5 text-violet-300 shrink-0" aria-hidden="true" />
      <span>{label}</span>
    </span>
  )
}
