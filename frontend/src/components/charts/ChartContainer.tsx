import type { ReactNode } from 'react'
import { cn } from '../../lib/cn'
import { LoadingSkeleton } from '../ui/LoadingSkeleton'

interface ChartContainerProps {
  title: string
  subtitle?: string
  action?: ReactNode
  loading?: boolean
  className?: string
  children: ReactNode
}

export function ChartContainer({
  title,
  subtitle,
  action,
  loading = false,
  className,
  children,
}: ChartContainerProps) {
  return (
    <section className={cn('soc-panel flex min-w-0 flex-col p-5', className)}>
      <header className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-txt-primary">{title}</h2>
          {subtitle && (
            <p className="mt-0.5 text-xs text-txt-secondary">{subtitle}</p>
          )}
        </div>
        {action && <div className="shrink-0">{action}</div>}
      </header>
      <div className="min-h-[260px] w-full min-w-0 flex-1">
        {loading ? (
          <div className="flex h-[260px] flex-col justify-end gap-3">
            <LoadingSkeleton className="h-full w-full" />
          </div>
        ) : (
          children
        )}
      </div>
    </section>
  )
}
