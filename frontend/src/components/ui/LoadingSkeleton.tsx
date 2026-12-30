import { cn } from '../../lib/cn'

interface LoadingSkeletonProps {
  className?: string
}

export function LoadingSkeleton({ className }: LoadingSkeletonProps) {
  return (
    <div
      className={cn(
        'animate-pulse rounded-lg bg-slate-800/70',
        className,
      )}
      aria-hidden="true"
    />
  )
}

export function MetricCardSkeleton() {
  return (
    <div className="soc-panel p-4" aria-busy="true" aria-label="Loading metric">
      <div className="flex items-start justify-between">
        <div className="space-y-2">
          <LoadingSkeleton className="h-3 w-24" />
          <LoadingSkeleton className="h-7 w-20" />
        </div>
        <LoadingSkeleton className="h-9 w-9 rounded-lg" />
      </div>
      <div className="mt-4 flex justify-between">
        <LoadingSkeleton className="h-3 w-16" />
        <LoadingSkeleton className="h-3 w-14" />
      </div>
    </div>
  )
}
