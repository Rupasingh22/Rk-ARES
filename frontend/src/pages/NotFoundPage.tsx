import { Compass } from 'lucide-react'
import { Link } from 'react-router-dom'

export function NotFoundPage() {
  return (
    <div className="flex min-h-[60vh] flex-col items-center justify-center px-4 text-center">
      <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-border-default bg-obsidian-900 text-accent-cyan">
        <Compass className="h-7 w-7" aria-hidden="true" />
      </div>
      <p className="mt-5 font-mono text-xs uppercase tracking-widest text-accent-cyan">
        Error 404
      </p>
      <h1 className="mt-1 text-2xl font-semibold text-slate-100">
        Route not found
      </h1>
      <p className="mt-2 max-w-md text-sm text-slate-400">
        The requested view does not exist in RK-ARES Phase 2. Return to the Security Overview dashboard to continue exploring.
      </p>
      <Link
        to="/overview"
        className="mt-6 rounded-lg bg-accent-blue px-4 py-2 text-sm font-medium text-white transition hover:bg-blue-500"
      >
        Go to Security Overview
      </Link>
    </div>
  )
}
