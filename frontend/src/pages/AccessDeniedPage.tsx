import { ShieldOff } from 'lucide-react'
import { Link } from 'react-router-dom'

interface AccessDeniedPageProps {
  requiredPermission?: string
}

export function AccessDeniedPage({ requiredPermission }: AccessDeniedPageProps) {
  return (
    <div className="flex min-h-[60vh] flex-col items-center justify-center px-4 text-center">
      <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-red-500/35 bg-red-500/10 text-red-300">
        <ShieldOff className="h-7 w-7" aria-hidden="true" />
      </div>
      <p className="mt-5 font-mono text-xs uppercase tracking-widest text-red-300">
        Error 403
      </p>
      <h1 className="mt-1 text-2xl font-semibold text-slate-100">
        Access denied
      </h1>
      <p className="mt-2 max-w-md text-sm text-slate-400">
        Your current role does not have permission to view this module.
        {requiredPermission ? ` Required permission: ${requiredPermission}.` : ''}
      </p>
      <Link
        to="/overview"
        className="mt-6 rounded-lg bg-accent-blue px-4 py-2 text-sm font-medium text-white transition hover:bg-blue-500"
      >
        Return to Security Overview
      </Link>
    </div>
  )
}
