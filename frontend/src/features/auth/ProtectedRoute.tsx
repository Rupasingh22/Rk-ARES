import type { ReactNode } from 'react'
import { Navigate, useLocation } from 'react-router-dom'
import { LoadingSkeleton } from '../../components/ui/LoadingSkeleton'
import { AccessDeniedPage } from '../../pages/AccessDeniedPage'
import { useAuth } from './useAuth'

interface ProtectedRouteProps {
  requiredPermission?: string
  children: ReactNode
}

export function ProtectedRoute({ requiredPermission, children }: ProtectedRouteProps) {
  const { user, loading, hasPermission } = useAuth()
  const location = useLocation()

  if (loading) {
    return (
      <div
        className="flex min-h-screen items-center justify-center bg-obsidian-950 p-6"
        aria-busy="true"
        aria-label="Checking session"
      >
        <div className="soc-panel w-full max-w-md space-y-4 p-6">
          <LoadingSkeleton className="h-5 w-40" />
          <LoadingSkeleton className="h-4 w-full" />
          <LoadingSkeleton className="h-4 w-3/4" />
        </div>
      </div>
    )
  }

  if (!user) {
    return <Navigate to="/login" state={{ from: location.pathname }} replace />
  }

  if (requiredPermission && !hasPermission(requiredPermission)) {
    return <AccessDeniedPage requiredPermission={requiredPermission} />
  }

  return <>{children}</>
}
