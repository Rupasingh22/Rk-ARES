import {
  useCallback,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react'
import {
  AuthApiError,
  fetchCurrentUser,
  loginRequest,
  logoutRequest,
} from '../../services/authApi'
import type { AuthenticatedUser, LoginPayload } from '../../types/auth'
import { AuthContext, type AuthContextValue } from './authContextDef'

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthenticatedUser | null>(null)
  const [loading, setLoading] = useState(true)
  const [sessionExpired, setSessionExpired] = useState(false)

  useEffect(() => {
    const controller = new AbortController()
    fetchCurrentUser(controller.signal)
      .then((current) => {
        if (controller.signal.aborted) return
        setUser(current)
        setSessionExpired(false)
      })
      .catch(() => {
        if (controller.signal.aborted) return
        setUser(null)
      })
      .finally(() => {
        if (controller.signal.aborted) return
        setLoading(false)
      })
    return () => controller.abort()
  }, [])

  const login = useCallback(async (payload: LoginPayload) => {
    const authenticated = await loginRequest(payload)
    setUser(authenticated)
    setSessionExpired(false)
    return authenticated
  }, [])

  const logout = useCallback(async () => {
    try {
      await logoutRequest()
    } finally {
      setUser(null)
      setSessionExpired(false)
    }
  }, [])

  const refreshSession = useCallback(async () => {
    try {
      const current = await fetchCurrentUser()
      setUser(current)
    } catch (err) {
      if (err instanceof AuthApiError && err.status === 401 && user !== null) {
        setSessionExpired(true)
      }
      setUser(null)
    }
  }, [user])

  const hasPermission = useCallback(
    (permissionCode: string) => {
      if (!user) return false
      return user.permissions.includes(permissionCode)
    },
    [user],
  )

  const clearSessionExpired = useCallback(() => {
    setSessionExpired(false)
  }, [])

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      loading,
      sessionExpired,
      login,
      logout,
      refreshSession,
      hasPermission,
      clearSessionExpired,
    }),
    [user, loading, sessionExpired, login, logout, refreshSession, hasPermission, clearSessionExpired],
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}
