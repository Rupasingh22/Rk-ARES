import { createContext } from 'react'
import type { AuthenticatedUser, LoginPayload } from '../../types/auth'

export interface AuthContextValue {
  user: AuthenticatedUser | null
  loading: boolean
  sessionExpired: boolean
  login: (payload: LoginPayload) => Promise<AuthenticatedUser>
  logout: () => Promise<void>
  refreshSession: () => Promise<void>
  hasPermission: (permissionCode: string) => boolean
  clearSessionExpired: () => void
}

export const AuthContext = createContext<AuthContextValue | null>(null)
