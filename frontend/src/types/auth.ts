export interface AuthTenant {
  id: string
  slug: string
  name: string
}

export interface AuthenticatedUser {
  id: string
  email: string
  full_name: string
  is_active: boolean
  tenant: AuthTenant
  roles: string[]
  permissions: string[]
  session_expires_at: string
}

export interface LoginPayload {
  email: string
  password: string
  tenant_slug?: string
}

export interface RegisterPayload {
  full_name: string
  email: string
  password: string
  confirm_password: string
  invitation_code: string
}

export interface RegisterResponse {
  status: string
  message: string
  default_role: string
}

export interface ApiErrorDetailItem {
  loc?: Array<string | number>
  msg?: string
  type?: string
}

export interface ApiErrorEnvelope {
  error?: {
    code?: number
    message?: string
    correlation_id?: string
    details?: ApiErrorDetailItem[]
  }
}
