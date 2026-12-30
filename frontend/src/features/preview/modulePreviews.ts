import type { Severity } from '../../types/security'

export interface PreviewCardItem {
  id: string
  title: string
  meta: string
  detail: string
  severity?: Severity
  badge?: string
}

export interface ModulePreviewConfig {
  path: string
  title: string
  subtitle: string
  phaseNote: string
  plannedCapabilities: string[]
  sampleItems: PreviewCardItem[]
}

export const MODULE_PREVIEWS: Record<string, ModulePreviewConfig> = {
  '/admin': {
    path: '/admin',
    title: 'Administration',
    subtitle: 'Platform configuration, connector registry, and environment governance overview.',
    phaseNote: 'Phase 2 UI Preview — authentication, RBAC, and database settings are intentionally deferred.',
    plannedCapabilities: [
      'User & role-based access control (later phase)',
      'Telemetry connector management',
      'Retention policy configuration',
      'Audit log inspection',
    ],
    sampleItems: [
      {
        id: 'CFG-API',
        title: 'Backend API Endpoint',
        meta: 'Active check: GET /api/v1/health',
        detail: 'Live health probe is active in the top bar.',
        badge: 'Active',
      },
      {
        id: 'CFG-AUTH',
        title: 'Authentication & RBAC',
        meta: 'Deferred to later phase',
        detail: 'No login or role enforcement enabled in Phase 2.',
        badge: 'Deferred',
      },
    ],
  },
}
