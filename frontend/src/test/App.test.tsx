import { describe, expect, it } from 'vitest'
import { ALL_NAV_ITEMS, getNavItemByPath, NAV_SECTIONS } from '../app/navigation'
import {
  filterAlertsByTimeRange,
  getAlertTrendsByRange,
  getSeverityCounts,
  SEVERITY_ORDER,
  SYNTHETIC_ALERTS,
  SYNTHETIC_INCIDENTS,
  SYNTHETIC_REFERENCE_TIME,
  SYNTHETIC_SOURCES,
} from '../data/fixtures'
import { MODULE_PREVIEWS } from '../features/preview/modulePreviews'
import { formatNumber, formatRelativeAge } from '../lib/format'

describe('Navigation & Route Structure', () => {
  it('defines all four required navigation sections and fourteen routes', () => {
    expect(NAV_SECTIONS.map((s) => s.title)).toEqual([
      'MONITORING',
      'INTELLIGENCE',
      'OPERATIONS',
      'SYSTEM',
    ])
    expect(ALL_NAV_ITEMS).toHaveLength(31)
    expect(getNavItemByPath('/overview')?.label).toBe('Security Overview')
    expect(getNavItemByPath('/events')?.label).toBe('Event Explorer')
    expect(getNavItemByPath('/incidents')?.label).toBe('Incident Workspace')
    expect(getNavItemByPath('/intelligence')?.label).toBe('Threat Intelligence')
    expect(getNavItemByPath('/risk')?.label).toBe('Risk Analysis')
    expect(getNavItemByPath('/assistant')?.label).toBe('AI Threat Analysis')
    expect(getNavItemByPath('/playbooks')?.label).toBe('SOAR Playbooks')
    expect(getNavItemByPath('/approvals')?.label).toBe('Approval Center')
    expect(getNavItemByPath('/response')?.label).toBe('Response Center')
    expect(getNavItemByPath('/unknown')).toBeUndefined()
  })

  it('provides preview configs for remaining preview routes and permissions for live routes', () => {
    const liveRoutes = new Set([
      '/overview',
      '/events',
      '/alerts',
      '/incidents',
      '/rules',
      '/intelligence',
      '/risk',
      '/assistant',
      '/playbooks',
      '/approvals',
      '/response',
      '/soc',
      '/workspace',
      '/timeline',
      '/hunting',
      '/entities',
      '/attack-coverage',
      '/analytics',
      '/reports',
      '/copilot',
      '/investigations',
      '/knowledge',
      '/ai-quality',
      '/posture',
      '/assets',
      '/vulnerabilities',
      '/exposure',
      '/remediation',
      '/controls',
      '/risk-acceptance',
    ])
    const previewRoutes = ALL_NAV_ITEMS.filter((item) => !liveRoutes.has(item.path))
    for (const item of previewRoutes) {
      expect(MODULE_PREVIEWS[item.path]).toBeDefined()
      expect(MODULE_PREVIEWS[item.path].title).toBe(item.label)
      expect(item.requiredPermission.length).toBeGreaterThan(0)
    }
    expect(getNavItemByPath('/incidents')?.requiredPermission).toBe('incidents:read')
    expect(getNavItemByPath('/playbooks')?.requiredPermission).toBe('playbooks:read')
    expect(getNavItemByPath('/approvals')?.requiredPermission).toBe('approvals:read')
    expect(getNavItemByPath('/response')?.requiredPermission).toBe('response:read')
  })
})

describe('Phase 2 Synthetic Fixtures Consistency', () => {
  it('filters alerts monotonically across 24h, 7d, and 30d ranges', () => {
    const h24 = filterAlertsByTimeRange(SYNTHETIC_ALERTS, '24h')
    const d7 = filterAlertsByTimeRange(SYNTHETIC_ALERTS, '7d')
    const d30 = filterAlertsByTimeRange(SYNTHETIC_ALERTS, '30d')

    expect(h24.length).toBeGreaterThan(0)
    expect(d7.length).toBeGreaterThanOrEqual(h24.length)
    expect(d30.length).toBeGreaterThanOrEqual(d7.length)
    expect(d30.length).toBe(SYNTHETIC_ALERTS.length)
  })

  it('computes severity counts summing exactly to the filtered alert count', () => {
    const alerts = filterAlertsByTimeRange(SYNTHETIC_ALERTS, '7d')
    const counts = getSeverityCounts(alerts)
    const total = SEVERITY_ORDER.reduce((sum, sev) => sum + counts[sev], 0)
    expect(total).toBe(alerts.length)
  })

  it('links incidents only to existing synthetic alert IDs', () => {
    const alertIds = new Set(SYNTHETIC_ALERTS.map((a) => a.id))
    for (const incident of SYNTHETIC_INCIDENTS) {
      for (const linkedId of incident.linkedAlertIds) {
        expect(alertIds.has(linkedId)).toBe(true)
      }
    }
  })

  it('returns non-empty trend series and required telemetry sources', () => {
    expect(getAlertTrendsByRange('24h')).toHaveLength(6)
    expect(getAlertTrendsByRange('7d')).toHaveLength(7)
    expect(getAlertTrendsByRange('30d')).toHaveLength(4)
    expect(SYNTHETIC_SOURCES.map((s) => s.name)).toEqual([
      'Identity audit logs',
      'Endpoint security logs',
      'Cloud audit logs',
      'Firewall logs',
    ])
  })
})

describe('Formatting Helpers', () => {
  it('formats numbers and relative ages deterministically', () => {
    expect(formatNumber(107980)).toBe('107,980')
    expect(formatRelativeAge('2026-12-29T08:42:00Z', SYNTHETIC_REFERENCE_TIME)).toBe('18m ago')
    expect(formatRelativeAge('2026-12-29T06:00:00Z', SYNTHETIC_REFERENCE_TIME)).toBe('3h ago')
  })
})
