import { DetailDrawer } from '../../components/ui/DetailDrawer'
import { DemoDataBanner } from '../../components/ui/DemoDataBanner'
import { SeverityBadge } from '../../components/ui/SeverityBadge'
import { StatusBadge } from '../../components/ui/StatusBadge'
import { formatShortTimestamp } from '../../lib/format'
import type { SecurityAlert } from '../../types/security'

interface AlertDetailDrawerProps {
  alert: SecurityAlert | null
  onClose: () => void
}

export function AlertDetailDrawer({ alert, onClose }: AlertDetailDrawerProps) {
  return (
    <DetailDrawer
      open={Boolean(alert)}
      onClose={onClose}
      title={alert?.title ?? 'Alert details'}
      subtitle={alert ? `${alert.id} · ${alert.ruleId}` : undefined}
      headerBadge={alert ? <SeverityBadge severity={alert.severity} /> : undefined}
    >
      {alert && (
        <div className="space-y-5 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge status={alert.status} />
            <DemoDataBanner label="Synthetic Alert Record" />
          </div>

          <section className="rounded-xl border border-border-subtle bg-obsidian-950/60 p-4">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Summary
            </h3>
            <p className="mt-2 text-xs leading-relaxed text-slate-300">
              {alert.description}
            </p>
          </section>

          <dl className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {[
              { label: 'Source', value: alert.source },
              { label: 'Category', value: alert.category },
              { label: 'Affected Entity', value: alert.affectedEntity, mono: true },
              { label: 'Source IP (RFC 5737)', value: alert.sourceIp, mono: true },
              { label: 'Owner', value: alert.owner },
              { label: 'Related Events', value: String(alert.eventsCount) },
              { label: 'First Seen', value: formatShortTimestamp(alert.firstSeen), mono: true },
              { label: 'Last Seen', value: formatShortTimestamp(alert.lastSeen), mono: true },
            ].map((field) => (
              <div
                key={field.label}
                className="rounded-lg border border-border-subtle bg-obsidian-950/40 p-3"
              >
                <dt className="text-[11px] uppercase tracking-wider text-slate-500">
                  {field.label}
                </dt>
                <dd
                  className={
                    field.mono
                      ? 'mt-1 font-mono text-xs text-slate-200 break-all'
                      : 'mt-1 text-xs font-medium text-slate-200'
                  }
                >
                  {field.value}
                </dd>
              </div>
            ))}
          </dl>

          <p className="rounded-lg border border-border-subtle bg-obsidian-900/60 p-3 text-xs text-slate-400">
            Response actions and triage mutations are intentionally disabled in Phase 2.
            This drawer displays read-only synthetic alert metadata for UI review.
          </p>
        </div>
      )}
    </DetailDrawer>
  )
}
