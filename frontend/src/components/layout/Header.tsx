import { Bell, LogOut, Menu, Search, User } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ALL_NAV_ITEMS, getNavItemByPath } from '../../app/navigation'
import { SYNTHETIC_ALERTS, SYNTHETIC_NOTIFICATIONS, SYNTHETIC_REFERENCE_TIME } from '../../data/fixtures'
import { useAuth } from '../../features/auth/useAuth'
import { cn } from '../../lib/cn'
import { formatRelativeAge } from '../../lib/format'
import type { BackendConnectionState, NotificationItem } from '../../types/security'
import { ConnectionStatus } from '../ui/ConnectionStatus'
import { Modal } from '../ui/Modal'
import { SearchInput } from '../ui/SearchInput'
import { SeverityBadge } from '../ui/SeverityBadge'
import { Breadcrumbs } from './Breadcrumbs'

interface HeaderProps {
  pathname: string
  onOpenMobileMenu: () => void
  backendState: BackendConnectionState
  backendVersion?: string
  onRefreshBackend: () => void
}

export function Header({
  pathname,
  onOpenMobileMenu,
  backendState,
  backendVersion,
  onRefreshBackend,
}: HeaderProps) {
  const navigate = useNavigate()
  const { user, logout, hasPermission } = useAuth()
  const activeNav = getNavItemByPath(pathname)

  const [searchOpen, setSearchOpen] = useState(false)
  const [globalQuery, setGlobalQuery] = useState('')
  const [notifOpen, setNotifOpen] = useState(false)
  const [notifications, setNotifications] = useState<NotificationItem[]>(SYNTHETIC_NOTIFICATIONS)

  const unreadCount = notifications.filter((item) => !item.read).length

  const matchingRoutes = useMemo(() => {
    const allowed = ALL_NAV_ITEMS.filter((item) => hasPermission(item.requiredPermission))
    const q = globalQuery.trim().toLowerCase()
    if (!q) return allowed.slice(0, 5)
    return allowed.filter(
      (item) =>
        item.label.toLowerCase().includes(q) ||
        item.section.toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q),
    )
  }, [globalQuery, hasPermission])

  const matchingAlerts = useMemo(() => {
    const q = globalQuery.trim().toLowerCase()
    if (!q) return SYNTHETIC_ALERTS.slice(0, 4)
    return SYNTHETIC_ALERTS.filter(
      (alert) =>
        alert.id.toLowerCase().includes(q) ||
        alert.title.toLowerCase().includes(q) ||
        alert.affectedEntity.toLowerCase().includes(q),
    ).slice(0, 5)
  }, [globalQuery])

  const markAllRead = () => {
    setNotifications((prev) => prev.map((item) => ({ ...item, read: true })))
  }

  return (
    <>
      <header className="sticky top-0 z-30 flex h-16 w-full min-w-0 shrink-0 items-center justify-between gap-2 border-b border-graphite-border bg-graphite-bg/90 px-3 backdrop-blur-md sm:gap-3 sm:px-6">
        <div className="flex min-w-0 items-center gap-2 sm:gap-3">
          <button
            type="button"
            onClick={onOpenMobileMenu}
            aria-label="Open navigation menu"
            className="shrink-0 rounded-lg border border-graphite-border bg-graphite-card p-2 text-txt-secondary hover:bg-graphite-elevated hover:text-txt-primary lg:hidden"
          >
            <Menu className="h-4 w-4" aria-hidden="true" />
          </button>

          <div className="min-w-0">
            <Breadcrumbs
              items={[
                { label: 'RK-ARES', to: '/overview' },
                ...(activeNav
                  ? [{ label: activeNav.section }, { label: activeNav.label }]
                  : [{ label: 'Not Found' }]),
              ]}
            />
            <p className="truncate text-sm font-semibold text-slate-100 sm:text-xs sm:font-medium sm:text-slate-400">
              {activeNav ? activeNav.label : 'Page Not Found'}
            </p>
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1.5 sm:gap-2.5">
          {/* Global search trigger */}
          <button
            type="button"
            onClick={() => setSearchOpen(true)}
            aria-label="Open global search"
            className="inline-flex h-9 items-center gap-2 rounded-lg border border-graphite-border bg-graphite-card px-2.5 text-xs text-txt-secondary transition hover:border-emerald-500/45 hover:text-txt-primary sm:px-3"
          >
            <Search className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="hidden md:inline whitespace-nowrap">Search…</span>
          </button>

          {/* Real backend health status */}
          <div className="hidden sm:block">
            <ConnectionStatus
              state={backendState}
              version={backendVersion}
              onRefresh={onRefreshBackend}
            />
          </div>
          <div className="sm:hidden">
            <ConnectionStatus
              state={backendState}
              version={backendVersion}
              compact
            />
          </div>

          {/* Notifications button */}
          <div className="relative">
            <button
              type="button"
              onClick={() => setNotifOpen((prev) => !prev)}
              aria-label={`Notifications (${unreadCount} unread)`}
              aria-expanded={notifOpen}
              className="relative rounded-lg border border-border-subtle bg-obsidian-900 p-2 text-slate-300 transition hover:border-border-default hover:text-white"
            >
              <Bell className="h-4 w-4" aria-hidden="true" />
              {unreadCount > 0 && (
                <span className="absolute -right-0.5 -top-0.5 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-accent-blue px-1 text-[10px] font-semibold text-white">
                  {unreadCount}
                </span>
              )}
            </button>

            {notifOpen && (
              <>
                <div
                  className="fixed inset-0 z-40"
                  onClick={() => setNotifOpen(false)}
                  aria-hidden="true"
                />
                <div
                  className="soc-panel-elevated absolute right-0 top-11 z-50 w-80 max-w-[calc(100vw-2rem)] overflow-hidden"
                  role="region"
                  aria-label="Demo notifications"
                >
                  <div className="flex items-center justify-between border-b border-border-subtle px-4 py-3">
                    <div>
                      <h2 className="text-xs font-semibold text-slate-100">Notifications</h2>
                      <p className="text-[11px] text-slate-500">Synthetic demo items</p>
                    </div>
                    {unreadCount > 0 && (
                      <button
                        type="button"
                        onClick={markAllRead}
                        className="text-[11px] font-medium text-accent-cyan hover:underline"
                      >
                        Mark all read
                      </button>
                    )}
                  </div>
                  <ul className="divide-y divide-border-subtle max-h-72 overflow-y-auto">
                    {notifications.map((item) => (
                      <li
                        key={item.id}
                        className={cn(
                          'px-4 py-3 text-xs transition hover:bg-obsidian-800/80',
                          !item.read && 'bg-blue-500/5',
                        )}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <SeverityBadge severity={item.severity} />
                          <span className="text-[11px] text-slate-500">
                            {formatRelativeAge(item.timestamp, SYNTHETIC_REFERENCE_TIME)}
                          </span>
                        </div>
                        <p className="mt-1.5 font-medium text-slate-200">{item.title}</p>
                        <p className="mt-0.5 text-slate-400">{item.detail}</p>
                      </li>
                    ))}
                  </ul>
                </div>
              </>
            )}
          </div>

          {/* Authenticated user profile & logout */}
          <div
            className="hidden md:flex items-center gap-2.5 rounded-lg border border-border-subtle bg-obsidian-900 px-2.5 py-1.5"
            title={
              user
                ? `${user.email} · Tenant: ${user.tenant.name} · Roles: ${user.roles.join(', ')}`
                : undefined
            }
          >
            <div className="flex h-6 w-6 items-center justify-center rounded-full bg-violet-500/20 text-violet-300 border border-violet-500/30">
              <User className="h-3.5 w-3.5" aria-hidden="true" />
            </div>
            <div className="leading-tight max-w-[160px]">
              <p className="truncate text-xs font-medium text-slate-200">
                {user?.full_name || 'Authenticated User'}
              </p>
              <p className="truncate text-[10px] text-slate-400">
                {user ? `${user.tenant.slug} · ${user.roles[0] ?? 'User'}` : 'Session active'}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => {
              void logout().then(() => navigate('/login', { replace: true }))
            }}
            aria-label="Sign out"
            title="Sign out"
            className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-border-subtle bg-obsidian-900 px-2.5 text-xs font-medium text-slate-300 transition hover:border-red-500/40 hover:bg-red-500/10 hover:text-red-200"
          >
            <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
            <span className="hidden sm:inline">Logout</span>
          </button>
        </div>
      </header>

      {/* Global Search Modal */}
      <Modal
        open={searchOpen}
        onClose={() => setSearchOpen(false)}
        title="Global Search"
        description="Search navigation modules and local synthetic demo alerts."
      >
        <div className="space-y-4">
          <SearchInput
            value={globalQuery}
            onChange={setGlobalQuery}
            placeholder="Type a module name, alert ID, or entity…"
            ariaLabel="Global search query"
          />

          <div>
            <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              Modules
            </p>
            {matchingRoutes.length === 0 ? (
              <p className="text-xs text-slate-500">No matching modules.</p>
            ) : (
              <ul className="space-y-1">
                {matchingRoutes.map((item) => {
                  const Icon = item.icon
                  return (
                    <li key={item.id}>
                      <button
                        type="button"
                        onClick={() => {
                          navigate(item.path)
                          setSearchOpen(false)
                          setGlobalQuery('')
                        }}
                        className="flex w-full items-center gap-3 rounded-lg border border-transparent px-3 py-2 text-left text-xs transition hover:border-border-subtle hover:bg-obsidian-800"
                      >
                        <Icon className="h-4 w-4 text-accent-cyan shrink-0" aria-hidden="true" />
                        <div className="min-w-0">
                          <p className="font-medium text-slate-200">{item.label}</p>
                          <p className="truncate text-slate-500">{item.section}</p>
                        </div>
                      </button>
                    </li>
                  )
                })}
              </ul>
            )}
          </div>

          <div className="border-t border-border-subtle pt-4">
            <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              Synthetic Alerts
            </p>
            {matchingAlerts.length === 0 ? (
              <p className="text-xs text-slate-500">No matching demo alerts.</p>
            ) : (
              <ul className="space-y-1.5">
                {matchingAlerts.map((alert) => (
                  <li key={alert.id}>
                    <button
                      type="button"
                      onClick={() => {
                        navigate('/overview')
                        setSearchOpen(false)
                        setGlobalQuery('')
                      }}
                      className="flex w-full items-center justify-between gap-3 rounded-lg border border-border-subtle bg-obsidian-900/60 px-3 py-2 text-left text-xs transition hover:border-border-strong"
                    >
                      <div className="min-w-0">
                        <p className="font-mono text-[11px] text-accent-cyan">{alert.id}</p>
                        <p className="truncate font-medium text-slate-200">{alert.title}</p>
                        <p className="truncate text-slate-500">{alert.affectedEntity}</p>
                      </div>
                      <SeverityBadge severity={alert.severity} />
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </Modal>
    </>
  )
}
