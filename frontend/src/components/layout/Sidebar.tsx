import { PanelLeftClose, PanelLeftOpen, Shield, X } from 'lucide-react'
import { NavLink } from 'react-router-dom'
import { NAV_SECTIONS } from '../../app/navigation'
import { useAuth } from '../../features/auth/useAuth'
import { cn } from '../../lib/cn'

interface SidebarProps {
  collapsed: boolean
  onToggleCollapse: () => void
  mobileOpen: boolean
  onCloseMobile: () => void
}

function SidebarContent({
  collapsed,
  onToggleCollapse,
  onNavigate,
  isMobile,
}: {
  collapsed: boolean
  onToggleCollapse?: () => void
  onNavigate?: () => void
  isMobile?: boolean
}) {
  const { hasPermission } = useAuth()
  const visibleSections = NAV_SECTIONS.map((section) => ({
    ...section,
    items: section.items.filter((item) => hasPermission(item.requiredPermission)),
  })).filter((section) => section.items.length > 0)

  return (
    <div className="flex h-full w-full flex-col border-r border-graphite-border bg-graphite-sidebar">
      <div
        className={cn(
          'flex h-16 shrink-0 items-center border-b border-graphite-border px-4',
          collapsed && !isMobile ? 'justify-center px-2' : 'justify-between',
        )}
      >
        <NavLink
          to="/overview"
          onClick={onNavigate}
          className="flex min-w-0 items-center gap-2.5"
          aria-label="RK-ARES Home"
        >
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-emerald-500/40 bg-emerald-500/15 text-accent-emeraldSoft">
            <Shield className="h-5 w-5" aria-hidden="true" />
          </div>
          {(!collapsed || isMobile) && (
            <div className="min-w-0 leading-tight">
              <p className="truncate text-sm font-bold tracking-wide text-txt-primary">
                RK-ARES
              </p>
              <p className="truncate text-[10px] uppercase tracking-widest text-txt-muted">
                Cyber Defense
              </p>
            </div>
          )}
        </NavLink>

        {isMobile ? (
          <button
            type="button"
            onClick={onNavigate}
            aria-label="Close navigation menu"
            className="rounded-lg p-1.5 text-txt-secondary hover:bg-graphite-elevated hover:text-txt-primary"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        ) : (
          onToggleCollapse && !collapsed && (
            <button
              type="button"
              onClick={onToggleCollapse}
              aria-label="Collapse sidebar"
              title="Collapse sidebar"
              className="rounded-lg p-1.5 text-txt-secondary transition hover:bg-graphite-elevated hover:text-txt-primary"
            >
              <PanelLeftClose className="h-4 w-4" aria-hidden="true" />
            </button>
          )
        )}
      </div>

      <nav
        aria-label="Primary navigation"
        className="flex-1 overflow-y-auto overflow-x-hidden px-3 py-4 space-y-5"
      >
        {visibleSections.map((section) => (
          <div key={section.title}>
            {(!collapsed || isMobile) && (
              <p className="mb-1.5 px-2.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-txt-muted">
                {section.title}
              </p>
            )}
            <ul className="space-y-1">
              {section.items.map((item) => {
                const Icon = item.icon
                return (
                  <li key={item.id}>
                    <NavLink
                      to={item.path}
                      onClick={onNavigate}
                      title={collapsed && !isMobile ? item.label : undefined}
                      className={({ isActive }) =>
                        cn(
                          'group flex items-center gap-3 rounded-lg px-2.5 py-2 text-sm font-medium transition-colors',
                          collapsed && !isMobile && 'justify-center px-2',
                          isActive
                            ? 'border border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
                            : 'border border-transparent text-txt-secondary hover:bg-graphite-elevated hover:text-txt-primary',
                        )
                      }
                    >
                      <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                      {(!collapsed || isMobile) && (
                        <span className="truncate">{item.label}</span>
                      )}
                    </NavLink>
                  </li>
                )
              })}
            </ul>
          </div>
        ))}
      </nav>

      {!isMobile && collapsed && onToggleCollapse && (
        <div className="flex justify-center border-t border-graphite-border p-2">
          <button
            type="button"
            onClick={onToggleCollapse}
            aria-label="Expand sidebar"
            title="Expand sidebar"
            className="rounded-lg p-2 text-txt-secondary transition hover:bg-graphite-elevated hover:text-txt-primary"
          >
            <PanelLeftOpen className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
      )}

      {(!collapsed || isMobile) && (
        <div className="border-t border-graphite-border px-4 py-3 text-[11px] text-txt-muted">
          <p className="font-medium text-txt-secondary">Phase 4 · Event Ingestion</p>
          <p className="mt-0.5 truncate">Graphite &amp; Emerald Console</p>
        </div>
      )}
    </div>
  )
}

export function Sidebar({
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  return (
    <>
      <aside
        className={cn(
          'hidden lg:block shrink-0 sticky top-0 h-screen transition-[width] duration-200 ease-out',
          collapsed ? 'w-[72px]' : 'w-64',
        )}
      >
        <SidebarContent
          collapsed={collapsed}
          onToggleCollapse={onToggleCollapse}
        />
      </aside>

      {mobileOpen && (
        <div
          className="fixed inset-0 z-50 flex lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Mobile navigation"
        >
          <div
            className="fixed inset-0 bg-black/75 backdrop-blur-sm"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 h-full w-72 max-w-[85vw] shadow-2xl">
            <SidebarContent
              collapsed={false}
              onNavigate={onCloseMobile}
              isMobile
            />
          </aside>
        </div>
      )}
    </>
  )
}
