import { useState } from 'react'
import { Outlet, useLocation } from 'react-router-dom'
import { useBackendHealth } from '../../hooks/useBackendHealth'
import { Header } from './Header'
import { Sidebar } from './Sidebar'

export function AppShell() {
  const location = useLocation()
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)
  const { state: backendState, health, refresh } = useBackendHealth()

  return (
    <div className="flex min-h-screen w-full max-w-full bg-graphite-bg text-txt-primary">
      <Sidebar
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((prev) => !prev)}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <Header
          pathname={location.pathname}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          backendState={backendState}
          backendVersion={health?.version}
          onRefreshBackend={refresh}
        />

        <main className="min-w-0 flex-1 px-4 py-5 sm:px-6 lg:px-8">
          <div className="mx-auto w-full min-w-0 max-w-[1440px]">
            <Outlet context={{ backendState, backendVersion: health?.version, refreshBackend: refresh }} />
          </div>
        </main>
      </div>
    </div>
  )
}
