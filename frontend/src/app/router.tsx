import { createBrowserRouter, Navigate } from 'react-router-dom'
import { AppShell } from '../components/layout/AppShell'
import { ProtectedRoute } from '../features/auth/ProtectedRoute'
import { MODULE_PREVIEWS } from '../features/preview/modulePreviews'
import { AIAnalysisPage } from '../pages/AIAnalysisPage'
import { AIQualityPage } from '../pages/AIQualityPage'
import { AlertDetailPage } from '../pages/AlertDetailPage'
import { AlertsPage } from '../pages/AlertsPage'
import { ApprovalsPage } from '../pages/ApprovalsPage'
import { AssetDetailPage } from '../pages/AssetDetailPage'
import { AssetsPage } from '../pages/AssetsPage'
import { AttackCoveragePage } from '../pages/AttackCoveragePage'
import { ControlsPage } from '../pages/ControlsPage'
import { CopilotPage } from '../pages/CopilotPage'
import { DetectionAnalyticsPage } from '../pages/DetectionAnalyticsPage'
import { DetectionRulesPage } from '../pages/DetectionRulesPage'
import { EntitiesPage } from '../pages/EntitiesPage'
import { EntityDetailPage } from '../pages/EntityDetailPage'
import { EventsPage } from '../pages/EventsPage'
import { ExposurePage } from '../pages/ExposurePage'
import { IncidentDetailPage } from '../pages/IncidentDetailPage'
import { IncidentsPage } from '../pages/IncidentsPage'
import { InvestigationDetailPage } from '../pages/InvestigationDetailPage'
import { InvestigationsPage } from '../pages/InvestigationsPage'
import { KnowledgeBasePage } from '../pages/KnowledgeBasePage'
import { LoginPage } from '../pages/LoginPage'
import { ModulePreviewPage } from '../pages/ModulePreviewPage'
import { NotFoundPage } from '../pages/NotFoundPage'
import { OverviewPage } from '../pages/OverviewPage'
import { PlaybooksPage } from '../pages/PlaybooksPage'
import { PostureDashboardPage } from '../pages/PostureDashboardPage'
import { RegisterPage } from '../pages/RegisterPage'
import { RemediationPage } from '../pages/RemediationPage'
import { ReportsPage } from '../pages/ReportsPage'
import { ResponseCenterPage } from '../pages/ResponseCenterPage'
import { RiskAcceptancePage } from '../pages/RiskAcceptancePage'
import { RiskAnalysisPage } from '../pages/RiskAnalysisPage'
import { SocCommandCenterPage } from '../pages/SocCommandCenterPage'
import { ThreatHuntingPage } from '../pages/ThreatHuntingPage'
import { ThreatIntelPage } from '../pages/ThreatIntelPage'
import { TimelinePage } from '../pages/TimelinePage'
import { VulnerabilitiesPage } from '../pages/VulnerabilitiesPage'
import { VulnerabilityDetailPage } from '../pages/VulnerabilityDetailPage'
import { WorkspacePage } from '../pages/WorkspacePage'
import { getNavItemByPath } from './navigation'

export const appRouter = createBrowserRouter([
  {
    path: '/login',
    element: <LoginPage />,
  },
  {
    path: '/register',
    element: <RegisterPage />,
  },
  {
    path: '/',
    element: (
      <ProtectedRoute>
        <AppShell />
      </ProtectedRoute>
    ),
    children: [
      { index: true, element: <Navigate to="/overview" replace /> },
      {
        path: 'overview',
        element: (
          <ProtectedRoute requiredPermission="overview:read">
            <OverviewPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'events',
        element: (
          <ProtectedRoute requiredPermission="events:read">
            <EventsPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'alerts',
        element: (
          <ProtectedRoute requiredPermission="alerts:read">
            <AlertsPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'alerts/:alertId',
        element: (
          <ProtectedRoute requiredPermission="alerts:read">
            <AlertDetailPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'rules',
        element: (
          <ProtectedRoute requiredPermission="rules:read">
            <DetectionRulesPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'intelligence',
        element: (
          <ProtectedRoute requiredPermission="intelligence:read">
            <ThreatIntelPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'risk',
        element: (
          <ProtectedRoute requiredPermission="risk:read">
            <RiskAnalysisPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'assistant',
        element: (
          <ProtectedRoute requiredPermission="assistant:use">
            <AIAnalysisPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'incidents',
        element: (
          <ProtectedRoute requiredPermission="incidents:read">
            <IncidentsPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'incidents/:incidentId',
        element: (
          <ProtectedRoute requiredPermission="incidents:read">
            <IncidentDetailPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'playbooks',
        element: (
          <ProtectedRoute requiredPermission="playbooks:read">
            <PlaybooksPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'approvals',
        element: (
          <ProtectedRoute requiredPermission="approvals:read">
            <ApprovalsPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'response',
        element: (
          <ProtectedRoute requiredPermission="response:read">
            <ResponseCenterPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'soc',
        element: (
          <ProtectedRoute requiredPermission="soc:read">
            <SocCommandCenterPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'hunting',
        element: (
          <ProtectedRoute requiredPermission="hunting:read">
            <ThreatHuntingPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'entities',
        element: (
          <ProtectedRoute requiredPermission="entities:read">
            <EntitiesPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'entities/:entityId',
        element: (
          <ProtectedRoute requiredPermission="entities:read">
            <EntityDetailPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'timeline',
        element: (
          <ProtectedRoute requiredPermission="soc:read">
            <TimelinePage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'analytics',
        element: (
          <ProtectedRoute requiredPermission="analytics:read">
            <DetectionAnalyticsPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'attack-coverage',
        element: (
          <ProtectedRoute requiredPermission="attack_coverage:read">
            <AttackCoveragePage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'reports',
        element: (
          <ProtectedRoute requiredPermission="reports:read">
            <ReportsPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'workspace',
        element: (
          <ProtectedRoute requiredPermission="workspace:read">
            <WorkspacePage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'copilot',
        element: (
          <ProtectedRoute requiredPermission="copilot:read">
            <CopilotPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'investigations',
        element: (
          <ProtectedRoute requiredPermission="investigations:read">
            <InvestigationsPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'investigations/:investigationId',
        element: (
          <ProtectedRoute requiredPermission="investigations:read">
            <InvestigationDetailPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'knowledge',
        element: (
          <ProtectedRoute requiredPermission="knowledge:read">
            <KnowledgeBasePage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'ai-quality',
        element: (
          <ProtectedRoute requiredPermission="ai_quality:read">
            <AIQualityPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'posture',
        element: (
          <ProtectedRoute requiredPermission="posture:read">
            <PostureDashboardPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'assets',
        element: (
          <ProtectedRoute requiredPermission="assets:read">
            <AssetsPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'assets/:assetId',
        element: (
          <ProtectedRoute requiredPermission="assets:read">
            <AssetDetailPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'vulnerabilities',
        element: (
          <ProtectedRoute requiredPermission="vulnerabilities:read">
            <VulnerabilitiesPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'vulnerabilities/:vulnerabilityId',
        element: (
          <ProtectedRoute requiredPermission="vulnerabilities:read">
            <VulnerabilityDetailPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'exposure',
        element: (
          <ProtectedRoute requiredPermission="exposure:read">
            <ExposurePage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'remediation',
        element: (
          <ProtectedRoute requiredPermission="remediation:read">
            <RemediationPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'controls',
        element: (
          <ProtectedRoute requiredPermission="controls:read">
            <ControlsPage />
          </ProtectedRoute>
        ),
      },
      {
        path: 'risk-acceptance',
        element: (
          <ProtectedRoute requiredPermission="risk_acceptance:read">
            <RiskAcceptancePage />
          </ProtectedRoute>
        ),
      },
      ...Object.keys(MODULE_PREVIEWS).map((fullPath) => {
        const navItem = getNavItemByPath(fullPath)
        return {
          path: fullPath.replace(/^\//, ''),
          element: (
            <ProtectedRoute requiredPermission={navItem?.requiredPermission}>
              <ModulePreviewPage path={fullPath} />
            </ProtectedRoute>
          ),
        }
      }),
      { path: '*', element: <NotFoundPage /> },
    ],
  },
])
