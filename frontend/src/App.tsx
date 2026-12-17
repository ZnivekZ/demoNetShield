/**
 * App.tsx — Route configuration for NetShield Dashboard.
 *
 * Auth flow:
 *   /login              → LoginPage (sin Layout, sin protección)
 *   todas las demás     → ProtectedRoute → Layout → página
 *
 * Routes:
 *   /                  → QuickView (Security overview)
 *   /security/config   → ConfigView
 *   /network           → NetworkPage
 *   /firewall          → FirewallPage
 *   /                  → redirect a /system (vista inicial)
 *   /system            → SystemHealth
 *   /security          → QuickView (panel de seguridad)
 *   /reports           → ReportsPage
 *   /admin/users       → UsersManagementPage (acceso desde SettingsDrawer)
 *   /admin/audit       → AuditHistoryPage    (acceso desde SettingsDrawer)
 *
 * Legacy routes:
 *   /vlans             → redirected to /network
 */
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider } from './components/auth/AuthContext';
import { ProtectedRoute } from './components/auth/ProtectedRoute';
import { ErrorBoundary } from './components/common/ErrorBoundary';
import LoginPage from './components/auth/LoginPage';
import PublicTicketPage from './components/public/PublicTicketPage';
import { BlocklistView } from './components/blocklist/BlocklistView';
import ReputationWorkbench from './components/reputation/ReputationWorkbench';
import Layout from './components/Layout';
// Existing pages
import FirewallPage from './components/firewall/FirewallPage';
import NetworkPage from './components/network/NetworkPage';
import NetworkActivityPage from './components/network/NetworkActivityPage';
import ProxiesPage from './components/proxies/ProxiesPage';
import MailPage from './components/mail/MailPage';
import ReportsPage from './components/reports/ReportsPage';
// New pages
import { QuickView } from './components/security/QuickView';
import { ConfigView } from './components/security/ConfigView';
import { SystemHealth } from './components/system/SystemHealth';
import { InventoryPage } from './components/inventory/InventoryPage';
// Custom Views
import ViewsListPage from './components/views/ViewsListPage';
import ViewBuilderPage from './components/views/ViewBuilderPage';
import ViewDetailPage from './components/views/ViewDetailPage';
// Wazuh SIEM
import { WazuhDashboard } from './components/wazuh/WazuhDashboard';
import { WazuhAlertsPage } from './components/wazuh/AlertsPage';
import { WazuhAgentsPage } from './components/wazuh/AgentsPage';
import { WazuhVulnerabilitiesPage } from './components/wazuh/VulnerabilitiesPage';
import { WazuhMitrePage } from './components/wazuh/MitrePage';
import BlockCandidatesPage from './components/wazuh/BlockCandidatesPage';
import { AgentDetailPage as WazuhAgentDetailPage } from './components/wazuh/AgentDetailPanel';
import DigestPage from './components/digest/DigestPage';
import AiDiagnosisPage from './components/diagnosis/AiDiagnosisPage';
import FibotWorkspace from './components/fibot/FibotWorkspace';
import RecolectorPage from './components/recolector/RecolectorPage';
// DHCP
// Admin
import UsersManagementPage from './components/admin/UsersManagementPage';
import AuditHistoryPage from './components/admin/AuditHistoryPage';


const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: 2,
      staleTime: 5_000,
    },
  },
});

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            {/* Login — outside Layout, no auth required */}
            <Route path="/login" element={<LoginPage />} />

            {/* Portal público — sin autenticación */}
            <Route path="/soporte" element={<PublicTicketPage />} />

            {/* Protected routes — require valid JWT */}
            <Route
              element={
                <ProtectedRoute>
                  <ErrorBoundary>
                    <Layout />
                  </ErrorBoundary>
                </ProtectedRoute>
              }
            >
              {/* Security */}
              <Route path="/" element={<Navigate to="/system" replace />} />
              <Route path="/security" element={<QuickView />} />
              <Route path="/security/config" element={<ConfigView />} />

              {/* Infrastructure */}
              <Route path="/network" element={<NetworkPage />} />
              <Route path="/network/activity" element={<NetworkActivityPage />} />
              <Route path="/proxies" element={<ProxiesPage />} />
              <Route path="/mail" element={<MailPage />} />
              <Route path="/recolector" element={<RecolectorPage />} />
              <Route path="/firewall" element={<FirewallPage />} />

              {/* Tools */}
              <Route path="/system" element={<SystemHealth />} />
              <Route path="/reports" element={<ReportsPage />} />

              {/* Inventory — GLPI */}
              <Route path="/inventory" element={<InventoryPage />} />
              <Route path="/blocklist" element={<BlocklistView />} />
              <Route path="/reputation" element={<ReputationWorkbench />} />

              {/* Legacy redirect — VLANs page merged into /network */}
              <Route path="/vlans" element={<Navigate to="/network" replace />} />

              {/* Custom Views */}
              <Route path="/views" element={<ViewsListPage />} />
              <Route path="/views/new" element={<ViewBuilderPage />} />
              <Route path="/views/:id" element={<ViewDetailPage />} />
              <Route path="/views/:id/edit" element={<ViewBuilderPage />} />

              {/* Wazuh SIEM */}
              <Route path="/wazuh" element={<WazuhDashboard />} />
              <Route path="/wazuh/alerts" element={<WazuhAlertsPage />} />
              <Route path="/wazuh/agents" element={<WazuhAgentsPage />} />
              <Route path="/wazuh/agents/:agentId" element={<WazuhAgentDetailPage />} />
              <Route path="/wazuh/vulnerabilities" element={<WazuhVulnerabilitiesPage />} />
              <Route path="/wazuh/mitre" element={<WazuhMitrePage />} />
              <Route path="/wazuh/candidates" element={<BlockCandidatesPage />} />

              {/* Daily Security Digest */}
              <Route path="/digest" element={<DigestPage />} />
              <Route path="/ai-diagnosis" element={<AiDiagnosisPage />} />
              <Route path="/fibot/*" element={<FibotWorkspace />} />

              {/* Admin — accessible from SettingsDrawer */}
              <Route path="/admin/users" element={<UsersManagementPage />} />
              <Route path="/admin/audit" element={<AuditHistoryPage />} />

              {/* Fallback */}
              <Route path="*" element={<Navigate to="/system" replace />} />
            </Route>
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}
