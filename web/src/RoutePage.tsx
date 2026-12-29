import { lazy, Suspense } from 'react'
import NotFoundPage from './NotFoundPage'
import type { Page } from './routes'

const App = lazy(() => import('./App'))
const AccountPage = lazy(() => import('./AccountPage'))
const SettingsPage = lazy(() => import('./SettingsPage'))
const AgentsPage = lazy(() => import('./AgentsPage'))
const JobsPage = lazy(() => import('./JobsPage'))
const TargetsPage = lazy(() => import('./TargetsPage'))
const GitReposPage = lazy(() => import('./GitReposPage'))
const UploadsPage = lazy(() => import('./UploadsPage'))
const QuarantinePage = lazy(() => import('./QuarantinePage'))
const FindingsPage = lazy(() => import('./FindingsPage'))
const InventoryPage = lazy(() => import('./InventoryPage'))
const AdvisoriesPage = lazy(() => import('./AdvisoriesPage'))
const VulnerabilitiesPage = lazy(() => import('./VulnerabilitiesPage'))
const RemediationPage = lazy(() => import('./RemediationPage'))
const LicensePage = lazy(() => import('./LicensePage'))
const UpdatesPage = lazy(() => import('./UpdatesPage'))
const NotificationsPage = lazy(() => import('./NotificationsPage'))

function RouteContent({ page }: { page: Page }) {
  switch (page) {
    case 'dashboard':
      return <App />
    case 'login':
      return <AccountPage setup={false} />
    case 'account-setup':
      return <AccountPage setup />
    case 'settings':
      return <SettingsPage />
    case 'agents':
      return <AgentsPage />
    case 'jobs':
      return <JobsPage />
    case 'targets':
      return <TargetsPage />
    case 'git':
      return <GitReposPage />
    case 'uploads':
      return <UploadsPage />
    case 'quarantine':
      return <QuarantinePage />
    case 'findings':
      return <FindingsPage />
    case 'inventory':
      return <InventoryPage />
    case 'advisories':
      return <AdvisoriesPage />
    case 'vulnerabilities':
      return <VulnerabilitiesPage />
    case 'remediation':
      return <RemediationPage />
    case 'license':
      return <LicensePage />
    case 'updates':
      return <UpdatesPage />
    case 'notifications':
      return <NotificationsPage />
    case 'not-found':
      return <NotFoundPage />
  }
}

export default function RoutePage({ page }: { page: Page }) {
  return (
    <Suspense
      fallback={
        <div className="route-loading" role="status">
          Memuat halaman…
        </div>
      }
    >
      <RouteContent page={page} />
    </Suspense>
  )
}
