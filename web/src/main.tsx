import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import AccountPage from './AccountPage'
import SettingsPage from './SettingsPage'
import AgentsPage from './AgentsPage'
import JobsPage from './JobsPage'
import TargetsPage from './TargetsPage'
import UploadsPage from './UploadsPage'
import QuarantinePage from './QuarantinePage'
import FindingsPage from './FindingsPage'
import InventoryPage from './InventoryPage'
import AdvisoriesPage from './AdvisoriesPage'
import VulnerabilitiesPage from './VulnerabilitiesPage'
import RemediationPage from './RemediationPage'
import LicensePage from './LicensePage'
import UpdatesPage from './UpdatesPage'
import NotificationsPage from './NotificationsPage'
import './styles.css'

const page = window.location.pathname

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    {page === '/masuk' || page === '/siapkan' ? (
      <AccountPage setup={page === '/siapkan'} />
    ) : page === '/pengaturan' ? (
      <SettingsPage />
    ) : page === '/server' ? (
      <AgentsPage />
    ) : page === '/pekerjaan' ? (
      <JobsPage />
    ) : page === '/target' ? (
      <TargetsPage />
    ) : page === '/unggah' ? (
      <UploadsPage />
    ) : page === '/karantina' ? (
      <QuarantinePage />
    ) : page === '/temuan' ? (
      <FindingsPage />
    ) : page === '/inventaris' ? (
      <InventoryPage />
    ) : page === '/advisori' ? (
      <AdvisoriesPage />
    ) : page === '/kerentanan' ? (
      <VulnerabilitiesPage />
    ) : page === '/perbaikan' ? (
      <RemediationPage />
    ) : page === '/lisensi' ? (
      <LicensePage />
    ) : page === '/pembaruan' ? (
      <UpdatesPage />
    ) : page === '/notifikasi' ? (
      <NotificationsPage />
    ) : (
      <App />
    )}
  </StrictMode>,
)
