import type { ReactNode } from 'react'
import { Icon, type IconName } from './Icon'
import type { Page } from './routes'

type NavKey = Exclude<Page, 'login' | 'account-setup' | 'not-found'> | 'setup'

interface NavItem {
  key: NavKey
  href: string
  label: string
  icon: IconName
}

const workspaceNav: readonly NavItem[] = [
  { key: 'dashboard', href: '/', label: 'Ringkasan', icon: 'grid' },
  { key: 'agents', href: '/server', label: 'Server & agent', icon: 'server' },
  { key: 'targets', href: '/target', label: 'Target', icon: 'box' },
  { key: 'jobs', href: '/pekerjaan', label: 'Pekerjaan', icon: 'scan' },
  { key: 'uploads', href: '/unggah', label: 'Periksa file', icon: 'scan' },
  { key: 'findings', href: '/temuan', label: 'Temuan', icon: 'shield' },
  { key: 'inventory', href: '/inventaris', label: 'Inventaris', icon: 'box' },
  { key: 'advisories', href: '/advisori', label: 'Advisori', icon: 'refresh' },
  {
    key: 'vulnerabilities',
    href: '/kerentanan',
    label: 'Kerentanan',
    icon: 'shield',
  },
  {
    key: 'remediation',
    href: '/perbaikan',
    label: 'Perbaikan',
    icon: 'check',
  },
  { key: 'license', href: '/lisensi', label: 'Lisensi', icon: 'key' },
  { key: 'updates', href: '/pembaruan', label: 'Pembaruan', icon: 'refresh' },
  {
    key: 'notifications',
    href: '/notifikasi',
    label: 'Notifikasi',
    icon: 'clock',
  },
  { key: 'quarantine', href: '/karantina', label: 'Karantina', icon: 'box' },
]

const managementNav: readonly NavItem[] = [
  {
    key: 'setup',
    href: '/setup',
    label: 'Kesiapan instalasi',
    icon: 'settings',
  },
  {
    key: 'settings',
    href: '/pengaturan',
    label: 'Pengaturan',
    icon: 'settings',
  },
]

const pageTitles: Record<Page | 'not-found', string> = {
  dashboard: 'Ringkasan',
  login: 'Masuk',
  'account-setup': 'Siapkan akun',
  settings: 'Pengaturan',
  agents: 'Server & agent',
  jobs: 'Pekerjaan',
  targets: 'Target',
  uploads: 'Periksa file',
  quarantine: 'Karantina',
  findings: 'Temuan',
  inventory: 'Inventaris komponen',
  advisories: 'Advisori',
  vulnerabilities: 'Kerentanan dependency',
  remediation: 'Rencana perbaikan',
  license: 'Lisensi',
  updates: 'Pembaruan',
  notifications: 'Notifikasi',
  'not-found': 'Halaman tidak ditemukan',
}

function resolveActiveKey(page: Page | 'not-found'): NavKey | null {
  if (page === 'dashboard') {
    return window.location.pathname === '/setup' ? 'setup' : 'dashboard'
  }
  if (page === 'not-found' || page === 'login' || page === 'account-setup') {
    return null
  }
  return page
}

export default function AdminLayout({
  page,
  children,
  mainClassName = 'settings-main',
}: {
  page: Page | 'not-found'
  children: ReactNode
  mainClassName?: string
}) {
  const active = resolveActiveKey(page)
  const title =
    page === 'dashboard' && window.location.pathname === '/setup'
      ? 'Kesiapan instalasi'
      : pageTitles[page]

  const navItem = (item: NavItem) => (
    <a
      key={item.key}
      className={`nav-item ${active === item.key ? 'active' : ''}`}
      aria-current={active === item.key ? 'page' : undefined}
      href={item.href}
    >
      <Icon name={item.icon} />
      {item.label}
    </a>
  )

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main">
        Lewati ke konten
      </a>
      <aside className="sidebar">
        <a className="brand" href="/" aria-label="HeemalScan beranda">
          <span className="brand-symbol">
            <Icon name="shield" />
          </span>
          <span>
            heemal<span className="brand-light">scan</span>
            <small>SECURITY WORKSPACE</small>
          </span>
        </a>
        <div className="workspace">
          <span className="workspace-avatar">H</span>
          <div>
            <strong>Instalasi lokal</strong>
            <span>Ruang kerja self-hosted</span>
          </div>
        </div>
        <nav aria-label="Navigasi utama">
          <p className="nav-label">WORKSPACE</p>
          {workspaceNav.map(navItem)}
          <p className="nav-label settings-label">PENGELOLAAN</p>
          {managementNav.map(navItem)}
        </nav>
        <div className="sidebar-footer">
          <Icon name="shield" />
          <p>
            Lingkungan Anda.
            <br />
            <strong>Kendali di tangan Anda.</strong>
          </p>
          <span>SELF-HOSTED</span>
        </div>
      </aside>

      <div className="main-shell">
        <header className="topbar">
          <div>
            <span className="breadcrumb">Workspace</span>
            <span className="separator">/</span>
            <strong>{title}</strong>
          </div>
          <div className="sidebar-actions">
            <a className="environment" href="/pengaturan">
              <Icon name="settings" />
              Pengaturan
            </a>
            <a className="environment" href="/masuk">
              <Icon name="key" />
              Akun
            </a>
          </div>
        </header>
        <main id="main" className={mainClassName}>
          {children}
        </main>
      </div>
    </div>
  )
}
