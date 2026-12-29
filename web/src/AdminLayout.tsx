import type { ReactNode } from 'react'
import { Icon, type IconName } from './Icon'
import { useLanguage, useText } from './i18n'
import type { Page } from './routes'

type NavKey = Exclude<Page, 'login' | 'account-setup' | 'not-found'> | 'setup'

interface NavItem {
  key: NavKey
  href: string
  label: readonly [id: string, en: string]
  icon: IconName
}

const workspaceNav: readonly NavItem[] = [
  {
    key: 'dashboard',
    href: '/',
    label: ['Ringkasan', 'Overview'],
    icon: 'grid',
  },
  {
    key: 'agents',
    href: '/server',
    label: ['Server & agent', 'Server & agent'],
    icon: 'server',
  },
  {
    key: 'targets',
    href: '/target',
    label: ['Target', 'Targets'],
    icon: 'box',
  },
  {
    key: 'git',
    href: '/git',
    label: ['Repositori Git', 'Git repositories'],
    icon: 'key',
  },
  {
    key: 'jobs',
    href: '/pekerjaan',
    label: ['Pekerjaan', 'Jobs'],
    icon: 'scan',
  },
  {
    key: 'uploads',
    href: '/unggah',
    label: ['Periksa file', 'Inspect file'],
    icon: 'scan',
  },
  {
    key: 'findings',
    href: '/temuan',
    label: ['Temuan', 'Findings'],
    icon: 'shield',
  },
  {
    key: 'inventory',
    href: '/inventaris',
    label: ['Inventaris', 'Inventory'],
    icon: 'box',
  },
  {
    key: 'advisories',
    href: '/advisori',
    label: ['Advisori', 'Advisories'],
    icon: 'refresh',
  },
  {
    key: 'vulnerabilities',
    href: '/kerentanan',
    label: ['Kerentanan', 'Vulnerabilities'],
    icon: 'shield',
  },
  {
    key: 'remediation',
    href: '/perbaikan',
    label: ['Perbaikan', 'Remediation'],
    icon: 'check',
  },
  {
    key: 'license',
    href: '/lisensi',
    label: ['Lisensi', 'License'],
    icon: 'key',
  },
  {
    key: 'updates',
    href: '/pembaruan',
    label: ['Pembaruan', 'Updates'],
    icon: 'refresh',
  },
  {
    key: 'notifications',
    href: '/notifikasi',
    label: ['Notifikasi', 'Notifications'],
    icon: 'clock',
  },
  {
    key: 'quarantine',
    href: '/karantina',
    label: ['Karantina', 'Quarantine'],
    icon: 'box',
  },
]

const managementNav: readonly NavItem[] = [
  {
    key: 'setup',
    href: '/setup',
    label: ['Kesiapan instalasi', 'Installation readiness'],
    icon: 'settings',
  },
  {
    key: 'settings',
    href: '/pengaturan',
    label: ['Pengaturan', 'Settings'],
    icon: 'settings',
  },
]

const pageTitles: Record<
  Page | 'not-found',
  readonly [id: string, en: string]
> = {
  dashboard: ['Ringkasan', 'Overview'],
  login: ['Masuk', 'Sign in'],
  'account-setup': ['Siapkan akun', 'Set up account'],
  settings: ['Pengaturan', 'Settings'],
  agents: ['Server & agent', 'Server & agent'],
  jobs: ['Pekerjaan', 'Jobs'],
  targets: ['Target', 'Targets'],
  git: ['Repositori Git', 'Git repositories'],
  uploads: ['Periksa file', 'Inspect file'],
  quarantine: ['Karantina', 'Quarantine'],
  findings: ['Temuan', 'Findings'],
  inventory: ['Inventaris komponen', 'Component inventory'],
  advisories: ['Advisori', 'Advisories'],
  vulnerabilities: ['Kerentanan dependency', 'Dependency vulnerabilities'],
  remediation: ['Rencana perbaikan', 'Remediation plans'],
  license: ['Lisensi', 'License'],
  updates: ['Pembaruan', 'Updates'],
  notifications: ['Notifikasi', 'Notifications'],
  'not-found': ['Halaman tidak ditemukan', 'Page not found'],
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
  const { lang, setLang } = useLanguage()
  const { tr } = useText()
  const active = resolveActiveKey(page)
  const setupPath = window.location.pathname === '/setup'
  const title = setupPath
    ? tr('Kesiapan instalasi', 'Installation readiness')
    : tr(pageTitles[page][0], pageTitles[page][1])

  const navItem = (item: NavItem) => (
    <a
      key={item.key}
      className={`nav-item ${active === item.key ? 'active' : ''}`}
      aria-current={active === item.key ? 'page' : undefined}
      href={item.href}
    >
      <Icon name={item.icon} />
      {tr(item.label[0], item.label[1])}
    </a>
  )

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main">
        {tr('Lewati ke konten', 'Skip to content')}
      </a>
      <aside className="sidebar">
        <a
          className="brand"
          href="/"
          aria-label={tr('HeemalScan beranda', 'HeemalScan home')}
        >
          <span className="brand-symbol">
            <img src="/favicon.svg" alt="" width="40" height="40" />
          </span>
          <span>
            heemal<span className="brand-light">scan</span>
            <small>SECURITY WORKSPACE</small>
          </span>
        </a>
        <div className="workspace">
          <span className="workspace-avatar">H</span>
          <div>
            <strong>{tr('Instalasi lokal', 'Local installation')}</strong>
            <span>
              {tr('Ruang kerja self-hosted', 'Self-hosted workspace')}
            </span>
          </div>
        </div>
        <nav aria-label={tr('Navigasi utama', 'Main navigation')}>
          <p className="nav-label">WORKSPACE</p>
          {workspaceNav.map(navItem)}
          <p className="nav-label settings-label">
            {tr('PENGELOLAAN', 'MANAGEMENT')}
          </p>
          {managementNav.map(navItem)}
          <button
            type="button"
            className="nav-item language-nav"
            onClick={() => setLang(lang === 'id' ? 'en' : 'id')}
            aria-label={
              lang === 'id'
                ? 'Switch language to English'
                : 'Ganti bahasa ke Bahasa Indonesia'
            }
          >
            <Icon name="refresh" />
            {lang === 'id' ? 'English' : 'Bahasa Indonesia'}
          </button>
        </nav>
        <div className="sidebar-footer">
          <Icon name="shield" />
          <p>
            {tr('Lingkungan Anda.', 'Your environment.')}
            <br />
            <strong>
              {tr('Kendali di tangan Anda.', 'You are in control.')}
            </strong>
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
            <button
              type="button"
              className="environment language-topbar"
              onClick={() => setLang(lang === 'id' ? 'en' : 'id')}
              aria-label={
                lang === 'id'
                  ? 'Switch language to English'
                  : 'Ganti bahasa ke Bahasa Indonesia'
              }
            >
              <Icon name="refresh" />
              {lang === 'id' ? 'English' : 'Bahasa Indonesia'}
            </button>
            <a className="environment" href="/pengaturan">
              <Icon name="settings" />
              {tr('Pengaturan', 'Settings')}
            </a>
            <a className="environment" href="/masuk">
              <Icon name="key" />
              {tr('Akun', 'Account')}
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
