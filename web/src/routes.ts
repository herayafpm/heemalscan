export type Page =
  | 'dashboard'
  | 'login'
  | 'account-setup'
  | 'settings'
  | 'agents'
  | 'jobs'
  | 'targets'
  | 'git'
  | 'uploads'
  | 'quarantine'
  | 'findings'
  | 'inventory'
  | 'advisories'
  | 'vulnerabilities'
  | 'remediation'
  | 'license'
  | 'updates'
  | 'notifications'
  | 'not-found'

export interface RouteEntry {
  readonly path: string
  readonly page: Exclude<Page, 'not-found'>
}

export const routes: readonly RouteEntry[] = [
  { path: '/', page: 'dashboard' },
  { path: '/setup', page: 'dashboard' },
  { path: '/masuk', page: 'login' },
  { path: '/siapkan', page: 'account-setup' },
  { path: '/pengaturan', page: 'settings' },
  { path: '/server', page: 'agents' },
  { path: '/pekerjaan', page: 'jobs' },
  { path: '/target', page: 'targets' },
  { path: '/git', page: 'git' },
  { path: '/unggah', page: 'uploads' },
  { path: '/karantina', page: 'quarantine' },
  { path: '/temuan', page: 'findings' },
  { path: '/inventaris', page: 'inventory' },
  { path: '/advisori', page: 'advisories' },
  { path: '/kerentanan', page: 'vulnerabilities' },
  { path: '/perbaikan', page: 'remediation' },
  { path: '/lisensi', page: 'license' },
  { path: '/pembaruan', page: 'updates' },
  { path: '/notifikasi', page: 'notifications' },
]

const pageByPath = new Map(routes.map((route) => [route.path, route.page]))

export function resolvePage(pathname: string): Page {
  return pageByPath.get(pathname) ?? 'not-found'
}
