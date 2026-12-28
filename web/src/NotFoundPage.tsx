import AdminLayout from './AdminLayout'
import { useText } from './i18n'
import './account.css'

export default function NotFoundPage() {
  const { tr } = useText()
  return (
    <AdminLayout page="not-found" mainClassName="account-main admin-main">
      <section className="account-card" aria-labelledby="not-found-title">
        <p className="eyebrow">404</p>
        <h1 id="not-found-title">
          {tr('Halaman tidak ditemukan', 'Page not found')}
        </h1>
        <p>
          {tr(
            'Alamat yang Anda buka tidak tersedia di dasbor HeemalScan.',
            'The address you opened is not available in the HeemalScan dashboard.',
          )}
        </p>
        <a className="button button-primary" href="/">
          {tr('Kembali ke ringkasan', 'Back to overview')}
        </a>
      </section>
    </AdminLayout>
  )
}
