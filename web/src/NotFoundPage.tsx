import './account.css'
import AdminLayout from './AdminLayout'

export default function NotFoundPage() {
  return (
    <AdminLayout page="not-found" mainClassName="account-main admin-main">
      <section className="account-card" aria-labelledby="not-found-title">
        <p className="eyebrow">404</p>
        <h1 id="not-found-title">Halaman tidak ditemukan</h1>
        <p>Alamat yang Anda buka tidak tersedia di dasbor HeemalScan.</p>
        <a className="button button-primary" href="/">
          Kembali ke ringkasan
        </a>
      </section>
    </AdminLayout>
  )
}
