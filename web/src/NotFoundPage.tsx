import './account.css'

export default function NotFoundPage() {
  return (
    <div className="account-shell">
      <header className="account-header">
        <a href="/" className="account-brand">
          HeemalScan
        </a>
        <a href="/" className="account-link">
          Ringkasan layanan
        </a>
      </header>
      <main className="account-main">
        <section className="account-card" aria-labelledby="not-found-title">
          <p className="eyebrow">404</p>
          <h1 id="not-found-title">Halaman tidak ditemukan</h1>
          <p>Alamat yang Anda buka tidak tersedia di dasbor HeemalScan.</p>
          <a className="button button-primary" href="/">
            Kembali ke ringkasan
          </a>
        </section>
      </main>
    </div>
  )
}
