import { useEffect, useState } from 'react'
import { getSystemStatus, type SystemStatus } from './api/system'

type IconName =
  | 'shield'
  | 'grid'
  | 'server'
  | 'scan'
  | 'box'
  | 'key'
  | 'settings'
  | 'refresh'
  | 'check'
  | 'clock'

function Icon({
  name,
  className = '',
}: {
  name: IconName
  className?: string
}) {
  const paths: Record<IconName, string> = {
    shield: 'M12 3 20 6v6c0 5-8 9-8 9s-8-4-8-9V6z M8 12h8 M12 8v8',
    grid: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
    server: 'M4 3h16v7H4z M4 14h16v7H4z M7 6h1 M7 17h1 M12 6h5 M12 17h5',
    scan: 'M8 3H3v5 M16 3h5v5 M21 16v5h-5 M8 21H3v-5 M3 12h18 M8 8h8v8H8z',
    box: 'm3 7 9-4 9 4v10l-9 4-9-4z M3 7l9 4 9-4 M12 11v10',
    key: 'M14 14a6 6 0 1 0-4-4L3 17v4h4v-3h3z M16 7h.01',
    settings: 'M4 7h16 M4 17h16 M8 4v6 M16 14v6',
    refresh:
      'M20 7v5h-5 M4 17v-5h5 M6 7a7 7 0 0 1 12-2l2 3 M4 16l2 3a7 7 0 0 0 12-2',
    check: 'm5 12 4 4L19 6',
    clock: 'M12 8v5l3 2 M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0',
  }
  return (
    <svg
      className={`icon ${className}`}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={paths[name]} />
    </svg>
  )
}

const componentLabels: Record<string, string> = {
  api: 'Layanan pusat',
  dashboard: 'Dashboard',
  database: 'Penyimpanan data',
  agent: 'Agent Linux',
  scanner: 'Mesin pemindaian',
  licensing: 'Lisensi',
}
const statusLabels: Record<string, string> = {
  available: 'Tersedia',
  unavailable: 'Tidak dapat dihubungi',
  not_configured: 'Belum dikonfigurasi',
  not_implemented: 'Belum tersedia',
}
const upcoming: { icon: IconName; label: string }[] = []

type LoadState =
  | { kind: 'loading' }
  | { kind: 'ready'; data: SystemStatus }
  | { kind: 'error'; message: string }

export default function App() {
  const [load, setLoad] = useState<LoadState>({ kind: 'loading' })
  const [refresh, setRefresh] = useState(0)
  const isSetup = window.location.pathname === '/setup'

  useEffect(() => {
    const controller = new AbortController()
    const timer = window.setTimeout(() => controller.abort('timeout'), 8000)
    void getSystemStatus(controller.signal)
      .then((data) => setLoad({ kind: 'ready', data }))
      .catch((error: unknown) => {
        if (controller.signal.aborted && controller.signal.reason !== 'timeout')
          return
        setLoad({
          kind: 'error',
          message:
            error instanceof Error && error.name !== 'AbortError'
              ? error.message
              : 'Pemeriksaan status melewati batas waktu.',
        })
      })
      .finally(() => window.clearTimeout(timer))
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [refresh])

  const status = load.kind === 'ready' ? load.data : null
  const scannerReady = status?.components.some(
    (component) =>
      component.id === 'scanner' && component.status === 'available',
  )
  const perTarget = status?.protection === 'per_target'
  const refreshStatus = () => {
    setLoad({ kind: 'loading' })
    setRefresh((value) => value + 1)
  }
  const checkedAt = status
    ? new Intl.DateTimeFormat('id-ID', {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        timeZone: 'Asia/Jakarta',
      }).format(new Date(status.checked_at))
    : null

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
            <span>Lingkungan pengembangan</span>
          </div>
        </div>
        <nav aria-label="Navigasi utama">
          <p className="nav-label">WORKSPACE</p>
          <a
            className={`nav-item ${!isSetup ? 'active' : ''}`}
            aria-current={!isSetup ? 'page' : undefined}
            href="/"
          >
            <Icon name="grid" />
            Ringkasan
          </a>
          <a className="nav-item" href="/server">
            <Icon name="server" />
            Server &amp; agent
          </a>
          <a className="nav-item" href="/target">
            <Icon name="box" />
            Target
          </a>
          <a className="nav-item" href="/pekerjaan">
            <Icon name="scan" />
            Pekerjaan
          </a>
          <a className="nav-item" href="/unggah">
            <Icon name="scan" />
            Periksa file
          </a>
          <a className="nav-item" href="/temuan">
            <Icon name="shield" />
            Temuan
          </a>
          <a className="nav-item" href="/advisori">
            <Icon name="refresh" />
            Advisori
          </a>
          <a className="nav-item" href="/lisensi">
            <Icon name="key" />
            Lisensi
          </a>
          <a className="nav-item" href="/pembaruan">
            <Icon name="refresh" />
            Pembaruan
          </a>
          <a className="nav-item" href="/notifikasi">
            <Icon name="clock" />
            Notifikasi
          </a>
          <a className="nav-item" href="/karantina">
            <Icon name="box" />
            Karantina
          </a>
          {upcoming.map((item) => (
            <span
              className="nav-item unavailable"
              key={item.label}
              aria-disabled="true"
            >
              <Icon name={item.icon} />
              {item.label}
              <span className="soon">Nanti</span>
            </span>
          ))}
          <p className="nav-label settings-label">PENGELOLAAN</p>
          <a
            className={`nav-item ${isSetup ? 'active' : ''}`}
            aria-current={isSetup ? 'page' : undefined}
            href="/setup"
          >
            <Icon name="settings" />
            Kesiapan instalasi
          </a>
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
            <strong>{isSetup ? 'Kesiapan instalasi' : 'Ringkasan'}</strong>
          </div>
          <div className="sidebar-actions">
            <a className="environment" href="/pengaturan">
              Pengaturan
            </a>
            <a className="environment" href="/masuk">
              Akun
            </a>
          </div>
        </header>
        <main id="main">
          <div className="page-heading">
            <div>
              <p className="eyebrow">PUSAT KEAMANAN</p>
              <h1>
                {isSetup
                  ? 'Siapkan perlindungan Anda.'
                  : 'Selamat datang di HeemalScan.'}
              </h1>
              <p>Kelola keamanan proyek dan server dalam satu tempat.</p>
            </div>
            <button
              className="button button-secondary"
              onClick={refreshStatus}
              disabled={load.kind === 'loading'}
            >
              <Icon
                name="refresh"
                className={load.kind === 'loading' ? 'spinning' : ''}
              />
              {load.kind === 'loading' ? 'Memeriksa…' : 'Perbarui status'}
            </button>
          </div>

          <section className="notice" aria-label="Status perlindungan">
            <span className="notice-icon">
              <Icon name="shield" />
            </span>
            <div>
              <strong>
                {perTarget
                  ? 'Perlindungan diatur per target'
                  : 'Kesiapan perlindungan'}
              </strong>
              <p>
                {perTarget
                  ? 'Tinjau hasil observasi sebelum mengaktifkan karantina otomatis untuk target yang dipilih.'
                  : 'Konfigurasikan pusat, hubungkan agent, dan setujui cakupan target untuk memulai pemantauan.'}
              </p>
            </div>
            <a
              className="account-link"
              href={perTarget ? '/pengaturan' : '/setup'}
            >
              {perTarget ? 'Kebijakan target' : 'Persiapan'}
            </a>
          </section>

          {load.kind === 'error' && (
            <div className="error-panel" role="alert">
              <strong>Status layanan tidak tersedia.</strong> {load.message}{' '}
              Gunakan Perbarui status untuk mencoba kembali.
            </div>
          )}

          {!isSetup && (
            <>
              <section className="summary-grid" aria-label="Ringkasan layanan">
                <article className="summary-card">
                  <div className="summary-title">
                    Koneksi layanan
                    <Icon name="server" />
                  </div>
                  <strong>
                    {load.kind === 'loading'
                      ? 'Memeriksa'
                      : status
                        ? 'Terhubung'
                        : 'Tidak tersedia'}
                  </strong>
                  <p>
                    {status
                      ? 'Dashboard menerima status dari pusat.'
                      : 'Menunggu respons dari layanan pusat.'}
                  </p>
                  <span
                    className={`card-indicator ${status ? 'connected' : ''}`}
                  >
                    {status
                      ? 'Koneksi lokal tersedia'
                      : 'Status belum terverifikasi'}
                  </span>
                </article>
                <article className="summary-card">
                  <div className="summary-title">
                    Pemindaian
                    <Icon name="scan" />
                  </div>
                  <strong>
                    {scannerReady ? 'Tersedia' : 'Perlu konfigurasi'}
                  </strong>
                  <p>Lihat cakupan pemeriksaan serta temuan dari agent.</p>
                  <a className="card-indicator" href="/temuan">
                    Buka temuan
                  </a>
                </article>
                <article className="summary-card">
                  <div className="summary-title">
                    Karantina
                    <Icon name="box" />
                  </div>
                  <strong>{perTarget ? 'Per target' : 'Perlu agent'}</strong>
                  <p>Tinjau file tertahan dan pengecualian yang disetujui.</p>
                  <a className="card-indicator" href="/karantina">
                    Buka karantina
                  </a>
                </article>
              </section>
              <section className="welcome-panel">
                <div className="welcome-copy">
                  <span className="pill">LANGKAH PERTAMA</span>
                  <h2>
                    Kenali kesiapan
                    <br />
                    instalasi Anda.
                  </h2>
                  <p>
                    Sebelum memantau server, pastikan layanan, identitas agent,
                    dan kebijakan pemeriksaan telah siap.
                  </p>
                  <a className="button button-primary" href="/setup">
                    Lihat kesiapan instalasi
                  </a>
                </div>
                <div
                  className="flow"
                  aria-label="Alur perlindungan yang direncanakan"
                >
                  <div className="flow-node">
                    <span>
                      <Icon name="server" />
                    </span>
                    <div>
                      <strong>Hubungkan server</strong>
                      <p>Daftarkan agent Linux.</p>
                    </div>
                  </div>
                  <div className="flow-line" />
                  <div className="flow-node">
                    <span>
                      <Icon name="scan" />
                    </span>
                    <div>
                      <strong>Periksa perubahan</strong>
                      <p>Scan file baru dan yang berubah.</p>
                    </div>
                  </div>
                  <div className="flow-line" />
                  <div className="flow-node">
                    <span>
                      <Icon name="shield" />
                    </span>
                    <div>
                      <strong>Tinjau & tangani</strong>
                      <p>Kelola temuan dan karantina.</p>
                    </div>
                  </div>
                </div>
              </section>
            </>
          )}

          {isSetup && (
            <section className="setup-panel">
              <div className="section-heading">
                <div>
                  <h2>Urutan persiapan</h2>
                  <p>
                    Aktifkan perlindungan setelah seluruh prasyarat tersedia.
                  </p>
                </div>
              </div>
              <ol className="setup-list">
                <li>
                  <span className="step-icon ready">
                    <Icon name="check" />
                  </span>
                  <div>
                    <h3>Dashboard dan layanan pusat</h3>
                    <p>Periksa koneksi layanan pada panel status di bawah.</p>
                  </div>
                  <span className="badge badge-green">Tersedia</span>
                </li>
                <li>
                  <span className="step-icon">
                    <Icon name="key" />
                  </span>
                  <div>
                    <h3>Akun admin dan penyimpanan</h3>
                    <p>
                      Siapkan database dan daftarkan akun administrator dengan
                      MFA.
                    </p>
                  </div>
                  <a href="/siapkan" className="account-link">
                    Siapkan akun
                  </a>
                </li>
                <li>
                  <span className="step-icon">
                    <Icon name="server" />
                  </span>
                  <div>
                    <h3>Agent dan direktori target</h3>
                    <p>
                      Hubungkan server, pilih direktori, lalu tetapkan batas
                      penggunaan resource.
                    </p>
                  </div>
                  <a href="/server" className="account-link">
                    Kelola agent
                  </a>
                </li>
                <li>
                  <span className="step-icon">
                    <Icon name="shield" />
                  </span>
                  <div>
                    <h3>Scan awal dan kebijakan perlindungan</h3>
                    <p>
                      Mulai dengan observasi sebelum mengaktifkan karantina
                      otomatis.
                    </p>
                  </div>
                  <a href="/temuan" className="account-link">
                    Tinjau temuan
                  </a>
                </li>
              </ol>
            </section>
          )}

          <section className="service-panel" aria-labelledby="service-title">
            <div className="section-heading">
              <div>
                <h2 id="service-title">Status komponen</h2>
                <p>Keadaan layanan saat pemeriksaan terakhir.</p>
              </div>
              <span className="timestamp" aria-live="polite">
                <Icon name="clock" />
                {load.kind === 'loading'
                  ? 'Memeriksa…'
                  : checkedAt
                    ? `${checkedAt} WIB`
                    : 'Belum terverifikasi'}
              </span>
            </div>
            {status ? (
              <div className="component-grid">
                {status.components.map((component) => (
                  <div className="component" key={component.id}>
                    <span>{componentLabels[component.id] ?? component.id}</span>
                    <span
                      className={`badge ${component.status === 'available' ? 'badge-green' : ''}`}
                    >
                      {statusLabels[component.status] ?? 'Tidak diketahui'}
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <div className="empty-status" role="status">
                {load.kind === 'loading'
                  ? 'Mengambil status layanan…'
                  : 'Status belum dapat ditampilkan. Tidak ada hasil keamanan yang disimpulkan.'}
              </div>
            )}
          </section>
          <footer className="page-footer">
            <span>
              HeemalScan{' '}
              <span className="footer-version">
                {status?.build.version ?? 'pengembangan'}
              </span>
            </span>
            <span>Data tetap berada di lingkungan Anda.</span>
          </footer>
        </main>
      </div>
    </div>
  )
}
