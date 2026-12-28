import { useEffect, useState } from 'react'
import AdminLayout from './AdminLayout'
import { Icon } from './Icon'
import { getSystemStatus, type SystemStatus } from './api/system'
import { formatTime } from './formatDate'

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
  const checkedAt = status ? formatTime(status.checked_at) : null

  return (
    <AdminLayout page="dashboard">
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
        <a className="account-link" href={perTarget ? '/pengaturan' : '/setup'}>
          {perTarget ? 'Kebijakan target' : 'Persiapan'}
        </a>
      </section>

      {load.kind === 'error' && (
        <div className="error-panel" role="alert">
          <strong>Status layanan tidak tersedia.</strong> {load.message} Gunakan
          Perbarui status untuk mencoba kembali.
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
              <span className={`card-indicator ${status ? 'connected' : ''}`}>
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
              <strong>{scannerReady ? 'Tersedia' : 'Perlu konfigurasi'}</strong>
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
                Sebelum memantau server, pastikan layanan, identitas agent, dan
                kebijakan pemeriksaan telah siap.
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
              <p>Aktifkan perlindungan setelah seluruh prasyarat tersedia.</p>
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
                  Siapkan database dan daftarkan akun administrator dengan MFA.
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
                ? checkedAt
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
    </AdminLayout>
  )
}
