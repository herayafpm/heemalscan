import { useEffect, useState } from 'react'
import AdminLayout from './AdminLayout'
import { Icon } from './Icon'
import { getSystemStatus, type SystemStatus } from './api/system'
import { formatTime } from './formatDate'
import { useText } from './i18n'

type LoadState =
  | { kind: 'loading' }
  | { kind: 'ready'; data: SystemStatus }
  | { kind: 'error'; message: string }

export default function App() {
  const { tr, lang } = useText()
  const [load, setLoad] = useState<LoadState>({ kind: 'loading' })
  const [refresh, setRefresh] = useState(0)
  const isSetup = window.location.pathname === '/setup'

  const componentLabels: Record<string, string> = {
    api: tr('Layanan pusat', 'Central service'),
    dashboard: 'Dashboard',
    database: tr('Penyimpanan data', 'Data storage'),
    agent: tr('Agent Linux', 'Linux agent'),
    scanner: tr('Mesin pemindaian', 'Scanning engine'),
    licensing: tr('Lisensi', 'License'),
  }
  const statusLabels: Record<string, string> = {
    available: tr('Tersedia', 'Available'),
    unavailable: tr('Tidak dapat dihubungi', 'Unreachable'),
    not_configured: tr('Belum dikonfigurasi', 'Not configured'),
    not_implemented: tr('Belum tersedia', 'Not available yet'),
  }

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
              : lang === 'en'
                ? 'The status check timed out.'
                : 'Pemeriksaan status melewati batas waktu.',
        })
      })
      .finally(() => window.clearTimeout(timer))
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [refresh, lang])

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
          <p className="eyebrow">{tr('PUSAT KEAMANAN', 'SECURITY CENTER')}</p>
          <h1>
            {isSetup
              ? tr('Siapkan perlindungan Anda.', 'Set up your protection.')
              : tr('Selamat datang di HeemalScan.', 'Welcome to HeemalScan.')}
          </h1>
          <p>
            {tr(
              'Kelola keamanan proyek dan server dalam satu tempat.',
              'Manage project and server security in one place.',
            )}
          </p>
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
          {load.kind === 'loading'
            ? tr('Memeriksa…', 'Checking…')
            : tr('Perbarui status', 'Refresh status')}
        </button>
      </div>

      <section
        className="notice"
        aria-label={tr('Status perlindungan', 'Protection status')}
      >
        <span className="notice-icon">
          <Icon name="shield" />
        </span>
        <div>
          <strong>
            {perTarget
              ? tr(
                  'Perlindungan diatur per target',
                  'Protection is configured per target',
                )
              : tr('Kesiapan perlindungan', 'Protection readiness')}
          </strong>
          <p>
            {perTarget
              ? tr(
                  'Tinjau hasil observasi sebelum mengaktifkan karantina otomatis untuk target yang dipilih.',
                  'Review observation results before enabling automatic quarantine for selected targets.',
                )
              : tr(
                  'Konfigurasikan pusat, hubungkan agent, dan setujui cakupan target untuk memulai pemantauan.',
                  'Configure the center, connect an agent, and approve target scope to start monitoring.',
                )}
          </p>
        </div>
        <a className="account-link" href={perTarget ? '/pengaturan' : '/setup'}>
          {perTarget
            ? tr('Kebijakan target', 'Target policy')
            : tr('Persiapan', 'Setup')}
        </a>
      </section>

      {load.kind === 'error' && (
        <div className="error-panel" role="alert">
          <strong>
            {tr(
              'Status layanan tidak tersedia.',
              'Service status is unavailable.',
            )}
          </strong>{' '}
          {load.message}{' '}
          {tr(
            'Gunakan Perbarui status untuk mencoba kembali.',
            'Use Refresh status to try again.',
          )}
        </div>
      )}

      {!isSetup && (
        <>
          <section
            className="summary-grid"
            aria-label={tr('Ringkasan layanan', 'Service summary')}
          >
            <article className="summary-card">
              <div className="summary-title">
                {tr('Koneksi layanan', 'Service connection')}
                <Icon name="server" />
              </div>
              <strong>
                {load.kind === 'loading'
                  ? tr('Memeriksa', 'Checking')
                  : status
                    ? tr('Terhubung', 'Connected')
                    : tr('Tidak tersedia', 'Unavailable')}
              </strong>
              <p>
                {status
                  ? tr(
                      'Dashboard menerima status dari pusat.',
                      'The dashboard receives status from the center.',
                    )
                  : tr(
                      'Menunggu respons dari layanan pusat.',
                      'Waiting for a response from the central service.',
                    )}
              </p>
              <span className={`card-indicator ${status ? 'connected' : ''}`}>
                {status
                  ? tr('Koneksi lokal tersedia', 'Local connection available')
                  : tr('Status belum terverifikasi', 'Status not yet verified')}
              </span>
            </article>
            <article className="summary-card">
              <div className="summary-title">
                {tr('Pemindaian', 'Scanning')}
                <Icon name="scan" />
              </div>
              <strong>
                {scannerReady
                  ? tr('Tersedia', 'Available')
                  : tr('Perlu konfigurasi', 'Needs configuration')}
              </strong>
              <p>
                {tr(
                  'Lihat cakupan pemeriksaan serta temuan dari agent.',
                  'View scan coverage and findings from agents.',
                )}
              </p>
              <a className="card-indicator" href="/temuan">
                {tr('Buka temuan', 'Open findings')}
              </a>
            </article>
            <article className="summary-card">
              <div className="summary-title">
                {tr('Karantina', 'Quarantine')}
                <Icon name="box" />
              </div>
              <strong>
                {perTarget
                  ? tr('Per target', 'Per target')
                  : tr('Perlu agent', 'Needs agent')}
              </strong>
              <p>
                {tr(
                  'Tinjau file tertahan dan pengecualian yang disetujui.',
                  'Review quarantined files and approved exceptions.',
                )}
              </p>
              <a className="card-indicator" href="/karantina">
                {tr('Buka karantina', 'Open quarantine')}
              </a>
            </article>
          </section>
          <section className="welcome-panel">
            <div className="welcome-copy">
              <span className="pill">
                {tr('LANGKAH PERTAMA', 'FIRST STEPS')}
              </span>
              <h2>
                {tr('Kenali kesiapan', 'Understand your')}
                <br />
                {tr('instalasi Anda.', 'installation readiness.')}
              </h2>
              <p>
                {tr(
                  'Sebelum memantau server, pastikan layanan, identitas agent, dan kebijakan pemeriksaan telah siap.',
                  'Before monitoring servers, make sure services, agent identity, and scan policies are ready.',
                )}
              </p>
              <a className="button button-primary" href="/setup">
                {tr('Lihat kesiapan instalasi', 'View installation readiness')}
              </a>
            </div>
            <div
              className="flow"
              aria-label={tr(
                'Alur perlindungan yang direncanakan',
                'Planned protection flow',
              )}
            >
              <div className="flow-node">
                <span>
                  <Icon name="server" />
                </span>
                <div>
                  <strong>{tr('Hubungkan server', 'Connect server')}</strong>
                  <p>
                    {tr('Daftarkan agent Linux.', 'Register a Linux agent.')}
                  </p>
                </div>
              </div>
              <div className="flow-line" />
              <div className="flow-node">
                <span>
                  <Icon name="scan" />
                </span>
                <div>
                  <strong>
                    {tr('Periksa perubahan', 'Check for changes')}
                  </strong>
                  <p>
                    {tr(
                      'Scan file baru dan yang berubah.',
                      'Scan new and changed files.',
                    )}
                  </p>
                </div>
              </div>
              <div className="flow-line" />
              <div className="flow-node">
                <span>
                  <Icon name="shield" />
                </span>
                <div>
                  <strong>{tr('Tinjau & tangani', 'Review & respond')}</strong>
                  <p>
                    {tr(
                      'Kelola temuan dan karantina.',
                      'Manage findings and quarantine.',
                    )}
                  </p>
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
              <h2>{tr('Urutan persiapan', 'Setup sequence')}</h2>
              <p>
                {tr(
                  'Aktifkan perlindungan setelah seluruh prasyarat tersedia.',
                  'Enable protection once all prerequisites are available.',
                )}
              </p>
            </div>
          </div>
          <ol className="setup-list">
            <li>
              <span className="step-icon ready">
                <Icon name="check" />
              </span>
              <div>
                <h3>
                  {tr(
                    'Dashboard dan layanan pusat',
                    'Dashboard and central service',
                  )}
                </h3>
                <p>
                  {tr(
                    'Periksa koneksi layanan pada panel status di bawah.',
                    'Check the service connection in the status panel below.',
                  )}
                </p>
              </div>
              <span className="badge badge-green">
                {tr('Tersedia', 'Available')}
              </span>
            </li>
            <li>
              <span className="step-icon">
                <Icon name="key" />
              </span>
              <div>
                <h3>
                  {tr(
                    'Akun admin dan penyimpanan',
                    'Admin account and storage',
                  )}
                </h3>
                <p>
                  {tr(
                    'Siapkan database dan daftarkan akun administrator dengan MFA.',
                    'Set up the database and register an administrator account with MFA.',
                  )}
                </p>
              </div>
              <a href="/siapkan" className="account-link">
                {tr('Siapkan akun', 'Set up account')}
              </a>
            </li>
            <li>
              <span className="step-icon">
                <Icon name="server" />
              </span>
              <div>
                <h3>
                  {tr(
                    'Agent dan direktori target',
                    'Agent and target directories',
                  )}
                </h3>
                <p>
                  {tr(
                    'Hubungkan server, pilih direktori, lalu tetapkan batas penggunaan resource.',
                    'Connect the server, select directories, then set resource usage limits.',
                  )}
                </p>
              </div>
              <a href="/server" className="account-link">
                {tr('Kelola agent', 'Manage agents')}
              </a>
            </li>
            <li>
              <span className="step-icon">
                <Icon name="shield" />
              </span>
              <div>
                <h3>
                  {tr(
                    'Scan awal dan kebijakan perlindungan',
                    'Initial scan and protection policy',
                  )}
                </h3>
                <p>
                  {tr(
                    'Mulai dengan observasi sebelum mengaktifkan karantina otomatis.',
                    'Start with observation before enabling automatic quarantine.',
                  )}
                </p>
              </div>
              <a href="/temuan" className="account-link">
                {tr('Tinjau temuan', 'Review findings')}
              </a>
            </li>
          </ol>
        </section>
      )}

      <section className="service-panel" aria-labelledby="service-title">
        <div className="section-heading">
          <div>
            <h2 id="service-title">
              {tr('Status komponen', 'Component status')}
            </h2>
            <p>
              {tr(
                'Keadaan layanan saat pemeriksaan terakhir.',
                'Service state at the last check.',
              )}
            </p>
          </div>
          <span className="timestamp" aria-live="polite">
            <Icon name="clock" />
            {load.kind === 'loading'
              ? tr('Memeriksa…', 'Checking…')
              : checkedAt
                ? checkedAt
                : tr('Belum terverifikasi', 'Not yet verified')}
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
                  {statusLabels[component.status] ??
                    tr('Tidak diketahui', 'Unknown')}
                </span>
              </div>
            ))}
          </div>
        ) : (
          <div className="empty-status" role="status">
            {load.kind === 'loading'
              ? tr('Mengambil status layanan…', 'Fetching service status…')
              : tr(
                  'Status belum dapat ditampilkan. Tidak ada hasil keamanan yang disimpulkan.',
                  'Status cannot be displayed yet. No security conclusions are being drawn.',
                )}
          </div>
        )}
      </section>
      <footer className="page-footer">
        <span>
          HeemalScan{' '}
          <span className="footer-version">
            {status?.build.version ?? tr('pengembangan', 'development')}
          </span>
        </span>
        <span>
          {tr(
            'Data tetap berada di lingkungan Anda.',
            'Your data stays in your environment.',
          )}
        </span>
      </footer>
    </AdminLayout>
  )
}
