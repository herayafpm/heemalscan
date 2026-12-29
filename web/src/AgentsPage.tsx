import { useEffect, useState } from 'react'
import {
  accountAPI,
  apiRequest,
  AuthRequestError,
  type Session,
} from './api/auth'
import type { components } from './api/schema.generated'
import { formatDate } from './formatDate'
import { useText } from './i18n'
import './account.css'
import './settings.css'
import AdminLayout from './AdminLayout'

type AgentPage = components['schemas']['AgentPage']
type EnrollmentToken = components['schemas']['EnrollmentToken']

function listAgents(cursor?: string, signal?: AbortSignal) {
  const query = new URLSearchParams(cursor ? { cursor } : {})
  return apiRequest<AgentPage>(`agents?${query}`, { signal })
}

function message(cause: unknown, tr: (id: string, en: string) => string) {
  return cause instanceof AuthRequestError
    ? cause.message
    : tr(
        'Layanan agent tidak dapat dihubungi.',
        'Agent service could not be reached.',
      )
}

export default function AgentsPage() {
  const { lang, tr } = useText()
  const [session, setSession] = useState<Session>()
  const [page, setPage] = useState<AgentPage>()
  const [token, setToken] = useState<EnrollmentToken>()
  const [revoking, setRevoking] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [access, setAccess] = useState<
    'loading' | 'ready' | 'login' | 'forbidden' | 'inactive'
  >(window.location.protocol === 'https:' ? 'loading' : 'inactive')
  useEffect(() => {
    if (window.location.protocol !== 'https:') return
    const controller = new AbortController()
    void accountAPI
      .session(controller.signal)
      .then(async (actor) => {
        if (actor.role !== 'admin') {
          setAccess('forbidden')
          return
        }
        setPage(await listAgents(undefined, controller.signal))
        setSession(actor)
        setAccess('ready')
      })
      .catch((cause: unknown) => {
        if (controller.signal.aborted) return
        setAccess(
          cause instanceof AuthRequestError && cause.status === 401
            ? 'login'
            : 'inactive',
        )
        if (!(
          cause instanceof AuthRequestError && [401, 404].includes(cause.status)
        ))
          setError(message(cause, tr))
      })
    return () => controller.abort()
  }, [])

  async function issueToken() {
    if (!session) return
    setBusy(true)
    setError('')
    setNotice('')
    setToken(undefined)
    try {
      setToken(
        await apiRequest<EnrollmentToken>('agent-enrollment-tokens', {
          method: 'POST',
          csrf: session.csrf_token,
          body: {},
        }),
      )
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function more() {
    if (!page?.next_cursor) return
    setBusy(true)
    setError('')
    try {
      const moreAgents = await listAgents(page.next_cursor)
      setPage({
        items: [...page.items, ...moreAgents.items],
        next_cursor: moreAgents.next_cursor,
      })
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function refresh() {
    setBusy(true)
    setError('')
    try {
      setPage(await listAgents())
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function revoke(id: string) {
    if (!session) return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await apiRequest<void>(`agents/${encodeURIComponent(id)}/revoke`, {
        method: 'POST',
        csrf: session.csrf_token,
      })
      setPage(await listAgents())
      setRevoking('')
      setNotice(
        tr('Akses agent telah dicabut.', 'Agent access has been revoked.'),
      )
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  return (
    <AdminLayout page="agents">
      <h1>{tr('Server & agent', 'Server & agents')}</h1>
      {access === 'loading' && (
        <p role="status">{tr('Memuat agent…', 'Loading agents…')}</p>
      )}
      {access === 'login' && (
        <p>
          <a href="/masuk" className="account-link">
            {tr('Masuk sebagai administrator', 'Sign in as administrator')}
          </a>{' '}
          {tr('untuk mengelola agent.', 'to manage agents.')}
        </p>
      )}
      {access === 'forbidden' && (
        <p role="status">
          {tr(
            'Halaman ini memerlukan akses administrator.',
            'This page requires administrator access.',
          )}
        </p>
      )}
      {access === 'inactive' && (
        <p role="status">
          {tr(
            'Pengelolaan agent tersedia setelah dashboard HTTPS dan listener agent dikonfigurasi.',
            'Agent management is available after the HTTPS dashboard and agent listener are configured.',
          )}
        </p>
      )}
      {error && (
        <p role="alert" className="settings-error">
          {error}
        </p>
      )}
      {notice && (
        <p role="status" className="settings-notice">
          {notice}
        </p>
      )}
      {access === 'ready' && (
        <>
          <section className="settings-card">
            <h2>{tr('Daftarkan agent', 'Register agent')}</h2>
            <p>
              {tr(
                'Pendaftaran memerlukan lisensi aktif dan slot yang tersedia. Masukkan token sekali pakai melalui stdin dan gunakan kunci publik penerbit tepercaya saat mendaftarkan agent di Linux.',
                'Registration requires an active license and an available slot. Enter the one-time token via stdin and use the trusted issuer public key when registering the agent on Linux.',
              )}
            </p>
            <div className="settings-actions">
              <a href="/lisensi" className="account-link">
                {tr('Lihat lisensi', 'View license')}
              </a>
              <button
                type="button"
                className="button button-primary"
                disabled={busy}
                onClick={() => void issueToken()}
              >
                {tr('Buat token', 'Create token')}
              </button>
              <button
                type="button"
                className="button button-secondary"
                disabled={busy}
                onClick={() => window.location.reload()}
              >
                {tr('Perbarui daftar', 'Refresh list')}
              </button>
            </div>
            {token && (
              <div className="settings-editor">
                <p>
                  {lang === 'en'
                    ? `This token is shown here until you close it. Expires ${formatDate(token.expires_at)}.`
                    : `Token ini ditampilkan di sini sampai Anda menutupnya. Kedaluwarsa ${formatDate(token.expires_at)}.`}
                </p>
                <label>
                  {tr('Token pendaftaran', 'Enrollment token')}
                  <input
                    readOnly
                    value={token.token}
                    autoComplete="off"
                    placeholder={tr(
                      'Token pendaftaran agent',
                      'Agent enrollment token',
                    )}
                    onFocus={(event) => event.currentTarget.select()}
                  />
                </label>
                <button
                  type="button"
                  className="button button-secondary"
                  onClick={() => setToken(undefined)}
                >
                  {tr('Tutup token', 'Close token')}
                </button>
              </div>
            )}
          </section>
          <section className="settings-card">
            <h2>{tr('Agent terdaftar', 'Registered agents')}</h2>
            <button
              className="button button-secondary"
              type="button"
              disabled={busy}
              onClick={() => void refresh()}
            >
              {tr('Muat ulang', 'Reload')}
            </button>
            {!page?.items.length && (
              <p>
                {tr('Belum ada agent terdaftar.', 'No agents registered yet.')}
              </p>
            )}
            {page?.items.map((item) => (
              <article key={item.id} className="settings-audit">
                <h3>{item.name}</h3>
                <p>
                  {item.id} · {item.version}
                </p>
                <p>
                  {item.revoked_at
                    ? tr('Akses dicabut', 'Access revoked')
                    : item.last_heartbeat_at
                      ? lang === 'en'
                        ? `Last heartbeat ${formatDate(item.last_heartbeat_at)}`
                        : `Heartbeat terakhir ${formatDate(item.last_heartbeat_at)}`
                      : tr(
                          'Menunggu heartbeat pertama',
                          'Waiting for first heartbeat',
                        )}
                  {!item.revoked_at && item.health === 'degraded'
                    ? tr(' · Gangguan dilaporkan', ' · Degradation reported')
                    : ''}
                  {!item.revoked_at && item.health === 'stale'
                    ? tr(' · Terlambat melapor', ' · Reporting late')
                    : ''}
                </p>
                {!item.revoked_at && (
                  <p>
                    {lang === 'en'
                      ? `${item.queued_scans.toLocaleString('id-ID')} scans waiting at the hub`
                      : `${item.queued_scans.toLocaleString('id-ID')} scan menunggu di pusat`}
                    {item.metrics?.local_backlog !== undefined &&
                      (lang === 'en'
                        ? ` · ${item.metrics.local_backlog.toLocaleString('id-ID')} pending reports on the agent`
                        : ` · ${item.metrics.local_backlog.toLocaleString('id-ID')} laporan tertunda di agent`)}
                    {item.metrics?.cpu_percent !== undefined &&
                      ` · CPU ${item.metrics.cpu_percent}%`}
                    {item.metrics?.memory_used_percent !== undefined &&
                      ` · RAM ${item.metrics.memory_used_percent}%`}
                    {item.metrics?.disk_free_bytes !== undefined &&
                      (lang === 'en'
                        ? ` · Free queue disk ${(item.metrics.disk_free_bytes / 1073741824).toLocaleString('id-ID', { maximumFractionDigits: 2 })} GiB`
                        : ` · Disk antrean bebas ${(item.metrics.disk_free_bytes / 1073741824).toLocaleString('id-ID', { maximumFractionDigits: 2 })} GiB`)}
                  </p>
                )}
                {!item.revoked_at &&
                  (revoking === item.id ? (
                    <>
                      <p>
                        {tr(
                          'Agent ini akan kehilangan akses ke pusat. Pendaftaran ulang memerlukan token baru.',
                          'This agent will lose access to the hub. Re-registering requires a new token.',
                        )}
                      </p>
                      <div className="settings-actions">
                        <button
                          type="button"
                          className="button button-primary"
                          disabled={busy}
                          onClick={() => void revoke(item.id)}
                        >
                          {tr('Cabut akses', 'Revoke access')}
                        </button>
                        <button
                          type="button"
                          className="button button-secondary"
                          disabled={busy}
                          onClick={() => setRevoking('')}
                        >
                          {tr('Batal', 'Cancel')}
                        </button>
                      </div>
                    </>
                  ) : (
                    <button
                      type="button"
                      className="button button-secondary"
                      disabled={busy}
                      onClick={() => setRevoking(item.id)}
                    >
                      {tr('Kelola pencabutan', 'Manage revocation')}
                    </button>
                  ))}
              </article>
            ))}
            {page?.next_cursor && (
              <button
                type="button"
                className="button button-secondary"
                disabled={busy}
                onClick={() => void more()}
              >
                {tr('Muat agent berikutnya', 'Load more agents')}
              </button>
            )}
          </section>
        </>
      )}
    </AdminLayout>
  )
}
