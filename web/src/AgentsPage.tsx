import { useEffect, useState } from 'react'
import {
  accountAPI,
  apiRequest,
  AuthRequestError,
  type Session,
} from './api/auth'
import type { components } from './api/schema.generated'
import { formatDate } from './formatDate'
import './account.css'
import './settings.css'

type AgentPage = components['schemas']['AgentPage']
type EnrollmentToken = components['schemas']['EnrollmentToken']

function listAgents(cursor?: string, signal?: AbortSignal) {
  const query = new URLSearchParams(cursor ? { cursor } : {})
  return apiRequest<AgentPage>(`agents?${query}`, { signal })
}

function message(cause: unknown) {
  return cause instanceof AuthRequestError
    ? cause.message
    : 'Layanan agent tidak dapat dihubungi.'
}

export default function AgentsPage() {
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
          setError(message(cause))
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
      setError(message(cause))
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
      setError(message(cause))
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
      setError(message(cause))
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
      setNotice('Akses agent telah dicabut.')
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="account-shell">
      <header className="account-header">
        <a href="/" className="account-brand">
          HeemalScan
        </a>
        <a href="/masuk" className="account-link">
          Akun
        </a>
      </header>
      <main className="settings-main">
        <h1>Server &amp; agent</h1>
        {access === 'loading' && <p role="status">Memuat agent…</p>}
        {access === 'login' && (
          <p>
            <a href="/masuk" className="account-link">
              Masuk sebagai administrator
            </a>{' '}
            untuk mengelola agent.
          </p>
        )}
        {access === 'forbidden' && (
          <p role="status">Halaman ini memerlukan akses administrator.</p>
        )}
        {access === 'inactive' && (
          <p role="status">
            Pengelolaan agent tersedia setelah dashboard HTTPS dan listener
            agent dikonfigurasi.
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
              <h2>Daftarkan agent</h2>
              <p>
                Pendaftaran memerlukan lisensi aktif dan slot yang tersedia.
                Masukkan token sekali pakai melalui stdin dan gunakan kunci
                publik penerbit tepercaya saat mendaftarkan agent di Linux.
              </p>
              <div className="settings-actions">
                <a href="/lisensi" className="account-link">
                  Lihat lisensi
                </a>
                <button
                  type="button"
                  className="button button-primary"
                  disabled={busy}
                  onClick={() => void issueToken()}
                >
                  Buat token
                </button>
                <button
                  type="button"
                  className="button button-secondary"
                  disabled={busy}
                  onClick={() => window.location.reload()}
                >
                  Perbarui daftar
                </button>
              </div>
              {token && (
                <div className="settings-editor">
                  <p>
                    Token ini ditampilkan di sini sampai Anda menutupnya.
                    Kedaluwarsa {formatDate(token.expires_at)}.
                  </p>
                  <label>
                    Token pendaftaran
                    <input
                      readOnly
                      value={token.token}
                      autoComplete="off"
                      onFocus={(event) => event.currentTarget.select()}
                    />
                  </label>
                  <button
                    type="button"
                    className="button button-secondary"
                    onClick={() => setToken(undefined)}
                  >
                    Tutup token
                  </button>
                </div>
              )}
            </section>
            <section className="settings-card">
              <h2>Agent terdaftar</h2>
              <button
                className="button button-secondary"
                type="button"
                disabled={busy}
                onClick={() => void refresh()}
              >
                Muat ulang
              </button>
              {!page?.items.length && <p>Belum ada agent terdaftar.</p>}
              {page?.items.map((item) => (
                <article key={item.id} className="settings-audit">
                  <h3>{item.name}</h3>
                  <p>
                    {item.id} · {item.version}
                  </p>
                  <p>
                    {item.revoked_at
                      ? 'Akses dicabut'
                      : item.last_heartbeat_at
                        ? `Heartbeat terakhir ${formatDate(item.last_heartbeat_at)}`
                        : 'Menunggu heartbeat pertama'}
                    {!item.revoked_at && item.health === 'degraded'
                      ? ' · Gangguan dilaporkan'
                      : ''}
                    {!item.revoked_at && item.health === 'stale'
                      ? ' · Terlambat melapor'
                      : ''}
                  </p>
                  {!item.revoked_at && (
                    <p>
                      {item.queued_scans.toLocaleString('id-ID')} scan menunggu
                      di pusat
                      {item.metrics?.local_backlog !== undefined &&
                        ` · ${item.metrics.local_backlog.toLocaleString('id-ID')} laporan tertunda di agent`}
                      {item.metrics?.cpu_percent !== undefined &&
                        ` · CPU ${item.metrics.cpu_percent}%`}
                      {item.metrics?.memory_used_percent !== undefined &&
                        ` · RAM ${item.metrics.memory_used_percent}%`}
                      {item.metrics?.disk_free_bytes !== undefined &&
                        ` · Disk antrean bebas ${(item.metrics.disk_free_bytes / 1073741824).toLocaleString('id-ID', { maximumFractionDigits: 2 })} GiB`}
                    </p>
                  )}
                  {!item.revoked_at &&
                    (revoking === item.id ? (
                      <>
                        <p>
                          Agent ini akan kehilangan akses ke pusat. Pendaftaran
                          ulang memerlukan token baru.
                        </p>
                        <div className="settings-actions">
                          <button
                            type="button"
                            className="button button-primary"
                            disabled={busy}
                            onClick={() => void revoke(item.id)}
                          >
                            Cabut akses
                          </button>
                          <button
                            type="button"
                            className="button button-secondary"
                            disabled={busy}
                            onClick={() => setRevoking('')}
                          >
                            Batal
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
                        Kelola pencabutan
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
                  Muat agent berikutnya
                </button>
              )}
            </section>
          </>
        )}
      </main>
    </div>
  )
}
