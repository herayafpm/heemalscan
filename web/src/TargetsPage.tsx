import { useEffect, useRef, useState, type FormEvent } from 'react'
import {
  accountAPI,
  apiRequest,
  AuthRequestError,
  type Session,
} from './api/auth'
import type { components } from './api/schema.generated'
import './account.css'
import './settings.css'

type Schema = components['schemas']
type TargetPage = Schema['TargetPage']
type TargetInput = Schema['TargetCreate']

const statusLabels: Record<Schema['Target']['status'], string> = {
  pending: 'Menunggu persetujuan di server',
  active: 'Aktif',
  disabled: 'Nonaktif',
}

const reasons: Record<Schema['TargetValidationReason'], string> = {
  path_unavailable: 'Direktori tidak dapat dibuka dengan aman.',
  access_denied: 'UID worker memerlukan izin baca dan masuk ke direktori.',
  sandbox_unavailable: 'Sandbox Linux tidak dapat dijalankan.',
  disk_limit: 'Ruang disk di bawah batas cadangan.',
  worker_limit: 'Worker mencapai batas waktu atau memori.',
}

function listTargets(cursor?: string, signal?: AbortSignal) {
  const query = new URLSearchParams(cursor ? { cursor } : {})
  return apiRequest<TargetPage>(`targets?${query}`, { signal })
}

async function listAgents(signal: AbortSignal) {
  const items: Schema['AgentPage']['items'] = []
  let cursor: string | undefined
  do {
    const query = new URLSearchParams({ limit: '100' })
    if (cursor) query.set('cursor', cursor)
    const page = await apiRequest<Schema['AgentPage']>(`agents?${query}`, {
      signal,
    })
    items.push(...page.items.filter((item) => !item.revoked_at))
    cursor = page.next_cursor
  } while (cursor)
  return items
}

function message(cause: unknown) {
  return cause instanceof AuthRequestError
    ? cause.message
    : 'Layanan target tidak dapat dihubungi.'
}

export default function TargetsPage() {
  const [session, setSession] = useState<Session>()
  const [agents, setAgents] = useState<Schema['AgentPage']['items']>()
  const [page, setPage] = useState<TargetPage>()
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [access, setAccess] = useState<
    'loading' | 'ready' | 'login' | 'inactive'
  >(window.location.protocol === 'https:' ? 'loading' : 'inactive')
  const request = useRef<{ payload: string; key: string } | undefined>(
    undefined,
  )

  useEffect(() => {
    if (window.location.protocol !== 'https:') return
    const controller = new AbortController()
    const { signal } = controller
    void accountAPI
      .session(signal)
      .then(async (actor) => {
        const first = await listTargets(undefined, signal)
        setPage(first)
        setSession(actor)
        setAccess('ready')
        if (actor.role === 'admin') {
          try {
            setAgents(await listAgents(signal))
          } catch (cause) {
            if (!signal.aborted) setError(message(cause))
          }
        }
      })
      .catch((cause: unknown) => {
        if (signal.aborted) return
        const login = cause instanceof AuthRequestError && cause.status === 401
        setAccess(login ? 'login' : 'inactive')
        if (!login) setError(message(cause))
      })
    return () => controller.abort()
  }, [])

  async function update(cursor?: string) {
    setBusy(true)
    setError('')
    try {
      const next = await listTargets(cursor)
      setPage((current) =>
        cursor && current
          ? { ...next, items: [...current.items, ...next.items] }
          : next,
      )
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (session?.role !== 'admin') return
    const form = event.currentTarget
    const fields = new FormData(form)
    const body: TargetInput = {
      name: String(fields.get('name')),
      agent_id: String(fields.get('agent')),
      kind: fields.get('kind') === 'project' ? 'project' : 'directory',
      root_path: String(fields.get('root')),
    }
    const payload = JSON.stringify(body)
    if (request.current?.payload !== payload) {
      request.current = { payload, key: crypto.randomUUID() }
    }
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const target = await apiRequest<Schema['Target']>('targets', {
        method: 'POST',
        body,
        csrf: session.csrf_token,
        idempotency: request.current.key,
      })
      setNotice(
        `Target ${target.id} terdaftar. Jalankan approve-target di server dengan UUID dan path yang sama.`,
      )
      request.current = undefined
      form.reset()
      await update()
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  async function disable(id: string) {
    if (session?.role !== 'admin') return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await apiRequest<void>(`targets/${id}/disable`, {
        method: 'POST',
        csrf: session.csrf_token,
      })
      setConfirm('')
      setNotice(
        'Target dinonaktifkan. Pekerjaan yang menunggu atau berjalan ditandai untuk dibatalkan.',
      )
      await update()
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
        <a href="/pekerjaan" className="account-link">
          Pekerjaan
        </a>
      </header>
      <main className="settings-main">
        <h1>Target pemindaian</h1>
        {access === 'loading' && <p role="status">Memuat target…</p>}
        {access === 'login' && (
          <p>
            <a href="/masuk" className="account-link">
              Masuk
            </a>{' '}
            untuk melihat target.
          </p>
        )}
        {access === 'inactive' && (
          <p role="status">
            Pengelolaan target memerlukan dashboard HTTPS dan database aktif.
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
        {access === 'ready' && session?.role === 'admin' && (
          <section className="settings-card">
            <h2>Daftarkan target</h2>
            {agents?.length ? (
              <form
                className="settings-editor"
                onSubmit={(event) => void create(event)}
              >
                <label>
                  Nama target
                  <input name="name" required maxLength={128} />
                </label>
                <label>
                  Server
                  <select name="agent" required defaultValue="">
                    <option disabled value="">
                      Pilih server
                    </option>
                    {agents.map((agent) => (
                      <option key={agent.id} value={agent.id}>
                        {agent.name} · {agent.id}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  Jenis
                  <select name="kind">
                    <option value="directory">Direktori</option>
                    <option value="project">Proyek</option>
                  </select>
                </label>
                <label>
                  Direktori absolut di server
                  <input
                    name="root"
                    required
                    maxLength={4096}
                    placeholder="/srv/proyek"
                  />
                </label>
                <button
                  className="button button-primary"
                  type="submit"
                  disabled={busy}
                >
                  Daftarkan
                </button>
              </form>
            ) : (
              <p>
                <a href="/server" className="account-link">
                  Kelola agent Linux
                </a>{' '}
                sebelum mendaftarkan target.
              </p>
            )}
          </section>
        )}
        {access === 'ready' && (
          <section className="settings-card">
            <h2>Daftar target</h2>
            <button
              className="button button-secondary"
              type="button"
              disabled={busy}
              onClick={() => void update()}
            >
              Muat ulang status
            </button>
            {!page?.items.length && (
              <p>Belum ada target pada cakupan akun ini.</p>
            )}
            {page?.items.map((item) => (
              <article className="settings-audit" key={item.id}>
                <h3>{item.name}</h3>
                <p>
                  {statusLabels[item.status]} · <code>{item.id}</code>
                </p>
                {item.agent_id && (
                  <p>
                    Server{' '}
                    {agents?.find((agent) => agent.id === item.agent_id)
                      ?.name ?? item.agent_id}
                  </p>
                )}
                {item.root_path && (
                  <p>
                    <code>{item.root_path}</code>
                  </p>
                )}
                {item.status === 'pending' && item.validation_reason && (
                  <p>{reasons[item.validation_reason]}</p>
                )}
                {(item.kind === 'project' || item.kind === 'directory') && (
                  <p>
                    <a
                      className="account-link"
                      href={`/inventaris?target=${encodeURIComponent(item.id)}`}
                    >
                      Buka inventaris
                    </a>
                    {' · '}
                    <a
                      className="account-link"
                      href={`/kerentanan?target=${encodeURIComponent(item.id)}`}
                    >
                      Buka kerentanan
                    </a>
                  </p>
                )}
                {session?.role === 'admin' &&
                  item.status !== 'disabled' &&
                  item.kind !== 'dashboard_upload' && (
                    <div className="settings-actions">
                      {confirm === item.id ? (
                        <>
                          <p>
                            Nonaktifkan target ini dan batalkan pekerjaannya?
                          </p>
                          <button
                            className="button button-primary"
                            type="button"
                            disabled={busy}
                            onClick={() => void disable(item.id)}
                          >
                            Ya, nonaktifkan
                          </button>
                          <button
                            className="button button-secondary"
                            type="button"
                            disabled={busy}
                            onClick={() => setConfirm('')}
                          >
                            Kembali
                          </button>
                        </>
                      ) : (
                        <button
                          className="button button-secondary"
                          type="button"
                          disabled={busy}
                          onClick={() => setConfirm(item.id)}
                        >
                          Nonaktifkan
                        </button>
                      )}
                    </div>
                  )}
              </article>
            ))}
            {page?.next_cursor && (
              <button
                className="button button-secondary"
                type="button"
                disabled={busy}
                onClick={() => void update(page.next_cursor)}
              >
                Muat target lainnya
              </button>
            )}
          </section>
        )}
      </main>
    </div>
  )
}
