import { useEffect, useRef, useState, type FormEvent } from 'react'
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

type Schema = components['schemas']
type Job = Schema['Job']
type Page = Schema['JobPage']
type Target = Schema['Target']

const labels: Record<Job['status'], string> = {
  queued: 'Menunggu',
  running: 'Berjalan',
  completed: 'Selesai',
  partial: 'Hasil sebagian',
  failed: 'Gagal',
  canceled: 'Dibatalkan',
}

function listJobs(cursor?: string, signal?: AbortSignal) {
  const query = new URLSearchParams({ limit: '25' })
  if (cursor) query.set('cursor', cursor)
  return apiRequest<Page>(`jobs?${query}`, { signal })
}

function message(error: unknown) {
  if (error instanceof AuthRequestError && error.status === 404) {
    return 'Target atau pekerjaan tidak tersedia pada cakupan akun ini.'
  }
  return error instanceof AuthRequestError
    ? error.message
    : 'Antrean tidak dapat dihubungi.'
}

export default function JobsPage() {
  const [session, setSession] = useState<Session>()
  const [targets, setTargets] = useState<Target[]>([])
  const [page, setPage] = useState<Page>()
  const [target, setTarget] = useState('')
  const [profile, setProfile] = useState<Schema['Profile']>('quick')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [access, setAccess] = useState<
    'loading' | 'ready' | 'login' | 'inactive'
  >(window.location.protocol === 'https:' ? 'loading' : 'inactive')
  const keys = useRef(new Map<string, string>())

  useEffect(() => {
    if (window.location.protocol !== 'https:') return
    const controller = new AbortController()
    const { signal } = controller
    void accountAPI
      .session(signal)
      .then(async (actor) => {
        const [jobs, assets] = await Promise.all([
          listJobs(undefined, signal),
          apiRequest<Schema['TargetPage']>('targets?limit=100', { signal }),
        ])
        setSession(actor)
        setTargets(assets.items)
        setPage(jobs)
        setAccess('ready')
      })
      .catch((cause) => {
        if (signal.aborted) return
        setAccess(
          cause instanceof AuthRequestError && cause.status === 401
            ? 'login'
            : 'inactive',
        )
      })
    return () => controller.abort()
  }, [])

  async function update(cursor?: string) {
    setBusy(true)
    setError('')
    try {
      const next = await listJobs(cursor)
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

  async function submit(path: string, operation: string, body?: object) {
    if (!session || busy) return
    setBusy(true)
    setError('')
    setNotice('')
    const key = keys.current.get(operation) ?? crypto.randomUUID()
    keys.current.set(operation, key)
    try {
      const job = await apiRequest<Job>(path, {
        method: 'POST',
        csrf: session.csrf_token,
        idempotency: key,
        body,
      })
      keys.current.delete(operation)
      setNotice(
        body
          ? 'Pekerjaan masuk antrean.'
          : job.cancel_requested
            ? 'Pembatalan diminta.'
            : 'Pekerjaan sudah berakhir.',
      )
      setPage(await listJobs())
    } catch (cause) {
      if (
        cause instanceof AuthRequestError &&
        cause.status >= 400 &&
        cause.status < 500
      ) {
        keys.current.delete(operation)
      }
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  function queue(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (target)
      void submit('scans', `scan/${target}/${profile}`, {
        target_id: target,
        profile,
      })
  }

  const active = targets.filter(
    (target) =>
      target.status === 'active' && target.kind !== 'dashboard_upload',
  )
  const canWrite = session?.role === 'admin' || session?.role === 'operator'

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
        <h1>Pekerjaan</h1>
        {access === 'loading' && <p role="status">Memuat antrean…</p>}
        {access === 'login' && (
          <p>
            <a className="account-link" href="/masuk">
              Masuk
            </a>{' '}
            untuk melihat pekerjaan pada target Anda.
          </p>
        )}
        {access === 'inactive' && (
          <p role="status">
            Antrean tersedia pada dashboard HTTPS dengan PostgreSQL
            terkonfigurasi.
          </p>
        )}
        {error && (
          <p className="settings-error" role="alert">
            {error}
          </p>
        )}
        {notice && (
          <p className="settings-notice" role="status">
            {notice}
          </p>
        )}
        {access === 'ready' && (
          <>
            <p>
              Mesin pemindaian belum terhubung. Status di sini menampilkan
              pengiriman dan penanganan pekerjaan.
            </p>
            {canWrite && (
              <section className="settings-card">
                <h2>Antrekan pekerjaan</h2>
                {!active.length ? (
                  <p>Belum ada target aktif yang dapat dipilih.</p>
                ) : (
                  <form className="settings-editor" onSubmit={queue}>
                    <label>
                      Target
                      <select
                        value={target}
                        required
                        disabled={busy}
                        onChange={(event) => setTarget(event.target.value)}
                      >
                        <option value="">Pilih target</option>
                        {active.map((item) => (
                          <option key={item.id} value={item.id}>
                            {item.name}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Profil
                      <select
                        value={profile}
                        disabled={busy}
                        onChange={(event) =>
                          setProfile(
                            event.target.value === 'full' ? 'full' : 'quick',
                          )
                        }
                      >
                        <option value="quick">Cepat</option>
                        <option value="full">Lengkap</option>
                      </select>
                    </label>
                    <div>
                      <button
                        type="submit"
                        disabled={busy}
                        className="button button-primary"
                      >
                        Antrekan
                      </button>
                    </div>
                  </form>
                )}
              </section>
            )}
            <section className="settings-card">
              <h2>Riwayat pekerjaan</h2>
              <button
                type="button"
                disabled={busy}
                className="button button-secondary"
                onClick={() => void update()}
              >
                Perbarui daftar
              </button>
              {!page?.items.length && <p>Belum ada pekerjaan.</p>}
              {page?.items.map((job) => (
                <article className="settings-audit" key={job.id}>
                  <h3>
                    {targets.find((item) => item.id === job.target_id)?.name ??
                      job.target_id}
                  </h3>
                  <p>
                    {labels[job.status]} ·{' '}
                    {job.origin === 'offline_schedule'
                      ? 'Jadwal lokal agent'
                      : job.origin === 'upload'
                        ? 'Upload dashboard'
                        : 'Antrean pusat'}
                    {(job.status === 'queued' || job.status === 'running') &&
                    job.cancel_requested
                      ? ' · Pembatalan diminta'
                      : ''}
                  </p>
                  <p>
                    <time dateTime={job.created_at}>
                      {formatDate(job.created_at)}
                    </time>
                    {' · '}
                    {job.files_processed.toLocaleString('id-ID')} file diperiksa
                    {job.error_code === 'scanner_unavailable'
                      ? ' · Mesin scan belum tersedia'
                      : job.error_code
                        ? ` · ${job.error_code}`
                        : ''}
                  </p>
                  {canWrite &&
                    !job.cancel_requested &&
                    (job.status === 'queued' || job.status === 'running') && (
                      <button
                        type="button"
                        disabled={busy}
                        className="button button-secondary"
                        onClick={() =>
                          void submit(
                            `jobs/${job.id}/cancel`,
                            `cancel/${job.id}`,
                          )
                        }
                      >
                        Minta pembatalan
                      </button>
                    )}
                </article>
              ))}
              {page?.next_cursor && (
                <button
                  type="button"
                  disabled={busy}
                  className="button button-secondary"
                  onClick={() => void update(page.next_cursor)}
                >
                  Muat berikutnya
                </button>
              )}
            </section>
          </>
        )}
      </main>
    </div>
  )
}
