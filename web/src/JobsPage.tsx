import { useEffect, useRef, useState, type FormEvent } from 'react'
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

type Schema = components['schemas']
type Job = Schema['Job']
type Page = Schema['JobPage']
type Target = Schema['Target']

const labels: Record<Job['status'], [string, string]> = {
  queued: ['Menunggu', 'Queued'],
  running: ['Berjalan', 'Running'],
  completed: ['Selesai', 'Completed'],
  partial: ['Hasil sebagian', 'Partial results'],
  failed: ['Gagal', 'Failed'],
  canceled: ['Dibatalkan', 'Canceled'],
}

function listJobs(cursor?: string, signal?: AbortSignal) {
  const query = new URLSearchParams({ limit: '25' })
  if (cursor) query.set('cursor', cursor)
  return apiRequest<Page>(`jobs?${query}`, { signal })
}

function message(error: unknown, tr: (id: string, en: string) => string) {
  if (error instanceof AuthRequestError && error.status === 404) {
    return tr(
      'Target atau pekerjaan tidak tersedia pada cakupan akun ini.',
      'Target or job is not available in this account scope.',
    )
  }
  return error instanceof AuthRequestError
    ? error.message
    : tr('Antrean tidak dapat dihubungi.', 'Queue could not be reached.')
}

export default function JobsPage() {
  const { lang, tr } = useText()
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
      setError(message(cause, tr))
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
          ? tr('Pekerjaan masuk antrean.', 'Job queued.')
          : job.cancel_requested
            ? tr('Pembatalan diminta.', 'Cancellation requested.')
            : tr('Pekerjaan sudah berakhir.', 'Job has already finished.'),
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
      setError(message(cause, tr))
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
    <AdminLayout page="jobs">
      <h1>{tr('Pekerjaan', 'Jobs')}</h1>
      {access === 'loading' && (
        <p role="status">{tr('Memuat antrean…', 'Loading queue…')}</p>
      )}
      {access === 'login' && (
        <p>
          <a className="account-link" href="/masuk">
            {tr('Masuk', 'Sign in')}
          </a>{' '}
          {tr(
            'untuk melihat pekerjaan pada target Anda.',
            'to view jobs for your targets.',
          )}
        </p>
      )}
      {access === 'inactive' && (
        <p role="status">
          {tr(
            'Antrean tersedia pada dashboard HTTPS dengan PostgreSQL terkonfigurasi.',
            'The queue is available on an HTTPS dashboard with PostgreSQL configured.',
          )}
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
            {tr(
              'Mesin pemindaian belum terhubung. Status di sini menampilkan pengiriman dan penanganan pekerjaan.',
              'No scanning engine is connected yet. Status here shows job dispatch and handling.',
            )}
          </p>
          {canWrite && (
            <section className="settings-card">
              <h2>{tr('Antrekan pekerjaan', 'Queue job')}</h2>
              {!active.length ? (
                <p>
                  {tr(
                    'Belum ada target aktif yang dapat dipilih.',
                    'No active targets are available to select.',
                  )}
                </p>
              ) : (
                <form className="settings-editor" onSubmit={queue}>
                  <label>
                    {tr('Target', 'Target')}
                    <select
                      value={target}
                      required
                      disabled={busy}
                      onChange={(event) => setTarget(event.target.value)}
                    >
                      <option value="">
                        {tr('Pilih target', 'Select target')}
                      </option>
                      {active.map((item) => (
                        <option key={item.id} value={item.id}>
                          {item.name}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label>
                    {tr('Profil', 'Profile')}
                    <select
                      value={profile}
                      disabled={busy}
                      onChange={(event) =>
                        setProfile(
                          event.target.value === 'full' ? 'full' : 'quick',
                        )
                      }
                    >
                      <option value="quick">{tr('Cepat', 'Quick')}</option>
                      <option value="full">{tr('Lengkap', 'Full')}</option>
                    </select>
                  </label>
                  <div>
                    <button
                      type="submit"
                      disabled={busy}
                      className="button button-primary"
                    >
                      {tr('Antrekan', 'Queue')}
                    </button>
                  </div>
                </form>
              )}
            </section>
          )}
          <section className="settings-card">
            <h2>{tr('Riwayat pekerjaan', 'Job history')}</h2>
            <button
              type="button"
              disabled={busy}
              className="button button-secondary"
              onClick={() => void update()}
            >
              {tr('Perbarui daftar', 'Refresh list')}
            </button>
            {!page?.items.length && (
              <p>{tr('Belum ada pekerjaan.', 'No jobs yet.')}</p>
            )}
            {page?.items.map((job) => (
              <article className="settings-audit" key={job.id}>
                <h3>
                  {targets.find((item) => item.id === job.target_id)?.name ??
                    job.target_id}
                </h3>
                <p>
                  {tr(...labels[job.status])} ·{' '}
                  {job.origin === 'offline_schedule'
                    ? tr('Jadwal lokal agent', 'Agent local schedule')
                    : job.origin === 'upload'
                      ? tr('Upload dashboard', 'Dashboard upload')
                      : tr('Antrean pusat', 'Hub queue')}
                  {(job.status === 'queued' || job.status === 'running') &&
                  job.cancel_requested
                    ? tr(' · Pembatalan diminta', ' · Cancellation requested')
                    : ''}
                </p>
                <p>
                  <time dateTime={job.created_at}>
                    {formatDate(job.created_at)}
                  </time>
                  {' · '}
                  {lang === 'en'
                    ? `${job.files_processed.toLocaleString('id-ID')} files checked`
                    : `${job.files_processed.toLocaleString('id-ID')} file diperiksa`}
                  {job.error_code === 'scanner_unavailable'
                    ? tr(
                        ' · Mesin scan belum tersedia',
                        ' · Scanning engine unavailable',
                      )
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
                        void submit(`jobs/${job.id}/cancel`, `cancel/${job.id}`)
                      }
                    >
                      {tr('Minta pembatalan', 'Request cancellation')}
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
                {tr('Muat berikutnya', 'Load more')}
              </button>
            )}
          </section>
        </>
      )}
    </AdminLayout>
  )
}
