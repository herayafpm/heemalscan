import { useEffect, useRef, useState, type FormEvent } from 'react'
import {
  accountAPI,
  apiRequest,
  AuthRequestError,
  type Session,
} from './api/auth'
import type { components } from './api/schema.generated'
import { useText } from './i18n'
import './account.css'
import './settings.css'
import AdminLayout from './AdminLayout'

type Schema = components['schemas']
type TargetPage = Schema['TargetPage']
type TargetInput = Schema['TargetCreate']

const statusLabels: Record<Schema['Target']['status'], [string, string]> = {
  pending: ['Menunggu persetujuan di server', 'Waiting for approval on server'],
  active: ['Aktif', 'Active'],
  disabled: ['Nonaktif', 'Disabled'],
}

const reasons: Record<Schema['TargetValidationReason'], [string, string]> = {
  path_unavailable: [
    'Direktori tidak dapat dibuka dengan aman.',
    'Directory cannot be opened safely.',
  ],
  access_denied: [
    'UID worker memerlukan izin baca dan masuk ke direktori.',
    'The worker UID needs read and traverse permissions on the directory.',
  ],
  sandbox_unavailable: [
    'Sandbox Linux tidak dapat dijalankan.',
    'The Linux sandbox could not be started.',
  ],
  disk_limit: [
    'Ruang disk di bawah batas cadangan.',
    'Disk space is below the reserve threshold.',
  ],
  worker_limit: [
    'Worker mencapai batas waktu atau memori.',
    'The worker hit its time or memory limit.',
  ],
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

function message(cause: unknown, tr: (id: string, en: string) => string) {
  return cause instanceof AuthRequestError
    ? cause.message
    : tr(
        'Layanan target tidak dapat dihubungi.',
        'Target service could not be reached.',
      )
}

export default function TargetsPage() {
  const { tr } = useText()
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
            if (!signal.aborted) setError(message(cause, tr))
          }
        }
      })
      .catch((cause: unknown) => {
        if (signal.aborted) return
        const login = cause instanceof AuthRequestError && cause.status === 401
        setAccess(login ? 'login' : 'inactive')
        if (!login) setError(message(cause, tr))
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
      setError(message(cause, tr))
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
        tr(
          `Target ${target.id} terdaftar. Jalankan approve-target di server dengan UUID dan path yang sama.`,
          `Target ${target.id} registered. Run approve-target on the server with the same UUID and path.`,
        ),
      )
      request.current = undefined
      form.reset()
      await update()
    } catch (cause) {
      setError(message(cause, tr))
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
        tr(
          'Target dinonaktifkan. Pekerjaan yang menunggu atau berjalan ditandai untuk dibatalkan.',
          'Target disabled. Pending or running jobs are marked for cancellation.',
        ),
      )
      await update()
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  return (
    <AdminLayout page="targets">
      <h1>{tr('Target pemindaian', 'Scan targets')}</h1>
      {access === 'loading' && (
        <p role="status">{tr('Memuat target…', 'Loading targets…')}</p>
      )}
      {access === 'login' && (
        <p>
          <a href="/masuk" className="account-link">
            {tr('Masuk', 'Sign in')}
          </a>{' '}
          {tr('untuk melihat target.', 'to view targets.')}
        </p>
      )}
      {access === 'inactive' && (
        <p role="status">
          {tr(
            'Pengelolaan target memerlukan dashboard HTTPS dan database aktif.',
            'Target management requires an HTTPS dashboard and an active database.',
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
      {access === 'ready' && session?.role === 'admin' && (
        <section className="settings-card">
          <h2>{tr('Daftarkan target', 'Register target')}</h2>
          {agents?.length ? (
            <form
              className="settings-editor"
              onSubmit={(event) => void create(event)}
            >
              <label>
                {tr('Nama target', 'Target name')}
                <input
                  name="name"
                  required
                  maxLength={128}
                  placeholder={tr('contoh: Proyek utama', 'e.g. Main project')}
                />
              </label>
              <label>
                {tr('Server', 'Server')}
                <select name="agent" required defaultValue="">
                  <option disabled value="">
                    {tr('Pilih server', 'Select server')}
                  </option>
                  {agents.map((agent) => (
                    <option key={agent.id} value={agent.id}>
                      {agent.name} · {agent.id}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                {tr('Jenis', 'Type')}
                <select name="kind">
                  <option value="directory">
                    {tr('Direktori', 'Directory')}
                  </option>
                  <option value="project">{tr('Proyek', 'Project')}</option>
                </select>
              </label>
              <label>
                {tr(
                  'Direktori absolut di server',
                  'Absolute directory on server',
                )}
                <input
                  name="root"
                  required
                  maxLength={4096}
                  placeholder={tr('/srv/proyek', '/srv/project')}
                />
              </label>
              <button
                className="button button-primary"
                type="submit"
                disabled={busy}
              >
                {tr('Daftarkan', 'Register')}
              </button>
            </form>
          ) : (
            <p>
              <a href="/server" className="account-link">
                {tr('Kelola agent Linux', 'Manage Linux agents')}
              </a>{' '}
              {tr(
                'sebelum mendaftarkan target.',
                'before registering a target.',
              )}
            </p>
          )}
        </section>
      )}
      {access === 'ready' && (
        <section className="settings-card">
          <h2>{tr('Daftar target', 'Target list')}</h2>
          <button
            className="button button-secondary"
            type="button"
            disabled={busy}
            onClick={() => void update()}
          >
            {tr('Muat ulang status', 'Reload status')}
          </button>
          {!page?.items.length && (
            <p>
              {tr(
                'Belum ada target pada cakupan akun ini.',
                'No targets in this account scope yet.',
              )}
            </p>
          )}
          {page?.items.map((item) => (
            <article className="settings-audit" key={item.id}>
              <h3>{item.name}</h3>
              <p>
                {tr(...statusLabels[item.status])} · <code>{item.id}</code>
              </p>
              {item.agent_id && (
                <p>
                  {tr('Server', 'Server')}{' '}
                  {agents?.find((agent) => agent.id === item.agent_id)?.name ??
                    item.agent_id}
                </p>
              )}
              {item.root_path && (
                <p>
                  <code>{item.root_path}</code>
                </p>
              )}
              {item.status === 'pending' && item.validation_reason && (
                <p>{tr(...reasons[item.validation_reason])}</p>
              )}
              {(item.kind === 'project' || item.kind === 'directory') && (
                <p>
                  <a
                    className="account-link"
                    href={`/inventaris?target=${encodeURIComponent(item.id)}`}
                  >
                    {tr('Buka inventaris', 'Open inventory')}
                  </a>
                  {' · '}
                  <a
                    className="account-link"
                    href={`/kerentanan?target=${encodeURIComponent(item.id)}`}
                  >
                    {tr('Buka kerentanan', 'Open vulnerabilities')}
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
                          {tr(
                            'Nonaktifkan target ini dan batalkan pekerjaannya?',
                            'Disable this target and cancel its jobs?',
                          )}
                        </p>
                        <button
                          className="button button-primary"
                          type="button"
                          disabled={busy}
                          onClick={() => void disable(item.id)}
                        >
                          {tr('Ya, nonaktifkan', 'Yes, disable')}
                        </button>
                        <button
                          className="button button-secondary"
                          type="button"
                          disabled={busy}
                          onClick={() => setConfirm('')}
                        >
                          {tr('Kembali', 'Back')}
                        </button>
                      </>
                    ) : (
                      <button
                        className="button button-secondary"
                        type="button"
                        disabled={busy}
                        onClick={() => setConfirm(item.id)}
                      >
                        {tr('Nonaktifkan', 'Disable')}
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
              {tr('Muat target lainnya', 'Load more targets')}
            </button>
          )}
        </section>
      )}
    </AdminLayout>
  )
}
