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
type Item = Schema['QuarantineItem']
type Action = Schema['QuarantineAction']['action']
type Page = Schema['QuarantinePage']
type Whitelist = Schema['WhitelistPage']

const itemStatus: Record<Item['status'], string> = {
  quarantined: 'Dikarantina',
  restored: 'Dipulihkan',
  deleted: 'Salinan karantina dihapus',
  partial: 'Perlu pemeriksaan manual',
}
const actionNames: Record<Action, string> = {
  restore: 'Pulihkan sekali',
  restore_with_whitelist: 'Pulihkan dan masukkan ke whitelist',
  delete: 'Hapus permanen',
}
const actionStatus: Record<Schema['QuarantineActionAck']['status'], string> = {
  pending: 'Menunggu agent',
  running: 'Dikerjakan agent',
  succeeded: 'Berhasil',
  partial: 'Perlu pemeriksaan manual',
  failed: 'Gagal',
}
const actionErrors: Record<string, string> = {
  destination_conflict: 'Jalur asal sudah terisi.',
  scope_changed: 'Jalur asal berubah sejak karantina.',
  scope_denied: 'Cakupan lokal agent berubah.',
  restored_path_unconfirmed: 'Agent belum dapat memastikan keadaan jalur asal.',
  vault_verification_failed: 'Integritas salinan karantina gagal diverifikasi.',
  disk_limit: 'Ruang disk di jalur asal belum mencukupi.',
  whitelist_expired: 'Masa berlaku pengecualian sudah habis.',
  authorization_changed: 'Izin pengaju tindakan sudah berubah.',
}

function list<T>(resource: string, cursor?: string, signal?: AbortSignal) {
  return apiRequest<T>(
    cursor ? `${resource}?cursor=${encodeURIComponent(cursor)}` : resource,
    { signal },
  )
}

function append<T>(
  prior: { items: T[] },
  result: { items: T[]; next_cursor?: string },
) {
  return { ...result, items: [...prior.items, ...result.items] }
}

function message(error: unknown) {
  return error instanceof AuthRequestError
    ? error.message
    : 'Layanan karantina tidak dapat dihubungi.'
}

export default function QuarantinePage() {
  const [session, setSession] = useState<Session>()
  const [page, setPage] = useState<Page>()
  const [whitelist, setWhitelist] = useState<Whitelist>()
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const [needsLogin, setNeedsLogin] = useState(false)
  const [editor, setEditor] = useState<{ item: string; action: Action }>()
  const [revoking, setRevoking] = useState('')
  const lastSubmission = useRef<{ payload: string; key: string }>(undefined)

  useEffect(() => {
    if (window.location.protocol !== 'https:') return
    const controller = new AbortController()
    const { signal } = controller
    void accountAPI
      .session(signal)
      .then(async (actor) => {
        const [items, allowed] = await Promise.all([
          list<Page>('quarantine', undefined, signal),
          list<Whitelist>('whitelist', undefined, signal),
        ])
        if (signal.aborted) return
        setSession(actor)
        setPage(items)
        setWhitelist(allowed)
      })
      .catch((cause: unknown) => {
        if (signal.aborted) return
        if (cause instanceof AuthRequestError && cause.status === 401)
          setNeedsLogin(true)
        else setError(message(cause))
      })
    return () => controller.abort()
  }, [])

  async function refresh() {
    const [items, allowed] = await Promise.all([
      list<Page>('quarantine'),
      list<Whitelist>('whitelist'),
    ])
    setPage(items)
    setWhitelist(allowed)
  }

  async function run(task: () => Promise<void>) {
    setBusy(true)
    setError('')
    try {
      await task()
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  function submit(event: FormEvent<HTMLFormElement>, item: Item) {
    event.preventDefault()
    if (!session || !editor || editor.item !== item.id) return
    const { action } = editor
    const data = new FormData(event.currentTarget)
    const reason = String(data.get('reason') ?? '').trim()
    const expiry = String(data.get('expiry') ?? '')
    if (!reason || new TextEncoder().encode(reason).length > 512) {
      setError('Masukkan alasan dengan panjang maksimal 512 byte.')
      return
    }
    if (expiry && !Number.isFinite(new Date(expiry).getTime())) {
      setError('Masukkan tanggal kedaluwarsa yang valid.')
      return
    }
    const body: Schema['QuarantineAction'] = {
      action,
      reason,
      expected_item_version: item.version,
      ...(expiry
        ? { whitelist_expires_at: new Date(expiry).toISOString() }
        : {}),
    }
    const payload = JSON.stringify({ item: item.id, body })
    const key =
      lastSubmission.current?.payload === payload
        ? lastSubmission.current.key
        : crypto.randomUUID()
    lastSubmission.current = { payload, key }
    setNotice('')
    void run(async () => {
      await apiRequest(`quarantine/${item.id}/actions`, {
        method: 'POST',
        csrf: session.csrf_token,
        idempotency: key,
        body,
      })
      lastSubmission.current = undefined
      setEditor(undefined)
      setNotice(
        'Tindakan masuk antrean agent. Muat ulang untuk melihat hasilnya.',
      )
      await refresh()
    })
  }

  function revoke(id: string) {
    if (!session) return
    setNotice('')
    void run(async () => {
      await apiRequest(`whitelist/${id}/revoke`, {
        method: 'POST',
        csrf: session.csrf_token,
      })
      setRevoking('')
      setNotice('Pengecualian dicabut.')
      await refresh()
    })
  }

  return (
    <div className="account-shell">
      <header className="account-header">
        <a href="/" className="account-brand">
          HeemalScan
        </a>
        <a href="/target" className="account-link">
          Target
        </a>
      </header>
      <main className="settings-main">
        <h1>Karantina</h1>
        {window.location.protocol !== 'https:' && (
          <p>Karantina memerlukan HTTPS.</p>
        )}
        {needsLogin && (
          <p>
            <a href="/masuk" className="account-link">
              Masuk
            </a>{' '}
            untuk melihat karantina.
          </p>
        )}
        {!session &&
          !needsLogin &&
          !error &&
          window.location.protocol === 'https:' && (
            <p role="status">Memuat karantina…</p>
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
        {session && page && whitelist && (
          <>
            <button
              type="button"
              className="button button-secondary"
              disabled={busy}
              onClick={() => void run(refresh)}
            >
              Muat ulang
            </button>
            <section className="settings-card">
              <h2>File karantina</h2>
              {page.items.length === 0 && (
                <p>Belum ada file karantina pada target yang dapat diakses.</p>
              )}
              {page.items.map((item) => {
                const latest = item.latest_action
                const pending =
                  latest?.status === 'pending' || latest?.status === 'running'
                const canAct = session.role !== 'viewer' && !pending
                const actions: Action[] =
                  item.status === 'quarantined'
                    ? ['restore', 'restore_with_whitelist', 'delete']
                    : item.status === 'restored'
                      ? ['delete']
                      : []
                return (
                  <article className="settings-audit" key={item.id}>
                    <h3 className="upload-hash">{item.relative_path}</h3>
                    <p>
                      {item.target_name} · {itemStatus[item.status]} ·{' '}
                      {item.size_bytes.toLocaleString('id-ID')} byte
                    </p>
                    <p>
                      SHA-256 <code>{item.sha256}</code>
                    </p>
                    {latest && (
                      <p>
                        {actionNames[latest.action]} ·{' '}
                        {actionStatus[latest.status]}
                        {latest.result_reason &&
                          ` · ${actionErrors[latest.result_reason] ?? latest.result_reason}`}
                      </p>
                    )}
                    {canAct && editor?.item === item.id ? (
                      <form
                        className="settings-editor"
                        onSubmit={(event) => submit(event, item)}
                      >
                        <strong>{actionNames[editor.action]}</strong>
                        {editor.action === 'delete' && (
                          <p>
                            Salinan di penyimpanan karantina akan dihapus
                            permanen. File yang telah dipulihkan tetap berada di
                            jalur asal.
                          </p>
                        )}
                        {editor.action === 'restore' && (
                          <p>
                            Agent dapat mengarantina ulang file apabila deteksi
                            yang sama muncul lagi.
                          </p>
                        )}
                        {editor.action === 'restore_with_whitelist' && (
                          <p>
                            Pengecualian hanya berlaku untuk SHA-256 ini pada
                            target yang sama.
                          </p>
                        )}
                        <label>
                          Alasan{' '}
                          <input
                            name="reason"
                            maxLength={512}
                            disabled={busy}
                            required
                          />
                        </label>
                        {editor.action === 'restore_with_whitelist' && (
                          <label>
                            Kedaluwarsa (opsional){' '}
                            <input
                              name="expiry"
                              type="datetime-local"
                              disabled={busy}
                            />
                          </label>
                        )}
                        <div className="settings-actions">
                          <button
                            type="submit"
                            className="button button-primary"
                            disabled={busy}
                          >
                            {editor.action === 'delete'
                              ? 'Konfirmasi hapus permanen'
                              : 'Ajukan tindakan'}
                          </button>
                          <button
                            type="button"
                            className="button button-secondary"
                            disabled={busy}
                            onClick={() => setEditor(undefined)}
                          >
                            Batal
                          </button>
                        </div>
                      </form>
                    ) : (
                      canAct &&
                      actions.length > 0 && (
                        <div className="settings-actions">
                          {actions.map((action) => (
                            <button
                              type="button"
                              className="button button-secondary"
                              key={action}
                              disabled={busy}
                              onClick={() =>
                                setEditor({ item: item.id, action })
                              }
                            >
                              {actionNames[action]}
                            </button>
                          ))}
                        </div>
                      )
                    )}
                  </article>
                )
              })}
              {page.next_cursor && (
                <button
                  type="button"
                  className="button button-secondary"
                  disabled={busy}
                  onClick={() =>
                    void run(async () =>
                      setPage(
                        append(
                          page,
                          await list<Page>('quarantine', page.next_cursor),
                        ),
                      ),
                    )
                  }
                >
                  Muat file berikutnya
                </button>
              )}
            </section>
            <section className="settings-card">
              <h2>Whitelist</h2>
              {whitelist.items.length === 0 && (
                <p>Belum ada pengecualian pada target yang dapat diakses.</p>
              )}
              {whitelist.items.map((entry) => (
                <article className="settings-audit" key={entry.id}>
                  <h3 className="upload-hash">
                    <code>{entry.sha256}</code>
                  </h3>
                  <p>
                    {page.items.find(
                      (item) => item.target_id === entry.target_id,
                    )?.target_name ?? entry.target_id}{' '}
                    ·{' '}
                    {entry.active
                      ? 'Aktif'
                      : entry.revoked_at
                        ? 'Dicabut'
                        : 'Kedaluwarsa'}
                  </p>
                  <p>{entry.reason}</p>
                  {entry.expires_at && (
                    <p>Kedaluwarsa {formatDate(entry.expires_at)}</p>
                  )}
                  {entry.active && session.role !== 'viewer' && (
                    <div className="settings-actions">
                      {revoking === entry.id ? (
                        <>
                          <button
                            type="button"
                            className="button button-primary"
                            disabled={busy}
                            onClick={() => revoke(entry.id)}
                          >
                            Konfirmasi pencabutan
                          </button>
                          <button
                            type="button"
                            className="button button-secondary"
                            disabled={busy}
                            onClick={() => setRevoking('')}
                          >
                            Batal
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          className="button button-secondary"
                          disabled={busy}
                          onClick={() => setRevoking(entry.id)}
                        >
                          Cabut pengecualian
                        </button>
                      )}
                    </div>
                  )}
                </article>
              ))}
              {whitelist.next_cursor && (
                <button
                  type="button"
                  className="button button-secondary"
                  disabled={busy}
                  onClick={() =>
                    void run(async () =>
                      setWhitelist(
                        append(
                          whitelist,
                          await list<Whitelist>(
                            'whitelist',
                            whitelist.next_cursor,
                          ),
                        ),
                      ),
                    )
                  }
                >
                  Muat pengecualian berikutnya
                </button>
              )}
            </section>
          </>
        )}
      </main>
    </div>
  )
}
