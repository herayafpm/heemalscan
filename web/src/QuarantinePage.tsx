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
type Item = Schema['QuarantineItem']
type Action = Schema['QuarantineAction']['action']
type Page = Schema['QuarantinePage']
type Whitelist = Schema['WhitelistPage']

const itemStatus: Record<Item['status'], readonly [string, string]> = {
  quarantined: ['Dikarantina', 'Quarantined'],
  restored: ['Dipulihkan', 'Restored'],
  deleted: ['Salinan karantina dihapus', 'Quarantine copy deleted'],
  partial: ['Perlu pemeriksaan manual', 'Needs manual review'],
}
const actionNames: Record<Action, readonly [string, string]> = {
  restore: ['Pulihkan sekali', 'Restore once'],
  restore_with_whitelist: [
    'Pulihkan dan masukkan ke whitelist',
    'Restore and add to whitelist',
  ],
  delete: ['Hapus permanen', 'Delete permanently'],
}
const actionStatus: Record<
  Schema['QuarantineActionAck']['status'],
  readonly [string, string]
> = {
  pending: ['Menunggu agent', 'Waiting for agent'],
  running: ['Dikerjakan agent', 'Being processed by agent'],
  succeeded: ['Berhasil', 'Succeeded'],
  partial: ['Perlu pemeriksaan manual', 'Needs manual review'],
  failed: ['Gagal', 'Failed'],
}
const actionErrors: Record<string, readonly [string, string]> = {
  destination_conflict: [
    'Jalur asal sudah terisi.',
    'Original path is already occupied.',
  ],
  scope_changed: [
    'Jalur asal berubah sejak karantina.',
    'Original path has changed since quarantine.',
  ],
  scope_denied: [
    'Cakupan lokal agent berubah.',
    "The agent's local scope has changed.",
  ],
  restored_path_unconfirmed: [
    'Agent belum dapat memastikan keadaan jalur asal.',
    'The agent cannot yet confirm the state of the original path.',
  ],
  vault_verification_failed: [
    'Integritas salinan karantina gagal diverifikasi.',
    'The integrity of the quarantine copy could not be verified.',
  ],
  disk_limit: [
    'Ruang disk di jalur asal belum mencukupi.',
    'There is not enough disk space on the original path.',
  ],
  whitelist_expired: [
    'Masa berlaku pengecualian sudah habis.',
    'The exception has expired.',
  ],
  authorization_changed: [
    'Izin pengaju tindakan sudah berubah.',
    "The requester's authorization has changed.",
  ],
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

function message(error: unknown, tr: (id: string, en: string) => string) {
  return error instanceof AuthRequestError
    ? error.message
    : tr(
        'Layanan karantina tidak dapat dihubungi.',
        'Quarantine service is unavailable.',
      )
}

export default function QuarantinePage() {
  const { lang, tr } = useText()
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
        else setError(message(cause, tr))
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
      setError(message(cause, tr))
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
      setError(
        tr(
          'Masukkan alasan dengan panjang maksimal 512 byte.',
          'Enter a reason of at most 512 bytes.',
        ),
      )
      return
    }
    if (expiry && !Number.isFinite(new Date(expiry).getTime())) {
      setError(
        tr(
          'Masukkan tanggal kedaluwarsa yang valid.',
          'Enter a valid expiry date.',
        ),
      )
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
        tr(
          'Tindakan masuk antrean agent. Muat ulang untuk melihat hasilnya.',
          'Action queued for the agent. Reload to see the result.',
        ),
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
      setNotice(tr('Pengecualian dicabut.', 'Exception revoked.'))
      await refresh()
    })
  }

  return (
    <AdminLayout page="quarantine">
      <h1>{tr('Karantina', 'Quarantine')}</h1>
      {window.location.protocol !== 'https:' && (
        <p>{tr('Karantina memerlukan HTTPS.', 'Quarantine requires HTTPS.')}</p>
      )}
      {needsLogin && (
        <p>
          <a href="/masuk" className="account-link">
            {tr('Masuk', 'Sign in')}
          </a>{' '}
          {tr('untuk melihat karantina.', 'to view quarantine.')}
        </p>
      )}
      {!session &&
        !needsLogin &&
        !error &&
        window.location.protocol === 'https:' && (
          <p role="status">{tr('Memuat karantina…', 'Loading quarantine…')}</p>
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
            {tr('Muat ulang', 'Reload')}
          </button>
          <section className="settings-card">
            <h2>{tr('File karantina', 'Quarantine files')}</h2>
            {page.items.length === 0 && (
              <p>
                {tr(
                  'Belum ada file karantina pada target yang dapat diakses.',
                  'No quarantined files yet on accessible targets.',
                )}
              </p>
            )}
            {page.items.map((item) => {
              const latest = item.latest_action
              const latestError = latest?.result_reason
                ? actionErrors[latest.result_reason]
                : undefined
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
                    {item.target_name} ·{' '}
                    {tr(itemStatus[item.status][0], itemStatus[item.status][1])}{' '}
                    · {item.size_bytes.toLocaleString('id-ID')} byte
                  </p>
                  <p>
                    SHA-256 <code>{item.sha256}</code>
                  </p>
                  {latest && (
                    <p>
                      {tr(
                        actionNames[latest.action][0],
                        actionNames[latest.action][1],
                      )}{' '}
                      ·{' '}
                      {tr(
                        actionStatus[latest.status][0],
                        actionStatus[latest.status][1],
                      )}
                      {latest.result_reason &&
                        ` · ${
                          latestError
                            ? tr(latestError[0], latestError[1])
                            : latest.result_reason
                        }`}
                    </p>
                  )}
                  {canAct && editor?.item === item.id ? (
                    <form
                      className="settings-editor"
                      onSubmit={(event) => submit(event, item)}
                    >
                      <strong>
                        {tr(
                          actionNames[editor.action][0],
                          actionNames[editor.action][1],
                        )}
                      </strong>
                      {editor.action === 'delete' && (
                        <p>
                          {tr(
                            'Salinan di penyimpanan karantina akan dihapus permanen. File yang telah dipulihkan tetap berada di jalur asal.',
                            'The copy in quarantine storage will be permanently deleted. Restored files remain at their original path.',
                          )}
                        </p>
                      )}
                      {editor.action === 'restore' && (
                        <p>
                          {tr(
                            'Agent dapat mengarantina ulang file apabila deteksi yang sama muncul lagi.',
                            'The agent may quarantine the file again if the same detection appears again.',
                          )}
                        </p>
                      )}
                      {editor.action === 'restore_with_whitelist' && (
                        <p>
                          {tr(
                            'Pengecualian hanya berlaku untuk SHA-256 ini pada target yang sama.',
                            'The exception applies only to this SHA-256 on the same target.',
                          )}
                        </p>
                      )}
                      <label>
                        {tr('Alasan', 'Reason')}{' '}
                        <input
                          name="reason"
                          maxLength={512}
                          placeholder={tr(
                            'Tulis alasan tindakan',
                            'Enter action reason',
                          )}
                          disabled={busy}
                          required
                        />
                      </label>
                      {editor.action === 'restore_with_whitelist' && (
                        <label>
                          {tr('Kedaluwarsa (opsional)', 'Expiry (optional)')}{' '}
                          <input
                            name="expiry"
                            type="datetime-local"
                            placeholder={tr(
                              'YYYY-MM-DD HH:MM',
                              'YYYY-MM-DD HH:MM',
                            )}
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
                            ? tr(
                                'Konfirmasi hapus permanen',
                                'Confirm permanent deletion',
                              )
                            : tr('Ajukan tindakan', 'Submit action')}
                        </button>
                        <button
                          type="button"
                          className="button button-secondary"
                          disabled={busy}
                          onClick={() => setEditor(undefined)}
                        >
                          {tr('Batal', 'Cancel')}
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
                            onClick={() => setEditor({ item: item.id, action })}
                          >
                            {tr(actionNames[action][0], actionNames[action][1])}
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
                {tr('Muat file berikutnya', 'Load more files')}
              </button>
            )}
          </section>
          <section className="settings-card">
            <h2>{tr('Whitelist', 'Whitelist')}</h2>
            {whitelist.items.length === 0 && (
              <p>
                {tr(
                  'Belum ada pengecualian pada target yang dapat diakses.',
                  'No exceptions yet on accessible targets.',
                )}
              </p>
            )}
            {whitelist.items.map((entry) => (
              <article className="settings-audit" key={entry.id}>
                <h3 className="upload-hash">
                  <code>{entry.sha256}</code>
                </h3>
                <p>
                  {page.items.find((item) => item.target_id === entry.target_id)
                    ?.target_name ?? entry.target_id}{' '}
                  ·{' '}
                  {entry.active
                    ? tr('Aktif', 'Active')
                    : entry.revoked_at
                      ? tr('Dicabut', 'Revoked')
                      : tr('Kedaluwarsa', 'Expired')}
                </p>
                <p>{entry.reason}</p>
                {entry.expires_at && (
                  <p>
                    {lang === 'en'
                      ? `Expires ${formatDate(entry.expires_at)}`
                      : `Kedaluwarsa ${formatDate(entry.expires_at)}`}
                  </p>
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
                          {tr('Konfirmasi pencabutan', 'Confirm revocation')}
                        </button>
                        <button
                          type="button"
                          className="button button-secondary"
                          disabled={busy}
                          onClick={() => setRevoking('')}
                        >
                          {tr('Batal', 'Cancel')}
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        className="button button-secondary"
                        disabled={busy}
                        onClick={() => setRevoking(entry.id)}
                      >
                        {tr('Cabut pengecualian', 'Revoke exception')}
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
                {tr('Muat pengecualian berikutnya', 'Load more exceptions')}
              </button>
            )}
          </section>
        </>
      )}
    </AdminLayout>
  )
}
