import { useEffect, useState, type FormEvent } from 'react'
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

type Status = components['schemas']['AdvisoryStatus']
type Feed = components['schemas']['AdvisorySourceStatus']

const failures: Record<string, [string, string]> = {
  network_unavailable: [
    'Sumber tidak dapat dihubungi.',
    'The source cannot be reached.',
  ],
  upstream_limited: [
    'Sumber sedang membatasi permintaan.',
    'The source is rate-limiting requests.',
  ],
  upstream_response: [
    'Sumber memberikan respons yang tidak dapat dipakai.',
    'The source returned an unusable response.',
  ],
  upstream_partial: [
    'Sumber mengirimkan data yang tidak lengkap.',
    'The source sent incomplete data.',
  ],
  invalid_archive: [
    'Arsip sumber gagal divalidasi.',
    'The source archive failed validation.',
  ],
  archive_too_large: [
    'Arsip sumber melebihi batas ukuran.',
    'The source archive exceeds the size limit.',
  ],
  invalid_checkpoint: [
    'Sumber tidak dapat melanjutkan dari checkpoint terakhir.',
    'The source cannot resume from the last checkpoint.',
  ],
  update_interrupted: ['Pembaruan terputus.', 'The update was interrupted.'],
  update_failed: ['Pembaruan gagal disimpan.', 'The update failed to save.'],
}

type View =
  | { kind: 'loading' }
  | { kind: 'login' }
  | { kind: 'error'; message: string }
  | { kind: 'ready'; status: Status; session: Session }

function message(error: unknown, tr: (id: string, en: string) => string) {
  return error instanceof AuthRequestError
    ? error.message
    : tr(
        'Status advisori tidak dapat dimuat.',
        'Advisory status could not be loaded.',
      )
}

function readStatus(signal?: AbortSignal) {
  return apiRequest<Status>('advisories/sources', { signal })
}

export default function AdvisoriesPage() {
  const { lang, tr } = useText()
  const [view, setView] = useState<View>({ kind: 'loading' })
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const [confirm, setConfirm] = useState<{
    source: Feed['name']
    dataset: string
  }>()
  const secure = window.location.protocol === 'https:'

  useEffect(() => {
    if (!secure) return
    const controller = new AbortController()
    const { signal } = controller
    void Promise.all([accountAPI.session(signal), readStatus(signal)])
      .then(([session, status]) => {
        if (!signal.aborted) setView({ kind: 'ready', session, status })
      })
      .catch((cause: unknown) => {
        if (signal.aborted) return
        setView(
          cause instanceof AuthRequestError && cause.status === 401
            ? { kind: 'login' }
            : { kind: 'error', message: message(cause, tr) },
        )
      })
    return () => controller.abort()
  }, [secure])

  async function perform(action?: () => Promise<void>, success = '') {
    if (view.kind !== 'ready') return
    setBusy(true)
    setNotice('')
    setError('')
    try {
      await action?.()
      if (success) setNotice(success)
      setView({ ...view, status: await readStatus() })
    } catch (cause) {
      if (cause instanceof AuthRequestError && cause.status === 401)
        setView({ kind: 'login' })
      else setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  function upload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (view.kind !== 'ready' || busy) return
    const form = event.currentTarget
    const file = new FormData(form).get('package')
    if (!(file instanceof File) || file.size === 0) {
      setError(
        tr(
          'Pilih paket advisori yang akan diimpor.',
          'Choose an advisory package to import.',
        ),
      )
      return
    }
    const csrf = view.session.csrf_token
    void perform(
      async () => {
        await apiRequest<void>('update-packages/import', {
          method: 'POST',
          csrf,
          body: file,
        })
        form.reset()
      },
      tr(
        'Paket advisori telah diverifikasi dan diterima.',
        'The advisory package was verified and accepted.',
      ),
    )
  }

  function change(source: Feed, dataset?: string) {
    if (view.kind !== 'ready' || busy) return
    if (dataset && !source.active_dataset_id) return
    const csrf = view.session.csrf_token
    const resource = `advisories/sources/${source.name}`
    void perform(
      async () => {
        if (dataset) {
          await apiRequest<void>(`${resource}/rollback`, {
            method: 'POST',
            csrf,
            body: {
              dataset_id: dataset,
              expected_active_id: source.active_dataset_id,
            },
          })
        } else {
          await apiRequest<void>(`${resource}/resume`, { method: 'POST', csrf })
        }
        setConfirm(undefined)
      },
      dataset
        ? tr(
            'Dataset sebelumnya aktif dan pembaruan sumber dijeda.',
            'The previous dataset is active and source updates are paused.',
          )
        : tr('Pembaruan sumber dilanjutkan.', 'Source updates resumed.'),
    )
  }

  return (
    <AdminLayout page="advisories">
      <h1>{tr('Pembaruan advisori', 'Advisory updates')}</h1>
      {!secure && (
        <p>
          {tr(
            'Pembaruan advisori memerlukan HTTPS.',
            'Advisory updates require HTTPS.',
          )}
        </p>
      )}
      {secure && view.kind === 'loading' && (
        <p role="status">
          {tr('Memuat status advisori…', 'Loading advisory status…')}
        </p>
      )}
      {view.kind === 'login' && (
        <p>
          <a href="/masuk" className="account-link">
            {tr('Masuk', 'Sign in')}
          </a>{' '}
          {tr('untuk melihat sumber advisori.', 'to view advisory sources.')}
        </p>
      )}
      {view.kind === 'error' && (
        <p className="settings-error" role="alert">
          {view.message}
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
      {view.kind === 'ready' && (
        <>
          <p>
            {view.status.online
              ? tr(
                  'Pembaruan daring otomatis aktif.',
                  'Automatic online updates are enabled.',
                )
              : tr(
                  'Pembaruan daring dinonaktifkan pada server.',
                  'Online updates are disabled on the server.',
                )}
          </p>
          <button
            type="button"
            className="button button-secondary"
            disabled={busy}
            onClick={() => void perform()}
          >
            {tr('Muat ulang status', 'Reload status')}
          </button>
          {view.status.sources.map((source) => {
            const active = source.datasets.find(
              (dataset) => dataset.id === source.active_dataset_id,
            )
            const failure = source.last_error
              ? failures[source.last_error]
              : undefined
            return (
              <section className="settings-card" key={source.name}>
                <h2>
                  {source.name === 'ubuntu-2604-oci'
                    ? 'Canonical · Ubuntu 26.04 LTS (image)'
                    : `OSV · ${source.ecosystem}`}
                </h2>
                <p>
                  {active
                    ? source.stale
                      ? tr(
                          'Dataset aktif · Perlu penyegaran',
                          'Active dataset · Refresh needed',
                        )
                      : tr('Dataset aktif', 'Active dataset')
                    : tr('Belum ada dataset', 'No dataset yet')}
                </p>
                {source.paused && (
                  <p>
                    {tr(
                      'Pembaruan sumber dijeda setelah rollback.',
                      'Source updates are paused after rollback.',
                    )}
                  </p>
                )}
                {source.last_success_at && (
                  <p>
                    {tr(
                      'Pemeriksaan terakhir yang berhasil',
                      'Last successful check',
                    )}{' '}
                    {formatDate(source.last_success_at)}.
                  </p>
                )}
                {source.last_error && (
                  <p className="settings-error">
                    {failure
                      ? tr(failure[0], failure[1])
                      : tr('Pembaruan sumber gagal.', 'Source update failed.')}
                    {active
                      ? tr(
                          ' Dataset aktif masih tersedia.',
                          ' The active dataset is still available.',
                        )
                      : ''}
                    {source.last_attempt_at
                      ? lang === 'en'
                        ? ` Last attempt ${formatDate(source.last_attempt_at)}.`
                        : ` Percobaan terakhir ${formatDate(source.last_attempt_at)}.`
                      : ''}
                  </p>
                )}
                {source.next_check_at &&
                  view.status.online &&
                  !source.paused && (
                    <p>
                      {tr('Pemeriksaan berikutnya mulai', 'Next check starts')}{' '}
                      {formatDate(source.next_check_at)}.
                    </p>
                  )}
                {source.paused &&
                  view.session.role === 'admin' &&
                  view.status.online && (
                    <button
                      type="button"
                      className="button button-primary"
                      disabled={busy}
                      onClick={() => change(source)}
                    >
                      {tr('Lanjutkan pembaruan', 'Resume updates')}
                    </button>
                  )}
                {source.datasets.map((dataset) => (
                  <article className="settings-audit" key={dataset.id}>
                    <h3>
                      {dataset.id === active?.id
                        ? tr('Dataset aktif', 'Active dataset')
                        : tr('Versi tersimpan', 'Stored version')}{' '}
                      ·{' '}
                      {dataset.origin === 'online'
                        ? tr('Daring', 'Online')
                        : tr('Paket offline', 'Offline package')}
                    </h3>
                    <p>
                      {tr('Data', 'Data')} {formatDate(dataset.data_at)} ·{' '}
                      {dataset.record_count.toLocaleString('id-ID')}{' '}
                      {tr('rekaman', 'records')}
                    </p>
                    {dataset.signed_update_manifest && (
                      <p>
                        {tr('Paket', 'Package')}{' '}
                        {dataset.signed_update_manifest.version} ·{' '}
                        {tr('Kunci', 'Key')}{' '}
                        <code>{dataset.signed_update_manifest.key_id}</code>
                      </p>
                    )}
                    {view.session.role === 'admin' &&
                      active &&
                      dataset.id !== active.id &&
                      (confirm?.source === source.name &&
                      confirm.dataset === dataset.id ? (
                        <div className="settings-actions">
                          <button
                            type="button"
                            className="button button-primary"
                            disabled={busy}
                            onClick={() => change(source, dataset.id)}
                          >
                            {tr(
                              'Konfirmasi rollback dan jeda',
                              'Confirm rollback and pause',
                            )}
                          </button>
                          <button
                            type="button"
                            className="button button-secondary"
                            disabled={busy}
                            onClick={() => setConfirm(undefined)}
                          >
                            {tr('Batal', 'Cancel')}
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          className="button button-secondary"
                          disabled={busy}
                          onClick={() =>
                            setConfirm({
                              source: source.name,
                              dataset: dataset.id,
                            })
                          }
                        >
                          {tr('Pilih versi ini', 'Select this version')}
                        </button>
                      ))}
                  </article>
                ))}
              </section>
            )
          })}
          {view.session.role === 'admin' && (
            <section className="settings-card">
              <h2>{tr('Paket offline', 'Offline package')}</h2>
              {view.status.offline_import ? (
                <form className="settings-editor" onSubmit={upload}>
                  <label>
                    {tr('Paket advisori', 'Advisory package')}{' '}
                    <input
                      type="file"
                      name="package"
                      accept=".hsadv,application/octet-stream"
                      placeholder={tr(
                        'Pilih paket .hsadv',
                        'Choose .hsadv package',
                      )}
                      disabled={busy}
                      required
                    />
                  </label>
                  <div className="settings-actions">
                    <button
                      type="submit"
                      className="button button-primary"
                      disabled={busy}
                    >
                      {busy
                        ? tr('Memproses…', 'Processing…')
                        : tr('Verifikasi dan impor', 'Verify and import')}
                    </button>
                  </div>
                </form>
              ) : (
                <p>
                  {tr(
                    'Impor memerlukan kunci publik Ed25519 pada konfigurasi server.',
                    'Import requires an Ed25519 public key in the server configuration.',
                  )}
                </p>
              )}
            </section>
          )}
        </>
      )}
    </AdminLayout>
  )
}
