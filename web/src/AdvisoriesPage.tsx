import { useEffect, useState, type FormEvent } from 'react'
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

type Status = components['schemas']['AdvisoryStatus']
type Feed = components['schemas']['AdvisorySourceStatus']

const failures: Record<string, string> = {
  network_unavailable: 'Sumber tidak dapat dihubungi.',
  upstream_limited: 'Sumber sedang membatasi permintaan.',
  upstream_response: 'Sumber memberikan respons yang tidak dapat dipakai.',
  upstream_partial: 'Sumber mengirimkan data yang tidak lengkap.',
  invalid_archive: 'Arsip sumber gagal divalidasi.',
  archive_too_large: 'Arsip sumber melebihi batas ukuran.',
  invalid_checkpoint:
    'Sumber tidak dapat melanjutkan dari checkpoint terakhir.',
  update_interrupted: 'Pembaruan terputus.',
  update_failed: 'Pembaruan gagal disimpan.',
}

type View =
  | { kind: 'loading' }
  | { kind: 'login' }
  | { kind: 'error'; message: string }
  | { kind: 'ready'; status: Status; session: Session }

function message(error: unknown) {
  return error instanceof AuthRequestError
    ? error.message
    : 'Status advisori tidak dapat dimuat.'
}

function readStatus(signal?: AbortSignal) {
  return apiRequest<Status>('advisories/sources', { signal })
}

export default function AdvisoriesPage() {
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
            : { kind: 'error', message: message(cause) },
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
      else setError(message(cause))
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
      setError('Pilih paket advisori yang akan diimpor.')
      return
    }
    const csrf = view.session.csrf_token
    void perform(async () => {
      await apiRequest<void>('update-packages/import', {
        method: 'POST',
        csrf,
        body: file,
      })
      form.reset()
    }, 'Paket advisori telah diverifikasi dan diterima.')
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
        ? 'Dataset sebelumnya aktif dan pembaruan sumber dijeda.'
        : 'Pembaruan sumber dilanjutkan.',
    )
  }

  return (
    <div className="account-shell">
      <header className="account-header">
        <a href="/" className="account-brand">
          HeemalScan
        </a>
        <a href="/pengaturan" className="account-link">
          Pengaturan
        </a>
      </header>
      <main className="settings-main">
        <h1>Pembaruan advisori</h1>
        {!secure && <p>Pembaruan advisori memerlukan HTTPS.</p>}
        {secure && view.kind === 'loading' && (
          <p role="status">Memuat status advisori…</p>
        )}
        {view.kind === 'login' && (
          <p>
            <a href="/masuk" className="account-link">
              Masuk
            </a>{' '}
            untuk melihat sumber advisori.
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
                ? 'Pembaruan daring otomatis aktif.'
                : 'Pembaruan daring dinonaktifkan pada server.'}
            </p>
            <button
              type="button"
              className="button button-secondary"
              disabled={busy}
              onClick={() => void perform()}
            >
              Muat ulang status
            </button>
            {view.status.sources.map((source) => {
              const active = source.datasets.find(
                (dataset) => dataset.id === source.active_dataset_id,
              )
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
                        ? 'Dataset aktif · Perlu penyegaran'
                        : 'Dataset aktif'
                      : 'Belum ada dataset'}
                  </p>
                  {source.paused && (
                    <p>Pembaruan sumber dijeda setelah rollback.</p>
                  )}
                  {source.last_success_at && (
                    <p>
                      Pemeriksaan terakhir yang berhasil{' '}
                      {formatDate(source.last_success_at)}.
                    </p>
                  )}
                  {source.last_error && (
                    <p className="settings-error">
                      {failures[source.last_error] ?? 'Pembaruan sumber gagal.'}
                      {active ? ' Dataset aktif masih tersedia.' : ''}
                      {source.last_attempt_at
                        ? ` Percobaan terakhir ${formatDate(source.last_attempt_at)}.`
                        : ''}
                    </p>
                  )}
                  {source.next_check_at &&
                    view.status.online &&
                    !source.paused && (
                      <p>
                        Pemeriksaan berikutnya mulai{' '}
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
                        Lanjutkan pembaruan
                      </button>
                    )}
                  {source.datasets.map((dataset) => (
                    <article className="settings-audit" key={dataset.id}>
                      <h3>
                        {dataset.id === active?.id
                          ? 'Dataset aktif'
                          : 'Versi tersimpan'}{' '}
                        ·{' '}
                        {dataset.origin === 'online'
                          ? 'Daring'
                          : 'Paket offline'}
                      </h3>
                      <p>
                        Data {formatDate(dataset.data_at)} ·{' '}
                        {dataset.record_count.toLocaleString('id-ID')} rekaman
                      </p>
                      {dataset.signed_update_manifest && (
                        <p>
                          Paket {dataset.signed_update_manifest.version} · Kunci{' '}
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
                              Konfirmasi rollback dan jeda
                            </button>
                            <button
                              type="button"
                              className="button button-secondary"
                              disabled={busy}
                              onClick={() => setConfirm(undefined)}
                            >
                              Batal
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
                            Pilih versi ini
                          </button>
                        ))}
                    </article>
                  ))}
                </section>
              )
            })}
            {view.session.role === 'admin' && (
              <section className="settings-card">
                <h2>Paket offline</h2>
                {view.status.offline_import ? (
                  <form className="settings-editor" onSubmit={upload}>
                    <label>
                      Paket advisori{' '}
                      <input
                        type="file"
                        name="package"
                        accept=".hsadv,application/octet-stream"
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
                        {busy ? 'Memproses…' : 'Verifikasi dan impor'}
                      </button>
                    </div>
                  </form>
                ) : (
                  <p>
                    Impor memerlukan kunci publik Ed25519 pada konfigurasi
                    server.
                  </p>
                )}
              </section>
            )}
          </>
        )}
      </main>
    </div>
  )
}
