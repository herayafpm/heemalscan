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

type Schema = components['schemas']
type Item = Schema['UpdatePackage']
type Manifest = Schema['UpdateManifest']
type Rollback = Schema['UpdateRollback']

function message(error: unknown) {
  if (error instanceof AuthRequestError) {
    if (error.status === 404)
      return 'Siapkan kunci pembaruan tepercaya pada pusat untuk mengelola paket.'
    return error.message
  }
  return 'Paket pembaruan sementara tidak dapat diakses.'
}

const channels: Record<string, string> = {
  baseline: 'Aturan pemindaian',
  'malware-hashes': 'Katalog signature malware',
  'server-linux-amd64': 'Software pusat Linux amd64',
  'agent-linux-amd64': 'Software agent Linux amd64',
}

export default function UpdatesPage() {
  const secure = window.location.protocol === 'https:'
  const [data, setData] = useState<{ items: Item[]; session: Session }>()
  const [login, setLogin] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [confirm, setConfirm] = useState<{ data: Rollback; label: string }>()

  useEffect(() => {
    if (!secure) return
    const controller = new AbortController()
    const { signal } = controller
    void Promise.all([
      accountAPI.session(signal),
      apiRequest<{ items: Item[] }>('updates', { signal }),
    ])
      .then(([session, result]) => {
        if (!signal.aborted) setData({ session, items: result.items })
      })
      .catch((cause: unknown) => {
        if (signal.aborted) return
        if (cause instanceof AuthRequestError && cause.status === 401)
          setLogin(true)
        else setError(message(cause))
      })
    return () => controller.abort()
  }, [secure])

  async function refresh(session: Session) {
    const result = await apiRequest<{ items: Item[] }>('updates')
    setData({ session, items: result.items })
  }

  async function ingest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!data) return
    const form = event.currentTarget
    const file = new FormData(form).get('package')
    if (!(file instanceof File) || file.size === 0) {
      setError('Pilih berkas .hsupdate.')
      return
    }
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const manifest = await apiRequest<Manifest>('updates/import', {
        method: 'POST',
        csrf: data.session.csrf_token,
        body: new Blob([file], { type: 'application/octet-stream' }),
      })
      form.reset()
      setNotice(
        manifest.kind === 'advisory'
          ? 'Dataset diterima. Status dan rollback tersedia di Advisori.'
          : `Paket ${manifest.version} diterima. Periksa versinya di daftar paket.`,
      )
      await refresh(data.session)
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  async function rollback() {
    if (!data || !confirm) return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await apiRequest<void>('updates/rollback', {
        method: 'POST',
        csrf: data.session.csrf_token,
        body: confirm.data,
      })
      setConfirm(undefined)
      setNotice('Pilihan paket diperbarui.')
      await refresh(data.session)
    } catch (cause) {
      setError(message(cause))
      setConfirm(undefined)
      await refresh(data.session).catch(() => undefined)
    } finally {
      setBusy(false)
    }
  }

  const selectedRule = data?.items.find(
    (item) => item.manifest.kind === 'rules' && item.active,
  )
  const selectedCatalog = data?.items.find(
    (item) => item.manifest.kind === 'signatures' && item.active,
  )
  return (
    <div className="account-shell">
      <header className="account-header">
        <a href="/" className="account-brand">
          HeemalScan
        </a>
        <a className="account-link" href="/advisori">
          Advisori
        </a>
        <a className="account-link" href="/lisensi">
          Lisensi
        </a>
      </header>
      <main className="settings-main">
        <h1>Pembaruan</h1>
        {!secure && <p>Pengelolaan pembaruan memerlukan HTTPS.</p>}
        {secure && !data && !login && !error && (
          <p role="status">Memuat riwayat paket…</p>
        )}
        {login && (
          <p>
            <a className="account-link" href="/masuk">
              Masuk sebagai administrator
            </a>{' '}
            untuk mengelola paket.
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
        {data && (
          <>
            <section className="settings-card">
              <h2>Impor paket bertanda tangan</h2>
              <form
                className="settings-editor"
                onSubmit={(event) => void ingest(event)}
              >
                <label>
                  Berkas pembaruan
                  <input
                    name="package"
                    type="file"
                    accept=".hsupdate,application/octet-stream"
                    required
                  />
                </label>
                <button
                  type="submit"
                  className="button button-primary"
                  disabled={busy}
                >
                  Periksa dan impor
                </button>
              </form>
            </section>
            {confirm && (
              <section className="settings-card">
                <h2>Ganti pilihan paket</h2>
                <p>Gunakan {confirm.label}?</p>
                <div className="settings-actions">
                  <button
                    type="button"
                    className="button button-primary"
                    disabled={busy}
                    onClick={() => void rollback()}
                  >
                    Konfirmasi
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
              </section>
            )}
            <section className="settings-card">
              <h2>Paket tersimpan</h2>
              <div className="settings-actions">
                {selectedRule ? (
                  <button
                    type="button"
                    className="button button-secondary"
                    disabled={busy}
                    onClick={() =>
                      setConfirm({
                        data: {
                          kind: 'rules',
                          channel: 'baseline',
                          expected_active_id: selectedRule.id,
                        },
                        label: 'aturan bawaan',
                      })
                    }
                  >
                    Kembali ke aturan bawaan
                  </button>
                ) : (
                  <p>Aturan bawaan dipilih.</p>
                )}
                {selectedCatalog ? (
                  <button
                    type="button"
                    className="button button-secondary"
                    disabled={busy}
                    onClick={() =>
                      setConfirm({
                        data: {
                          kind: 'signatures',
                          channel: 'malware-hashes',
                          expected_active_id: selectedCatalog.id,
                        },
                        label: 'pemindaian tanpa katalog signature',
                      })
                    }
                  >
                    Nonaktifkan katalog signature
                  </button>
                ) : (
                  <p>Katalog signature malware tidak aktif.</p>
                )}
              </div>
              <p>
                Paket software yang dipilih tersedia untuk dipasang lewat
                installer.
              </p>
              {data.items.map((item) => {
                const m = item.manifest
                const selected = data.items.find(
                  (record) =>
                    record.active &&
                    record.manifest.kind === m.kind &&
                    record.manifest.channel === m.channel,
                )
                return (
                  <article key={item.id} className="settings-audit">
                    <h3>
                      {channels[m.channel] ?? m.channel} · {m.version}
                    </h3>
                    <p>
                      {item.active ? 'Terpilih' : 'Tersimpan'} · Rilis{' '}
                      {formatDate(m.released_at)} · Engine minimum{' '}
                      {m.minimum_engine_version}
                    </p>
                    <p>
                      Sumber <code>{m.provenance}</code> · Kunci{' '}
                      <code>{m.key_id}</code>
                    </p>
                    <div className="settings-actions">
                      {!item.active &&
                        (m.kind === 'rules' ||
                          m.kind === 'signatures' ||
                          (m.kind === 'software' && selected)) && (
                          <button
                            type="button"
                            className="button button-secondary"
                            disabled={busy}
                            onClick={() => {
                              if (m.kind === 'advisory') return
                              setConfirm({
                                data: {
                                  kind: m.kind,
                                  channel: m.channel,
                                  expected_active_id: selected?.id ?? '',
                                  target_id: item.id,
                                },
                                label: `versi ${m.version}`,
                              })
                            }}
                          >
                            Pilih versi ini
                          </button>
                        )}
                      {m.kind === 'software' && (
                        <a
                          className="account-link"
                          href={`/api/v1/updates/${item.id}/download`}
                          download
                        >
                          Unduh paket bertanda tangan
                        </a>
                      )}
                    </div>
                  </article>
                )
              })}
            </section>
          </>
        )}
      </main>
    </div>
  )
}
