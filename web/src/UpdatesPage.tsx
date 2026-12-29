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

type Schema = components['schemas']
type Item = Schema['UpdatePackage']
type Manifest = Schema['UpdateManifest']
type Rollback = Schema['UpdateRollback']

function message(error: unknown, tr: (id: string, en: string) => string) {
  if (error instanceof AuthRequestError) {
    if (error.status === 404)
      return tr(
        'Siapkan kunci pembaruan tepercaya pada pusat untuk mengelola paket.',
        'Set up trusted update keys on the hub to manage packages.',
      )
    return error.message
  }
  return tr(
    'Paket pembaruan sementara tidak dapat diakses.',
    'Update packages are temporarily unavailable.',
  )
}

const channels: Record<string, [string, string]> = {
  baseline: ['Aturan pemindaian', 'Scanning rules'],
  'malware-hashes': ['Katalog signature malware', 'Malware signature catalog'],
  'server-linux-amd64': [
    'Software pusat Linux amd64',
    'Hub software Linux amd64',
  ],
  'agent-linux-amd64': [
    'Software agent Linux amd64',
    'Agent software Linux amd64',
  ],
}

export default function UpdatesPage() {
  const { lang, tr } = useText()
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
        else setError(message(cause, tr))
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
      setError(tr('Pilih berkas .hsupdate.', 'Choose a .hsupdate file.'))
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
          ? tr(
              'Dataset diterima. Status dan rollback tersedia di Advisori.',
              'Dataset accepted. Status and rollback are available in Advisories.',
            )
          : lang === 'en'
            ? `Package ${manifest.version} accepted. Check its version in the package list.`
            : `Paket ${manifest.version} diterima. Periksa versinya di daftar paket.`,
      )
      await refresh(data.session)
    } catch (cause) {
      setError(message(cause, tr))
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
      setNotice(tr('Pilihan paket diperbarui.', 'Package selection updated.'))
      await refresh(data.session)
    } catch (cause) {
      setError(message(cause, tr))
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
    <AdminLayout page="updates">
      <h1>{tr('Pembaruan', 'Updates')}</h1>
      {!secure && (
        <p>
          {tr(
            'Pengelolaan pembaruan memerlukan HTTPS.',
            'Update management requires HTTPS.',
          )}
        </p>
      )}
      {secure && !data && !login && !error && (
        <p role="status">
          {tr('Memuat riwayat paket…', 'Loading package history…')}
        </p>
      )}
      {login && (
        <p>
          <a className="account-link" href="/masuk">
            {tr('Masuk sebagai administrator', 'Sign in as administrator')}
          </a>{' '}
          {tr('untuk mengelola paket.', 'to manage packages.')}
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
            <h2>
              {tr('Impor paket bertanda tangan', 'Import signed package')}
            </h2>
            <form
              className="settings-editor"
              onSubmit={(event) => void ingest(event)}
            >
              <label>
                {tr('Berkas pembaruan', 'Update file')}
                <input
                  name="package"
                  type="file"
                  accept=".hsupdate,application/octet-stream"
                  placeholder={tr(
                    'Pilih berkas .hsupdate',
                    'Choose .hsupdate file',
                  )}
                  required
                />
              </label>
              <button
                type="submit"
                className="button button-primary"
                disabled={busy}
              >
                {tr('Periksa dan impor', 'Check and import')}
              </button>
            </form>
          </section>
          {confirm && (
            <section className="settings-card">
              <h2>{tr('Ganti pilihan paket', 'Change package selection')}</h2>
              <p>
                {tr('Gunakan', 'Use')} {confirm.label}?
              </p>
              <div className="settings-actions">
                <button
                  type="button"
                  className="button button-primary"
                  disabled={busy}
                  onClick={() => void rollback()}
                >
                  {tr('Konfirmasi', 'Confirm')}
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
            </section>
          )}
          <section className="settings-card">
            <h2>{tr('Paket tersimpan', 'Stored packages')}</h2>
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
                      label: tr('aturan bawaan', 'default rules'),
                    })
                  }
                >
                  {tr('Kembali ke aturan bawaan', 'Return to default rules')}
                </button>
              ) : (
                <p>
                  {tr('Aturan bawaan dipilih.', 'Default rules are selected.')}
                </p>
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
                      label: tr(
                        'pemindaian tanpa katalog signature',
                        'scanning without a signature catalog',
                      ),
                    })
                  }
                >
                  {tr(
                    'Nonaktifkan katalog signature',
                    'Disable signature catalog',
                  )}
                </button>
              ) : (
                <p>
                  {tr(
                    'Katalog signature malware tidak aktif.',
                    'Malware signature catalog is inactive.',
                  )}
                </p>
              )}
            </div>
            <p>
              {tr(
                'Paket software yang dipilih tersedia untuk dipasang lewat installer.',
                'The selected software package is available for installation via the installer.',
              )}
            </p>
            {data.items.map((item) => {
              const m = item.manifest
              const selected = data.items.find(
                (record) =>
                  record.active &&
                  record.manifest.kind === m.kind &&
                  record.manifest.channel === m.channel,
              )
              const channel = channels[m.channel]
              return (
                <article key={item.id} className="settings-audit">
                  <h3>
                    {channel ? tr(channel[0], channel[1]) : m.channel} ·{' '}
                    {m.version}
                  </h3>
                  <p>
                    {item.active
                      ? tr('Terpilih', 'Selected')
                      : tr('Tersimpan', 'Stored')}{' '}
                    · {tr('Rilis', 'Released')} {formatDate(m.released_at)} ·{' '}
                    {tr('Engine minimum', 'Minimum engine')}{' '}
                    {m.minimum_engine_version}
                  </p>
                  <p>
                    {tr('Sumber', 'Source')} <code>{m.provenance}</code> ·{' '}
                    {tr('Kunci', 'Key')} <code>{m.key_id}</code>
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
                              label:
                                lang === 'en'
                                  ? `version ${m.version}`
                                  : `versi ${m.version}`,
                            })
                          }}
                        >
                          {tr('Pilih versi ini', 'Select this version')}
                        </button>
                      )}
                    {m.kind === 'software' && (
                      <a
                        className="account-link"
                        href={`/api/v1/updates/${item.id}/download`}
                        download
                      >
                        {tr(
                          'Unduh paket bertanda tangan',
                          'Download signed package',
                        )}
                      </a>
                    )}
                  </div>
                </article>
              )
            })}
          </section>
        </>
      )}
    </AdminLayout>
  )
}
