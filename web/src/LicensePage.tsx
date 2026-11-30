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

type License = components['schemas']['License']

const labels: Record<License['status'], string> = {
  unlicensed: 'Belum berlisensi',
  active: 'Aktif',
  expired: 'Kedaluwarsa',
  revoked: 'Dicabut',
  invalid: 'Bukti lisensi tidak valid',
}
const plans = {
  trial: 'Trial',
  subscription: 'Berlangganan',
  perpetual: 'Perpetual',
}

function description(error: unknown) {
  return error instanceof AuthRequestError
    ? error.message
    : 'Lisensi sementara tidak dapat diakses.'
}

export default function LicensePage() {
  const secure = window.location.protocol === 'https:'
  const [data, setData] = useState<{ status: License; session: Session }>()
  const [login, setLogin] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!secure) return
    const controller = new AbortController()
    const options = { signal: controller.signal }
    void Promise.all([
      accountAPI.session(options.signal),
      apiRequest<License>('licenses', options),
    ])
      .then(([session, status]) => {
        if (!options.signal.aborted) setData({ status, session })
      })
      .catch((cause: unknown) => {
        if (options.signal.aborted) return
        if (cause instanceof AuthRequestError && cause.status === 401)
          setLogin(true)
        else if (cause instanceof AuthRequestError && cause.status === 404)
          setError(
            'Siapkan PKI instalasi untuk mengelola lisensi pada dashboard.',
          )
        else setError(description(cause))
      })
    return () => controller.abort()
  }, [secure])

  async function submit(
    event: FormEvent<HTMLFormElement>,
    action: 'activate' | 'import' | 'revocations',
  ) {
    event.preventDefault()
    if (!data) return
    const form = event.currentTarget
    const values = new FormData(form)
    const file = values.get('artifact')
    const body =
      action === 'activate'
        ? { code: String(values.get('code') ?? '').trim() }
        : file instanceof File && file.size > 0
          ? new Blob([file], { type: 'application/octet-stream' })
          : undefined
    if (!body) {
      setError('Pilih berkas terlebih dahulu.')
      return
    }
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const status = await apiRequest<License>(`licenses/${action}`, {
        method: 'POST',
        csrf: data.session.csrf_token,
        body,
      })
      form.reset()
      setData({ ...data, status })
      setNotice(
        action === 'revocations'
          ? 'Bukti revokasi diperiksa.'
          : 'Bukti lisensi diperiksa.',
      )
    } catch (cause) {
      setError(description(cause))
    } finally {
      setBusy(false)
    }
  }

  const status = data?.status
  const claim = status?.claims
  return (
    <div className="account-shell">
      <header className="account-header">
        <a href="/" className="account-brand">
          HeemalScan
        </a>
        <a href="/server" className="account-link">
          Server &amp; agent
        </a>
      </header>
      <main className="settings-main">
        <h1>Lisensi</h1>
        {!secure && <p>Pengelolaan lisensi memerlukan HTTPS.</p>}
        {secure && !data && !error && !login && (
          <p role="status">Memuat lisensi…</p>
        )}
        {login && (
          <p>
            <a href="/masuk" className="account-link">
              Masuk sebagai administrator
            </a>{' '}
            untuk mengelola lisensi.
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
        {status && (
          <>
            <section className="settings-card">
              <h2>{labels[status.status]}</h2>
              {claim && (
                <p>
                  {plans[claim.plan]} · Revisi {claim.revision}
                </p>
              )}
              <p>
                {status.agent_count}
                {claim && ` dari ${claim.max_agents}`} agent aktif
              </p>
              {status.over_limit && (
                <p className="settings-notice">
                  Jumlah agent aktif melampaui kuota lisensi. Pendaftaran baru
                  dibatasi.
                </p>
              )}
              {claim?.expires_at && (
                <p>Berlaku hingga {formatDate(claim.expires_at)}</p>
              )}
              {claim && (
                <p>
                  Hak rilis pembaruan hingga {formatDate(claim.updates_until)}
                </p>
              )}
              {claim && claim.features.length > 0 && (
                <p>Fitur {claim.features.join(', ')}</p>
              )}
              {status.clock_anomaly && (
                <p role="alert" className="settings-notice">
                  Jam pusat mundur. Pemeriksaan memakai waktu tertinggi yang
                  tercatat.
                </p>
              )}
              {status.remote_failed && (
                <p className="settings-notice">
                  Layanan penerbit belum dapat dihubungi.
                </p>
              )}
              {status.remote_success_at && (
                <p>
                  Pemeriksaan penerbit terakhir{' '}
                  {formatDate(status.remote_success_at)}
                </p>
              )}
              <p className="settings-values">
                Fingerprint instalasi{' '}
                <code>{status.installation_public_key_hash}</code>
              </p>
              <button
                type="button"
                className="button button-secondary"
                onClick={() => {
                  void navigator.clipboard
                    .writeText(status.installation_public_key_hash)
                    .then(() => setNotice('Fingerprint disalin.'))
                    .catch(() =>
                      setError('Salin fingerprint dari teks yang ditampilkan.'),
                    )
                }}
              >
                Salin fingerprint
              </button>
            </section>
            {!status.trust_configured && (
              <p className="settings-notice">
                Konfigurasikan kunci publik penerbit sebelum mengaktifkan
                lisensi.
              </p>
            )}
            {status.trust_configured && (
              <section className="settings-card">
                <h2>Aktivasi dan revokasi</h2>
                <div className="settings-editor">
                  {status.online_configured && (
                    <form
                      className="account-form"
                      onSubmit={(event) => void submit(event, 'activate')}
                    >
                      <label>
                        Kode aktivasi
                        <input
                          type="password"
                          name="code"
                          required
                          autoComplete="off"
                          minLength={43}
                          maxLength={43}
                        />
                      </label>
                      <button
                        type="submit"
                        className="button button-primary"
                        disabled={busy}
                      >
                        Aktifkan
                      </button>
                    </form>
                  )}
                  <form
                    className="account-form"
                    onSubmit={(event) => void submit(event, 'import')}
                  >
                    <label>
                      Berkas lisensi
                      <input type="file" name="artifact" required />
                    </label>
                    <button
                      type="submit"
                      className="button button-primary"
                      disabled={busy}
                    >
                      Impor lisensi
                    </button>
                  </form>
                  <form
                    className="account-form"
                    onSubmit={(event) => void submit(event, 'revocations')}
                  >
                    <label>
                      Berkas revokasi
                      <input type="file" name="artifact" required />
                    </label>
                    <button
                      type="submit"
                      className="button button-secondary"
                      disabled={busy}
                    >
                      Periksa revokasi
                    </button>
                  </form>
                </div>
              </section>
            )}
            {status.reminders.length > 0 && (
              <section className="settings-card">
                <h2>Pengingat masa berlaku</h2>
                <ul>
                  {status.reminders.map((reminder) => (
                    <li key={reminder.id}>
                      Ambang {reminder.days} hari ·{' '}
                      {formatDate(reminder.created_at)}
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </>
        )}
      </main>
    </div>
  )
}
