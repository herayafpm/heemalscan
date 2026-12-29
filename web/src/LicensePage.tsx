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

type License = components['schemas']['License']

const labels: Record<License['status'], [string, string]> = {
  unlicensed: ['Belum berlisensi', 'Unlicensed'],
  active: ['Aktif', 'Active'],
  expired: ['Kedaluwarsa', 'Expired'],
  revoked: ['Dicabut', 'Revoked'],
  invalid: ['Bukti lisensi tidak valid', 'Invalid license proof'],
}
const plans = {
  trial: ['Trial', 'Trial'] as [string, string],
  subscription: ['Berlangganan', 'Subscription'] as [string, string],
  perpetual: ['Perpetual', 'Perpetual'] as [string, string],
}

function description(error: unknown, tr: (id: string, en: string) => string) {
  return error instanceof AuthRequestError
    ? error.message
    : tr(
        'Lisensi sementara tidak dapat diakses.',
        'Licenses are temporarily unavailable.',
      )
}

export default function LicensePage() {
  const { lang, tr } = useText()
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
            tr(
              'Siapkan PKI instalasi untuk mengelola lisensi pada dashboard.',
              'Set up the installation PKI to manage licenses in the dashboard.',
            ),
          )
        else setError(description(cause, tr))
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
      setError(tr('Pilih berkas terlebih dahulu.', 'Choose a file first.'))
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
          ? tr('Bukti revokasi diperiksa.', 'Revocation proof checked.')
          : tr('Bukti lisensi diperiksa.', 'License proof checked.'),
      )
    } catch (cause) {
      setError(description(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  const status = data?.status
  const claim = status?.claims
  return (
    <AdminLayout page="license">
      <h1>{tr('Lisensi', 'License')}</h1>
      {!secure && (
        <p>
          {tr(
            'Pengelolaan lisensi memerlukan HTTPS.',
            'License management requires HTTPS.',
          )}
        </p>
      )}
      {secure && !data && !error && !login && (
        <p role="status">{tr('Memuat lisensi…', 'Loading license…')}</p>
      )}
      {login && (
        <p>
          <a href="/masuk" className="account-link">
            {tr('Masuk sebagai administrator', 'Sign in as administrator')}
          </a>{' '}
          {tr('untuk mengelola lisensi.', 'to manage licenses.')}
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
            <h2>{tr(...labels[status.status])}</h2>
            {claim && (
              <p>
                {tr(...plans[claim.plan])} · {tr('Revisi', 'Revision')}{' '}
                {claim.revision}
              </p>
            )}
            <p>
              {status.agent_count}
              {claim &&
                (lang === 'en'
                  ? ` of ${claim.max_agents}`
                  : ` dari ${claim.max_agents}`)}{' '}
              {tr('agent aktif', 'active agents')}
            </p>
            {status.over_limit && (
              <p className="settings-notice">
                {tr(
                  'Jumlah agent aktif melampaui kuota lisensi. Pendaftaran baru dibatasi.',
                  'Active agents exceed the license quota. New registrations are limited.',
                )}
              </p>
            )}
            {claim?.expires_at && (
              <p>
                {tr('Berlaku hingga', 'Valid until')}{' '}
                {formatDate(claim.expires_at)}
              </p>
            )}
            {claim && (
              <p>
                {tr(
                  'Hak rilis pembaruan hingga',
                  'Update release entitlement until',
                )}{' '}
                {formatDate(claim.updates_until)}
              </p>
            )}
            {claim && claim.features.length > 0 && (
              <p>
                {tr('Fitur', 'Features')} {claim.features.join(', ')}
              </p>
            )}
            {status.clock_anomaly && (
              <p role="alert" className="settings-notice">
                {tr(
                  'Jam pusat mundur. Pemeriksaan memakai waktu tertinggi yang tercatat.',
                  'The hub clock moved backwards. Checks use the highest recorded time.',
                )}
              </p>
            )}
            {status.remote_failed && (
              <p className="settings-notice">
                {tr(
                  'Layanan penerbit belum dapat dihubungi.',
                  'The issuer service cannot be reached yet.',
                )}
              </p>
            )}
            {status.remote_success_at && (
              <p>
                {tr('Pemeriksaan penerbit terakhir', 'Last issuer check')}{' '}
                {formatDate(status.remote_success_at)}
              </p>
            )}
            <p className="settings-values">
              {tr('Fingerprint instalasi', 'Installation fingerprint')}{' '}
              <code>{status.installation_public_key_hash}</code>
            </p>
            <button
              type="button"
              className="button button-secondary"
              onClick={() => {
                void navigator.clipboard
                  .writeText(status.installation_public_key_hash)
                  .then(() =>
                    setNotice(
                      tr('Fingerprint disalin.', 'Fingerprint copied.'),
                    ),
                  )
                  .catch(() =>
                    setError(
                      tr(
                        'Salin fingerprint dari teks yang ditampilkan.',
                        'Copy the fingerprint from the displayed text.',
                      ),
                    ),
                  )
              }}
            >
              {tr('Salin fingerprint', 'Copy fingerprint')}
            </button>
          </section>
          {!status.trust_configured && (
            <p className="settings-notice">
              {tr(
                'Konfigurasikan kunci publik penerbit sebelum mengaktifkan lisensi.',
                'Configure the issuer public key before activating a license.',
              )}
            </p>
          )}
          {status.trust_configured && (
            <section className="settings-card">
              <h2>
                {tr('Aktivasi dan revokasi', 'Activation and revocation')}
              </h2>
              <div className="settings-editor">
                {status.online_configured && (
                  <form
                    className="account-form"
                    onSubmit={(event) => void submit(event, 'activate')}
                  >
                    <label>
                      {tr('Kode aktivasi', 'Activation code')}
                      <input
                        type="password"
                        name="code"
                        placeholder={tr(
                          'Tempel kode aktivasi',
                          'Paste activation code',
                        )}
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
                      {tr('Aktifkan', 'Activate')}
                    </button>
                  </form>
                )}
                <form
                  className="account-form"
                  onSubmit={(event) => void submit(event, 'import')}
                >
                  <label>
                    {tr('Berkas lisensi', 'License file')}
                    <input
                      type="file"
                      name="artifact"
                      placeholder={tr(
                        'Pilih berkas lisensi',
                        'Choose license file',
                      )}
                      required
                    />
                  </label>
                  <button
                    type="submit"
                    className="button button-primary"
                    disabled={busy}
                  >
                    {tr('Impor lisensi', 'Import license')}
                  </button>
                </form>
                <form
                  className="account-form"
                  onSubmit={(event) => void submit(event, 'revocations')}
                >
                  <label>
                    {tr('Berkas revokasi', 'Revocation file')}
                    <input
                      type="file"
                      name="artifact"
                      placeholder={tr(
                        'Pilih berkas revokasi',
                        'Choose revocation file',
                      )}
                      required
                    />
                  </label>
                  <button
                    type="submit"
                    className="button button-secondary"
                    disabled={busy}
                  >
                    {tr('Periksa revokasi', 'Check revocation')}
                  </button>
                </form>
              </div>
            </section>
          )}
          {status.reminders.length > 0 && (
            <section className="settings-card">
              <h2>{tr('Pengingat masa berlaku', 'Expiry reminders')}</h2>
              <ul>
                {status.reminders.map((reminder) => (
                  <li key={reminder.id}>
                    {tr('Ambang', 'Threshold')} {reminder.days}{' '}
                    {tr('hari', 'days')} · {formatDate(reminder.created_at)}
                  </li>
                ))}
              </ul>
            </section>
          )}
        </>
      )}
    </AdminLayout>
  )
}
