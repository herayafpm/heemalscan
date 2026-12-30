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
import './notifications.css'
import AdminLayout from './AdminLayout'
import { useText } from './i18n'

type Tr = (id: string, en: string) => string
type Lang = 'id' | 'en'

type Schema = components['schemas']
type Channel = Schema['NotificationChannel']
type Delivery = Schema['NotificationDelivery']
type Input = Schema['NotificationChannelInput']
type Result = Schema['NotificationChannelResult']

const eventLabels: Record<string, [string, string]> = {
  finding: ['Temuan agent', 'Agent finding'],
  quarantine: ['Karantina', 'Quarantine'],
  agent: ['Agent terlambat', 'Agent overdue'],
  vulnerability: ['Kerentanan', 'Vulnerability'],
  remediation: ['Rencana perbaikan', 'Remediation plan'],
  license: ['Lisensi', 'License'],
  git: ['Scan repositori Git', 'Git repository scan'],
}

const statusLabels: Record<string, [string, string]> = {
  pending: ['Menunggu', 'Pending'],
  sent: ['Terkirim', 'Sent'],
  failed: ['Gagal', 'Failed'],
}

const severityLabels: Record<string, [string, string]> = {
  medium: ['sedang', 'medium'],
  high: ['tinggi', 'high'],
  critical: ['kritis', 'critical'],
}

const blank: Input = {
  kind: 'webhook',
  name: '',
  enabled: true,
  events: ['finding', 'quarantine', 'agent'],
  min_severity: 'high',
  include_paths: false,
  settings: {},
}

const failureLabels: Record<string, [string, string]> = {
  blocked_address: ['alamat tujuan diblokir', 'destination address is blocked'],
  tls: [
    'sertifikat server tidak dipercaya',
    'server certificate is not trusted',
  ],
  timeout: [
    'server tujuan tidak merespons',
    'destination server did not respond',
  ],
  network: [
    'tidak dapat terhubung ke server tujuan',
    'cannot connect to destination server',
  ],
  invalid_url: ['URL webhook tidak valid', 'invalid webhook URL'],
  payload: ['pesan tidak dapat disusun', 'message could not be composed'],
  unsupported: [
    'jenis saluran tidak didukung',
    'channel type is not supported',
  ],
  smtp_auth: [
    'server SMTP menolak nama pengguna atau kata sandi',
    'SMTP server rejected the username or password',
  ],
  starttls_unavailable: [
    'server SMTP tidak menawarkan STARTTLS',
    'SMTP server does not offer STARTTLS',
  ],
  channel_unreadable: [
    'rahasia saluran tidak terbaca; isi ulang kata sandi atau buat kunci baru',
    'channel secret is unreadable; re-enter the password or create a new key',
  ],
}

function failure(code: string, tr: Tr, lang: Lang) {
  const entry = failureLabels[code]
  const label = entry
    ? tr(entry[0], entry[1])
    : code.startsWith('http_')
      ? lang === 'en'
        ? `recipient responded with HTTP ${code.slice(5)}`
        : `penerima membalas HTTP ${code.slice(5)}`
      : code.startsWith('smtp_')
        ? lang === 'en'
          ? `SMTP server responded with code ${code.slice(5)}`
          : `server SMTP membalas kode ${code.slice(5)}`
        : ''
  return label ? `${label} (${code})` : code
}

function message(error: unknown, tr: Tr) {
  if (error instanceof AuthRequestError) {
    if (error.status === 404)
      return tr(
        'Saluran notifikasi tidak tersedia. Muat ulang halaman.',
        'Notification channel is unavailable. Reload the page.',
      )
    return error.message
  }
  return tr(
    'Notifikasi sementara tidak dapat diakses.',
    'Notifications are temporarily unavailable.',
  )
}

function eventName(name: string, tr: Tr) {
  const entry = eventLabels[name]
  return entry ? tr(entry[0], entry[1]) : name
}

function deliveryEventName(event: string, tr: Tr) {
  const entry = eventLabels[event.split('.')[0]]
  return entry ? tr(entry[0], entry[1]) : tr('Uji kirim', 'Test send')
}

function severityName(value: string, tr: Tr) {
  const entry = severityLabels[value]
  return entry ? tr(entry[0], entry[1]) : value
}

function statusName(value: string, tr: Tr) {
  const entry = statusLabels[value]
  return entry ? tr(entry[0], entry[1]) : value
}

function destination(channel: Channel) {
  const s = channel.settings
  if (channel.kind === 'webhook') return s.url ?? ''
  return `${s.host}:${s.port} (${s.security === 'tls' ? 'TLS' : 'STARTTLS'}) → ${(s.to ?? []).join(', ')}`
}

export default function NotificationsPage() {
  const { tr, lang } = useText()
  const secure = window.location.protocol === 'https:'
  const [data, setData] = useState<{
    session: Session
    items: Channel[]
    deliveries: Delivery[]
  }>()
  const [login, setLogin] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [secret, setSecret] = useState('')
  const [form, setForm] = useState<Input>()
  const [editing, setEditing] = useState<Channel>()

  useEffect(() => {
    if (!secure) return
    const controller = new AbortController()
    const { signal } = controller
    void Promise.all([
      accountAPI.session(signal),
      apiRequest<Schema['NotificationChannelList']>('notification-channels', {
        signal,
      }),
    ])
      .then(([session, result]) => {
        if (!signal.aborted) setData({ session, ...result })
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
    const result = await apiRequest<Schema['NotificationChannelList']>(
      'notification-channels',
    )
    setData({ session, ...result })
  }

  async function act(work: () => Promise<string>) {
    if (!data) return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      setNotice(await work())
      await refresh(data.session)
    } catch (cause) {
      setError(message(cause, tr))
      await refresh(data.session).catch(() => undefined)
    } finally {
      setBusy(false)
    }
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!data || !form) return
    const body: Input = editing
      ? { ...form, expected_version: editing.version }
      : form
    void act(async () => {
      const result = await apiRequest<Result>(
        editing
          ? `notification-channels/${editing.id}/update`
          : 'notification-channels/create',
        { method: 'POST', csrf: data.session.csrf_token, body },
      )
      setSecret(result.secret ?? '')
      setForm(undefined)
      setEditing(undefined)
      return editing
        ? tr('Saluran diperbarui.', 'Channel updated.')
        : tr('Saluran dibuat.', 'Channel created.')
    })
  }

  function update(change: Partial<Input>) {
    setForm((current) => (current ? { ...current, ...change } : current))
  }

  function updateSettings(change: Partial<Input['settings']>) {
    setForm((current) =>
      current
        ? { ...current, settings: { ...current.settings, ...change } }
        : current,
    )
  }

  function toggleEvent(name: string, checked: boolean) {
    if (!form) return
    const events = checked
      ? [...form.events, name]
      : form.events.filter((item) => item !== name)
    update({ events: events as Input['events'] })
  }

  const names = new Map(data?.items.map((item) => [item.id, item.name]))
  return (
    <AdminLayout page="notifications">
      <h1>{tr('Notifikasi', 'Notifications')}</h1>
      <p className="notify-hint">
        {tr(
          'Kirim peringatan ke webhook HTTPS atau email saat ada temuan, karantina, agent berhenti mengirim heartbeat, kerentanan, scan Git gagal, atau tenggat lisensi dan perbaikan.',
          'Send alerts to HTTPS webhooks or email for findings, quarantines, agents that stop sending heartbeats, vulnerabilities, failed Git scans, or license and remediation deadlines.',
        )}
      </p>
      {!secure && (
        <p>
          {tr(
            'Pengelolaan notifikasi memerlukan HTTPS.',
            'Notification management requires HTTPS.',
          )}
        </p>
      )}
      {secure && !data && !login && !error && (
        <p role="status">
          {tr('Memuat saluran notifikasi…', 'Loading notification channels…')}
        </p>
      )}
      {login && (
        <p>
          <a className="account-link" href="/masuk">
            {tr('Masuk sebagai administrator', 'Sign in as administrator')}
          </a>{' '}
          {tr('untuk mengelola notifikasi.', 'to manage notifications.')}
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
      {secret && (
        <section className="notify-secret" role="status">
          <strong>
            {tr('Kunci tanda tangan webhook', 'Webhook signing key')}
          </strong>
          <p className="notify-hint">
            {tr(
              'Simpan sekarang di penerima webhook. Kunci ini tidak ditampilkan lagi; buat kunci baru bila hilang.',
              'Save it now in your webhook receiver. This key is not shown again; create a new one if it is lost.',
            )}
          </p>
          <code>{secret}</code>
          <div className="settings-actions">
            <button
              type="button"
              className="button button-secondary"
              onClick={() => setSecret('')}
            >
              {tr('Sudah disimpan', 'Saved')}
            </button>
          </div>
        </section>
      )}
      {data && !form && (
        <section className="settings-card">
          <h2>{tr('Saluran', 'Channels')}</h2>
          <button
            type="button"
            className="button button-primary"
            disabled={busy}
            onClick={() => {
              setEditing(undefined)
              setForm({ ...blank, settings: {} })
            }}
          >
            {tr('Tambah saluran', 'Add channel')}
          </button>
          {data.items.length === 0 && (
            <p>
              {tr(
                'Belum ada saluran notifikasi.',
                'No notification channels yet.',
              )}
            </p>
          )}
          {data.items.map((channel) => (
            <article key={channel.id} className="settings-audit">
              <h3>
                {channel.name} ·{' '}
                {channel.kind === 'webhook'
                  ? tr('Webhook', 'Webhook')
                  : tr('Email', 'Email')}{' '}
                ·{' '}
                {channel.enabled
                  ? tr('Aktif', 'Active')
                  : tr('Nonaktif', 'Inactive')}
              </h3>
              <p>{destination(channel)}</p>
              <p>
                {channel.events.map((item) => eventName(item, tr)).join(', ')}
                {' · '}
                {tr('Tingkat minimum', 'Minimum level')}{' '}
                {severityName(channel.min_severity, tr)}
                {channel.include_paths &&
                  ` · ${tr('Menyertakan jalur berkas', 'Includes file paths')}`}
              </p>
              <div className="settings-actions">
                <button
                  type="button"
                  className="button button-secondary"
                  disabled={busy}
                  onClick={() =>
                    void act(async () => {
                      const result = await apiRequest<
                        Schema['NotificationTestResult']
                      >(`notification-channels/${channel.id}/test`, {
                        method: 'POST',
                        csrf: data.session.csrf_token,
                      })
                      if (result.result === 'sent')
                        return lang === 'en'
                          ? `Test message sent to ${channel.name}.`
                          : `Pesan uji terkirim ke ${channel.name}.`
                      throw new AuthRequestError(
                        502,
                        lang === 'en'
                          ? `Test message failed: ${failure(result.code ?? '', tr, lang)}.`
                          : `Pesan uji gagal: ${failure(result.code ?? '', tr, lang)}.`,
                      )
                    })
                  }
                >
                  {tr('Kirim uji', 'Send test')}
                </button>
                <button
                  type="button"
                  className="button button-secondary"
                  disabled={busy}
                  onClick={() => {
                    setEditing(channel)
                    setForm({
                      kind: channel.kind,
                      name: channel.name,
                      enabled: channel.enabled,
                      events: channel.events,
                      min_severity: channel.min_severity,
                      include_paths: channel.include_paths,
                      settings: channel.settings,
                    })
                  }}
                >
                  {tr('Ubah', 'Edit')}
                </button>
                {channel.kind === 'webhook' && (
                  <button
                    type="button"
                    className="button button-secondary"
                    disabled={busy}
                    onClick={() => {
                      if (
                        !window.confirm(
                          lang === 'en'
                            ? `Create a new key for ${channel.name}? The old key stops working immediately and webhook receivers must be updated.`
                            : `Buat kunci baru untuk ${channel.name}? Kunci lama langsung tidak berlaku dan penerima webhook perlu diperbarui.`,
                        )
                      )
                        return
                      void act(async () => {
                        const result = await apiRequest<Result>(
                          `notification-channels/${channel.id}/rotate-secret`,
                          {
                            method: 'POST',
                            csrf: data.session.csrf_token,
                            body: { expected_version: channel.version },
                          },
                        )
                        setSecret(result.secret ?? '')
                        return tr(
                          'Kunci webhook baru dibuat. Kunci lama tidak berlaku lagi.',
                          'New webhook key created. The old key no longer works.',
                        )
                      })
                    }}
                  >
                    {tr('Buat kunci baru', 'Create new key')}
                  </button>
                )}
                <button
                  type="button"
                  className="button button-secondary"
                  disabled={busy}
                  onClick={() => {
                    if (
                      !window.confirm(
                        lang === 'en'
                          ? `Delete channel ${channel.name} and its delivery history?`
                          : `Hapus saluran ${channel.name} beserta riwayat pengirimannya?`,
                      )
                    )
                      return
                    void act(async () => {
                      await apiRequest<void>(
                        `notification-channels/${channel.id}/delete`,
                        {
                          method: 'POST',
                          csrf: data.session.csrf_token,
                          body: { expected_version: channel.version },
                        },
                      )
                      return tr('Saluran dihapus.', 'Channel deleted.')
                    })
                  }}
                >
                  {tr('Hapus', 'Delete')}
                </button>
              </div>
            </article>
          ))}
        </section>
      )}
      {data && form && (
        <section className="settings-card">
          <h2>
            {editing
              ? tr('Ubah saluran', 'Edit channel')
              : tr('Saluran baru', 'New channel')}
          </h2>
          <form className="settings-editor" onSubmit={save}>
            {!editing && (
              <label>
                {tr('Jenis', 'Type')}
                <select
                  value={form.kind}
                  onChange={(event) =>
                    setForm({
                      ...form,
                      kind: event.target.value as Input['kind'],
                      settings:
                        event.target.value === 'email'
                          ? { port: 587, security: 'starttls', to: [] }
                          : {},
                    })
                  }
                >
                  <option value="webhook">
                    {tr('Webhook HTTPS', 'HTTPS webhook')}
                  </option>
                  <option value="email">
                    {tr('Email (SMTP)', 'Email (SMTP)')}
                  </option>
                </select>
              </label>
            )}
            <label>
              {tr('Nama', 'Name')}
              <input
                required
                maxLength={80}
                placeholder={tr(
                  'contoh: Webhook operasi',
                  'e.g. Operations webhook',
                )}
                value={form.name}
                onChange={(event) => update({ name: event.target.value })}
              />
            </label>
            {form.kind === 'webhook' ? (
              <label>
                {tr('URL webhook', 'Webhook URL')}
                <input
                  required
                  type="url"
                  placeholder="https://"
                  value={form.settings.url ?? ''}
                  onChange={(event) =>
                    updateSettings({ url: event.target.value })
                  }
                />
              </label>
            ) : (
              <>
                <label>
                  {tr('Server SMTP', 'SMTP server')}
                  <input
                    required
                    placeholder="smtp.example.com"
                    value={form.settings.host ?? ''}
                    onChange={(event) =>
                      updateSettings({ host: event.target.value })
                    }
                  />
                </label>
                <label>
                  {tr('Port', 'Port')}
                  <input
                    required
                    type="number"
                    min={1}
                    max={65535}
                    placeholder="587"
                    value={form.settings.port ?? 587}
                    onChange={(event) =>
                      updateSettings({ port: Number(event.target.value) })
                    }
                  />
                </label>
                <label>
                  {tr('Keamanan koneksi', 'Connection security')}
                  <select
                    value={form.settings.security ?? 'starttls'}
                    onChange={(event) =>
                      updateSettings({
                        security: event.target.value as 'starttls' | 'tls',
                      })
                    }
                  >
                    <option value="starttls">
                      {tr(
                        'STARTTLS (biasanya port 587)',
                        'STARTTLS (usually port 587)',
                      )}
                    </option>
                    <option value="tls">
                      {tr(
                        'TLS langsung (biasanya port 465)',
                        'Direct TLS (usually port 465)',
                      )}
                    </option>
                  </select>
                </label>
                <label>
                  {tr('Nama pengguna SMTP', 'SMTP username')}
                  <input
                    placeholder={tr(
                      'contoh: alerts@example.com',
                      'e.g. alerts@example.com',
                    )}
                    value={form.settings.username ?? ''}
                    onChange={(event) =>
                      updateSettings({ username: event.target.value })
                    }
                  />
                </label>
                <label>
                  {tr('Kata sandi SMTP', 'SMTP password')}
                  <input
                    type="password"
                    autoComplete="new-password"
                    placeholder={
                      editing
                        ? tr(
                            'Kosongkan untuk mempertahankan',
                            'Leave blank to keep current',
                          )
                        : tr('Kata sandi SMTP', 'SMTP password')
                    }
                    value={form.password ?? ''}
                    onChange={(event) =>
                      update({ password: event.target.value })
                    }
                  />
                </label>
                <label>
                  {tr('Alamat pengirim', 'Sender address')}
                  <input
                    required
                    type="email"
                    placeholder="alerts@example.com"
                    value={form.settings.from ?? ''}
                    onChange={(event) =>
                      updateSettings({ from: event.target.value })
                    }
                  />
                </label>
                <label>
                  {tr(
                    'Penerima (pisahkan dengan koma, maksimal 10)',
                    'Recipients (comma-separated, up to 10)',
                  )}
                  <input
                    required
                    placeholder="ops@example.com, security@example.com"
                    value={(form.settings.to ?? []).join(', ')}
                    onChange={(event) =>
                      updateSettings({
                        to: event.target.value
                          .split(',')
                          .map((item) => item.trim())
                          .filter(Boolean),
                      })
                    }
                  />
                </label>
              </>
            )}
            <fieldset className="notify-checks">
              <legend>{tr('Peristiwa', 'Events')}</legend>
              {Object.entries(eventLabels).map(([name, label]) => (
                <label className="notify-check" key={name}>
                  <input
                    type="checkbox"
                    checked={form.events.includes(name as never)}
                    onChange={(event) =>
                      toggleEvent(name, event.target.checked)
                    }
                  />
                  {tr(label[0], label[1])}
                </label>
              ))}
            </fieldset>
            <label>
              {tr(
                'Tingkat minimum temuan dan kerentanan',
                'Minimum finding and vulnerability severity',
              )}
              <select
                value={form.min_severity}
                onChange={(event) =>
                  update({
                    min_severity: event.target.value as Input['min_severity'],
                  })
                }
              >
                <option value="medium">
                  {tr('Sedang ke atas', 'Medium and above')}
                </option>
                <option value="high">
                  {tr('Tinggi ke atas', 'High and above')}
                </option>
                <option value="critical">
                  {tr('Hanya kritis', 'Critical only')}
                </option>
              </select>
            </label>
            <label>
              {tr(
                'Alamat dashboard untuk tautan (opsional)',
                'Dashboard address for links (optional)',
              )}
              <input
                type="url"
                placeholder="https://"
                value={form.settings.link_base ?? ''}
                onChange={(event) =>
                  updateSettings({ link_base: event.target.value })
                }
              />
            </label>
            <label className="notify-check">
              <input
                type="checkbox"
                checked={form.include_paths}
                onChange={(event) =>
                  update({ include_paths: event.target.checked })
                }
              />
              {tr(
                'Sertakan jalur berkas dalam pesan',
                'Include file paths in messages',
              )}
            </label>
            <label className="notify-check">
              <input
                type="checkbox"
                checked={form.enabled}
                onChange={(event) => update({ enabled: event.target.checked })}
              />
              {tr('Aktifkan saluran', 'Enable channel')}
            </label>
            <p className="notify-hint">
              {tr(
                'Pesan tidak memuat isi berkas atau nilai rahasia. Jalur berkas hanya dikirim bila opsi di atas dipilih.',
                'Messages do not contain file contents or secret values. File paths are only sent when the option above is selected.',
              )}
            </p>
            <div className="settings-actions">
              <button
                type="submit"
                className="button button-primary"
                disabled={busy || form.events.length === 0}
              >
                {tr('Simpan', 'Save')}
              </button>
              <button
                type="button"
                className="button button-secondary"
                disabled={busy}
                onClick={() => {
                  setForm(undefined)
                  setEditing(undefined)
                }}
              >
                {tr('Batal', 'Cancel')}
              </button>
            </div>
          </form>
        </section>
      )}
      {data && (
        <section className="settings-card">
          <h2>{tr('Pengiriman terbaru', 'Recent deliveries')}</h2>
          {data.deliveries.length === 0 ? (
            <p>{tr('Belum ada pengiriman.', 'No deliveries yet.')}</p>
          ) : (
            <div className="inventory-table-wrap">
              <table className="inventory-table">
                <thead>
                  <tr>
                    <th>{tr('Waktu', 'Time')}</th>
                    <th>{tr('Saluran', 'Channel')}</th>
                    <th>{tr('Peristiwa', 'Event')}</th>
                    <th>{tr('Status', 'Status')}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.deliveries.map((item) => (
                    <tr key={item.id}>
                      <td>{formatDate(item.created_at)}</td>
                      <td>{names.get(item.channel_id) ?? '—'}</td>
                      <td>
                        {deliveryEventName(item.event, tr)}
                        <small>
                          {item.event} · {tr('tingkat', 'severity')}{' '}
                          {severityName(item.severity, tr)}
                        </small>
                      </td>
                      <td>
                        {statusName(item.status, tr)}
                        <small>
                          {lang === 'en'
                            ? `${item.attempts} ${item.attempts === 1 ? 'attempt' : 'attempts'}`
                            : `${item.attempts} percobaan`}
                          {item.last_error &&
                            ` · ${failure(item.last_error, tr, lang)}`}
                          {item.status === 'pending' &&
                            ` · ${tr('berikutnya', 'next')} ${formatDate(item.next_attempt_at)}`}
                        </small>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </AdminLayout>
  )
}
