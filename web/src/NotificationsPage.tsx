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

type Schema = components['schemas']
type Channel = Schema['NotificationChannel']
type Delivery = Schema['NotificationDelivery']
type Input = Schema['NotificationChannelInput']
type Result = Schema['NotificationChannelResult']

const eventLabels: Record<string, string> = {
  finding: 'Temuan agent',
  quarantine: 'Karantina',
  agent: 'Agent terlambat',
  vulnerability: 'Kerentanan',
  remediation: 'Rencana perbaikan',
  license: 'Lisensi',
}

const statusLabels: Record<string, string> = {
  pending: 'Menunggu',
  sent: 'Terkirim',
  failed: 'Gagal',
}

const severityLabels: Record<string, string> = {
  medium: 'sedang',
  high: 'tinggi',
  critical: 'kritis',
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

const failureLabels: Record<string, string> = {
  blocked_address: 'alamat tujuan diblokir',
  tls: 'sertifikat server tidak dipercaya',
  timeout: 'server tujuan tidak merespons',
  network: 'tidak dapat terhubung ke server tujuan',
  invalid_url: 'URL webhook tidak valid',
  payload: 'pesan tidak dapat disusun',
  unsupported: 'jenis saluran tidak didukung',
  smtp_auth: 'server SMTP menolak nama pengguna atau kata sandi',
  starttls_unavailable: 'server SMTP tidak menawarkan STARTTLS',
  channel_unreadable:
    'rahasia saluran tidak terbaca; isi ulang kata sandi atau buat kunci baru',
}

function failure(code: string) {
  const label =
    failureLabels[code] ??
    (code.startsWith('http_')
      ? `penerima membalas HTTP ${code.slice(5)}`
      : code.startsWith('smtp_')
        ? `server SMTP membalas kode ${code.slice(5)}`
        : '')
  return label ? `${label} (${code})` : code
}

function message(error: unknown) {
  if (error instanceof AuthRequestError) {
    if (error.status === 404)
      return 'Saluran notifikasi tidak tersedia. Muat ulang halaman.'
    return error.message
  }
  return 'Notifikasi sementara tidak dapat diakses.'
}

function destination(channel: Channel) {
  const s = channel.settings
  if (channel.kind === 'webhook') return s.url ?? ''
  return `${s.host}:${s.port} (${s.security === 'tls' ? 'TLS' : 'STARTTLS'}) → ${(s.to ?? []).join(', ')}`
}

export default function NotificationsPage() {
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
        else setError(message(cause))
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
      setError(message(cause))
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
      return editing ? 'Saluran diperbarui.' : 'Saluran dibuat.'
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
    <div className="account-shell">
      <header className="account-header">
        <a href="/" className="account-brand">
          HeemalScan
        </a>
        <a className="account-link" href="/pengaturan">
          Pengaturan
        </a>
      </header>
      <main className="settings-main">
        <h1>Notifikasi</h1>
        <p className="notify-hint">
          Kirim peringatan ke webhook HTTPS atau email saat ada temuan,
          karantina, agent berhenti mengirim heartbeat, kerentanan, atau tenggat
          lisensi dan perbaikan.
        </p>
        {!secure && <p>Pengelolaan notifikasi memerlukan HTTPS.</p>}
        {secure && !data && !login && !error && (
          <p role="status">Memuat saluran notifikasi…</p>
        )}
        {login && (
          <p>
            <a className="account-link" href="/masuk">
              Masuk sebagai administrator
            </a>{' '}
            untuk mengelola notifikasi.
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
            <strong>Kunci tanda tangan webhook</strong>
            <p className="notify-hint">
              Simpan sekarang di penerima webhook. Kunci ini tidak ditampilkan
              lagi; buat kunci baru bila hilang.
            </p>
            <code>{secret}</code>
            <div className="settings-actions">
              <button
                type="button"
                className="button button-secondary"
                onClick={() => setSecret('')}
              >
                Sudah disimpan
              </button>
            </div>
          </section>
        )}
        {data && !form && (
          <section className="settings-card">
            <h2>Saluran</h2>
            <button
              type="button"
              className="button button-primary"
              disabled={busy}
              onClick={() => {
                setEditing(undefined)
                setForm({ ...blank, settings: {} })
              }}
            >
              Tambah saluran
            </button>
            {data.items.length === 0 && <p>Belum ada saluran notifikasi.</p>}
            {data.items.map((channel) => (
              <article key={channel.id} className="settings-audit">
                <h3>
                  {channel.name} ·{' '}
                  {channel.kind === 'webhook' ? 'Webhook' : 'Email'} ·{' '}
                  {channel.enabled ? 'Aktif' : 'Nonaktif'}
                </h3>
                <p>{destination(channel)}</p>
                <p>
                  {channel.events.map((item) => eventLabels[item]).join(', ')}
                  {' · '}Tingkat minimum {severityLabels[channel.min_severity]}
                  {channel.include_paths && ' · Menyertakan jalur berkas'}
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
                          return `Pesan uji terkirim ke ${channel.name}.`
                        throw new AuthRequestError(
                          502,
                          `Pesan uji gagal: ${failure(result.code ?? '')}.`,
                        )
                      })
                    }
                  >
                    Kirim uji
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
                    Ubah
                  </button>
                  {channel.kind === 'webhook' && (
                    <button
                      type="button"
                      className="button button-secondary"
                      disabled={busy}
                      onClick={() => {
                        if (
                          !window.confirm(
                            `Buat kunci baru untuk ${channel.name}? Kunci lama langsung tidak berlaku dan penerima webhook perlu diperbarui.`,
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
                          return 'Kunci webhook baru dibuat. Kunci lama tidak berlaku lagi.'
                        })
                      }}
                    >
                      Buat kunci baru
                    </button>
                  )}
                  <button
                    type="button"
                    className="button button-secondary"
                    disabled={busy}
                    onClick={() => {
                      if (
                        !window.confirm(
                          `Hapus saluran ${channel.name} beserta riwayat pengirimannya?`,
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
                        return 'Saluran dihapus.'
                      })
                    }}
                  >
                    Hapus
                  </button>
                </div>
              </article>
            ))}
          </section>
        )}
        {data && form && (
          <section className="settings-card">
            <h2>{editing ? 'Ubah saluran' : 'Saluran baru'}</h2>
            <form className="settings-editor" onSubmit={save}>
              {!editing && (
                <label>
                  Jenis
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
                    <option value="webhook">Webhook HTTPS</option>
                    <option value="email">Email (SMTP)</option>
                  </select>
                </label>
              )}
              <label>
                Nama
                <input
                  required
                  maxLength={80}
                  value={form.name}
                  onChange={(event) => update({ name: event.target.value })}
                />
              </label>
              {form.kind === 'webhook' ? (
                <label>
                  URL webhook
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
                    Server SMTP
                    <input
                      required
                      value={form.settings.host ?? ''}
                      onChange={(event) =>
                        updateSettings({ host: event.target.value })
                      }
                    />
                  </label>
                  <label>
                    Port
                    <input
                      required
                      type="number"
                      min={1}
                      max={65535}
                      value={form.settings.port ?? 587}
                      onChange={(event) =>
                        updateSettings({ port: Number(event.target.value) })
                      }
                    />
                  </label>
                  <label>
                    Keamanan koneksi
                    <select
                      value={form.settings.security ?? 'starttls'}
                      onChange={(event) =>
                        updateSettings({
                          security: event.target.value as 'starttls' | 'tls',
                        })
                      }
                    >
                      <option value="starttls">
                        STARTTLS (biasanya port 587)
                      </option>
                      <option value="tls">
                        TLS langsung (biasanya port 465)
                      </option>
                    </select>
                  </label>
                  <label>
                    Nama pengguna SMTP
                    <input
                      value={form.settings.username ?? ''}
                      onChange={(event) =>
                        updateSettings({ username: event.target.value })
                      }
                    />
                  </label>
                  <label>
                    Kata sandi SMTP
                    <input
                      type="password"
                      autoComplete="new-password"
                      placeholder={
                        editing ? 'Kosongkan untuk mempertahankan' : ''
                      }
                      value={form.password ?? ''}
                      onChange={(event) =>
                        update({ password: event.target.value })
                      }
                    />
                  </label>
                  <label>
                    Alamat pengirim
                    <input
                      required
                      type="email"
                      value={form.settings.from ?? ''}
                      onChange={(event) =>
                        updateSettings({ from: event.target.value })
                      }
                    />
                  </label>
                  <label>
                    Penerima (pisahkan dengan koma, maksimal 10)
                    <input
                      required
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
                <legend>Peristiwa</legend>
                {Object.entries(eventLabels).map(([name, label]) => (
                  <label className="notify-check" key={name}>
                    <input
                      type="checkbox"
                      checked={form.events.includes(name as never)}
                      onChange={(event) =>
                        toggleEvent(name, event.target.checked)
                      }
                    />
                    {label}
                  </label>
                ))}
              </fieldset>
              <label>
                Tingkat minimum temuan dan kerentanan
                <select
                  value={form.min_severity}
                  onChange={(event) =>
                    update({
                      min_severity: event.target.value as Input['min_severity'],
                    })
                  }
                >
                  <option value="medium">Sedang ke atas</option>
                  <option value="high">Tinggi ke atas</option>
                  <option value="critical">Hanya kritis</option>
                </select>
              </label>
              <label>
                Alamat dashboard untuk tautan (opsional)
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
                Sertakan jalur berkas dalam pesan
              </label>
              <label className="notify-check">
                <input
                  type="checkbox"
                  checked={form.enabled}
                  onChange={(event) =>
                    update({ enabled: event.target.checked })
                  }
                />
                Aktifkan saluran
              </label>
              <p className="notify-hint">
                Pesan tidak memuat isi berkas atau nilai rahasia. Jalur berkas
                hanya dikirim bila opsi di atas dipilih.
              </p>
              <div className="settings-actions">
                <button
                  type="submit"
                  className="button button-primary"
                  disabled={busy || form.events.length === 0}
                >
                  Simpan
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
                  Batal
                </button>
              </div>
            </form>
          </section>
        )}
        {data && (
          <section className="settings-card">
            <h2>Pengiriman terbaru</h2>
            {data.deliveries.length === 0 ? (
              <p>Belum ada pengiriman.</p>
            ) : (
              <div className="inventory-table-wrap">
                <table className="inventory-table">
                  <thead>
                    <tr>
                      <th>Waktu</th>
                      <th>Saluran</th>
                      <th>Peristiwa</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.deliveries.map((item) => (
                      <tr key={item.id}>
                        <td>{formatDate(item.created_at)}</td>
                        <td>{names.get(item.channel_id) ?? '—'}</td>
                        <td>
                          {eventLabels[item.event.split('.')[0]] ?? 'Uji kirim'}
                          <small>
                            {item.event} · tingkat{' '}
                            {severityLabels[item.severity] ?? item.severity}
                          </small>
                        </td>
                        <td>
                          {statusLabels[item.status]}
                          <small>
                            {item.attempts} percobaan
                            {item.last_error &&
                              ` · ${failure(item.last_error)}`}
                            {item.status === 'pending' &&
                              ` · berikutnya ${formatDate(item.next_attempt_at)}`}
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
      </main>
    </div>
  )
}
