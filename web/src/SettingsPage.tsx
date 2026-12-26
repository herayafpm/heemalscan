import { useEffect, useState, type FormEvent } from 'react'
import { accountAPI, AuthRequestError, type Session } from './api/auth'
import {
  configurationAPI,
  type AuditPage,
  type Catalog,
  type Field,
  type Revision,
  type Scope,
  type Value,
} from './api/configuration'
import './account.css'
import './settings.css'

const scopeLabels: Record<Scope, string> = {
  global: 'Global',
  agent: 'Agent',
  target: 'Target',
}

const labels: Record<string, string> = {
  'ui.timezone': 'Zona waktu',
  'scan.full_scan_concurrency_per_agent': 'Scan penuh bersamaan per agent',
  'scan.file_worker_concurrency_per_agent': 'Worker file bersamaan per agent',
  'scan.worker_cpu_percent_of_one_core': 'Anggaran CPU (% satu inti)',
  'scan.worker_memory_total_mib': 'Anggaran memori worker (MiB)',
  'scan.max_content_file_mib': 'Ukuran file maksimum (MiB)',
  'scan.archive_total_expanded_mib': 'Batas ekstraksi arsip (MiB)',
  'scan.archive_max_entries': 'Batas entri dalam arsip',
  'scan.archive_max_depth': 'Kedalaman arsip maksimum',
  'scan.per_file_timeout_seconds': 'Batas waktu per file (detik)',
  'scan.file_stability_seconds': 'Jeda kestabilan file (detik)',
  'scan.reconciliation_interval_hours': 'Interval rekonsiliasi (jam)',
  'scan.exclude_paths': 'Path yang dikecualikan',
  'agent.heartbeat_seconds': 'Interval heartbeat agent (detik)',
  'agent.stale_after_seconds': 'Ambang agent tidak aktif (detik)',
  'agent.offline_spool_quota_mib': 'Kuota antrean offline (MiB)',
  'agent.retry_max_attempts': 'Jumlah percobaan ulang',
  'agent.retry_initial_seconds': 'Jeda awal percobaan ulang (detik)',
  'agent.retry_max_seconds': 'Jeda maksimum percobaan ulang (detik)',
  'updates.advisory_check_interval_hours': 'Interval pembaruan advisory (jam)',
  'updates.advisory_stale_after_hours': 'Ambang advisory kedaluwarsa (jam)',
  'quarantine.quota_gib_per_agent': 'Kuota karantina per agent (GiB)',
  'quarantine.auto_enabled': 'Mode karantina target',
  'storage.quota_warning_percentages': 'Ambang peringatan kuota (%)',
  'storage.minimum_disk_headroom_gib': 'Cadangan disk minimum (GiB)',
  'storage.minimum_disk_headroom_percent': 'Cadangan disk minimum (%)',
  'storage.scan_detail_retention_days': 'Retensi detail scan (hari)',
  'storage.operational_log_retention_days': 'Retensi log operasional (hari)',
  'storage.audit_retention_days': 'Retensi audit (hari)',
  'backup.destination': 'Tujuan backup lokal',
  'backup.enabled': 'Aktifkan backup terjadwal',
  'backup.interval_hours_after_setup': 'Interval backup setelah aktivasi (jam)',
  'backup.retain_successful_snapshots': 'Jumlah snapshot yang dipertahankan',
}

const runtimeLabels: Record<Field['runtime'], string> = {
  applied: 'Diterapkan',
  partial: 'Diterapkan sebagian',
  pending: 'Belum diterapkan',
}

function label(field: string) {
  return labels[field] ?? field
}

function display(value: Value | undefined) {
  if (value === undefined) return 'Warisan'
  if (value === null) return 'Kosong'
  if (Array.isArray(value)) return value.length ? value.join(', ') : 'Kosong'
  return String(value)
}

function editValue(field: Field, value: Value | undefined) {
  if (Array.isArray(value))
    return value.join(field.kind === 'relative_paths' ? '\n' : ', ')
  return value == null ? '' : String(value)
}

function fieldValue(field: Field, input: string): Value {
  switch (field.kind) {
    case 'boolean':
      return input === 'true'
    case 'integer':
      return Number(input)
    case 'percent_pair':
      return input.split(',').map((value) => Number(value.trim()))
    case 'relative_paths':
      return input
        .split('\n')
        .map((path) => path.trim())
        .filter(Boolean)
    case 'backup_path':
      return input.trim() || null
    default:
      return input.trim()
  }
}

function message(cause: unknown) {
  return cause instanceof AuthRequestError
    ? cause.message
    : 'Layanan pengaturan tidak dapat dihubungi.'
}

function auditTime(value: string, timezone: string) {
  const date = new Date(value)
  try {
    return date.toLocaleString('id-ID', { timeZone: timezone })
  } catch {
    return date.toLocaleString('id-ID', { timeZone: 'Asia/Jakarta' })
  }
}

export default function SettingsPage() {
  const [session, setSession] = useState<Session>()
  const [catalog, setCatalog] = useState<Catalog>()
  const [revision, setRevision] = useState<Revision>()
  const [audit, setAudit] = useState<AuditPage>()
  const [timezone, setTimezone] = useState('Asia/Jakarta')
  const [scope, setScope] = useState<Scope>('global')
  const [id, setId] = useState('')
  const [selected, setSelected] = useState<Field>()
  const [input, setInput] = useState('')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')
  const [access, setAccess] = useState<
    'loading' | 'login' | 'forbidden' | 'ready' | 'unavailable'
  >(window.location.protocol === 'https:' ? 'loading' : 'unavailable')

  useEffect(() => {
    if (window.location.protocol !== 'https:') return
    const controller = new AbortController()
    const { signal } = controller
    void accountAPI
      .session(signal)
      .then(async (details) => {
        if (details.role !== 'admin') {
          setAccess('forbidden')
          return
        }
        const [schema, settings, history] = await Promise.all([
          configurationAPI.catalog(signal),
          configurationAPI.get('global', undefined, signal),
          configurationAPI.audit(undefined, signal),
        ])
        setSession(details)
        setCatalog(schema)
        setRevision(settings)
        setTimezone(String(settings.effective['ui.timezone']))
        setAudit(history)
        setAccess('ready')
      })
      .catch((cause: unknown) => {
        if (signal.aborted) return
        setAccess(
          cause instanceof AuthRequestError && cause.status === 401
            ? 'login'
            : 'unavailable',
        )
      })
    return () => controller.abort()
  }, [])

  function selectField(field: Field, current: Revision) {
    setSelected(field)
    setInput(editValue(field, current.effective[field.name]))
  }

  async function load(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const settings = await configurationAPI.get(
        scope,
        scope === 'global' ? undefined : id.trim(),
      )
      setRevision(settings)
      setTimezone(String(settings.effective['ui.timezone']))
      setSelected(undefined)
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  async function save(reset: boolean) {
    if (!selected || !revision || !session) return
    setBusy(true)
    setError('')
    setNotice('')
    const overrides = { ...revision.overrides }
    if (reset) delete overrides[selected.name]
    else overrides[selected.name] = fieldValue(selected, input)
    try {
      const updated = await configurationAPI.save(
        revision,
        overrides,
        session.csrf_token,
      )
      setRevision(updated)
      setTimezone(String(updated.effective['ui.timezone']))
      selectField(selected, updated)
      setNotice(
        updated.revision === revision.revision
          ? 'Nilai tetap sama.'
          : `Revisi ${updated.revision} tersimpan.`,
      )
      try {
        setAudit(await configurationAPI.audit())
      } catch {
        setNotice(
          `Revisi ${updated.revision} tersimpan. Muat ulang untuk melihat audit terbaru.`,
        )
      }
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  async function moreAudit() {
    if (!audit?.next_cursor) return
    setBusy(true)
    setError('')
    try {
      const next = await configurationAPI.audit(audit.next_cursor)
      setAudit({
        items: [...audit.items, ...next.items],
        next_cursor: next.next_cursor,
      })
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  const fields =
    catalog?.fields.filter((field) => field.scopes.includes(scope)) ?? []

  return (
    <div className="account-shell">
      <header className="account-header">
        <a href="/" className="account-brand">
          HeemalScan
        </a>
        <a href="/masuk" className="account-link">
          Akun
        </a>
      </header>
      <main className="settings-main">
        <h1>Pengaturan</h1>
        {access === 'loading' && <p role="status">Memuat pengaturan…</p>}
        {access === 'login' && (
          <p>
            <a href="/masuk" className="account-link">
              Masuk sebagai administrator
            </a>{' '}
            untuk membuka pengaturan.
          </p>
        )}
        {access === 'forbidden' && (
          <p role="status">Halaman ini memerlukan akses administrator.</p>
        )}
        {access === 'unavailable' && (
          <p role="status">
            Buka dashboard HTTPS dengan PostgreSQL terkonfigurasi untuk
            mengelola pengaturan.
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
        {access === 'ready' && (
          <>
            <form className="settings-scope" onSubmit={load}>
              <label>
                Cakupan
                <select
                  disabled={busy}
                  value={scope}
                  onChange={(event) => {
                    setScope(event.target.value as Scope)
                    setId('')
                    setRevision(undefined)
                    setSelected(undefined)
                  }}
                >
                  {(Object.keys(scopeLabels) as Scope[]).map((item) => (
                    <option value={item} key={item}>
                      {scopeLabels[item]}
                    </option>
                  ))}
                </select>
              </label>
              {scope !== 'global' && (
                <label>
                  ID {scopeLabels[scope]}
                  <input
                    value={id}
                    disabled={busy}
                    required
                    onChange={(event) => {
                      setId(event.target.value)
                      setRevision(undefined)
                      setSelected(undefined)
                    }}
                  />
                </label>
              )}
              <button className="button button-secondary" disabled={busy}>
                Muat pengaturan
              </button>
            </form>
            {revision && (
              <section className="settings-card">
                <h2>Konfigurasi {scopeLabels[revision.scope]}</h2>
                <p>
                  Revisi {revision.revision} · Backup{' '}
                  {revision.backup_state === 'pending_verification'
                    ? 'menunggu verifikasi tujuan'
                    : 'belum dikonfigurasi'}
                </p>
                <form
                  className="settings-editor"
                  onSubmit={(event) => {
                    event.preventDefault()
                    void save(false)
                  }}
                >
                  <label>
                    Pengaturan
                    <select
                      value={selected?.name ?? ''}
                      disabled={busy}
                      onChange={(event) => {
                        const field = fields.find(
                          (item) => item.name === event.target.value,
                        )
                        if (field) selectField(field, revision)
                        else setSelected(undefined)
                      }}
                    >
                      <option value="">Pilih pengaturan</option>
                      {fields.map((field) => (
                        <option key={field.name} value={field.name}>
                          {label(field.name)}
                          {field.runtime === 'applied'
                            ? ''
                            : ` (${runtimeLabels[field.runtime]})`}
                        </option>
                      ))}
                    </select>
                  </label>
                  {selected && (
                    <>
                      <p className="settings-values">
                        Nilai efektif{' '}
                        <strong>
                          {display(revision.effective[selected.name])}
                        </strong>{' '}
                        · Warisan{' '}
                        <strong>
                          {display(revision.inherited[selected.name])}
                        </strong>
                      </p>
                      {selected.runtime !== 'applied' && (
                        <p className="settings-notice" role="status">
                          {runtimeLabels[selected.runtime]}: nilai disimpan dan
                          diaudit, tetapi belum dipakai penuh oleh runtime.
                        </p>
                      )}
                      <label>
                        Override
                        {selected.kind === 'boolean' ? (
                          <select
                            value={input}
                            disabled={busy}
                            onChange={(event) => setInput(event.target.value)}
                          >
                            <option value="false">Observasi</option>
                            <option value="true">Karantina otomatis</option>
                          </select>
                        ) : selected.kind === 'relative_paths' ? (
                          <textarea
                            value={input}
                            disabled={busy}
                            onChange={(event) => setInput(event.target.value)}
                            placeholder="Satu path relatif per baris"
                            rows={4}
                          />
                        ) : (
                          <input
                            value={input}
                            disabled={busy}
                            type={
                              selected.kind === 'integer' ? 'number' : 'text'
                            }
                            min={selected.min}
                            max={selected.max}
                            step={selected.kind === 'integer' ? 1 : undefined}
                            required={selected.kind !== 'backup_path'}
                            onChange={(event) => setInput(event.target.value)}
                            placeholder={
                              selected.kind === 'percent_pair'
                                ? '80, 95'
                                : undefined
                            }
                          />
                        )}
                      </label>
                      <div className="settings-actions">
                        <button
                          className="button button-primary"
                          disabled={busy}
                        >
                          Simpan override
                        </button>
                        <button
                          type="button"
                          className="button button-secondary"
                          disabled={
                            busy || !(selected.name in revision.overrides)
                          }
                          onClick={() => void save(true)}
                        >
                          Gunakan nilai warisan
                        </button>
                      </div>
                    </>
                  )}
                </form>
              </section>
            )}
            <section className="settings-card" aria-labelledby="audit-title">
              <h2 id="audit-title">Audit perubahan</h2>
              {!audit?.items.length && <p>Belum ada perubahan konfigurasi.</p>}
              {audit?.items.map((event) => (
                <article key={event.id} className="settings-audit">
                  <h3>
                    {scopeLabels[event.details.scope]} · Revisi{' '}
                    {event.details.revision}
                  </h3>
                  <p>
                    <time dateTime={event.created_at}>
                      {auditTime(event.created_at, timezone)}
                    </time>{' '}
                    · {event.actor_id}
                    {event.object_id ? ` · ${event.object_id}` : ''}
                  </p>
                  <ul>
                    {event.details.changes.map((change) => (
                      <li key={change.field}>
                        {label(change.field)} ·{' '}
                        {change.redacted
                          ? 'Nilai disamarkan'
                          : `${display(change.before)} menjadi ${display(change.after)}`}
                      </li>
                    ))}
                  </ul>
                </article>
              ))}
              {audit?.next_cursor && (
                <button
                  className="button button-secondary"
                  disabled={busy}
                  onClick={() => void moreAudit()}
                >
                  Muat audit berikutnya
                </button>
              )}
            </section>
          </>
        )}
      </main>
    </div>
  )
}
