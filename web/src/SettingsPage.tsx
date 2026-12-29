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
import AdminLayout from './AdminLayout'
import { useText } from './i18n'

type Tr = (id: string, en: string) => string

const scopeLabels: Record<Scope, [string, string]> = {
  global: ['Global', 'Global'],
  agent: ['Agent', 'Agent'],
  target: ['Target', 'Target'],
}

const labels: Record<string, [string, string]> = {
  'ui.timezone': ['Zona waktu', 'Time zone'],
  'scan.full_scan_concurrency_per_agent': [
    'Scan penuh bersamaan per agent',
    'Concurrent full scans per agent',
  ],
  'scan.file_worker_concurrency_per_agent': [
    'Worker file bersamaan per agent',
    'Concurrent file workers per agent',
  ],
  'scan.worker_cpu_percent_of_one_core': [
    'Anggaran CPU (% satu inti)',
    'CPU budget (% of one core)',
  ],
  'scan.worker_memory_total_mib': [
    'Anggaran memori worker (MiB)',
    'Worker memory budget (MiB)',
  ],
  'scan.max_content_file_mib': [
    'Ukuran file maksimum (MiB)',
    'Maximum file size (MiB)',
  ],
  'scan.archive_total_expanded_mib': [
    'Batas ekstraksi arsip (MiB)',
    'Archive extraction limit (MiB)',
  ],
  'scan.archive_max_entries': [
    'Batas entri dalam arsip',
    'Maximum archive entries',
  ],
  'scan.archive_max_depth': [
    'Kedalaman arsip maksimum',
    'Maximum archive depth',
  ],
  'scan.per_file_timeout_seconds': [
    'Batas waktu per file (detik)',
    'Per-file timeout (seconds)',
  ],
  'scan.file_stability_seconds': [
    'Jeda kestabilan file (detik)',
    'File stability delay (seconds)',
  ],
  'scan.reconciliation_interval_hours': [
    'Interval rekonsiliasi (jam)',
    'Reconciliation interval (hours)',
  ],
  'scan.exclude_paths': ['Path yang dikecualikan', 'Excluded paths'],
  'agent.heartbeat_seconds': [
    'Interval heartbeat agent (detik)',
    'Agent heartbeat interval (seconds)',
  ],
  'agent.stale_after_seconds': [
    'Ambang agent tidak aktif (detik)',
    'Agent inactive threshold (seconds)',
  ],
  'agent.offline_spool_quota_mib': [
    'Kuota antrean offline (MiB)',
    'Offline spool quota (MiB)',
  ],
  'agent.retry_max_attempts': [
    'Jumlah percobaan ulang',
    'Maximum retry attempts',
  ],
  'agent.retry_initial_seconds': [
    'Jeda awal percobaan ulang (detik)',
    'Initial retry delay (seconds)',
  ],
  'agent.retry_max_seconds': [
    'Jeda maksimum percobaan ulang (detik)',
    'Maximum retry delay (seconds)',
  ],
  'updates.advisory_check_interval_hours': [
    'Interval pembaruan advisory (jam)',
    'Advisory update interval (hours)',
  ],
  'updates.advisory_stale_after_hours': [
    'Ambang advisory kedaluwarsa (jam)',
    'Advisory expiry threshold (hours)',
  ],
  'quarantine.quota_gib_per_agent': [
    'Kuota karantina per agent (GiB)',
    'Quarantine quota per agent (GiB)',
  ],
  'quarantine.auto_enabled': [
    'Mode karantina target',
    'Target quarantine mode',
  ],
  'storage.quota_warning_percentages': [
    'Ambang peringatan kuota (%)',
    'Quota warning thresholds (%)',
  ],
  'storage.minimum_disk_headroom_gib': [
    'Cadangan disk minimum (GiB)',
    'Minimum disk headroom (GiB)',
  ],
  'storage.minimum_disk_headroom_percent': [
    'Cadangan disk minimum (%)',
    'Minimum disk headroom (%)',
  ],
  'storage.scan_detail_retention_days': [
    'Retensi detail scan (hari)',
    'Scan detail retention (days)',
  ],
  'storage.operational_log_retention_days': [
    'Retensi log operasional (hari)',
    'Operational log retention (days)',
  ],
  'storage.audit_retention_days': [
    'Retensi audit (hari)',
    'Audit retention (days)',
  ],
  'backup.destination': ['Tujuan backup lokal', 'Local backup destination'],
  'backup.enabled': ['Aktifkan backup terjadwal', 'Enable scheduled backups'],
  'backup.interval_hours_after_setup': [
    'Interval backup setelah aktivasi (jam)',
    'Backup interval after activation (hours)',
  ],
  'backup.retain_successful_snapshots': [
    'Jumlah snapshot yang dipertahankan',
    'Number of snapshots retained',
  ],
}

const runtimeLabels: Record<Field['runtime'], [string, string]> = {
  applied: ['Diterapkan', 'Applied'],
  partial: ['Diterapkan sebagian', 'Partially applied'],
  pending: ['Belum diterapkan', 'Not yet applied'],
}

function label(field: string, tr: Tr) {
  const value = labels[field]
  return value ? tr(value[0], value[1]) : field
}

function display(value: Value | undefined, tr: Tr) {
  if (value === undefined) return tr('Warisan', 'Inherited')
  if (value === null) return tr('Kosong', 'Empty')
  if (Array.isArray(value))
    return value.length ? value.join(', ') : tr('Kosong', 'Empty')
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

function message(cause: unknown, tr: Tr) {
  return cause instanceof AuthRequestError
    ? cause.message
    : tr(
        'Layanan pengaturan tidak dapat dihubungi.',
        'Settings service is unreachable.',
      )
}

function auditTime(value: string, timezone: string, lang: 'id' | 'en') {
  const date = new Date(value)
  const locale = lang === 'en' ? 'en-US' : 'id-ID'
  try {
    return date.toLocaleString(locale, { timeZone: timezone })
  } catch {
    return date.toLocaleString(locale, { timeZone: 'Asia/Jakarta' })
  }
}

export default function SettingsPage() {
  const { tr, lang } = useText()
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
      setError(message(cause, tr))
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
          ? tr('Nilai tetap sama.', 'Values are unchanged.')
          : lang === 'en'
            ? `Revision ${updated.revision} saved.`
            : `Revisi ${updated.revision} tersimpan.`,
      )
      try {
        setAudit(await configurationAPI.audit())
      } catch {
        setNotice(
          lang === 'en'
            ? `Revision ${updated.revision} saved. Reload to see the latest audit.`
            : `Revisi ${updated.revision} tersimpan. Muat ulang untuk melihat audit terbaru.`,
        )
      }
    } catch (cause) {
      setError(message(cause, tr))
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
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  const fields =
    catalog?.fields.filter((field) => field.scopes.includes(scope)) ?? []

  return (
    <AdminLayout page="settings">
      <h1>{tr('Pengaturan', 'Settings')}</h1>
      {access === 'loading' && (
        <p role="status">{tr('Memuat pengaturan…', 'Loading settings…')}</p>
      )}
      {access === 'login' && (
        <p>
          <a href="/masuk" className="account-link">
            {tr('Masuk sebagai administrator', 'Sign in as administrator')}
          </a>{' '}
          {tr('untuk membuka pengaturan.', 'to open settings.')}
        </p>
      )}
      {access === 'forbidden' && (
        <p role="status">
          {tr(
            'Halaman ini memerlukan akses administrator.',
            'This page requires administrator access.',
          )}
        </p>
      )}
      {access === 'unavailable' && (
        <p role="status">
          {tr(
            'Buka dashboard HTTPS dengan PostgreSQL terkonfigurasi untuk mengelola pengaturan.',
            'Open the dashboard over HTTPS with PostgreSQL configured to manage settings.',
          )}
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
              {tr('Cakupan', 'Scope')}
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
                    {tr(scopeLabels[item][0], scopeLabels[item][1])}
                  </option>
                ))}
              </select>
            </label>
            {scope !== 'global' && (
              <label>
                ID {tr(scopeLabels[scope][0], scopeLabels[scope][1])}
                <input
                  value={id}
                  placeholder={tr('UUID agent/target', 'Agent/target UUID')}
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
              {tr('Muat pengaturan', 'Load settings')}
            </button>
          </form>
          {revision && (
            <section className="settings-card">
              <h2>
                {lang === 'en'
                  ? `Configuration ${tr(scopeLabels[revision.scope][0], scopeLabels[revision.scope][1])}`
                  : `Konfigurasi ${tr(scopeLabels[revision.scope][0], scopeLabels[revision.scope][1])}`}
              </h2>
              <p>
                {lang === 'en'
                  ? `Revision ${revision.revision}`
                  : `Revisi ${revision.revision}`}{' '}
                · Backup{' '}
                {revision.backup_state === 'pending_verification'
                  ? tr(
                      'menunggu verifikasi tujuan',
                      'awaiting destination verification',
                    )
                  : tr('belum dikonfigurasi', 'not configured')}
              </p>
              <form
                className="settings-editor"
                onSubmit={(event) => {
                  event.preventDefault()
                  void save(false)
                }}
              >
                <label>
                  {tr('Pengaturan', 'Setting')}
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
                    <option value="">
                      {tr('Pilih pengaturan', 'Select a setting')}
                    </option>
                    {fields.map((field) => (
                      <option key={field.name} value={field.name}>
                        {label(field.name, tr)}
                        {field.runtime === 'applied'
                          ? ''
                          : ` (${tr(
                              runtimeLabels[field.runtime][0],
                              runtimeLabels[field.runtime][1],
                            )})`}
                      </option>
                    ))}
                  </select>
                </label>
                {selected && (
                  <>
                    <p className="settings-values">
                      {tr('Nilai efektif', 'Effective value')}{' '}
                      <strong>
                        {display(revision.effective[selected.name], tr)}
                      </strong>{' '}
                      · {tr('Warisan', 'Inherited')}{' '}
                      <strong>
                        {display(revision.inherited[selected.name], tr)}
                      </strong>
                    </p>
                    {selected.runtime !== 'applied' && (
                      <p className="settings-notice" role="status">
                        {lang === 'en'
                          ? `${tr(
                              runtimeLabels[selected.runtime][0],
                              runtimeLabels[selected.runtime][1],
                            )}: the value is saved and audited, but not yet fully used by the runtime.`
                          : `${tr(
                              runtimeLabels[selected.runtime][0],
                              runtimeLabels[selected.runtime][1],
                            )}: nilai disimpan dan diaudit, tetapi belum dipakai penuh oleh runtime.`}
                      </p>
                    )}
                    <label>
                      {tr('Override', 'Override')}
                      {selected.kind === 'boolean' ? (
                        <select
                          value={input}
                          disabled={busy}
                          onChange={(event) => setInput(event.target.value)}
                        >
                          <option value="false">
                            {tr('Observasi', 'Observation')}
                          </option>
                          <option value="true">
                            {tr('Karantina otomatis', 'Automatic quarantine')}
                          </option>
                        </select>
                      ) : selected.kind === 'relative_paths' ? (
                        <textarea
                          value={input}
                          disabled={busy}
                          onChange={(event) => setInput(event.target.value)}
                          placeholder={tr(
                            'Satu path relatif per baris',
                            'One relative path per line',
                          )}
                          rows={4}
                        />
                      ) : (
                        <input
                          value={input}
                          disabled={busy}
                          type={selected.kind === 'integer' ? 'number' : 'text'}
                          min={selected.min}
                          max={selected.max}
                          step={selected.kind === 'integer' ? 1 : undefined}
                          required={selected.kind !== 'backup_path'}
                          onChange={(event) => setInput(event.target.value)}
                          placeholder={
                            selected.kind === 'percent_pair'
                              ? '80, 95'
                              : selected.kind === 'integer'
                                ? '0'
                                : tr('Masukkan nilai', 'Enter value')
                          }
                        />
                      )}
                    </label>
                    <div className="settings-actions">
                      <button className="button button-primary" disabled={busy}>
                        {tr('Simpan override', 'Save override')}
                      </button>
                      <button
                        type="button"
                        className="button button-secondary"
                        disabled={
                          busy || !(selected.name in revision.overrides)
                        }
                        onClick={() => void save(true)}
                      >
                        {tr('Gunakan nilai warisan', 'Use inherited value')}
                      </button>
                    </div>
                  </>
                )}
              </form>
            </section>
          )}
          <section className="settings-card" aria-labelledby="audit-title">
            <h2 id="audit-title">{tr('Audit perubahan', 'Change audit')}</h2>
            {!audit?.items.length && (
              <p>
                {tr(
                  'Belum ada perubahan konfigurasi.',
                  'No configuration changes yet.',
                )}
              </p>
            )}
            {audit?.items.map((event) => (
              <article key={event.id} className="settings-audit">
                <h3>
                  {tr(
                    scopeLabels[event.details.scope][0],
                    scopeLabels[event.details.scope][1],
                  )}{' '}
                  ·{' '}
                  {lang === 'en'
                    ? `Revision ${event.details.revision}`
                    : `Revisi ${event.details.revision}`}
                </h3>
                <p>
                  <time dateTime={event.created_at}>
                    {auditTime(event.created_at, timezone, lang)}
                  </time>{' '}
                  · {event.actor_id}
                  {event.object_id ? ` · ${event.object_id}` : ''}
                </p>
                <ul>
                  {event.details.changes.map((change) => (
                    <li key={change.field}>
                      {label(change.field, tr)} ·{' '}
                      {change.redacted
                        ? tr('Nilai disamarkan', 'Value redacted')
                        : lang === 'en'
                          ? `${display(change.before, tr)} to ${display(change.after, tr)}`
                          : `${display(change.before, tr)} menjadi ${display(change.after, tr)}`}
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
                {tr('Muat audit berikutnya', 'Load more audit')}
              </button>
            )}
          </section>
        </>
      )}
    </AdminLayout>
  )
}
