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

type Workspace = components['schemas']['RemediationWorkspace']
type Plan = components['schemas']['RemediationPlan']
type PlanStatus = components['schemas']['RemediationStatus']
type Input = Omit<components['schemas']['RemediationPlanCreate'], 'finding_id'>

const statuses: Record<PlanStatus, string> = {
  needs_review: 'Perlu ditinjau',
  planned: 'Direncanakan',
  mitigated: 'Mitigasi diterapkan',
  risk_accepted: 'Risiko diterima sementara',
  awaiting_verification: 'Menunggu verifikasi',
  verified_fixed: 'Perbaikan terverifikasi',
}

const notices: Record<string, string> = {
  'remediation.deadline_changed': 'Tenggat diperbarui',
  'remediation.deadline_reached': 'Tenggat telah tiba',
  'remediation.risk_changed': 'Keputusan penerimaan risiko berubah',
  'remediation.risk_expired': 'Penerimaan risiko berakhir',
  'remediation.verified': 'Perbaikan terverifikasi',
  'remediation.reopened': 'Kerentanan teramati kembali',
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

function handleError(error: unknown) {
  return error instanceof AuthRequestError
    ? error.message
    : 'Rencana perbaikan tidak dapat dimuat.'
}

function dateInput(value?: string) {
  if (!value) return ''
  const date = new Date(value)
  date.setMinutes(date.getMinutes() - date.getTimezoneOffset())
  return date.toISOString().slice(0, 16)
}

function PlanForm({
  page,
  session,
  target,
  finding,
  changed,
}: {
  page: Workspace
  session: Session
  target: string
  finding: string
  changed: () => void
}) {
  const plan = page.selected_plan
  const [status, setStatus] = useState<Input['status']>(
    plan?.status === 'verified_fixed'
      ? 'needs_review'
      : (plan?.status ?? 'planned'),
  )
  const [key, setKey] = useState(() => crypto.randomUUID())
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const fields = new FormData(event.currentTarget)
    setError('')
    setBusy(true)
    try {
      const due = String(fields.get('due_at') ?? '')
      const expiry = String(fields.get('risk_expires_at') ?? '')
      const body: Input = {
        status,
        owner_id: String(fields.get('owner_id') || '') || undefined,
        reason: String(fields.get('reason') ?? '').trim() || undefined,
        due_at: due ? new Date(due).toISOString() : undefined,
        risk_expires_at: expiry ? new Date(expiry).toISOString() : undefined,
      }
      if (plan) {
        await apiRequest<Plan>(
          `targets/${target}/remediation-plans/${finding}`,
          {
            method: 'PUT',
            csrf: session.csrf_token,
            body: { ...body, version: plan.version },
          },
        )
      } else {
        await apiRequest<Plan>('remediation-plans', {
          method: 'POST',
          csrf: session.csrf_token,
          idempotency: key,
          body: { ...body, finding_id: finding },
        })
      }
      changed()
    } catch (cause) {
      setError(handleError(cause))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form
      className="account-form"
      onSubmit={(event) => void submit(event)}
      onChange={() => setKey(crypto.randomUUID())}
    >
      <fieldset disabled={busy}>
        <legend>{plan ? 'Ubah rencana' : 'Buat rencana'}</legend>
        <label className="account-label">
          Status
          <select
            value={status}
            onChange={(event) =>
              setStatus(event.target.value as Input['status'])
            }
          >
            {Object.entries(statuses)
              .filter(([id]) => id !== 'verified_fixed')
              .map(([id, label]) => (
                <option key={id} value={id}>
                  {label}
                </option>
              ))}
          </select>
        </label>
        <label className="account-label">
          Penanggung jawab
          <select
            name="owner_id"
            defaultValue={plan?.owner_id ?? session.user_id}
          >
            <option value="">Belum ditetapkan</option>
            {page.owners.map((owner) => (
              <option key={owner.id} value={owner.id}>
                {owner.login}
              </option>
            ))}
          </select>
        </label>
        <label className="account-label">
          Tenggat (waktu perangkat)
          <input
            name="due_at"
            type="datetime-local"
            defaultValue={dateInput(plan?.due_at)}
          />
        </label>
        {status === 'risk_accepted' && (
          <label className="account-label">
            Penerimaan berakhir (waktu perangkat)
            <input
              required
              name="risk_expires_at"
              type="datetime-local"
              defaultValue={dateInput(plan?.risk_expires_at)}
            />
          </label>
        )}
        <label className="account-label">
          Alasan atau tindakan manual
          <textarea
            name="reason"
            rows={4}
            maxLength={2048}
            required={status === 'risk_accepted' || status === 'mitigated'}
            defaultValue={plan?.reason}
          />
        </label>
        <button className="button button-primary" type="submit">
          Simpan rencana
        </button>
      </fieldset>
      {error && (
        <p className="settings-error" role="alert">
          {error}
        </p>
      )}
    </form>
  )
}

export default function RemediationPage() {
  const query = new URLSearchParams(window.location.search)
  const target = query.get('target') ?? ''
  const finding = query.get('finding') ?? ''
  const secure = window.location.protocol === 'https:'
  const eligible =
    secure && uuid.test(target) && (!finding || uuid.test(finding))
  const link = (id = '') =>
    `/perbaikan?target=${target}${id ? `&finding=${id}` : ''}`
  const endpoint = `targets/${target}/remediation-plans`
  const [data, setData] = useState<{ page: Workspace; session: Session }>()
  const [revision, setRevision] = useState(0)
  const [error, setError] = useState('')
  const [login, setLogin] = useState(false)
  const [busy, setBusy] = useState(false)
  const [feedback, setFeedback] = useState('')

  useEffect(() => {
    if (!eligible) return
    const controller = new AbortController()
    const { signal } = controller
    const suffix = finding ? `?finding=${finding}` : ''
    void Promise.all([
      apiRequest<Workspace>(endpoint + suffix, { signal }),
      accountAPI.session(signal),
    ])
      .then(([page, session]) => {
        if (!signal.aborted) setData({ page, session })
      })
      .catch((cause: unknown) => {
        if (signal.aborted) return
        if (
          cause instanceof AuthRequestError &&
          [401, 403, 404].includes(cause.status)
        ) {
          setData(undefined)
          if (cause.status === 401) {
            setLogin(true)
            return
          }
        }
        setError(handleError(cause))
      })
    return () => controller.abort()
  }, [eligible, endpoint, finding, revision])

  function refresh() {
    setError('')
    setLogin(false)
    setRevision((value) => value + 1)
  }

  async function loadMore() {
    if (!data?.page.next_cursor) return
    setBusy(true)
    setError('')
    try {
      const next = await apiRequest<Workspace>(
        `${endpoint}?cursor=${data.page.next_cursor}`,
      )
      setData({
        ...data,
        page: {
          ...data.page,
          items: [...data.page.items, ...next.items],
          next_cursor: next.next_cursor,
        },
      })
    } catch (cause) {
      setError(handleError(cause))
    } finally {
      setBusy(false)
    }
  }

  async function markRead(id: string) {
    if (!data) return
    setBusy(true)
    setError('')
    try {
      await apiRequest<void>(
        `targets/${target}/remediation-notifications/${id}/read`,
        { method: 'POST', csrf: data.session.csrf_token },
      )
      refresh()
    } catch (cause) {
      setError(handleError(cause))
    } finally {
      setBusy(false)
    }
  }

  const page = data?.page
  const selected = page?.selected_plan
  const advisory = page?.finding
  return (
    <div className="account-shell">
      <header className="account-header">
        <a href="/" className="account-brand">
          HeemalScan
        </a>
        <a href="/target" className="account-link">
          Target
        </a>
      </header>
      <main className="settings-main">
        <h1>Rencana perbaikan</h1>
        {eligible && (
          <div className="settings-actions">
            <a className="account-link" href={`/kerentanan?target=${target}`}>
              Kerentanan target
            </a>
            {finding && (
              <a className="account-link" href={link()}>
                Semua rencana
              </a>
            )}
            <button
              type="button"
              className="button button-secondary"
              disabled={busy}
              onClick={refresh}
            >
              Muat ulang
            </button>
          </div>
        )}
        {!secure && <p>Buka dashboard melalui HTTPS.</p>}
        {secure && !eligible && (
          <p>Pilih target dan temuan dari halaman kerentanan.</p>
        )}
        {eligible && !data && !error && !login && (
          <p role="status">Memuat rencana…</p>
        )}
        {login && (
          <p>
            <a className="account-link" href="/masuk">
              Masuk
            </a>{' '}
            untuk melihat rencana.
          </p>
        )}
        {error && (
          <p className="settings-error" role="alert">
            {error}
          </p>
        )}
        {feedback && <p role="status">{feedback}</p>}
        {page && data && !login && (
          <>
            {finding && (advisory || selected) && (
              <section className="settings-card">
                <h2>
                  {advisory?.package_name ?? selected?.package_name} ·{' '}
                  {advisory?.advisory_id ?? selected?.advisory_id}
                </h2>
                {advisory?.summary && <p>{advisory.summary}</p>}
                {advisory?.fixed_version ? (
                  <p>
                    Advisori mencatat perbaikan pada versi{' '}
                    <code>{advisory.fixed_version}</code>. Periksa
                    kompatibilitas proyek sebelum memilih versi untuk upgrade
                    manual.
                  </p>
                ) : (
                  advisory && (
                    <p>
                      Tinjau bukti versi dan sumber vendor. Versi perbaikan
                      belum dapat dipastikan dari data yang tersedia.
                    </p>
                  )
                )}
                {advisory && (
                  <ol>
                    <li>
                      Periksa versi terpasang dan lockfile. Untuk dependency
                      transitif, identifikasi paket yang membawanya.
                    </li>
                    <li>
                      Uji perubahan di lingkungan pengujian dan siapkan rollback
                      sebelum deployment.
                    </li>
                    <li>
                      Setelah deployment, pilih Menunggu verifikasi lalu
                      kumpulkan inventaris baru dari agent.
                    </li>
                  </ol>
                )}
                <a
                  className="account-link"
                  href={`https://osv.dev/vulnerability/${encodeURIComponent(advisory?.advisory_id ?? selected?.advisory_id ?? '')}`}
                >
                  Buka advisori OSV
                </a>
                {selected && (
                  <div>
                    <p>
                      <strong>{statuses[selected.status]}</strong>
                      {selected.owner && ` · ${selected.owner}`}
                    </p>
                    {selected.due_at && (
                      <p>Tenggat {formatDate(selected.due_at)}</p>
                    )}
                    {selected.risk_expires_at && (
                      <p>
                        Penerimaan berakhir{' '}
                        {formatDate(selected.risk_expires_at)}
                      </p>
                    )}
                    {selected.reason && <p>{selected.reason}</p>}
                    {selected.verified_at && (
                      <p>Diverifikasi {formatDate(selected.verified_at)}</p>
                    )}
                    {selected.applicability === 'affected' && (
                      <p>Status advisori masih terdampak.</p>
                    )}
                    {selected.status === 'awaiting_verification' && (
                      <p>
                        Agent perlu melaporkan inventaris lengkap dengan bukti
                        versi terpasang setelah permintaan ini.
                      </p>
                    )}
                  </div>
                )}
                {page.can_edit && selected?.status !== 'verified_fixed' && (
                  <PlanForm
                    key={selected?.version ?? finding}
                    page={page}
                    session={data.session}
                    target={target}
                    finding={finding}
                    changed={() => {
                      setFeedback('Rencana disimpan.')
                      refresh()
                    }}
                  />
                )}
              </section>
            )}
            {!finding && (
              <section className="settings-card">
                <h2>Rencana target</h2>
                {page.items.length === 0 && (
                  <p>
                    Belum ada rencana. Pilih temuan dari halaman kerentanan
                    untuk membuatnya.
                  </p>
                )}
                <ul>
                  {page.items.map((plan) => (
                    <li key={plan.id}>
                      <a className="account-link" href={link(plan.finding_id)}>
                        {plan.package_name} · {plan.advisory_id}
                      </a>
                      {' · '}
                      {statuses[plan.status]}
                      {plan.owner && ` · ${plan.owner}`}
                      {plan.due_at && ` · Tenggat ${formatDate(plan.due_at)}`}
                    </li>
                  ))}
                </ul>
                {page.next_cursor && (
                  <button
                    type="button"
                    className="button button-secondary"
                    disabled={busy}
                    onClick={() => void loadMore()}
                  >
                    Muat rencana berikutnya
                  </button>
                )}
              </section>
            )}
            <section className="settings-card">
              <h2>Notifikasi perbaikan</h2>
              {page.notices.length === 0 && (
                <p>Belum ada notifikasi untuk akun ini pada target ini.</p>
              )}
              <ul>
                {page.notices.map((notice) => (
                  <li key={notice.id} className="settings-values">
                    <a className="account-link" href={link(notice.finding_id)}>
                      {notices[notice.kind] ?? 'Rencana berubah'}
                    </a>
                    {' · '}
                    {formatDate(notice.created_at)}
                    {!notice.read_at && (
                      <button
                        type="button"
                        className="button button-secondary"
                        disabled={busy}
                        onClick={() => void markRead(notice.id)}
                      >
                        Tandai dibaca
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            </section>
          </>
        )}
      </main>
    </div>
  )
}
