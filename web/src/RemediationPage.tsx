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

type Workspace = components['schemas']['RemediationWorkspace']
type Plan = components['schemas']['RemediationPlan']
type PlanStatus = components['schemas']['RemediationStatus']
type Input = Omit<components['schemas']['RemediationPlanCreate'], 'finding_id'>
type GitFinding = components['schemas']['GitFinding']
type GitFindingList = components['schemas']['GitFindingList']
type GitPlan = components['schemas']['GitPlan']
type GitPlanNotice = components['schemas']['GitPlanNotice']

function planLabel(status: string, tr: (id: string, en: string) => string) {
  const entry = statuses[status as PlanStatus]
  return entry ? tr(entry[0], entry[1]) : status
}

const statuses: Record<PlanStatus, readonly [string, string]> = {
  needs_review: ['Perlu ditinjau', 'Needs review'],
  planned: ['Direncanakan', 'Planned'],
  mitigated: ['Mitigasi diterapkan', 'Mitigation applied'],
  risk_accepted: ['Risiko diterima sementara', 'Risk temporarily accepted'],
  awaiting_verification: ['Menunggu verifikasi', 'Awaiting verification'],
  verified_fixed: ['Perbaikan terverifikasi', 'Fix verified'],
}

const notices: Record<string, readonly [string, string]> = {
  'remediation.deadline_changed': ['Tenggat diperbarui', 'Deadline updated'],
  'remediation.deadline_reached': ['Tenggat telah tiba', 'Deadline reached'],
  'remediation.risk_changed': [
    'Keputusan penerimaan risiko berubah',
    'Risk acceptance decision changed',
  ],
  'remediation.risk_expired': [
    'Penerimaan risiko berakhir',
    'Risk acceptance expired',
  ],
  'remediation.verified': ['Perbaikan terverifikasi', 'Fix verified'],
  'remediation.reopened': [
    'Kerentanan teramati kembali',
    'Vulnerability observed again',
  ],
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

function handleError(error: unknown, tr: (id: string, en: string) => string) {
  return error instanceof AuthRequestError
    ? error.message
    : tr(
        'Rencana perbaikan tidak dapat dimuat.',
        'Remediation plan could not be loaded.',
      )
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
  const { tr } = useText()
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
      setError(handleError(cause, tr))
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
        <legend>
          {plan
            ? tr('Ubah rencana', 'Edit plan')
            : tr('Buat rencana', 'Create plan')}
        </legend>
        <label className="account-label">
          {tr('Status', 'Status')}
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
                  {tr(label[0], label[1])}
                </option>
              ))}
          </select>
        </label>
        <label className="account-label">
          {tr('Penanggung jawab', 'Owner')}
          <select
            name="owner_id"
            defaultValue={plan?.owner_id ?? session.user_id}
          >
            <option value="">{tr('Belum ditetapkan', 'Unassigned')}</option>
            {page.owners.map((owner) => (
              <option key={owner.id} value={owner.id}>
                {owner.login}
              </option>
            ))}
          </select>
        </label>
        <label className="account-label">
          {tr('Tenggat (waktu perangkat)', 'Deadline (device time)')}
          <input
            name="due_at"
            type="datetime-local"
            placeholder={tr('YYYY-MM-DD HH:MM', 'YYYY-MM-DD HH:MM')}
            defaultValue={dateInput(plan?.due_at)}
          />
        </label>
        {status === 'risk_accepted' && (
          <label className="account-label">
            {tr(
              'Penerimaan berakhir (waktu perangkat)',
              'Risk acceptance expires (device time)',
            )}
            <input
              required
              name="risk_expires_at"
              type="datetime-local"
              placeholder={tr('YYYY-MM-DD HH:MM', 'YYYY-MM-DD HH:MM')}
              defaultValue={dateInput(plan?.risk_expires_at)}
            />
          </label>
        )}
        <label className="account-label">
          {tr('Alasan atau tindakan manual', 'Reason or manual action')}
          <textarea
            name="reason"
            rows={4}
            maxLength={2048}
            placeholder={tr(
              'Jelaskan tindakan manual atau alasan penerimaan risiko',
              'Describe the manual action or reason for accepting risk',
            )}
            required={status === 'risk_accepted' || status === 'mitigated'}
            defaultValue={plan?.reason}
          />
        </label>
        <button className="button button-primary" type="submit">
          {tr('Simpan rencana', 'Save plan')}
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

function GitPlanForm({
  list,
  session,
  finding,
  changed,
}: {
  list: GitFindingList
  session: Session
  finding: GitFinding
  changed: () => void
}) {
  const { tr } = useText()
  const plan = finding.plan
  const [status, setStatus] = useState<Input['status']>(
    plan?.status === 'verified_fixed'
      ? 'needs_review'
      : ((plan?.status ?? 'planned') as Input['status']),
  )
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
      await apiRequest<GitPlan>(`git/findings/${finding.id}/plan`, {
        method: 'PUT',
        csrf: session.csrf_token,
        body: {
          status,
          owner_id: String(fields.get('owner_id') || '') || undefined,
          reason: String(fields.get('reason') ?? '').trim() || undefined,
          due_at: due ? new Date(due).toISOString() : undefined,
          risk_expires_at: expiry ? new Date(expiry).toISOString() : undefined,
          version: plan?.version ?? 0,
        },
      })
      changed()
    } catch (cause) {
      setError(handleError(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  if (plan?.status === 'verified_fixed') {
    return (
      <p>
        {tr('Perbaikan terverifikasi', 'Fix verified')}
        {plan.owner && ` · ${plan.owner}`}
        {plan.verified_at && ` · ${formatDate(plan.verified_at)}`}
      </p>
    )
  }

  return (
    <form className="account-form" onSubmit={(event) => void submit(event)}>
      <fieldset disabled={busy}>
        <legend>
          {plan
            ? tr('Ubah rencana Git', 'Edit Git plan')
            : tr('Buat rencana Git', 'Create Git plan')}
        </legend>
        <label className="account-label">
          {tr('Status', 'Status')}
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
                  {tr(label[0], label[1])}
                </option>
              ))}
          </select>
        </label>
        <label className="account-label">
          {tr('Penanggung jawab', 'Owner')}
          <select name="owner_id" defaultValue={plan?.owner_id ?? ''}>
            <option value="">{tr('Belum ditetapkan', 'Unassigned')}</option>
            {list.owners.map((owner) => (
              <option key={owner.id} value={owner.id}>
                {owner.login}
              </option>
            ))}
          </select>
        </label>
        <label className="account-label">
          {tr('Tenggat (waktu perangkat)', 'Deadline (device time)')}
          <input
            name="due_at"
            type="datetime-local"
            placeholder={tr('YYYY-MM-DD HH:MM', 'YYYY-MM-DD HH:MM')}
            defaultValue={dateInput(plan?.due_at)}
          />
        </label>
        {status === 'risk_accepted' && (
          <label className="account-label">
            {tr(
              'Penerimaan berakhir (waktu perangkat)',
              'Risk acceptance expires (device time)',
            )}
            <input
              required
              name="risk_expires_at"
              type="datetime-local"
              placeholder={tr('YYYY-MM-DD HH:MM', 'YYYY-MM-DD HH:MM')}
              defaultValue={dateInput(plan?.risk_expires_at)}
            />
          </label>
        )}
        <label className="account-label">
          {tr('Alasan atau tindakan manual', 'Reason or manual action')}
          <textarea
            name="reason"
            rows={4}
            maxLength={2048}
            placeholder={tr(
              'Jelaskan tindakan perbaikan atau alasan penerimaan risiko',
              'Describe the remediation action or reason for accepting risk',
            )}
            required={status === 'risk_accepted' || status === 'mitigated'}
            defaultValue={plan?.reason}
          />
        </label>
        <button className="button button-primary" type="submit">
          {tr('Simpan rencana', 'Save plan')}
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
  const { lang, tr } = useText()
  const query = new URLSearchParams(window.location.search)
  const target = query.get('target') ?? ''
  const finding = query.get('finding') ?? ''
  const gitFinding = query.get('git_finding') ?? ''
  const secure = window.location.protocol === 'https:'
  const eligible =
    secure && uuid.test(target) && (!finding || uuid.test(finding))
  const gitEligible = secure && (!gitFinding || uuid.test(gitFinding))
  const link = (id = '') =>
    `/perbaikan?target=${target}${id ? `&finding=${id}` : ''}`
  const gitLink = (id = '') => `/perbaikan${id ? `?git_finding=${id}` : ''}`
  const endpoint = `targets/${target}/remediation-plans`
  const [data, setData] = useState<{ page: Workspace; session: Session }>()
  const [gitData, setGitData] = useState<{
    list: GitFindingList
    session: Session
  }>()
  const [gitNotices, setGitNotices] = useState<GitPlanNotice[]>([])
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
        setError(handleError(cause, tr))
      })
    return () => controller.abort()
  }, [eligible, endpoint, finding, revision])

  useEffect(() => {
    if (!gitEligible) return
    const controller = new AbortController()
    const { signal } = controller
    void Promise.all([
      apiRequest<GitFindingList>('git/findings?limit=100', { signal }),
      accountAPI.session(signal),
      apiRequest<{ items: GitPlanNotice[] }>('git/notifications?limit=30', {
        signal,
      }),
    ])
      .then(([list, session, notices]) => {
        if (!signal.aborted) {
          setGitData({ list, session })
          setGitNotices(notices.items)
        }
      })
      .catch((cause: unknown) => {
        if (signal.aborted) return
        if (cause instanceof AuthRequestError && cause.status === 401)
          setLogin(true)
        // Non-admin accounts do not have access to Git repository findings.
      })
    return () => controller.abort()
  }, [gitEligible, revision])

  async function markGitNoticeRead(id: string) {
    if (!gitData) return
    setBusy(true)
    setError('')
    try {
      await apiRequest<void>(
        `git/notifications/${encodeURIComponent(id)}/read`,
        {
          method: 'POST',
          csrf: gitData.session.csrf_token,
        },
      )
      refresh()
    } catch (cause) {
      setError(handleError(cause, tr))
    } finally {
      setBusy(false)
    }
  }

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
      setError(handleError(cause, tr))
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
      setError(handleError(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  const page = data?.page
  const selected = page?.selected_plan
  const advisory = page?.finding
  return (
    <AdminLayout page="remediation">
      <h1>{tr('Rencana perbaikan', 'Remediation plans')}</h1>
      {eligible && (
        <div className="settings-actions">
          <a className="account-link" href={`/kerentanan?target=${target}`}>
            {tr('Kerentanan target', 'Target vulnerabilities')}
          </a>
          {finding && (
            <a className="account-link" href={link()}>
              {tr('Semua rencana', 'All plans')}
            </a>
          )}
          <button
            type="button"
            className="button button-secondary"
            disabled={busy}
            onClick={refresh}
          >
            {tr('Muat ulang', 'Reload')}
          </button>
        </div>
      )}
      {!secure && (
        <p>
          {tr(
            'Buka dashboard melalui HTTPS.',
            'Open the dashboard over HTTPS.',
          )}
        </p>
      )}
      {secure && !eligible && !gitFinding && (
        <p>
          {tr(
            'Pilih target dan temuan dari halaman kerentanan.',
            'Select a target and finding from the vulnerabilities page.',
          )}
        </p>
      )}
      {eligible && !data && !error && !login && (
        <p role="status">{tr('Memuat rencana…', 'Loading plan…')}</p>
      )}
      {login && (
        <p>
          <a className="account-link" href="/masuk">
            {tr('Masuk', 'Sign in')}
          </a>{' '}
          {tr('untuk melihat rencana.', 'to view the plan.')}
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
                  {tr(
                    'Advisori mencatat perbaikan pada versi ',
                    'The advisory records a fix in version ',
                  )}
                  <code>{advisory.fixed_version}</code>
                  {tr(
                    '. Periksa kompatibilitas proyek sebelum memilih versi untuk upgrade manual.',
                    '. Check project compatibility before choosing a version for a manual upgrade.',
                  )}
                </p>
              ) : (
                advisory && (
                  <p>
                    {tr(
                      'Tinjau bukti versi dan sumber vendor. Versi perbaikan belum dapat dipastikan dari data yang tersedia.',
                      'Review version evidence and vendor sources. The fixed version cannot yet be determined from the available data.',
                    )}
                  </p>
                )
              )}
              {advisory && (
                <ol>
                  <li>
                    {tr(
                      'Periksa versi terpasang dan lockfile. Untuk dependency transitif, identifikasi paket yang membawanya.',
                      'Check installed versions and lockfiles. For transitive dependencies, identify the package that brings them in.',
                    )}
                  </li>
                  <li>
                    {tr(
                      'Uji perubahan di lingkungan pengujian dan siapkan rollback sebelum deployment.',
                      'Test changes in a test environment and prepare a rollback before deployment.',
                    )}
                  </li>
                  <li>
                    {tr(
                      'Setelah deployment, pilih Menunggu verifikasi lalu kumpulkan inventaris baru dari agent.',
                      'After deployment, select Awaiting verification, then collect a new inventory from the agent.',
                    )}
                  </li>
                </ol>
              )}
              <a
                className="account-link"
                href={`https://osv.dev/vulnerability/${encodeURIComponent(advisory?.advisory_id ?? selected?.advisory_id ?? '')}`}
              >
                {tr('Buka advisori OSV', 'Open OSV advisory')}
              </a>
              {selected && (
                <div>
                  <p>
                    <strong>
                      {tr(
                        statuses[selected.status][0],
                        statuses[selected.status][1],
                      )}
                    </strong>
                    {selected.owner && ` · ${selected.owner}`}
                  </p>
                  {selected.due_at && (
                    <p>
                      {lang === 'en'
                        ? `Deadline ${formatDate(selected.due_at)}`
                        : `Tenggat ${formatDate(selected.due_at)}`}
                    </p>
                  )}
                  {selected.risk_expires_at && (
                    <p>
                      {lang === 'en'
                        ? `Risk acceptance expires ${formatDate(selected.risk_expires_at)}`
                        : `Penerimaan berakhir ${formatDate(selected.risk_expires_at)}`}
                    </p>
                  )}
                  {selected.reason && <p>{selected.reason}</p>}
                  {selected.verified_at && (
                    <p>
                      {lang === 'en'
                        ? `Verified ${formatDate(selected.verified_at)}`
                        : `Diverifikasi ${formatDate(selected.verified_at)}`}
                    </p>
                  )}
                  {selected.applicability === 'affected' && (
                    <p>
                      {tr(
                        'Status advisori masih terdampak.',
                        'The advisory status is still affected.',
                      )}
                    </p>
                  )}
                  {selected.status === 'awaiting_verification' && (
                    <p>
                      {tr(
                        'Agent perlu melaporkan inventaris lengkap dengan bukti versi terpasang setelah permintaan ini.',
                        'The agent needs to report a complete inventory with installed version evidence after this request.',
                      )}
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
                    setFeedback(tr('Rencana disimpan.', 'Plan saved.'))
                    refresh()
                  }}
                />
              )}
            </section>
          )}
          {!finding && (
            <section className="settings-card">
              <h2>{tr('Rencana target', 'Target plans')}</h2>
              {page.items.length === 0 && (
                <p>
                  {tr(
                    'Belum ada rencana. Pilih temuan dari halaman kerentanan untuk membuatnya.',
                    'No plans yet. Select a finding from the vulnerabilities page to create one.',
                  )}
                </p>
              )}
              <ul>
                {page.items.map((plan) => (
                  <li key={plan.id}>
                    <a className="account-link" href={link(plan.finding_id)}>
                      {plan.package_name} · {plan.advisory_id}
                    </a>
                    {' · '}
                    {tr(statuses[plan.status][0], statuses[plan.status][1])}
                    {plan.owner && ` · ${plan.owner}`}
                    {plan.due_at &&
                      (lang === 'en'
                        ? ` · Deadline ${formatDate(plan.due_at)}`
                        : ` · Tenggat ${formatDate(plan.due_at)}`)}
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
                  {tr('Muat rencana berikutnya', 'Load more plans')}
                </button>
              )}
            </section>
          )}
          <section className="settings-card">
            <h2>{tr('Notifikasi perbaikan', 'Remediation notifications')}</h2>
            {page.notices.length === 0 && (
              <p>
                {tr(
                  'Belum ada notifikasi untuk akun ini pada target ini.',
                  'No notifications for this account on this target.',
                )}
              </p>
            )}
            <ul>
              {page.notices.map((notice) => (
                <li key={notice.id} className="settings-values">
                  <a className="account-link" href={link(notice.finding_id)}>
                    {notices[notice.kind]
                      ? tr(notices[notice.kind][0], notices[notice.kind][1])
                      : tr('Rencana berubah', 'Plan changed')}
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
                      {tr('Tandai dibaca', 'Mark as read')}
                    </button>
                  )}
                </li>
              ))}
            </ul>
          </section>
        </>
      )}
      {secure && gitEligible && gitData && !login && (
        <section className="settings-card">
          <h2>
            {tr(
              'Rencana perbaikan temuan Git',
              'Git finding remediation plans',
            )}
          </h2>
          {gitNotices.length > 0 && (
            <div className="settings-audit">
              <h3>{tr('Notifikasi rencana Git', 'Git plan notifications')}</h3>
              <ul>
                {gitNotices.map((notice) => (
                  <li key={notice.id} className="settings-values">
                    <a
                      className="account-link"
                      href={gitLink(notice.finding_id)}
                    >
                      {notices[notice.kind]
                        ? tr(notices[notice.kind][0], notices[notice.kind][1])
                        : notice.kind}
                    </a>{' '}
                    · {formatDate(notice.created_at)}
                    {!notice.read_at && (
                      <>
                        {' '}
                        <button
                          type="button"
                          className="button button-secondary"
                          disabled={busy}
                          onClick={() => void markGitNoticeRead(notice.id)}
                        >
                          {tr('Tandai dibaca', 'Mark as read')}
                        </button>
                      </>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {gitFinding &&
            (() => {
              const selectedGit = gitData.list.items.find(
                (item) => item.id === gitFinding,
              )
              if (!selectedGit) {
                return (
                  <p>
                    {tr(
                      'Temuan Git tidak ditemukan pada daftar terbaru.',
                      'The Git finding was not found in the latest list.',
                    )}
                  </p>
                )
              }
              const selectedPlan = selectedGit.plan
              return (
                <div className="settings-audit">
                  <h3>
                    {selectedGit.repository_name} · {selectedGit.path}
                  </h3>
                  <p>
                    <code>{selectedGit.rule_id}</code> · {selectedGit.severity}{' '}
                    / {selectedGit.confidence} ·{' '}
                    {tr('kemunculan', 'occurrences')} {selectedGit.occurrences}
                  </p>
                  {selectedPlan && (
                    <div>
                      <p>
                        <strong>{planLabel(selectedPlan.status, tr)}</strong>
                        {selectedPlan.owner && ` · ${selectedPlan.owner}`}
                      </p>
                      {selectedPlan.due_at && (
                        <p>
                          {lang === 'en'
                            ? `Deadline ${formatDate(selectedPlan.due_at)}`
                            : `Tenggat ${formatDate(selectedPlan.due_at)}`}
                        </p>
                      )}
                      {selectedPlan.risk_expires_at && (
                        <p>
                          {lang === 'en'
                            ? `Risk acceptance expires ${formatDate(selectedPlan.risk_expires_at)}`
                            : `Penerimaan berakhir ${formatDate(selectedPlan.risk_expires_at)}`}
                        </p>
                      )}
                      {selectedPlan.reason && <p>{selectedPlan.reason}</p>}
                    </div>
                  )}
                  <GitPlanForm
                    key={selectedPlan?.version ?? selectedGit.id}
                    list={gitData.list}
                    session={gitData.session}
                    finding={selectedGit}
                    changed={() => {
                      setFeedback(tr('Rencana disimpan.', 'Plan saved.'))
                      refresh()
                    }}
                  />
                  <a className="account-link" href={gitLink()}>
                    {tr('Semua temuan Git', 'All Git findings')}
                  </a>{' '}
                  ·{' '}
                  <a className="account-link" href="/temuan">
                    {tr('Buka temuan', 'Open findings')}
                  </a>
                </div>
              )
            })()}
          {!gitFinding && (
            <>
              {gitData.list.items.length === 0 && (
                <p>{tr('Belum ada temuan Git.', 'No Git findings yet.')}</p>
              )}
              <ul>
                {gitData.list.items.map((item) => (
                  <li key={item.id}>
                    <a className="account-link" href={gitLink(item.id)}>
                      {item.repository_name} · {item.path} · {item.rule_id}
                    </a>
                    {' · '}
                    {item.severity}
                    {item.plan && ` · ${planLabel(item.plan.status, tr)}`}
                    {item.plan?.owner && ` · ${item.plan.owner}`}
                    {item.plan?.due_at &&
                      (lang === 'en'
                        ? ` · Deadline ${formatDate(item.plan.due_at)}`
                        : ` · Tenggat ${formatDate(item.plan.due_at)}`)}
                  </li>
                ))}
              </ul>
              <a className="account-link" href="/temuan">
                {tr('Kelola triase temuan Git', 'Triage Git findings')}
              </a>
            </>
          )}
        </section>
      )}
    </AdminLayout>
  )
}
