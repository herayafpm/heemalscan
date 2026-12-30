import { useEffect, useState } from 'react'
import { accountAPI, apiRequest, AuthRequestError } from './api/auth'
import type { components } from './api/schema.generated'
import { formatDate } from './formatDate'
import { useText } from './i18n'
import './account.css'
import './settings.css'
import AdminLayout from './AdminLayout'

type Page = components['schemas']['ScanObservationPage']
type Item = components['schemas']['ScanObservation']
type Finding = components['schemas']['ObservationFinding']
type GitFinding = components['schemas']['GitFinding']
type GitFindingOccurrence = components['schemas']['GitFindingOccurrence']

const coverage: Record<Item['coverage'], readonly [string, string]> = {
  complete: ['Pemeriksaan tercakup', 'Full coverage'],
  partial: ['Cakupan sebagian', 'Partial coverage'],
  skipped: ['Dilewati', 'Skipped'],
  failed: ['Gagal diperiksa', 'Failed to inspect'],
  missing: ['File sudah tidak ada', 'File no longer exists'],
}

const level: Record<Finding['severity'], readonly [string, string]> = {
  critical: ['Kritis', 'Critical'],
  high: ['Tinggi', 'High'],
  medium: ['Sedang', 'Medium'],
  low: ['Rendah', 'Low'],
}

const category: Record<Finding['category'], readonly [string, string]> = {
  malware: ['Malware', 'Malware'],
  backdoor: ['Backdoor', 'Backdoor'],
  secret: ['Kredensial', 'Credentials'],
  obfuscation: ['Obfuscation', 'Obfuscation'],
  diagnostic: ['Diagnostik', 'Diagnostic'],
}

const reasons: Record<string, readonly [string, string]> = {
  file_size_limit: [
    'Ukuran file melebihi batas scan.',
    'File size exceeds the scan limit.',
  ],
  file_changed: [
    'File berubah saat diperiksa.',
    'File changed during inspection.',
  ],
  file_unavailable: [
    'File reguler dalam cakupan tidak dapat diperiksa.',
    'An in-scope regular file could not be inspected.',
  ],
  format_unsupported: [
    'Format file belum didukung untuk pemeriksaan konten.',
    'File format is not yet supported for content inspection.',
  ],
  language_unsupported: [
    'Bahasa file belum didukung oleh aturan deteksi.',
    'File language is not yet supported by detection rules.',
  ],
  line_limit: [
    'Sebagian baris melebihi batas panjang pemeriksaan.',
    'Some lines exceed the inspection length limit.',
  ],
  text_encoding: [
    'Sebagian teks memiliki encoding yang belum didukung.',
    'Some text uses an unsupported encoding.',
  ],
  disk_limit: [
    'Ruang disk cadangan belum mencukupi.',
    'Backup disk space is insufficient.',
  ],
  finding_limit: [
    'Jumlah temuan mencapai batas laporan per file.',
    'The number of findings reached the per-file report limit.',
  ],
  quarantine_policy_unavailable: [
    'Pemeriksaan kebijakan karantina tertunda.',
    'Quarantine policy check is pending.',
  ],
}

function list(cursor?: string, signal?: AbortSignal) {
  return apiRequest<Page>(
    cursor ? `findings?cursor=${encodeURIComponent(cursor)}` : 'findings',
    { signal },
  )
}

export default function FindingsPage() {
  const { lang, tr } = useText()
  const [page, setPage] = useState<Page>()
  const [error, setError] = useState('')
  const [login, setLogin] = useState(false)
  const [busy, setBusy] = useState(false)
  const [gitFindings, setGitFindings] = useState<GitFinding[]>([])
  const [gitTotal, setGitTotal] = useState(0)
  const [gitStatus, setGitStatus] = useState('')
  const [gitSeverity, setGitSeverity] = useState('')
  const [gitOccurrences, setGitOccurrences] = useState<
    Record<string, GitFindingOccurrence[]>
  >({})
  const [csrf, setCsrf] = useState('')
  const secure = window.location.protocol === 'https:'

  useEffect(() => {
    if (!secure) return
    const controller = new AbortController()
    void list(undefined, controller.signal)
      .then(setPage)
      .catch((cause: unknown) => {
        if (controller.signal.aborted) return
        if (cause instanceof AuthRequestError && cause.status === 401)
          setLogin(true)
        else
          setError(
            cause instanceof AuthRequestError
              ? cause.message
              : tr(
                  'Layanan temuan tidak dapat dihubungi.',
                  'Findings service is unavailable.',
                ),
          )
      })
    void accountAPI
      .session(controller.signal)
      .then((actor) => setCsrf(actor.csrf_token))
      .catch(() => undefined)
    void apiRequest<components['schemas']['GitFindingList']>(
      'git/findings?limit=20',
      { signal: controller.signal },
    )
      .then((result) => {
        setGitFindings(result.items)
        setGitTotal(result.total)
      })
      .catch(() => undefined)
    return () => controller.abort()
  }, [secure])

  async function filterGitFindings(status: string, severity: string) {
    setGitStatus(status)
    setGitSeverity(severity)
    try {
      const params = new URLSearchParams({ limit: '20' })
      if (status) params.set('status', status)
      if (severity) params.set('severity', severity)
      const result = await apiRequest<components['schemas']['GitFindingList']>(
        `git/findings?${params.toString()}`,
      )
      setGitFindings(result.items)
      setGitTotal(result.total)
    } catch (cause) {
      setError(
        cause instanceof AuthRequestError
          ? cause.message
          : tr('Temuan Git gagal dimuat.', 'Failed to load Git findings.'),
      )
    }
  }

  async function moreGitFindings() {
    try {
      const params = new URLSearchParams({
        limit: '20',
        offset: String(gitFindings.length),
      })
      if (gitStatus) params.set('status', gitStatus)
      if (gitSeverity) params.set('severity', gitSeverity)
      const result = await apiRequest<components['schemas']['GitFindingList']>(
        `git/findings?${params.toString()}`,
      )
      setGitFindings((items) => [
        ...new Map(
          [...items, ...result.items].map((item) => [item.id, item]),
        ).values(),
      ])
      setGitTotal(result.total)
    } catch (cause) {
      setError(
        cause instanceof AuthRequestError
          ? cause.message
          : tr('Temuan Git gagal dimuat.', 'Failed to load Git findings.'),
      )
    }
  }

  async function toggleOccurrences(findingID: string) {
    if (gitOccurrences[findingID]) {
      setGitOccurrences((current) => {
        const next = { ...current }
        delete next[findingID]
        return next
      })
      return
    }
    try {
      const result = await apiRequest<
        components['schemas']['GitFindingOccurrenceList']
      >(`git/findings/${findingID}/occurrences?limit=20`)
      setGitOccurrences((current) => ({
        ...current,
        [findingID]: result.items,
      }))
    } catch (cause) {
      setError(
        cause instanceof AuthRequestError
          ? cause.message
          : tr(
              'Riwayat occurrence gagal dimuat.',
              'Failed to load occurrence history.',
            ),
      )
    }
  }

  async function setFindingStatus(finding: GitFinding, status: string) {
    try {
      const updated = await apiRequest<GitFinding>(
        `git/findings/${finding.id}/status`,
        {
          method: 'POST',
          csrf,
          body: { status, version: finding.version },
        },
      )
      setGitFindings((items) =>
        items.map((item) => (item.id === updated.id ? updated : item)),
      )
    } catch (cause) {
      setError(
        cause instanceof AuthRequestError
          ? cause.message
          : tr(
              'Status temuan Git gagal disimpan.',
              'Failed to save Git finding status.',
            ),
      )
    }
  }

  async function update(cursor?: string) {
    setBusy(true)
    setError('')
    try {
      const next = await list(cursor)
      setPage((previous) =>
        previous && cursor
          ? {
              ...next,
              items: [
                ...new Map(
                  [...previous.items, ...next.items].map((item) => [
                    item.id,
                    item,
                  ]),
                ).values(),
              ],
            }
          : next,
      )
    } catch (cause) {
      if (cause instanceof AuthRequestError && cause.status === 401)
        setLogin(true)
      else
        setError(
          cause instanceof AuthRequestError
            ? cause.message
            : tr(
                'Layanan temuan tidak dapat dihubungi.',
                'Findings service is unavailable.',
              ),
        )
    } finally {
      setBusy(false)
    }
  }

  return (
    <AdminLayout page="findings">
      <h1>{tr('Temuan', 'Findings')}</h1>
      {!secure && (
        <p>{tr('Temuan memerlukan HTTPS.', 'Findings require HTTPS.')}</p>
      )}
      {login && (
        <p>
          <a href="/masuk" className="account-link">
            {tr('Masuk', 'Sign in')}
          </a>{' '}
          {tr('untuk melihat temuan.', 'to view findings.')}
        </p>
      )}
      {secure && !page && !login && !error && (
        <p role="status">{tr('Memuat temuan…', 'Loading findings…')}</p>
      )}
      {error && (
        <p className="settings-error" role="alert">
          {error}
        </p>
      )}
      {(gitFindings.length > 0 || gitTotal > 0 || gitStatus || gitSeverity) &&
        !login && (
          <section className="settings-card">
            <h2>{tr('Temuan repositori Git', 'Git repository findings')}</h2>
            <div className="settings-actions">
              <label>
                {tr('Triase', 'Triage')}
                <select
                  value={gitStatus}
                  onChange={(event) =>
                    void filterGitFindings(event.target.value, gitSeverity)
                  }
                >
                  <option value="">{tr('Semua status', 'All statuses')}</option>
                  <option value="new">{tr('Baru', 'New')}</option>
                  <option value="reviewed">{tr('Ditinjau', 'Reviewed')}</option>
                  <option value="ignored">{tr('Diabaikan', 'Ignored')}</option>
                </select>
              </label>
              <label>
                {tr('Tingkat', 'Severity')}
                <select
                  value={gitSeverity}
                  onChange={(event) =>
                    void filterGitFindings(gitStatus, event.target.value)
                  }
                >
                  <option value="">
                    {tr('Semua tingkat', 'All severities')}
                  </option>
                  <option value="critical">{tr('Kritis', 'Critical')}</option>
                  <option value="high">{tr('Tinggi', 'High')}</option>
                  <option value="medium">{tr('Sedang', 'Medium')}</option>
                  <option value="low">{tr('Rendah', 'Low')}</option>
                  <option value="info">Info</option>
                </select>
              </label>
            </div>
            <p>
              {tr('Menampilkan', 'Showing')} {gitFindings.length} / {gitTotal}{' '}
              {tr('temuan Git', 'Git findings')}
            </p>
            {gitFindings.map((finding) => (
              <article className="settings-audit" key={finding.id}>
                <h3>{finding.path}</h3>
                <p>
                  {finding.repository_name} · {finding.rule_id} (
                  {finding.severity}/{finding.confidence}) ·{' '}
                  {tr('kemunculan', 'occurrences')} {finding.occurrences}
                </p>
                {finding.details?.summary && (
                  <p>
                    {finding.details.package_name &&
                      `${finding.details.package_name}@${finding.details.version || ''} · `}
                    {finding.details.summary}
                    {finding.details.fixed_version &&
                      ` · ${tr('perbaikan', 'fix')} ${finding.details.fixed_version}`}
                    {finding.details.advisory_id && (
                      <>
                        {' · '}
                        <a
                          className="account-link"
                          href={`https://osv.dev/vulnerability/${encodeURIComponent(finding.details.advisory_id)}`}
                        >
                          OSV
                        </a>
                      </>
                    )}
                  </p>
                )}
                <label>
                  {tr('Triase', 'Triage')}
                  <select
                    value={finding.status}
                    onChange={(event) =>
                      void setFindingStatus(finding, event.target.value)
                    }
                  >
                    <option value="new">{tr('Baru', 'New')}</option>
                    <option value="reviewed">
                      {tr('Ditinjau', 'Reviewed')}
                    </option>
                    <option value="ignored">
                      {tr('Diabaikan', 'Ignored')}
                    </option>
                  </select>
                </label>{' '}
                <a
                  className="account-link"
                  href={`/perbaikan?git_finding=${finding.id}`}
                >
                  {finding.plan
                    ? tr('Lihat rencana perbaikan', 'View remediation plan')
                    : tr('Buat rencana perbaikan', 'Create remediation plan')}
                </a>
                {finding.plan && (
                  <p>
                    {tr('Rencana', 'Plan')}: {finding.plan.status}
                    {finding.plan.owner && ` · ${finding.plan.owner}`}
                  </p>
                )}{' '}
                <button
                  type="button"
                  className="button button-secondary"
                  onClick={() => void toggleOccurrences(finding.id)}
                >
                  {gitOccurrences[finding.id]
                    ? tr('Sembunyikan occurrence', 'Hide occurrences')
                    : tr('Lihat occurrence', 'View occurrences')}
                </button>
                {gitOccurrences[finding.id] && (
                  <ul className="settings-values">
                    {gitOccurrences[finding.id].length === 0 && (
                      <li>
                        {tr('Belum ada occurrence.', 'No occurrences yet.')}
                      </li>
                    )}
                    {gitOccurrences[finding.id].map((occurrence) => (
                      <li key={occurrence.id}>
                        <code>
                          {occurrence.scan_ref || occurrence.scan_status}
                        </code>{' '}
                        ·{' '}
                        <code>
                          {occurrence.commit_sha
                            ? occurrence.commit_sha.slice(0, 12)
                            : occurrence.scan_status}
                        </code>{' '}
                        · {occurrence.path}
                        {occurrence.line > 0
                          ? `:${occurrence.line}`
                          : ''} · {formatDate(occurrence.occurred_at)}
                      </li>
                    ))}
                  </ul>
                )}
              </article>
            ))}
            {gitFindings.length < gitTotal && (
              <button
                type="button"
                className="button button-secondary"
                onClick={() => void moreGitFindings()}
              >
                {tr('Muat temuan Git berikutnya', 'Load more Git findings')}
              </button>
            )}
          </section>
        )}
      {page && !login && (
        <section className="settings-card">
          <div className="settings-actions">
            <button
              type="button"
              className="button button-secondary"
              disabled={busy}
              onClick={() => void update()}
            >
              {tr('Muat ulang', 'Reload')}
            </button>
            <a className="account-link" href="/karantina">
              {tr('Karantina', 'Quarantine')}
            </a>
          </div>
          {page.items.length === 0 && (
            <p>
              {tr(
                'Belum ada laporan temuan atau keterbatasan cakupan dari agent pada target yang dapat Anda baca.',
                'No finding reports or coverage limitations from agents on targets you can read.',
              )}
            </p>
          )}
          {page.items.map((item) => (
            <article className="settings-audit" key={item.id}>
              <h2 className="upload-hash">{item.relative_path}</h2>
              <p>
                {item.target_name} ·{' '}
                {tr(coverage[item.coverage][0], coverage[item.coverage][1])} ·{' '}
                {formatDate(item.observed_at)}
              </p>
              {item.reason && (
                <p>
                  {reasons[item.reason]
                    ? tr(reasons[item.reason][0], reasons[item.reason][1])
                    : item.reason}
                </p>
              )}
              {item.findings_at && item.findings_at !== item.observed_at && (
                <p>
                  {lang === 'en'
                    ? `Last finding on ${formatDate(item.findings_at)}.`
                    : `Temuan terakhir pada ${formatDate(item.findings_at)}.`}
                </p>
              )}
              {item.findings.length > 0 && (
                <ul className="settings-values">
                  {item.findings.map((finding, index) => (
                    <li
                      key={`${finding.rule_id}:${finding.line ?? 0}:${finding.archive_entry ?? 0}:${index}`}
                    >
                      <strong>
                        {tr(
                          category[finding.category][0],
                          category[finding.category][1],
                        )}
                      </strong>{' '}
                      · {tr('Keparahan', 'Severity')}{' '}
                      {tr(
                        level[finding.severity][0],
                        level[finding.severity][1],
                      ).toLowerCase()}{' '}
                      · {tr('Keyakinan', 'Confidence')}{' '}
                      {tr(
                        level[finding.confidence][0],
                        level[finding.confidence][1],
                      ).toLowerCase()}
                      {' · '}
                      <code>{finding.rule_id}</code> v{finding.rule_version}
                      {finding.line
                        ? lang === 'en'
                          ? ` · Line ${finding.line}`
                          : ` · Baris ${finding.line}`
                        : ''}
                      {finding.archive_entry
                        ? lang === 'en'
                          ? ` · Archive entry ${finding.archive_entry}`
                          : ` · Entri arsip ${finding.archive_entry}`
                        : ''}
                    </li>
                  ))}
                </ul>
              )}
            </article>
          ))}
          {page.next_cursor && (
            <button
              type="button"
              className="button button-secondary"
              disabled={busy}
              onClick={() => void update(page.next_cursor)}
            >
              {tr('Muat laporan berikutnya', 'Load more reports')}
            </button>
          )}
        </section>
      )}
    </AdminLayout>
  )
}
