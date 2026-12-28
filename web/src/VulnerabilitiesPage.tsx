import { useEffect, useState } from 'react'
import { apiRequest, AuthRequestError } from './api/auth'
import type { components } from './api/schema.generated'
import { formatDate } from './formatDate'
import { useText } from './i18n'
import './account.css'
import './settings.css'
import AdminLayout from './AdminLayout'

type Page = components['schemas']['VulnerabilityPage']
type Group = components['schemas']['VulnerabilityGroup']
type Runtime = components['schemas']['RuntimeSupport']
type Target = components['schemas']['Target']

const coverage: Record<string, [string, string]> = {
  complete: [
    'Inventaris lengkap untuk sumber yang didukung',
    'Complete inventory for supported sources',
  ],
  partial: ['Inventaris parsial', 'Partial inventory'],
  failed: ['Inventaris gagal dikumpulkan', 'Inventory collection failed'],
}
const labels: Record<string, [string, string]> = {
  critical: ['Kritis', 'Critical'],
  high: ['Tinggi', 'High'],
  medium: ['Sedang', 'Medium'],
  low: ['Rendah', 'Low'],
  info: ['Informasi', 'Info'],
}
const evidenceSources: Record<Runtime['evidence_source'], [string, string]> = {
  declared: ['Deklarasi proyek', 'Project declaration'],
  installed: ['Metadata terpasang', 'Installed metadata'],
  host_runtime: ['CLI host', 'Host CLI'],
  running: ['Runtime berjalan', 'Running runtime'],
}
const catalogStatus: Record<string, [string, string]> = {
  available: ['Data aktif', 'Active data'],
  stale: ['Data advisori usang', 'Stale advisory data'],
  unavailable: ['Belum ada dataset', 'No dataset yet'],
  unsupported: ['Feed belum didukung', 'Feed not supported yet'],
}
const reason: Record<string, [string, string]> = {
  explicit_version: [
    'Versi tercantum pada advisori.',
    'Version is listed in the advisory.',
  ],
  matched_range: [
    'Versi masuk dalam rentang terdampak.',
    'Version falls within the affected range.',
  ],
  unsupported_version: [
    'Format versi belum dapat dibandingkan.',
    'Version format cannot be compared yet.',
  ],
  unsupported_range: [
    'Rentang versi belum dapat dievaluasi.',
    'Version range cannot be evaluated yet.',
  ],
  insufficient_advisory: [
    'Advisori belum memuat versi atau rentang yang cukup.',
    'The advisory does not include enough version or range information.',
  ],
  repository_unverified: [
    'Identitas repositori belum bisa diverifikasi.',
    'Repository identity cannot be verified yet.',
  ],
  vendor_evidence_required: [
    'Perlu bukti versi atau backport dari vendor.',
    'Vendor evidence of the version or backport is required.',
  ],
  stale_inventory: [
    'Inventaris usang. Perlu pemeriksaan ulang.',
    'Stale inventory. Recheck required.',
  ],
}
const runtimeLabels: Record<string, [string, string]> = {
  supported: [
    'Dalam jadwal dukungan upstream',
    'Within upstream support schedule',
  ],
  end_of_life: ['Dukungan upstream berakhir', 'Upstream support ended'],
  unknown: ['Status dukungan belum diketahui', 'Support status unknown'],
}
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
type View =
  | { kind: 'loading' }
  | { kind: 'login' }
  | { kind: 'error'; message: string }
  | { kind: 'ready'; target: Target; page: Page }

function message(error: unknown, tr: (id: string, en: string) => string) {
  return error instanceof AuthRequestError
    ? error.message
    : tr(
        'Hasil pencocokan tidak dapat dimuat.',
        'Match results could not be loaded.',
      )
}

function read(target: string, page?: Page, signal?: AbortSignal) {
  const suffix =
    page?.next_offset === undefined || !page.check_id
      ? ''
      : `?check=${encodeURIComponent(page.check_id)}&offset=${page.next_offset}`
  return apiRequest<Page>(`targets/${target}/vulnerabilities${suffix}`, {
    signal,
  })
}

function FindingsGroup({ group, target }: { group: Group; target: string }) {
  const { lang, tr } = useText()
  const alternates = group.aliases.filter(
    (alias) => alias !== group.advisory_id,
  )
  return (
    <article className="settings-audit">
      <h3>
        {group.package_name} · {group.advisory_id}
      </h3>
      <p>
        <strong>
          {group.applicability === 'affected'
            ? tr('Terdampak', 'Affected')
            : tr('Perlu verifikasi', 'Needs verification')}
        </strong>
        {' · '}
        {group.ecosystem}
        {' · '}
        {group.cvss_base === undefined
          ? tr('Skor CVSS belum tersedia', 'CVSS score not available yet')
          : `${tr(...labels[group.severity])} · CVSS ${group.cvss_base.toLocaleString('id-ID')}`}
        {' · '}
        {tr('Keyakinan', 'Confidence')}{' '}
        {tr(...labels[group.confidence]).toLowerCase()}
      </p>
      {group.summary && <p>{group.summary}</p>}
      {alternates.length > 0 && (
        <p>
          {tr('Alias', 'Aliases')} {alternates.join(', ')}
        </p>
      )}
      <ul>
        {group.evidence.map((item) => {
          const evidenceSource = evidenceSources[item.evidence_source]
          const itemReason = reason[item.reason]
          return (
            <li className="settings-values" key={JSON.stringify(item)}>
              <code>{item.version}</code> · {tr(...evidenceSource)} ·{' '}
              <code>{item.evidence_location}</code>
              {' · '}
              {itemReason
                ? tr(itemReason[0], itemReason[1])
                : tr('Perlu pemeriksaan metadata.', 'Metadata check required.')}
            </li>
          )
        })}
      </ul>
      {group.evidence_count > group.evidence.length && (
        <p>
          {lang === 'en'
            ? `Showing ${group.evidence.length} of ${group.evidence_count} evidence items.`
            : `Menampilkan ${group.evidence.length} dari ${group.evidence_count} bukti.`}
        </p>
      )}
      <a
        className="account-link"
        href={`https://osv.dev/vulnerability/${encodeURIComponent(group.advisory_id)}`}
      >
        {tr('Buka advisori OSV', 'Open OSV advisory')}
      </a>
      {' · '}
      <a
        className="account-link"
        href={`/perbaikan?target=${target}&finding=${group.id}`}
      >
        {tr('Panduan dan rencana perbaikan', 'Remediation guide and plan')}
      </a>
    </article>
  )
}

export default function VulnerabilitiesPage() {
  const { lang, tr } = useText()
  const target = new URLSearchParams(window.location.search).get('target') ?? ''
  const secure = window.location.protocol === 'https:'
  const ready = secure && uuid.test(target)
  const [view, setView] = useState<View>({ kind: 'loading' })
  const [refresh, setRefresh] = useState(0)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  useEffect(() => {
    if (!ready) return
    const controller = new AbortController()
    const { signal } = controller
    void Promise.all([
      apiRequest<Target>(`targets/${target}`, { signal }),
      read(target, undefined, signal),
    ])
      .then(([asset, page]) => {
        if (!signal.aborted) setView({ kind: 'ready', target: asset, page })
      })
      .catch((cause: unknown) => {
        if (signal.aborted) return
        setView(
          cause instanceof AuthRequestError && cause.status === 401
            ? { kind: 'login' }
            : { kind: 'error', message: message(cause, tr) },
        )
      })
    return () => controller.abort()
  }, [ready, refresh, target])

  async function more() {
    if (view.kind !== 'ready' || view.page.next_offset === undefined) return
    setBusy(true)
    setNotice('')
    try {
      const page = await read(target, view.page)
      setView({
        ...view,
        page: { ...page, items: [...view.page.items, ...page.items] },
      })
    } catch (error) {
      setNotice(message(error, tr))
    } finally {
      setBusy(false)
    }
  }

  return (
    <AdminLayout page="vulnerabilities">
      <h1>{tr('Kerentanan dependency', 'Dependency vulnerabilities')}</h1>
      {!secure && (
        <p>
          {tr(
            'Pencocokan kerentanan memerlukan HTTPS.',
            'Vulnerability matching requires HTTPS.',
          )}
        </p>
      )}
      {secure && !ready && (
        <p>
          {tr(
            'Pilih target dari daftar Target.',
            'Select a target from the Targets list.',
          )}
        </p>
      )}
      {ready && view.kind === 'loading' && (
        <p role="status">{tr('Memuat pencocokan…', 'Loading matches…')}</p>
      )}
      {view.kind === 'login' && (
        <p>
          <a href="/masuk" className="account-link">
            {tr('Masuk', 'Sign in')}
          </a>{' '}
          {tr('untuk melihat kerentanan.', 'to view vulnerabilities.')}
        </p>
      )}
      {view.kind === 'error' && (
        <p className="settings-error" role="alert">
          {view.message}
        </p>
      )}
      {notice && (
        <p className="settings-error" role="alert">
          {notice}
        </p>
      )}
      {view.kind === 'ready' && (
        <>
          <section className="settings-card">
            <h2>{view.target.name}</h2>
            <div className="settings-actions">
              <button
                className="button button-secondary"
                type="button"
                disabled={busy}
                onClick={() => {
                  setNotice('')
                  setView({ kind: 'loading' })
                  setRefresh((value) => value + 1)
                }}
              >
                {tr('Muat ulang hasil', 'Reload results')}
              </button>
              <a
                className="account-link"
                href={`/inventaris?target=${encodeURIComponent(target)}`}
              >
                {tr('Buka inventaris', 'Open inventory')}
              </a>
              <a className="account-link" href="/advisori">
                {tr('Status advisori', 'Advisory status')}
              </a>
              <a className="account-link" href={`/perbaikan?target=${target}`}>
                {tr('Rencana perbaikan', 'Remediation plan')}
              </a>
            </div>
            {view.page.state === 'waiting_inventory' && (
              <p>
                {tr(
                  'Menunggu inventaris target dari agent.',
                  'Waiting for target inventory from the agent.',
                )}
              </p>
            )}
            {view.page.state === 'pending' && (
              <p className="settings-notice">
                {tr(
                  'Pencocokan terbaru menunggu. Hasil terakhir ditampilkan jika tersedia.',
                  'The latest match is pending. The last results are shown if available.',
                )}
              </p>
            )}
            {view.page.snapshot_at && (
              <p>
                {(() => {
                  const cov = coverage[view.page.inventory_coverage ?? '']
                  return cov ? tr(cov[0], cov[1]) : ''
                })()}{' '}
                · {formatDate(view.page.snapshot_at)}
              </p>
            )}
            {view.page.inventory_stale && (
              <p className="settings-notice">
                {tr(
                  'Inventaris usang atau cakupan target telah berubah.',
                  'Inventory is stale or the target scope has changed.',
                )}
              </p>
            )}
            <ul>
              {view.page.catalog.map((item) => {
                const itemStatus = catalogStatus[item.status]
                return (
                  <li key={item.ecosystem}>
                    {item.ecosystem} ·{' '}
                    {itemStatus
                      ? tr(itemStatus[0], itemStatus[1])
                      : item.status}
                  </li>
                )
              })}
            </ul>
          </section>
          {view.page.checked_at && (
            <section className="settings-card">
              <h2>{tr('Hasil pencocokan', 'Match results')}</h2>
              <p>
                {lang === 'en'
                  ? `${view.page.affected} affected · ${view.page.unknown} need verification · ${formatDate(view.page.checked_at)}`
                  : `${view.page.affected} terdampak · ${view.page.unknown} perlu verifikasi · ${formatDate(view.page.checked_at)}`}
              </p>
              {view.page.uncovered_packages > 0 && (
                <p>
                  {lang === 'en'
                    ? `${view.page.uncovered_packages} component identities do not yet have matching feed coverage.`
                    : `${view.page.uncovered_packages} identitas komponen belum memiliki cakupan feed yang sesuai.`}
                </p>
              )}
              {view.page.limited && (
                <p className="settings-notice">
                  {tr(
                    'Batas pencocokan tercapai. Sebagian paket atau bukti belum tercakup.',
                    'Match limit reached. Some packages or evidence are not covered yet.',
                  )}
                </p>
              )}
              {!view.page.items.length && (
                <p>
                  {tr(
                    'Belum ada kecocokan advisori yang dilaporkan dari cakupan yang tersedia.',
                    'No advisory matches have been reported from the available coverage yet.',
                  )}
                </p>
              )}
              {view.page.items.map((group) => (
                <FindingsGroup key={group.id} group={group} target={target} />
              ))}
              {view.page.next_offset !== undefined && (
                <button
                  type="button"
                  className="button button-secondary"
                  disabled={busy}
                  onClick={() => void more()}
                >
                  {tr('Muat hasil berikutnya', 'Load more results')}
                </button>
              )}
            </section>
          )}
          {view.page.runtimes.length > 0 && (
            <section className="settings-card">
              <h2>
                {tr('Dukungan upstream runtime', 'Runtime upstream support')}
              </h2>
              <p>
                {tr(
                  'Jadwal upstream ditampilkan terpisah dari advisori paket distribusi.',
                  'Upstream schedules are shown separately from distribution package advisories.',
                )}
              </p>
              {view.page.runtimes.map((runtime) => {
                const runtimeLabel = runtimeLabels[runtime.status]
                const runtimeSource = evidenceSources[runtime.evidence_source]
                return (
                  <article
                    className="settings-audit"
                    key={JSON.stringify(runtime)}
                  >
                    <h3>
                      {runtime.ecosystem} {runtime.version}
                    </h3>
                    <p>
                      {runtimeLabel
                        ? tr(runtimeLabel[0], runtimeLabel[1])
                        : runtime.status}{' '}
                      · {tr(...runtimeSource)} ·{' '}
                      <code>{runtime.evidence_location}</code>
                    </p>
                    {runtime.support_until && (
                      <p>
                        {tr('Akhir dukungan', 'Support ends')}{' '}
                        {runtime.support_until}
                      </p>
                    )}
                    {runtime.status === 'end_of_life' && (
                      <p>
                        {tr(
                          'Pilih seri yang masih didukung pada jadwal resmi dan uji kompatibilitas aplikasi sebelum upgrade manual.',
                          'Choose a supported series from the official schedule and test application compatibility before upgrading manually.',
                        )}
                      </p>
                    )}
                    {runtime.reference && (
                      <a className="account-link" href={runtime.reference}>
                        {tr('Jadwal resmi', 'Official schedule')}
                      </a>
                    )}
                  </article>
                )
              })}
            </section>
          )}
        </>
      )}
    </AdminLayout>
  )
}
