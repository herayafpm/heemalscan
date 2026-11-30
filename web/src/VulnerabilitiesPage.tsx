import { useEffect, useState } from 'react'
import { apiRequest, AuthRequestError } from './api/auth'
import type { components } from './api/schema.generated'
import { formatDate } from './formatDate'
import './account.css'
import './settings.css'

type Page = components['schemas']['VulnerabilityPage']
type Group = components['schemas']['VulnerabilityGroup']
type Runtime = components['schemas']['RuntimeSupport']
type Target = components['schemas']['Target']

const coverage: Record<string, string> = {
  complete: 'Inventaris lengkap untuk sumber yang didukung',
  partial: 'Inventaris parsial',
  failed: 'Inventaris gagal dikumpulkan',
}
const labels: Record<string, string> = {
  critical: 'Kritis',
  high: 'Tinggi',
  medium: 'Sedang',
  low: 'Rendah',
  info: 'Informasi',
}
const evidenceSources: Record<Runtime['evidence_source'], string> = {
  declared: 'Deklarasi proyek',
  installed: 'Metadata terpasang',
  host_runtime: 'CLI host',
  running: 'Runtime berjalan',
}
const catalogStatus: Record<string, string> = {
  available: 'Data aktif',
  stale: 'Data advisori usang',
  unavailable: 'Belum ada dataset',
  unsupported: 'Feed belum didukung',
}
const reason: Record<string, string> = {
  explicit_version: 'Versi tercantum pada advisori.',
  matched_range: 'Versi masuk dalam rentang terdampak.',
  unsupported_version: 'Format versi belum dapat dibandingkan.',
  unsupported_range: 'Rentang versi belum dapat dievaluasi.',
  insufficient_advisory: 'Advisori belum memuat versi atau rentang yang cukup.',
  repository_unverified: 'Identitas repositori belum bisa diverifikasi.',
  vendor_evidence_required: 'Perlu bukti versi atau backport dari vendor.',
  stale_inventory: 'Inventaris usang. Perlu pemeriksaan ulang.',
}
const runtimeLabels: Record<string, string> = {
  supported: 'Dalam jadwal dukungan upstream',
  end_of_life: 'Dukungan upstream berakhir',
  unknown: 'Status dukungan belum diketahui',
}
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
type View =
  | { kind: 'loading' }
  | { kind: 'login' }
  | { kind: 'error'; message: string }
  | { kind: 'ready'; target: Target; page: Page }

function message(error: unknown) {
  return error instanceof AuthRequestError
    ? error.message
    : 'Hasil pencocokan tidak dapat dimuat.'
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
            ? 'Terdampak'
            : 'Perlu verifikasi'}
        </strong>
        {' · '}
        {group.ecosystem}
        {' · '}
        {group.cvss_base === undefined
          ? 'Skor CVSS belum tersedia'
          : `${labels[group.severity]} · CVSS ${group.cvss_base.toLocaleString('id-ID')}`}
        {' · '}Keyakinan {labels[group.confidence].toLowerCase()}
      </p>
      {group.summary && <p>{group.summary}</p>}
      {alternates.length > 0 && <p>Alias {alternates.join(', ')}</p>}
      <ul>
        {group.evidence.map((item) => (
          <li className="settings-values" key={JSON.stringify(item)}>
            <code>{item.version}</code> ·{' '}
            {evidenceSources[item.evidence_source]} ·{' '}
            <code>{item.evidence_location}</code>
            {' · '}
            {reason[item.reason] ?? 'Perlu pemeriksaan metadata.'}
          </li>
        ))}
      </ul>
      {group.evidence_count > group.evidence.length && (
        <p>
          Menampilkan {group.evidence.length} dari {group.evidence_count} bukti.
        </p>
      )}
      <a
        className="account-link"
        href={`https://osv.dev/vulnerability/${encodeURIComponent(group.advisory_id)}`}
      >
        Buka advisori OSV
      </a>
      {' · '}
      <a
        className="account-link"
        href={`/perbaikan?target=${target}&finding=${group.id}`}
      >
        Panduan dan rencana perbaikan
      </a>
    </article>
  )
}

export default function VulnerabilitiesPage() {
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
            : { kind: 'error', message: message(cause) },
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
      setNotice(message(error))
    } finally {
      setBusy(false)
    }
  }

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
        <h1>Kerentanan dependency</h1>
        {!secure && <p>Pencocokan kerentanan memerlukan HTTPS.</p>}
        {secure && !ready && <p>Pilih target dari daftar Target.</p>}
        {ready && view.kind === 'loading' && (
          <p role="status">Memuat pencocokan…</p>
        )}
        {view.kind === 'login' && (
          <p>
            <a href="/masuk" className="account-link">
              Masuk
            </a>{' '}
            untuk melihat kerentanan.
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
                  Muat ulang hasil
                </button>
                <a
                  className="account-link"
                  href={`/inventaris?target=${encodeURIComponent(target)}`}
                >
                  Buka inventaris
                </a>
                <a className="account-link" href="/advisori">
                  Status advisori
                </a>
                <a
                  className="account-link"
                  href={`/perbaikan?target=${target}`}
                >
                  Rencana perbaikan
                </a>
              </div>
              {view.page.state === 'waiting_inventory' && (
                <p>Menunggu inventaris target dari agent.</p>
              )}
              {view.page.state === 'pending' && (
                <p className="settings-notice">
                  Pencocokan terbaru menunggu. Hasil terakhir ditampilkan jika
                  tersedia.
                </p>
              )}
              {view.page.snapshot_at && (
                <p>
                  {coverage[view.page.inventory_coverage ?? '']} ·{' '}
                  {formatDate(view.page.snapshot_at)}
                </p>
              )}
              {view.page.inventory_stale && (
                <p className="settings-notice">
                  Inventaris usang atau cakupan target telah berubah.
                </p>
              )}
              <ul>
                {view.page.catalog.map((item) => (
                  <li key={item.ecosystem}>
                    {item.ecosystem} · {catalogStatus[item.status]}
                  </li>
                ))}
              </ul>
            </section>
            {view.page.checked_at && (
              <section className="settings-card">
                <h2>Hasil pencocokan</h2>
                <p>
                  {view.page.affected} terdampak · {view.page.unknown} perlu
                  verifikasi · {formatDate(view.page.checked_at)}
                </p>
                {view.page.uncovered_packages > 0 && (
                  <p>
                    {view.page.uncovered_packages} identitas komponen belum
                    memiliki cakupan feed yang sesuai.
                  </p>
                )}
                {view.page.limited && (
                  <p className="settings-notice">
                    Batas pencocokan tercapai. Sebagian paket atau bukti belum
                    tercakup.
                  </p>
                )}
                {!view.page.items.length && (
                  <p>
                    Belum ada kecocokan advisori yang dilaporkan dari cakupan
                    yang tersedia.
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
                    Muat hasil berikutnya
                  </button>
                )}
              </section>
            )}
            {view.page.runtimes.length > 0 && (
              <section className="settings-card">
                <h2>Dukungan upstream runtime</h2>
                <p>
                  Jadwal upstream ditampilkan terpisah dari advisori paket
                  distribusi.
                </p>
                {view.page.runtimes.map((runtime) => (
                  <article
                    className="settings-audit"
                    key={JSON.stringify(runtime)}
                  >
                    <h3>
                      {runtime.ecosystem} {runtime.version}
                    </h3>
                    <p>
                      {runtimeLabels[runtime.status]} ·{' '}
                      {evidenceSources[runtime.evidence_source]} ·{' '}
                      <code>{runtime.evidence_location}</code>
                    </p>
                    {runtime.support_until && (
                      <p>Akhir dukungan {runtime.support_until}</p>
                    )}
                    {runtime.status === 'end_of_life' && (
                      <p>
                        Pilih seri yang masih didukung pada jadwal resmi dan uji
                        kompatibilitas aplikasi sebelum upgrade manual.
                      </p>
                    )}
                    {runtime.reference && (
                      <a className="account-link" href={runtime.reference}>
                        Jadwal resmi
                      </a>
                    )}
                  </article>
                ))}
              </section>
            )}
          </>
        )}
      </main>
    </div>
  )
}
