import { useEffect, useState } from 'react'
import { apiRequest, AuthRequestError } from './api/auth'
import type { components } from './api/schema.generated'
import { formatDate } from './formatDate'
import { useText } from './i18n'
import './account.css'
import './settings.css'
import AdminLayout from './AdminLayout'

type Page = components['schemas']['InventoryPage']
type Target = components['schemas']['Target']
type Component = components['schemas']['InventoryComponent']

const coverage: Record<Page['coverage'], [string, string]> = {
  complete: [
    'Lengkap untuk sumber yang didukung',
    'Complete for supported sources',
  ],
  partial: ['Cakupan sebagian', 'Partial coverage'],
  failed: ['Pengumpulan gagal', 'Collection failed'],
}
const source: Record<Component['evidence_source'], [string, string]> = {
  declared: ['Deklarasi proyek', 'Project declaration'],
  installed: ['Metadata terpasang', 'Installed metadata'],
  host_runtime: ['Runtime CLI host', 'Host CLI runtime'],
  running: ['Runtime berjalan', 'Running runtime'],
}
const kind: Record<Component['dependency_kind'], [string, string]> = {
  direct: ['Langsung', 'Direct'],
  transitive: ['Transitif', 'Transitive'],
  unknown: ['Belum diketahui', 'Unknown'],
  runtime: ['Runtime', 'Runtime'],
}
const issues: Record<string, [string, string]> = {
  no_supported_metadata: [
    'Metadata dependency yang didukung belum ditemukan.',
    'No supported dependency metadata was found.',
  ],
  unsupported_format: [
    'Sebagian format metadata belum didukung.',
    'Some metadata formats are not supported yet.',
  ],
  invalid_metadata: [
    'Sebagian metadata rusak atau tidak valid.',
    'Some metadata is corrupt or invalid.',
  ],
  unpinned_version: [
    'Sebagian dependency tidak memiliki versi tepat.',
    'Some dependencies do not have an exact version.',
  ],
  local_dependency: [
    'Paket lokal, tautan, atau referensi sumber langsung tidak dapat dipastikan.',
    'Local packages, links, or direct source references cannot be determined.',
  ],
  conditional_requirement: [
    'Requirements bersyarat memerlukan evaluasi environment.',
    'Conditional requirements need environment evaluation.',
  ],
  excluded_metadata: [
    'Sebagian metadata berada pada jalur yang dikecualikan.',
    'Some metadata is in excluded paths.',
  ],
  unsafe_metadata: [
    'Tautan, mount lain, atau file nonreguler tidak dibaca.',
    'Links, other mounts, or non-regular files were not read.',
  ],
  metadata_unavailable: [
    'Sebagian metadata tidak bisa dibaca.',
    'Some metadata could not be read.',
  ],
  metadata_changed: [
    'Sebagian metadata berubah saat diperiksa.',
    'Some metadata changed during the check.',
  ],
  metadata_limit: [
    'Batas ukuran atau jalur metadata tercapai.',
    'Metadata size or path limit reached.',
  ],
  component_limit: [
    'Batas jumlah atau ukuran komponen tercapai.',
    'Component count or size limit reached.',
  ],
  discovery_limit: [
    'Batas penelusuran direktori tercapai.',
    'Directory traversal limit reached.',
  ],
  inventory_unavailable: [
    'Worker inventaris tidak dapat menyelesaikan pemeriksaan.',
    'The inventory worker could not complete the check.',
  ],
  runtime_unavailable: [
    'Runtime sistem yang dipilih tidak dapat diverifikasi.',
    'The selected system runtime cannot be verified.',
  ],
  runtime_constraint: [
    'Versi runtime deklaratif tidak ditetapkan secara tepat.',
    'The declarative runtime version is not pinned exactly.',
  ],
  requirements_include: [
    'Include requirements dan constraint belum diterapkan.',
    'Requirements includes and constraints were not applied.',
  ],
}

const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

function getInventory(target: string, origin?: Page, signal?: AbortSignal) {
  const path = `targets/${target}/inventory`
  const query =
    origin?.next_offset === undefined
      ? ''
      : `?snapshot=${encodeURIComponent(origin.id)}&offset=${origin.next_offset}`
  return apiRequest<Page | undefined>(path + query, { signal })
}

type View =
  | { status: 'loading' }
  | { status: 'login' }
  | { status: 'error'; message: string }
  | { status: 'ready'; target: Target; page?: Page }

function message(error: unknown, tr: (id: string, en: string) => string) {
  return error instanceof AuthRequestError
    ? error.message
    : tr('Inventaris tidak dapat dimuat.', 'Inventory could not be loaded.')
}

export default function InventoryPage() {
  const { tr } = useText()
  const target = new URLSearchParams(window.location.search).get('target') ?? ''
  const accessible =
    window.location.protocol === 'https:' && uuidPattern.test(target)
  const [view, setView] = useState<View>({ status: 'loading' })
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [reload, setReload] = useState(0)

  useEffect(() => {
    if (!accessible) return
    const controller = new AbortController()
    const { signal } = controller
    void Promise.all([
      apiRequest<Target>(`targets/${target}`, { signal }),
      getInventory(target, undefined, signal),
    ])
      .then(([asset, page]) => {
        if (!signal.aborted) setView({ status: 'ready', target: asset, page })
      })
      .catch((cause: unknown) => {
        if (signal.aborted) return
        setView(
          cause instanceof AuthRequestError && cause.status === 401
            ? { status: 'login' }
            : { status: 'error', message: message(cause, tr) },
        )
      })
    return () => controller.abort()
  }, [accessible, reload, target])

  function refresh() {
    setError('')
    setView({ status: 'loading' })
    setReload((value) => value + 1)
  }

  async function more() {
    if (view.status !== 'ready' || view.page?.next_offset === undefined) return
    const current = view
    setBusy(true)
    setError('')
    try {
      const next = await getInventory(target, current.page)
      if (next && current.page)
        setView({
          ...current,
          page: { ...next, items: [...current.page.items, ...next.items] },
        })
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  return (
    <AdminLayout page="inventory">
      <h1>{tr('Inventaris komponen', 'Component inventory')}</h1>
      {!accessible && (
        <p>
          {window.location.protocol !== 'https:'
            ? tr('Inventaris memerlukan HTTPS.', 'Inventory requires HTTPS.')
            : tr(
                'Pilih target dari daftar Target.',
                'Select a target from the Targets list.',
              )}
        </p>
      )}
      {accessible && view.status === 'loading' && (
        <p role="status">{tr('Memuat inventaris…', 'Loading inventory…')}</p>
      )}
      {accessible && view.status === 'login' && (
        <p>
          <a href="/masuk" className="account-link">
            {tr('Masuk', 'Sign in')}
          </a>{' '}
          {tr('untuk melihat inventaris.', 'to view the inventory.')}
        </p>
      )}
      {accessible && view.status === 'error' && (
        <p className="settings-error" role="alert">
          {view.message}
        </p>
      )}
      {error && (
        <p className="settings-error" role="alert">
          {error}
        </p>
      )}
      {accessible && view.status === 'ready' && (
        <section className="settings-card">
          <h2>{view.target.name}</h2>
          <a
            className="account-link"
            href={`/kerentanan?target=${encodeURIComponent(target)}`}
          >
            {tr('Buka kerentanan', 'Open vulnerabilities')}
          </a>
          <button
            type="button"
            className="button button-secondary"
            disabled={busy}
            onClick={refresh}
          >
            {tr('Muat ulang', 'Reload')}
          </button>
          {!view.page && (
            <p>
              {tr(
                'Belum ada snapshot dari agent. Inventaris dibuat saat target dipindai.',
                'No snapshot from the agent yet. Inventory is created when the target is scanned.',
              )}
            </p>
          )}
          {view.page && (
            <>
              <p>
                {tr(...coverage[view.page.coverage])} ·{' '}
                {view.page.component_count.toLocaleString('id-ID')}{' '}
                {tr('komponen', 'components')}
              </p>
              <p>
                {tr('Diamati', 'Observed')} {formatDate(view.page.observed_at)}{' '}
                · {tr('Diterima', 'Received')}{' '}
                {formatDate(view.page.received_at)}
              </p>
              {view.page.stale && (
                <p className="settings-notice" role="status">
                  {tr(
                    'Snapshot sudah lama atau berasal dari konfigurasi target sebelumnya.',
                    'The snapshot is stale or comes from a previous target configuration.',
                  )}
                </p>
              )}
              {view.page.issues.length > 0 && (
                <ul>
                  {view.page.issues.map((code) => {
                    const issue = issues[code]
                    return (
                      <li key={code}>
                        {issue ? tr(issue[0], issue[1]) : code}
                      </li>
                    )
                  })}
                </ul>
              )}
              {view.page.items.length > 0 && (
                <div className="inventory-table-wrap">
                  <table className="inventory-table">
                    <thead>
                      <tr>
                        <th scope="col">{tr('Komponen', 'Component')}</th>
                        <th scope="col">{tr('Versi', 'Version')}</th>
                        <th scope="col">{tr('Bukti', 'Evidence')}</th>
                        <th scope="col">{tr('Peran', 'Role')}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {view.page.items.map((item) => (
                        <tr key={JSON.stringify(item)}>
                          <th scope="row">
                            {item.package_name}
                            <small>{item.ecosystem}</small>
                          </th>
                          <td>
                            <code>{item.version}</code>
                          </td>
                          <td>
                            {tr(...source[item.evidence_source])}
                            <small>
                              <code>{item.evidence_location}</code>
                            </small>
                          </td>
                          <td>{tr(...kind[item.dependency_kind])}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {view.page.next_offset !== undefined && (
                <button
                  type="button"
                  className="button button-secondary"
                  disabled={busy}
                  onClick={() => void more()}
                >
                  {tr('Muat komponen berikutnya', 'Load more components')}
                </button>
              )}
            </>
          )}
        </section>
      )}
    </AdminLayout>
  )
}
