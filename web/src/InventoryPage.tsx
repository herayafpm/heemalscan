import { useEffect, useState } from 'react'
import { apiRequest, AuthRequestError } from './api/auth'
import type { components } from './api/schema.generated'
import { formatDate } from './formatDate'
import './account.css'
import './settings.css'

type Page = components['schemas']['InventoryPage']
type Target = components['schemas']['Target']
type Component = components['schemas']['InventoryComponent']

const coverage: Record<Page['coverage'], string> = {
  complete: 'Lengkap untuk sumber yang didukung',
  partial: 'Cakupan sebagian',
  failed: 'Pengumpulan gagal',
}
const source: Record<Component['evidence_source'], string> = {
  declared: 'Deklarasi proyek',
  installed: 'Metadata terpasang',
  host_runtime: 'Runtime CLI host',
  running: 'Runtime berjalan',
}
const kind: Record<Component['dependency_kind'], string> = {
  direct: 'Langsung',
  transitive: 'Transitif',
  unknown: 'Belum diketahui',
  runtime: 'Runtime',
}
const issues: Record<string, string> = {
  no_supported_metadata: 'Metadata dependency yang didukung belum ditemukan.',
  unsupported_format: 'Sebagian format metadata belum didukung.',
  invalid_metadata: 'Sebagian metadata rusak atau tidak valid.',
  unpinned_version: 'Sebagian dependency tidak memiliki versi tepat.',
  local_dependency:
    'Paket lokal, tautan, atau referensi sumber langsung tidak dapat dipastikan.',
  conditional_requirement:
    'Requirements bersyarat memerlukan evaluasi environment.',
  excluded_metadata: 'Sebagian metadata berada pada jalur yang dikecualikan.',
  unsafe_metadata: 'Tautan, mount lain, atau file nonreguler tidak dibaca.',
  metadata_unavailable: 'Sebagian metadata tidak bisa dibaca.',
  metadata_changed: 'Sebagian metadata berubah saat diperiksa.',
  metadata_limit: 'Batas ukuran atau jalur metadata tercapai.',
  component_limit: 'Batas jumlah atau ukuran komponen tercapai.',
  discovery_limit: 'Batas penelusuran direktori tercapai.',
  inventory_unavailable:
    'Worker inventaris tidak dapat menyelesaikan pemeriksaan.',
  runtime_unavailable: 'Runtime sistem yang dipilih tidak dapat diverifikasi.',
  runtime_constraint: 'Versi runtime deklaratif tidak ditetapkan secara tepat.',
  requirements_include: 'Include requirements dan constraint belum diterapkan.',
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

function message(error: unknown) {
  return error instanceof AuthRequestError
    ? error.message
    : 'Inventaris tidak dapat dimuat.'
}

export default function InventoryPage() {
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
            : { status: 'error', message: message(cause) },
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
      setError(message(cause))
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
        <h1>Inventaris komponen</h1>
        {!accessible && (
          <p>
            {window.location.protocol !== 'https:'
              ? 'Inventaris memerlukan HTTPS.'
              : 'Pilih target dari daftar Target.'}
          </p>
        )}
        {accessible && view.status === 'loading' && (
          <p role="status">Memuat inventaris…</p>
        )}
        {accessible && view.status === 'login' && (
          <p>
            <a href="/masuk" className="account-link">
              Masuk
            </a>{' '}
            untuk melihat inventaris.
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
              Buka kerentanan
            </a>
            <button
              type="button"
              className="button button-secondary"
              disabled={busy}
              onClick={refresh}
            >
              Muat ulang
            </button>
            {!view.page && (
              <p>
                Belum ada snapshot dari agent. Inventaris dibuat saat target
                dipindai.
              </p>
            )}
            {view.page && (
              <>
                <p>
                  {coverage[view.page.coverage]} ·{' '}
                  {view.page.component_count.toLocaleString('id-ID')} komponen
                </p>
                <p>
                  Diamati {formatDate(view.page.observed_at)} · Diterima{' '}
                  {formatDate(view.page.received_at)}
                </p>
                {view.page.stale && (
                  <p className="settings-notice" role="status">
                    Snapshot sudah lama atau berasal dari konfigurasi target
                    sebelumnya.
                  </p>
                )}
                {view.page.issues.length > 0 && (
                  <ul>
                    {view.page.issues.map((code) => (
                      <li key={code}>{issues[code] ?? code}</li>
                    ))}
                  </ul>
                )}
                {view.page.items.length > 0 && (
                  <div className="inventory-table-wrap">
                    <table className="inventory-table">
                      <thead>
                        <tr>
                          <th scope="col">Komponen</th>
                          <th scope="col">Versi</th>
                          <th scope="col">Bukti</th>
                          <th scope="col">Peran</th>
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
                              {source[item.evidence_source]}
                              <small>
                                <code>{item.evidence_location}</code>
                              </small>
                            </td>
                            <td>{kind[item.dependency_kind]}</td>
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
                    Muat komponen berikutnya
                  </button>
                )}
              </>
            )}
          </section>
        )}
      </main>
    </div>
  )
}
