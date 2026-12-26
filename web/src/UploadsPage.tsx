import { useEffect, useRef, useState, type FormEvent } from 'react'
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

type Schema = components['schemas']
type Page = Schema['UploadPage']
type Upload = Schema['UploadRecord']
type Preview = Schema['UploadPreview']
const ubuntuEcosystem = 'Ubuntu:26.04:LTS'

const catalogStatus = {
  available: 'tersedia',
  stale: 'perlu diperbarui',
  unavailable: 'belum tersedia',
}

const inventoryIssues: Record<string, string> = {
  no_supported_metadata: 'Metadata paket yang didukung tidak ditemukan.',
  image_layers_incomplete: 'Ada layer yang belum berhasil diverifikasi.',
  platform_unsupported: 'Inventaris arsip tersedia untuk image Linux.',
  metadata_limit: 'Batas pembacaan metadata tercapai.',
  component_limit: 'Batas jumlah atau ukuran daftar paket tercapai.',
  invalid_metadata: 'Ada metadata paket yang tidak valid.',
  unsafe_metadata:
    'Metadata melalui tautan atau jalur yang tidak aman dilewati.',
  unpinned_version: 'Ada versi paket yang belum bisa ditentukan.',
  local_dependency: 'Ada paket lokal atau privat yang dilewati.',
  distribution_unsupported: 'Katalog paket OS tersedia untuk Ubuntu 26.04 LTS.',
  os_package_metadata_missing: 'Database paket dpkg tidak tersedia.',
  os_kernel_rules_unsupported:
    'Sebagian aturan paket kernel memerlukan pemeriksaan tambahan.',
}

function ImagePackages({
  inventory,
  check,
}: {
  inventory: Schema['UploadImageInventory']
  check?: Schema['UploadImageAdvisoryCheck']
}) {
  return (
    <>
      <h5>Paket terpasang</h5>
      <p>
        {inventory.packages.length} paket teridentifikasi
        {inventory.coverage === 'partial' && ' · cakupan sebagian'}
      </p>
      {inventory.issues.length > 0 && (
        <ul>
          {inventory.issues.map((issue) => (
            <li key={issue}>{inventoryIssues[issue] ?? issue}</li>
          ))}
        </ul>
      )}
      {inventory.packages.length > 0 && (
        <details>
          <summary>Daftar paket dan versi</summary>
          <ul className="upload-package-list">
            {inventory.packages.map((pkg) => (
              <li
                key={`${pkg.ecosystem}/${pkg.name}@${pkg.version}/${pkg.architecture ?? ''}`}
              >
                {pkg.name}
                {pkg.architecture && ` (${pkg.architecture})`} {pkg.version} ·{' '}
                {pkg.ecosystem === ubuntuEcosystem
                  ? 'Ubuntu 26.04 LTS'
                  : pkg.ecosystem}
              </li>
            ))}
          </ul>
        </details>
      )}
      {check && (
        <>
          <h5>Advisori paket</h5>
          {inventory.packages.some(
            (pkg) => pkg.ecosystem === ubuntuEcosystem,
          ) && (
            <p>
              Katalog Ubuntu mencakup perbaikan keamanan yang sudah diterbitkan.
            </p>
          )}
          {check.status === 'partial' && <p>Cakupan advisori sebagian.</p>}
          {check.status === 'complete' && check.match_count === 0 && (
            <p>
              Tidak ada advisori yang cocok di katalog aktif saat diperiksa.
            </p>
          )}
          {check.matches.length > 0 && (
            <ul>
              {check.matches.map((match) => (
                <li
                  key={`${match.ecosystem}/${match.package_name}/${match.advisory_id}`}
                >
                  <p>
                    <strong>{match.package_name}</strong> ·{' '}
                    {match.ecosystem === ubuntuEcosystem &&
                    /^USN-\d+-\d+$/.test(match.advisory_id) ? (
                      <a
                        href={`https://ubuntu.com/security/notices/${match.advisory_id}`}
                      >
                        {match.advisory_id}
                      </a>
                    ) : (
                      match.advisory_id
                    )}{' '}
                    · {match.severity} ·{' '}
                    {match.applicability === 'affected'
                      ? 'Terdampak'
                      : 'Perlu verifikasi'}
                  </p>
                  {match.related_cves && match.related_cves.length > 0 && (
                    <p>
                      CVE terkait pada USN {match.related_cves.join(', ')}
                      {(match.related_cve_count ?? 0) >
                        match.related_cves.length && ' dan lainnya'}
                      .
                    </p>
                  )}
                  <p>
                    Versi terdeteksi {match.versions.join(', ')}
                    {match.version_count > match.versions.length &&
                      ' dan versi lainnya'}
                    .
                    {match.fixed_version && (
                      <>
                        {' '}
                        Versi perbaikan yang tercantum {match.fixed_version}.
                      </>
                    )}
                  </p>
                </li>
              ))}
            </ul>
          )}
          {check.match_count > check.matches.length && (
            <p>
              Menampilkan {check.matches.length} dari {check.match_count}{' '}
              advisori.
            </p>
          )}
          {check.matches.some(
            (match) =>
              match.fixed_version && match.ecosystem !== ubuntuEcosystem,
          ) && (
            <p>
              Perbarui dependensi di proyek, build ulang image, lalu periksa
              arsip baru.
            </p>
          )}
          {check.matches.some(
            (match) =>
              match.fixed_version && match.ecosystem === ubuntuEcosystem,
          ) && (
            <p>
              Perbarui paket lewat repositori keamanan Ubuntu saat build ulang
              image, lalu periksa arsip baru.
            </p>
          )}
        </>
      )}
    </>
  )
}

const labels: Record<Upload['status'], string> = {
  queued: 'Menunggu',
  running: 'Sedang diperiksa',
  completed: 'Selesai',
  partial: 'Cakupan sebagian',
  failed: 'Gagal',
  canceled: 'Dibatalkan',
}

function list(cursor?: string, signal?: AbortSignal) {
  const query = new URLSearchParams(cursor ? { cursor } : {})
  return apiRequest<Page>(`uploads?${query}`, { signal })
}

function message(cause: unknown) {
  return cause instanceof AuthRequestError
    ? cause.message
    : 'Layanan upload tidak dapat dihubungi.'
}

export default function UploadsPage() {
  const [session, setSession] = useState<Session>()
  const [page, setPage] = useState<Page>()
  const [active, setActive] = useState('')
  const [preview, setPreview] = useState<{ id: string; value: Preview }>()
  const [busy, setBusy] = useState(false)
  const [previewBusy, setPreviewBusy] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [access, setAccess] = useState<
    'loading' | 'ready' | 'login' | 'inactive' | 'forbidden'
  >(window.location.protocol === 'https:' ? 'loading' : 'inactive')
  const uploadRequest = useRef<AbortController | null>(null)

  useEffect(() => {
    if (window.location.protocol !== 'https:') return
    const controller = new AbortController()
    const { signal } = controller
    void accountAPI
      .session(signal)
      .then(async (actor) => {
        if (actor.role === 'viewer') {
          setAccess('forbidden')
          return
        }
        setPage(await list(undefined, signal))
        setSession(actor)
        setAccess('ready')
      })
      .catch((cause: unknown) => {
        if (signal.aborted) return
        if (
          cause instanceof AuthRequestError &&
          [401, 404].includes(cause.status)
        ) {
          setAccess(cause.status === 401 ? 'login' : 'inactive')
        } else {
          setAccess('inactive')
          setError(message(cause))
        }
      })
    return () => controller.abort()
  }, [])

  useEffect(() => () => uploadRequest.current?.abort(), [])

  const pending = page?.items
    .filter((item) => item.status === 'queued' || item.status === 'running')
    .map((item) => item.id)
    .join(' ')
  useEffect(() => {
    if (!pending) return
    const controller = new AbortController()
    const timer = window.setTimeout(() => {
      void Promise.all(
        pending.split(' ').map(async (id) =>
          apiRequest<Upload>(`uploads/${id}`, {
            signal: controller.signal,
          }).catch(() => undefined),
        ),
      ).then((updates) => {
        if (controller.signal.aborted) return
        const next = new Map(
          updates
            .filter((item) => item !== undefined)
            .map((item) => [item.id, item]),
        )
        setPage(
          (current) =>
            current && {
              ...current,
              items: current.items.map((item) => next.get(item.id) ?? item),
            },
        )
      })
    }, 2000)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [page, pending])

  async function update(cursor?: string) {
    setBusy(true)
    setError('')
    try {
      const result = await list(cursor)
      setPage((old) =>
        cursor && old
          ? { ...result, items: [...old.items, ...result.items] }
          : result,
      )
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  async function upload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!session || !page || uploadRequest.current) return
    const form = event.currentTarget
    const data = new FormData(form)
    const file = data.get('file')
    if (!(file instanceof File) || !file.name) return
    if (file.size > page.max_file_bytes) {
      setError('Ukuran file melebihi batas upload.')
      return
    }
    const controller = new AbortController()
    uploadRequest.current = controller
    setError('')
    setNotice('')
    setUploading(true)
    try {
      const item = await apiRequest<Upload>('uploads', {
        method: 'POST',
        csrf: session.csrf_token,
        body: data,
        signal: controller.signal,
      })
      setPage((old) => old && { ...old, items: [item, ...old.items] })
      setActive(item.id)
      setPreview(undefined)
      setNotice('File diterima dan masuk antrean pemeriksaan.')
      form.reset()
    } catch (cause) {
      if (controller.signal.aborted) setNotice('Permintaan upload dibatalkan.')
      else setError(message(cause))
    } finally {
      uploadRequest.current = null
      setUploading(false)
    }
  }

  async function showPreview(id: string) {
    setPreviewBusy(true)
    setError('')
    try {
      const value = await apiRequest<Preview>(`uploads/${id}/preview`)
      setPreview({ id, value })
    } catch (cause) {
      setError(message(cause))
    } finally {
      setPreviewBusy(false)
    }
  }

  const selected = page?.items.find((item) => item.id === active)
  const media = selected?.result?.media_type ?? ''
  const previewable =
    media.startsWith('text/') ||
    media === 'application/json' ||
    media === 'application/xml'
  return (
    <div className="account-shell">
      <header className="account-header">
        <a href="/" className="account-brand">
          HeemalScan
        </a>
        <a href="/pekerjaan" className="account-link">
          Pekerjaan
        </a>
      </header>
      <main className="settings-main">
        <h1>Periksa file</h1>
        {access === 'loading' && <p role="status">Memuat riwayat upload…</p>}
        {access === 'login' && (
          <p>
            <a href="/masuk" className="account-link">
              Masuk
            </a>{' '}
            untuk mengunggah file.
          </p>
        )}
        {access === 'forbidden' && (
          <p role="status">
            Upload memerlukan akses administrator atau operator.
          </p>
        )}
        {access === 'inactive' && (
          <p role="status">
            Upload memerlukan HTTPS dan staging privat pada server pusat.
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
        {access === 'ready' && page && (
          <>
            <section className="settings-card">
              <h2>Unggah satu file</h2>
              <form
                className="settings-editor"
                onSubmit={(event) => void upload(event)}
              >
                <label>
                  File untuk diperiksa
                  <input
                    name="file"
                    type="file"
                    required
                    disabled={uploading}
                  />
                </label>
                <p>
                  Maksimum{' '}
                  {(page.max_file_bytes / 1048576).toLocaleString('id-ID')} MiB
                  per file.
                </p>
                {page.quota_warning !== 'ok' && (
                  <p
                    className={
                      page.quota_warning === 'critical'
                        ? 'settings-error'
                        : 'settings-notice'
                    }
                    role="status"
                  >
                    Penggunaan antrean upload{' '}
                    {(
                      (page.used_bytes * 100) /
                      Math.max(page.quota_bytes, 1)
                    ).toLocaleString('id-ID', {
                      maximumFractionDigits: 1,
                    })}
                    % dari kuota{' '}
                    {(page.quota_bytes / 1048576).toLocaleString('id-ID')} MiB.{' '}
                    {page.quota_warning === 'critical'
                      ? 'Kuota hampir penuh; selesaikan atau hapus upload lama.'
                      : 'Kuota mendekati batas.'}
                  </p>
                )}
                <div className="settings-actions">
                  <button
                    type="submit"
                    className="button button-primary"
                    disabled={uploading}
                  >
                    {uploading ? 'Mengunggah…' : 'Unggah dan periksa'}
                  </button>
                  {uploading && (
                    <button
                      type="button"
                      className="button button-secondary"
                      onClick={() => uploadRequest.current?.abort()}
                    >
                      Batalkan upload
                    </button>
                  )}
                </div>
              </form>
            </section>
            <section className="settings-card">
              <h2>Riwayat upload</h2>
              <button
                type="button"
                className="button button-secondary"
                disabled={busy || uploading}
                onClick={() => void update()}
              >
                Muat ulang
              </button>
              {page.items.length === 0 && <p>Belum ada upload.</p>}
              {page.items.map((item) => (
                <article className="settings-audit" key={item.id}>
                  <h3>{item.filename}</h3>
                  <p>
                    {labels[item.status]} ·{' '}
                    {item.size_bytes.toLocaleString('id-ID')} byte
                  </p>
                  <button
                    type="button"
                    className="button button-secondary"
                    aria-expanded={active === item.id}
                    onClick={() => {
                      setActive(active === item.id ? '' : item.id)
                      setPreview(undefined)
                    }}
                  >
                    Lihat detail
                  </button>
                </article>
              ))}
              {page.next_cursor && (
                <button
                  type="button"
                  className="button button-secondary"
                  disabled={busy || uploading}
                  onClick={() => void update(page.next_cursor)}
                >
                  Muat riwayat lainnya
                </button>
              )}
            </section>
            {selected && (
              <section className="settings-card">
                <h2>{selected.filename}</h2>
                <p role="status">{labels[selected.status]}</p>
                <p>File tersedia sampai {formatDate(selected.expires_at)}.</p>
                <p>
                  SHA-256 <span className="upload-hash">{selected.sha256}</span>
                </p>
                {selected.result?.reason && (
                  <p>Cakupan {selected.result.reason}</p>
                )}
                {selected.result?.image_archive && (
                  <>
                    <h3>
                      {selected.result.image_archive.format === 'oci_layout'
                        ? 'Arsip image OCI'
                        : 'Arsip image Docker'}
                    </h3>
                    <p>Temuan dapat berasal dari layer yang sudah tertimpa.</p>
                    {selected.result.image_advisories?.checked_at && (
                      <p>
                        Katalog advisori diperiksa pada{' '}
                        {formatDate(
                          selected.result.image_advisories.checked_at,
                        )}
                        .
                      </p>
                    )}
                    {selected.result.image_advisories?.status ===
                      'unavailable' && (
                      <p>
                        Pencocokan dengan katalog advisori lokal tidak tersedia.
                      </p>
                    )}
                    {selected.result.image_advisories?.catalog?.map(
                      (source) => (
                        <p key={source.ecosystem}>
                          Katalog{' '}
                          {source.ecosystem === ubuntuEcosystem
                            ? 'Ubuntu 26.04 LTS'
                            : source.ecosystem}{' '}
                          {catalogStatus[source.status]}.
                        </p>
                      ),
                    )}
                    {selected.result.image_archive.images.map(
                      (image, index) => (
                        <article
                          className="settings-audit"
                          key={`${image.manifest_digest ?? image.config_digest}-${index}`}
                        >
                          <h4>{image.reference ?? 'Image tanpa tag'}</h4>
                          <p>
                            {image.os}/{image.architecture}
                            {image.variant && `/${image.variant}`} ·{' '}
                            {image.layer_count} layer
                          </p>
                          {image.manifest_digest && (
                            <p>
                              Digest manifest{' '}
                              <span className="upload-hash">
                                {image.manifest_digest}
                              </span>
                            </p>
                          )}
                          <p>
                            Digest konfigurasi{' '}
                            <span className="upload-hash">
                              {image.config_digest}
                            </span>
                          </p>
                          {image.inventory && (
                            <ImagePackages
                              inventory={image.inventory}
                              check={
                                selected.result?.image_advisories?.images?.[
                                  index
                                ]
                              }
                            />
                          )}
                        </article>
                      ),
                    )}
                  </>
                )}
                {selected.result?.analysis && (
                  <>
                    <p>
                      Aturan {selected.result.analysis.rule_set_version} ·{' '}
                      {selected.result.analysis.findings.length} temuan
                    </p>
                    {selected.result.analysis.findings.length === 0 && (
                      <p>Tidak ada temuan dalam cakupan yang diperiksa.</p>
                    )}
                    {selected.result.analysis.findings.map((finding, index) => (
                      <article
                        className="settings-audit"
                        key={`${finding.rule_id}-${index}`}
                      >
                        <h3>{finding.rule_id}</h3>
                        <p>
                          {finding.severity} · {finding.confidence} ·{' '}
                          {finding.action}
                        </p>
                        <p>
                          {finding.evidence.code}
                          {finding.evidence.line
                            ? ` · Baris ${finding.evidence.line}`
                            : ''}
                        </p>
                      </article>
                    ))}
                  </>
                )}
                <div className="settings-actions">
                  {previewable && (
                    <button
                      type="button"
                      className="button button-secondary"
                      disabled={previewBusy}
                      onClick={() => void showPreview(selected.id)}
                    >
                      Pratinjau sebagai teks
                    </button>
                  )}
                  <a
                    className="button button-secondary"
                    href={`/api/v1/uploads/${selected.id}/blob`}
                    download
                  >
                    Unduh file asli
                  </a>
                </div>
                {preview?.id === selected.id && (
                  <>
                    <pre className="upload-preview">{preview.value.text}</pre>
                    {preview.value.truncated && (
                      <p>Pratinjau dibatasi hingga 4 KiB.</p>
                    )}
                  </>
                )}
              </section>
            )}
          </>
        )}
      </main>
    </div>
  )
}
