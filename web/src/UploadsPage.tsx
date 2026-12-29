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
import AdminLayout from './AdminLayout'
import { useText } from './i18n'

type Tr = (id: string, en: string) => string

type Schema = components['schemas']
type Page = Schema['UploadPage']
type Upload = Schema['UploadRecord']
type Preview = Schema['UploadPreview']
const ubuntuEcosystem = 'Ubuntu:26.04:LTS'

const catalogStatus: Record<string, [string, string]> = {
  available: ['tersedia', 'available'],
  stale: ['perlu diperbarui', 'out of date'],
  unavailable: ['belum tersedia', 'not yet available'],
}

const inventoryIssues: Record<string, [string, string]> = {
  no_supported_metadata: [
    'Metadata paket yang didukung tidak ditemukan.',
    'No supported package metadata found.',
  ],
  image_layers_incomplete: [
    'Ada layer yang belum berhasil diverifikasi.',
    'Some layers could not be verified.',
  ],
  platform_unsupported: [
    'Inventaris arsip tersedia untuk image Linux.',
    'Archive inventory is available for Linux images.',
  ],
  metadata_limit: [
    'Batas pembacaan metadata tercapai.',
    'Metadata read limit reached.',
  ],
  component_limit: [
    'Batas jumlah atau ukuran daftar paket tercapai.',
    'Package list count or size limit reached.',
  ],
  invalid_metadata: [
    'Ada metadata paket yang tidak valid.',
    'Some package metadata is invalid.',
  ],
  unsafe_metadata: [
    'Metadata melalui tautan atau jalur yang tidak aman dilewati.',
    'Metadata via unsafe links or paths was skipped.',
  ],
  unpinned_version: [
    'Ada versi paket yang belum bisa ditentukan.',
    'Some package versions could not be determined.',
  ],
  local_dependency: [
    'Ada paket lokal atau privat yang dilewati.',
    'Some local or private packages were skipped.',
  ],
  distribution_unsupported: [
    'Katalog paket OS tersedia untuk Ubuntu 26.04 LTS.',
    'OS package catalog is available for Ubuntu 26.04 LTS.',
  ],
  os_package_metadata_missing: [
    'Database paket dpkg tidak tersedia.',
    'dpkg package database is unavailable.',
  ],
  os_kernel_rules_unsupported: [
    'Sebagian aturan paket kernel memerlukan pemeriksaan tambahan.',
    'Some kernel package rules require additional checking.',
  ],
}

function issueLabel(issue: string, tr: Tr) {
  const value = inventoryIssues[issue]
  return value ? tr(value[0], value[1]) : issue
}

function ImagePackages({
  inventory,
  check,
}: {
  inventory: Schema['UploadImageInventory']
  check?: Schema['UploadImageAdvisoryCheck']
}) {
  const { tr, lang } = useText()
  return (
    <>
      <h5>{tr('Paket terpasang', 'Installed packages')}</h5>
      <p>
        {lang === 'en'
          ? `${inventory.packages.length} packages identified`
          : `${inventory.packages.length} paket teridentifikasi`}
        {inventory.coverage === 'partial' &&
          ` · ${tr('cakupan sebagian', 'partial coverage')}`}
      </p>
      {inventory.issues.length > 0 && (
        <ul>
          {inventory.issues.map((issue) => (
            <li key={issue}>{issueLabel(issue, tr)}</li>
          ))}
        </ul>
      )}
      {inventory.packages.length > 0 && (
        <details>
          <summary>
            {tr('Daftar paket dan versi', 'Package list and versions')}
          </summary>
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
          <h5>{tr('Advisori paket', 'Package advisories')}</h5>
          {inventory.packages.some(
            (pkg) => pkg.ecosystem === ubuntuEcosystem,
          ) && (
            <p>
              {tr(
                'Katalog Ubuntu mencakup perbaikan keamanan yang sudah diterbitkan.',
                'The Ubuntu catalog includes published security fixes.',
              )}
            </p>
          )}
          {check.status === 'partial' && (
            <p>
              {tr(
                'Cakupan advisori sebagian.',
                'Advisory coverage is partial.',
              )}
            </p>
          )}
          {check.status === 'complete' && check.match_count === 0 && (
            <p>
              {tr(
                'Tidak ada advisori yang cocok di katalog aktif saat diperiksa.',
                'No advisories matched in the active catalogs at check time.',
              )}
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
                      ? tr('Terdampak', 'Affected')
                      : tr('Perlu verifikasi', 'Needs verification')}
                  </p>
                  {match.related_cves && match.related_cves.length > 0 && (
                    <p>
                      {tr('CVE terkait pada USN', 'Related CVEs in USN')}{' '}
                      {match.related_cves.join(', ')}
                      {(match.related_cve_count ?? 0) >
                        match.related_cves.length &&
                        tr(' dan lainnya', ' and more')}
                      .
                    </p>
                  )}
                  <p>
                    {tr('Versi terdeteksi', 'Detected versions')}{' '}
                    {match.versions.join(', ')}
                    {match.version_count > match.versions.length &&
                      tr(' dan versi lainnya', ' and other versions')}
                    .
                    {match.fixed_version && (
                      <>
                        {' '}
                        {tr(
                          'Versi perbaikan yang tercantum',
                          'Listed fixed version',
                        )}{' '}
                        {match.fixed_version}.
                      </>
                    )}
                  </p>
                </li>
              ))}
            </ul>
          )}
          {check.match_count > check.matches.length && (
            <p>
              {tr('Menampilkan', 'Showing')} {check.matches.length}{' '}
              {tr('dari', 'of')} {check.match_count}{' '}
              {tr('advisori', 'advisories')}.
            </p>
          )}
          {check.matches.some(
            (match) =>
              match.fixed_version && match.ecosystem !== ubuntuEcosystem,
          ) && (
            <p>
              {tr(
                'Perbarui dependensi di proyek, build ulang image, lalu periksa arsip baru.',
                'Update dependencies in the project, rebuild the image, then check the new archive.',
              )}
            </p>
          )}
          {check.matches.some(
            (match) =>
              match.fixed_version && match.ecosystem === ubuntuEcosystem,
          ) && (
            <p>
              {tr(
                'Perbarui paket lewat repositori keamanan Ubuntu saat build ulang image, lalu periksa arsip baru.',
                'Update packages via the Ubuntu security repositories when rebuilding the image, then check the new archive.',
              )}
            </p>
          )}
        </>
      )}
    </>
  )
}

const labels: Record<Upload['status'], [string, string]> = {
  queued: ['Menunggu', 'Queued'],
  running: ['Sedang diperiksa', 'Checking'],
  completed: ['Selesai', 'Completed'],
  partial: ['Cakupan sebagian', 'Partial coverage'],
  failed: ['Gagal', 'Failed'],
  canceled: ['Dibatalkan', 'Canceled'],
}

function statusLabel(status: Upload['status'], tr: Tr) {
  const value = labels[status]
  return value ? tr(value[0], value[1]) : status
}

function list(cursor?: string, signal?: AbortSignal) {
  const query = new URLSearchParams(cursor ? { cursor } : {})
  return apiRequest<Page>(`uploads?${query}`, { signal })
}

function message(cause: unknown, tr: Tr) {
  return cause instanceof AuthRequestError
    ? cause.message
    : tr(
        'Layanan upload tidak dapat dihubungi.',
        'Upload service is unreachable.',
      )
}

export default function UploadsPage() {
  const { tr, lang } = useText()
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
          setError(message(cause, tr))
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
      setError(message(cause, tr))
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
      setError(
        tr(
          'Ukuran file melebihi batas upload.',
          'File size exceeds the upload limit.',
        ),
      )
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
      setNotice(
        tr(
          'File diterima dan masuk antrean pemeriksaan.',
          'File accepted and queued for checking.',
        ),
      )
      form.reset()
    } catch (cause) {
      if (controller.signal.aborted)
        setNotice(
          tr('Permintaan upload dibatalkan.', 'Upload request canceled.'),
        )
      else setError(message(cause, tr))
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
      setError(message(cause, tr))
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
  const locale = lang === 'en' ? 'en-US' : 'id-ID'
  const quotaUsage = page
    ? ((page.used_bytes * 100) / Math.max(page.quota_bytes, 1)).toLocaleString(
        locale,
        { maximumFractionDigits: 1 },
      )
    : ''
  const quotaMiB = page
    ? (page.quota_bytes / 1048576).toLocaleString(locale)
    : ''
  return (
    <AdminLayout page="uploads">
      <h1>{tr('Periksa file', 'Check files')}</h1>
      {access === 'loading' && (
        <p role="status">
          {tr('Memuat riwayat upload…', 'Loading upload history…')}
        </p>
      )}
      {access === 'login' && (
        <p>
          <a href="/masuk" className="account-link">
            {tr('Masuk', 'Sign in')}
          </a>{' '}
          {tr('untuk mengunggah file.', 'to upload files.')}
        </p>
      )}
      {access === 'forbidden' && (
        <p role="status">
          {tr(
            'Upload memerlukan akses administrator atau operator.',
            'Uploads require administrator or operator access.',
          )}
        </p>
      )}
      {access === 'inactive' && (
        <p role="status">
          {tr(
            'Upload memerlukan HTTPS dan staging privat pada server pusat.',
            'Uploads require HTTPS and private staging on the central server.',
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
      {access === 'ready' && page && (
        <>
          <section className="settings-card">
            <h2>{tr('Unggah satu file', 'Upload a single file')}</h2>
            <form
              className="settings-editor"
              onSubmit={(event) => void upload(event)}
            >
              <label>
                {tr('File untuk diperiksa', 'File to check')}
                <input
                  name="file"
                  type="file"
                  placeholder={tr(
                    'Pilih berkas untuk diperiksa',
                    'Choose a file to inspect',
                  )}
                  required
                  disabled={uploading}
                />
              </label>
              <p>
                {tr('Maksimum', 'Maximum')}{' '}
                {(page.max_file_bytes / 1048576).toLocaleString(locale)} MiB{' '}
                {tr('per file', 'per file')}.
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
                  {lang === 'en'
                    ? `Upload queue usage ${quotaUsage}% of the ${quotaMiB} MiB quota. ${
                        page.quota_warning === 'critical'
                          ? 'Quota almost full; finish or delete old uploads.'
                          : 'Quota is nearing the limit.'
                      }`
                    : `Penggunaan antrean upload ${quotaUsage}% dari kuota ${quotaMiB} MiB. ${
                        page.quota_warning === 'critical'
                          ? 'Kuota hampir penuh; selesaikan atau hapus upload lama.'
                          : 'Kuota mendekati batas.'
                      }`}
                </p>
              )}
              <div className="settings-actions">
                <button
                  type="submit"
                  className="button button-primary"
                  disabled={uploading}
                >
                  {uploading
                    ? tr('Mengunggah…', 'Uploading…')
                    : tr('Unggah dan periksa', 'Upload and check')}
                </button>
                {uploading && (
                  <button
                    type="button"
                    className="button button-secondary"
                    onClick={() => uploadRequest.current?.abort()}
                  >
                    {tr('Batalkan upload', 'Cancel upload')}
                  </button>
                )}
              </div>
            </form>
          </section>
          <section className="settings-card">
            <h2>{tr('Riwayat upload', 'Upload history')}</h2>
            <button
              type="button"
              className="button button-secondary"
              disabled={busy || uploading}
              onClick={() => void update()}
            >
              {tr('Muat ulang', 'Reload')}
            </button>
            {page.items.length === 0 && (
              <p>{tr('Belum ada upload.', 'No uploads yet.')}</p>
            )}
            {page.items.map((item) => (
              <article className="settings-audit" key={item.id}>
                <h3>{item.filename}</h3>
                <p>
                  {statusLabel(item.status, tr)} ·{' '}
                  {item.size_bytes.toLocaleString(locale)} {tr('byte', 'bytes')}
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
                  {tr('Lihat detail', 'View details')}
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
                {tr('Muat riwayat lainnya', 'Load more history')}
              </button>
            )}
          </section>
          {selected && (
            <section className="settings-card">
              <h2>{selected.filename}</h2>
              <p role="status">{statusLabel(selected.status, tr)}</p>
              <p>
                {tr('File tersedia sampai', 'File available until')}{' '}
                {formatDate(selected.expires_at)}.
              </p>
              <p>
                SHA-256 <span className="upload-hash">{selected.sha256}</span>
              </p>
              {selected.result?.reason && (
                <p>
                  {tr('Cakupan', 'Coverage')} {selected.result.reason}
                </p>
              )}
              {selected.result?.image_archive && (
                <>
                  <h3>
                    {selected.result.image_archive.format === 'oci_layout'
                      ? tr('Arsip image OCI', 'OCI image archive')
                      : tr('Arsip image Docker', 'Docker image archive')}
                  </h3>
                  <p>
                    {tr(
                      'Temuan dapat berasal dari layer yang sudah tertimpa.',
                      'Findings may come from overwritten layers.',
                    )}
                  </p>
                  {selected.result.image_advisories?.checked_at && (
                    <p>
                      {tr(
                        'Katalog advisori diperiksa pada',
                        'Advisory catalog checked at',
                      )}{' '}
                      {formatDate(selected.result.image_advisories.checked_at)}.
                    </p>
                  )}
                  {selected.result.image_advisories?.status ===
                    'unavailable' && (
                    <p>
                      {tr(
                        'Pencocokan dengan katalog advisori lokal tidak tersedia.',
                        'Matching against the local advisory catalog is not available.',
                      )}
                    </p>
                  )}
                  {selected.result.image_advisories?.catalog?.map((source) => {
                    const sourceName =
                      source.ecosystem === ubuntuEcosystem
                        ? 'Ubuntu 26.04 LTS'
                        : source.ecosystem
                    const status = catalogStatus[source.status]
                    const statusText = status
                      ? tr(status[0], status[1])
                      : source.status
                    return (
                      <p key={source.ecosystem}>
                        {lang === 'en'
                          ? `${sourceName} catalog is ${statusText}.`
                          : `Katalog ${sourceName} ${statusText}.`}
                      </p>
                    )
                  })}
                  {selected.result.image_archive.images.map((image, index) => (
                    <article
                      className="settings-audit"
                      key={`${image.manifest_digest ?? image.config_digest}-${index}`}
                    >
                      <h4>
                        {image.reference ??
                          tr('Image tanpa tag', 'Image without tag')}
                      </h4>
                      <p>
                        {image.os}/{image.architecture}
                        {image.variant && `/${image.variant}`} ·{' '}
                        {lang === 'en'
                          ? `${image.layer_count} ${
                              image.layer_count === 1 ? 'layer' : 'layers'
                            }`
                          : `${image.layer_count} layer`}
                      </p>
                      {image.manifest_digest && (
                        <p>
                          {tr('Digest manifest', 'Manifest digest')}{' '}
                          <span className="upload-hash">
                            {image.manifest_digest}
                          </span>
                        </p>
                      )}
                      <p>
                        {tr('Digest konfigurasi', 'Configuration digest')}{' '}
                        <span className="upload-hash">
                          {image.config_digest}
                        </span>
                      </p>
                      {image.inventory && (
                        <ImagePackages
                          inventory={image.inventory}
                          check={
                            selected.result?.image_advisories?.images?.[index]
                          }
                        />
                      )}
                    </article>
                  ))}
                </>
              )}
              {selected.result?.analysis && (
                <>
                  <p>
                    {tr('Aturan', 'Rules')}{' '}
                    {selected.result.analysis.rule_set_version} ·{' '}
                    {selected.result.analysis.findings.length}{' '}
                    {tr('temuan', 'findings')}
                  </p>
                  {selected.result.analysis.findings.length === 0 && (
                    <p>
                      {tr(
                        'Tidak ada temuan dalam cakupan yang diperiksa.',
                        'No findings in the checked scope.',
                      )}
                    </p>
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
                          ? ` · ${tr('Baris', 'Line')} ${finding.evidence.line}`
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
                    {tr('Pratinjau sebagai teks', 'Preview as text')}
                  </button>
                )}
                <a
                  className="button button-secondary"
                  href={`/api/v1/uploads/${selected.id}/blob`}
                  download
                >
                  {tr('Unduh file asli', 'Download original file')}
                </a>
              </div>
              {preview?.id === selected.id && (
                <>
                  <pre className="upload-preview">{preview.value.text}</pre>
                  {preview.value.truncated && (
                    <p>
                      {tr(
                        'Pratinjau dibatasi hingga 4 KiB.',
                        'Preview is limited to 4 KiB.',
                      )}
                    </p>
                  )}
                </>
              )}
            </section>
          )}
        </>
      )}
    </AdminLayout>
  )
}
