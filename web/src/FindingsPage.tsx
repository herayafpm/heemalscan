import { useEffect, useState } from 'react'
import { apiRequest, AuthRequestError } from './api/auth'
import type { components } from './api/schema.generated'
import { formatDate } from './formatDate'
import './account.css'
import './settings.css'

type Page = components['schemas']['ScanObservationPage']
type Item = components['schemas']['ScanObservation']
type Finding = components['schemas']['ObservationFinding']

const coverage: Record<Item['coverage'], string> = {
  complete: 'Pemeriksaan tercakup',
  partial: 'Cakupan sebagian',
  skipped: 'Dilewati',
  failed: 'Gagal diperiksa',
  missing: 'File sudah tidak ada',
}

const level: Record<Finding['severity'], string> = {
  critical: 'Kritis',
  high: 'Tinggi',
  medium: 'Sedang',
  low: 'Rendah',
}

const category: Record<Finding['category'], string> = {
  malware: 'Malware',
  backdoor: 'Backdoor',
  secret: 'Kredensial',
  obfuscation: 'Obfuscation',
  diagnostic: 'Diagnostik',
}

const reasons: Record<string, string> = {
  file_size_limit: 'Ukuran file melebihi batas scan.',
  file_changed: 'File berubah saat diperiksa.',
  file_unavailable: 'File reguler dalam cakupan tidak dapat diperiksa.',
  format_unsupported: 'Format file belum didukung untuk pemeriksaan konten.',
  language_unsupported: 'Bahasa file belum didukung oleh aturan deteksi.',
  line_limit: 'Sebagian baris melebihi batas panjang pemeriksaan.',
  text_encoding: 'Sebagian teks memiliki encoding yang belum didukung.',
  disk_limit: 'Ruang disk cadangan belum mencukupi.',
  finding_limit: 'Jumlah temuan mencapai batas laporan per file.',
  quarantine_policy_unavailable: 'Pemeriksaan kebijakan karantina tertunda.',
}

function list(cursor?: string, signal?: AbortSignal) {
  return apiRequest<Page>(
    cursor ? `findings?cursor=${encodeURIComponent(cursor)}` : 'findings',
    { signal },
  )
}

export default function FindingsPage() {
  const [page, setPage] = useState<Page>()
  const [error, setError] = useState('')
  const [login, setLogin] = useState(false)
  const [busy, setBusy] = useState(false)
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
              : 'Layanan temuan tidak dapat dihubungi.',
          )
      })
    return () => controller.abort()
  }, [secure])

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
            : 'Layanan temuan tidak dapat dihubungi.',
        )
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
        <a href="/pekerjaan" className="account-link">
          Pekerjaan scan
        </a>
      </header>
      <main className="settings-main">
        <h1>Temuan</h1>
        {!secure && <p>Temuan memerlukan HTTPS.</p>}
        {login && (
          <p>
            <a href="/masuk" className="account-link">
              Masuk
            </a>{' '}
            untuk melihat temuan.
          </p>
        )}
        {secure && !page && !login && !error && (
          <p role="status">Memuat temuan…</p>
        )}
        {error && (
          <p className="settings-error" role="alert">
            {error}
          </p>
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
                Muat ulang
              </button>
              <a className="account-link" href="/karantina">
                Karantina
              </a>
            </div>
            {page.items.length === 0 && (
              <p>
                Belum ada laporan temuan atau keterbatasan cakupan dari agent
                pada target yang dapat Anda baca.
              </p>
            )}
            {page.items.map((item) => (
              <article className="settings-audit" key={item.id}>
                <h2 className="upload-hash">{item.relative_path}</h2>
                <p>
                  {item.target_name} · {coverage[item.coverage]} ·{' '}
                  {formatDate(item.observed_at)}
                </p>
                {item.reason && <p>{reasons[item.reason] ?? item.reason}</p>}
                {item.findings_at && item.findings_at !== item.observed_at && (
                  <p>Temuan terakhir pada {formatDate(item.findings_at)}.</p>
                )}
                {item.findings.length > 0 && (
                  <ul className="settings-values">
                    {item.findings.map((finding, index) => (
                      <li
                        key={`${finding.rule_id}:${finding.line ?? 0}:${finding.archive_entry ?? 0}:${index}`}
                      >
                        <strong>{category[finding.category]}</strong> ·
                        Keparahan {level[finding.severity].toLowerCase()} ·
                        Keyakinan {level[finding.confidence].toLowerCase()}
                        {' · '}
                        <code>{finding.rule_id}</code> v{finding.rule_version}
                        {finding.line ? ` · Baris ${finding.line}` : ''}
                        {finding.archive_entry
                          ? ` · Entri arsip ${finding.archive_entry}`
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
                Muat laporan berikutnya
              </button>
            )}
          </section>
        )}
      </main>
    </div>
  )
}
