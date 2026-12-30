import { useEffect, useState, type FormEvent } from 'react'
import {
  accountAPI,
  apiRequest,
  AuthRequestError,
  type Session,
} from './api/auth'
import type { components } from './api/schema.generated'
import { useText } from './i18n'
import './account.css'
import './settings.css'
import AdminLayout from './AdminLayout'

type Schema = components['schemas']
type Credential = Schema['GitCredential']
type Repository = Schema['GitRepository']
type GitScan = Schema['GitScan']
type GitScanDetail = Schema['GitScanDetail']
type Agent = Schema['AgentPage']['items'][number]

const scanLabels: Record<GitScan['status'], [string, string]> = {
  queued: ['Menunggu agent', 'Waiting for agent'],
  running: ['Berjalan', 'Running'],
  completed: ['Selesai', 'Completed'],
  partial: ['Parsial', 'Partial'],
  failed: ['Gagal', 'Failed'],
  canceled: ['Dibatalkan', 'Canceled'],
}

function message(cause: unknown, tr: (id: string, en: string) => string) {
  return cause instanceof AuthRequestError
    ? cause.message
    : tr(
        'Layanan repositori Git tidak dapat dihubungi.',
        'Git repository service could not be reached.',
      )
}

export default function GitReposPage() {
  const { tr } = useText()
  const [session, setSession] = useState<Session>()
  const [credentials, setCredentials] = useState<Credential[]>([])
  const [repositories, setRepositories] = useState<Repository[]>([])
  const [agents, setAgents] = useState<Agent[]>([])
  const [scans, setScans] = useState<Record<string, GitScan[]>>({})
  const [scanDetails, setScanDetails] = useState<Record<string, GitScanDetail>>(
    {},
  )
  const [allowlistAgent, setAllowlistAgent] = useState('')
  const [allowlist, setAllowlist] = useState('')
  const [rotating, setRotating] = useState('')
  const [confirmRevoke, setConfirmRevoke] = useState('')
  const [confirmDisable, setConfirmDisable] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [access, setAccess] = useState<
    'loading' | 'ready' | 'login' | 'inactive'
  >(window.location.protocol === 'https:' ? 'loading' : 'inactive')

  async function load(signal?: AbortSignal) {
    const [credentialPage, repositoryPage, agentPage] = await Promise.all([
      apiRequest<Schema['GitCredentialList']>('git/credentials', { signal }),
      apiRequest<Schema['GitRepositoryList']>('git/repositories', { signal }),
      apiRequest<Schema['AgentPage']>('agents?limit=100', { signal }),
    ])
    setCredentials(credentialPage.items)
    setRepositories(repositoryPage.items)
    setAgents(agentPage.items.filter((agent) => !agent.revoked_at))
    const entries = await Promise.all(
      repositoryPage.items.map(async (repository) => {
        const page = await apiRequest<Schema['GitScanList']>(
          `git/repositories/${repository.id}/scans`,
          { signal },
        )
        return [repository.id, page.items] as const
      }),
    )
    setScans(Object.fromEntries(entries))
  }

  useEffect(() => {
    if (window.location.protocol !== 'https:') return
    const controller = new AbortController()
    const { signal } = controller
    void accountAPI
      .session(signal)
      .then(async (actor) => {
        setSession(actor)
        if (actor.role === 'admin') await load(signal)
        setAccess('ready')
      })
      .catch((cause: unknown) => {
        if (signal.aborted) return
        const login = cause instanceof AuthRequestError && cause.status === 401
        setAccess(login ? 'login' : 'inactive')
        if (!login) setError(message(cause, tr))
      })
    return () => controller.abort()
  }, [])

  async function refresh() {
    setBusy(true)
    setError('')
    try {
      await load()
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function createCredential(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (session?.role !== 'admin') return
    const form = event.currentTarget
    const fields = new FormData(form)
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const credential = await apiRequest<Credential>('git/credentials', {
        method: 'POST',
        csrf: session.csrf_token,
        body: {
          name: String(fields.get('name')),
          kind: fields.get('kind') === 'ssh_key' ? 'ssh_key' : 'token',
          username: String(fields.get('username') ?? ''),
          secret: String(fields.get('secret')),
        },
      })
      setNotice(
        tr(
          `Kredensial ${credential.name} tersimpan terenkripsi.`,
          `Credential ${credential.name} stored encrypted.`,
        ),
      )
      form.reset()
      await load()
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function rotateCredential(
    event: FormEvent<HTMLFormElement>,
    id: string,
  ) {
    event.preventDefault()
    if (session?.role !== 'admin') return
    const fields = new FormData(event.currentTarget)
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await apiRequest<Credential>(`git/credentials/${id}/rotate`, {
        method: 'POST',
        csrf: session.csrf_token,
        body: { secret: String(fields.get('secret')) },
      })
      setRotating('')
      setNotice(tr('Secret kredensial dirotasi.', 'Credential secret rotated.'))
      await load()
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function revokeCredential(id: string) {
    if (session?.role !== 'admin') return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await apiRequest<void>(`git/credentials/${id}/revoke`, {
        method: 'POST',
        csrf: session.csrf_token,
      })
      setConfirmRevoke('')
      setNotice(tr('Kredensial dicabut.', 'Credential revoked.'))
      await load()
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function createRepository(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (session?.role !== 'admin') return
    const form = event.currentTarget
    const fields = new FormData(form)
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const repository = await apiRequest<Repository>('git/repositories', {
        method: 'POST',
        csrf: session.csrf_token,
        body: {
          agent_id: String(fields.get('agent')),
          name: String(fields.get('name')),
          url: String(fields.get('url')),
          credential_id: String(fields.get('credential') ?? ''),
          default_branch: String(fields.get('branch') ?? ''),
        },
      })
      setNotice(
        tr(
          `Repositori ${repository.name} terdaftar. Clone dan pemindaian belum tersedia pada tahap ini.`,
          `Repository ${repository.name} registered. Clone and scan are not available in this stage.`,
        ),
      )
      form.reset()
      await load()
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function startScan(
    event: FormEvent<HTMLFormElement>,
    repository: Repository,
  ) {
    event.preventDefault()
    if (session?.role !== 'admin') return
    const fields = new FormData(event.currentTarget)
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const scan = await apiRequest<GitScan>(
        `git/repositories/${repository.id}/scans`,
        {
          method: 'POST',
          csrf: session.csrf_token,
          body: {
            ref: String(fields.get('ref') ?? ''),
            include_history: false,
          },
        },
      )
      setNotice(
        tr(
          `Scan ${scan.id} diantrikan. Agent akan melakukan clone terisolasi dan memindai pohon terkini.`,
          `Scan ${scan.id} queued. The agent will clone in isolation and scan the current tree.`,
        ),
      )
      await load()
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function showScan(repositoryID: string, scanID: string) {
    setError('')
    try {
      const detail = await apiRequest<GitScanDetail>(
        `git/repositories/${repositoryID}/scans/${scanID}`,
      )
      setScanDetails((current) => ({ ...current, [scanID]: detail }))
    } catch (cause) {
      setError(message(cause, tr))
    }
  }

  async function disableRepository(id: string) {
    if (session?.role !== 'admin') return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await apiRequest<void>(`git/repositories/${id}/disable`, {
        method: 'POST',
        csrf: session.csrf_token,
      })
      setConfirmDisable('')
      setNotice(tr('Repositori dinonaktifkan.', 'Repository disabled.'))
      await load()
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function selectAllowlistAgent(agentId: string) {
    setAllowlistAgent(agentId)
    setError('')
    if (!agentId) {
      setAllowlist('')
      return
    }
    setBusy(true)
    try {
      const result = await apiRequest<Schema['GitAgentAllowlist']>(
        `git/agents/${agentId}/allowlist`,
      )
      setAllowlist(result.hosts.join('\n'))
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function saveAllowlist(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (session?.role !== 'admin' || !allowlistAgent) return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const hosts = allowlist
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean)
      await apiRequest<Schema['GitAgentAllowlist']>(
        `git/agents/${allowlistAgent}/allowlist`,
        {
          method: 'PUT',
          csrf: session.csrf_token,
          body: { hosts },
        },
      )
      setNotice(tr('Allowlist host diperbarui.', 'Host allowlist updated.'))
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  return (
    <AdminLayout page="git">
      <h1>{tr('Repositori Git', 'Git repositories')}</h1>
      <p className="settings-description">
        {tr(
          'Tahap ini menyimpan kredensial terenkripsi, metadata repositori, dan allowlist host agent. Clone, pemindaian riwayat commit, dan eksekusi kode belum diaktifkan.',
          'This stage stores encrypted credentials, repository metadata, and the agent host allowlist. Clone, commit-history scanning, and code execution are not enabled yet.',
        )}
      </p>
      {access === 'loading' && (
        <p role="status">{tr('Memuat data Git.', 'Loading Git data.')}</p>
      )}
      {access === 'login' && (
        <p>
          <a href="/masuk" className="account-link">
            {tr('Masuk', 'Sign in')}
          </a>{' '}
          {tr('untuk mengelola repositori Git.', 'to manage Git repositories.')}
        </p>
      )}
      {access === 'inactive' && (
        <p role="status">
          {tr(
            'Pengelolaan repositori Git memerlukan dashboard HTTPS dan database aktif.',
            'Git repository management requires an HTTPS dashboard and an active database.',
          )}
        </p>
      )}
      {access === 'ready' && session?.role !== 'admin' && (
        <p role="status">
          {tr(
            'Hanya administrator yang dapat mengelola kredensial dan repositori Git.',
            'Only administrators can manage Git credentials and repositories.',
          )}
        </p>
      )}
      {error && (
        <p role="alert" className="settings-error">
          {error}
        </p>
      )}
      {notice && (
        <p role="status" className="settings-notice">
          {notice}
        </p>
      )}
      {access === 'ready' && session?.role === 'admin' && (
        <>
          <section className="settings-card">
            <h2>{tr('Kredensial Git', 'Git credentials')}</h2>
            <p className="settings-description">
              {tr(
                'Secret disimpan terenkripsi AES-256-GCM dan tidak pernah ditampilkan kembali oleh API.',
                'Secrets are stored with AES-256-GCM encryption and are never returned by the API.',
              )}
            </p>
            <form
              className="settings-editor"
              onSubmit={(event) => void createCredential(event)}
            >
              <label>
                {tr('Nama kredensial', 'Credential name')}
                <input
                  name="name"
                  required
                  maxLength={128}
                  placeholder={tr(
                    'contoh: GitHub deploy',
                    'e.g. GitHub deploy',
                  )}
                />
              </label>
              <label>
                {tr('Jenis', 'Kind')}
                <select name="kind">
                  <option value="token">
                    {tr('Token HTTPS', 'HTTPS token')}
                  </option>
                  <option value="ssh_key">
                    {tr('Private key SSH', 'SSH private key')}
                  </option>
                </select>
              </label>
              <label>
                {tr('Username (opsional)', 'Username (optional)')}
                <input
                  name="username"
                  maxLength={128}
                  placeholder={tr(
                    'contoh: x-access-token',
                    'e.g. x-access-token',
                  )}
                />
              </label>
              <label>
                {tr('Secret', 'Secret')}
                <textarea
                  name="secret"
                  required
                  rows={3}
                  placeholder={tr(
                    'Token atau private key SSH (tidak ditampilkan kembali)',
                    'Token or SSH private key (never shown again)',
                  )}
                />
              </label>
              <button
                className="button button-primary"
                type="submit"
                disabled={busy}
              >
                {tr('Simpan kredensial', 'Save credential')}
              </button>
            </form>
            <button
              className="button button-secondary"
              type="button"
              disabled={busy}
              onClick={() => void refresh()}
            >
              {tr('Muat ulang', 'Reload')}
            </button>
            {!credentials.length && (
              <p>
                {tr(
                  'Belum ada kredensial aktif.',
                  'No active credentials yet.',
                )}
              </p>
            )}
            {credentials.map((credential) => (
              <article className="settings-audit" key={credential.id}>
                <h3>{credential.name}</h3>
                <p>
                  {credential.kind === 'token'
                    ? tr('Token HTTPS', 'HTTPS token')
                    : tr('Private key SSH', 'SSH private key')}{' '}
                  · <code>{credential.fingerprint.slice(0, 16)}…</code>
                  {credential.last4 && ` · ••••${credential.last4}`}
                </p>
                {rotating === credential.id ? (
                  <form
                    className="settings-editor"
                    onSubmit={(event) =>
                      void rotateCredential(event, credential.id)
                    }
                  >
                    <label>
                      {tr('Secret baru', 'New secret')}
                      <textarea
                        name="secret"
                        required
                        rows={3}
                        placeholder={tr(
                          'Tempel secret pengganti',
                          'Paste replacement secret',
                        )}
                      />
                    </label>
                    <button
                      className="button button-primary"
                      type="submit"
                      disabled={busy}
                    >
                      {tr('Rotasi', 'Rotate')}
                    </button>
                    <button
                      className="button button-secondary"
                      type="button"
                      onClick={() => setRotating('')}
                    >
                      {tr('Batal', 'Cancel')}
                    </button>
                  </form>
                ) : (
                  <div className="settings-actions">
                    {confirmRevoke === credential.id ? (
                      <>
                        <button
                          className="button button-primary"
                          type="button"
                          disabled={busy}
                          onClick={() => void revokeCredential(credential.id)}
                        >
                          {tr('Ya, cabut', 'Yes, revoke')}
                        </button>
                        <button
                          className="button button-secondary"
                          type="button"
                          onClick={() => setConfirmRevoke('')}
                        >
                          {tr('Kembali', 'Back')}
                        </button>
                      </>
                    ) : (
                      <>
                        <button
                          className="button button-secondary"
                          type="button"
                          onClick={() => setRotating(credential.id)}
                        >
                          {tr('Rotasi secret', 'Rotate secret')}
                        </button>
                        <button
                          className="button button-secondary"
                          type="button"
                          onClick={() => setConfirmRevoke(credential.id)}
                        >
                          {tr('Cabut', 'Revoke')}
                        </button>
                      </>
                    )}
                  </div>
                )}
              </article>
            ))}
          </section>

          <section className="settings-card">
            <h2>{tr('Repositori terdaftar', 'Registered repositories')}</h2>
            {agents.length ? (
              <form
                className="settings-editor"
                onSubmit={(event) => void createRepository(event)}
              >
                <label>
                  {tr('Nama repositori', 'Repository name')}
                  <input
                    name="name"
                    required
                    maxLength={128}
                    placeholder={tr(
                      'contoh: Aplikasi utama',
                      'e.g. Main application',
                    )}
                  />
                </label>
                <label>
                  {tr('Agent', 'Agent')}
                  <select name="agent" required defaultValue="">
                    <option disabled value="">
                      {tr('Pilih agent', 'Select agent')}
                    </option>
                    {agents.map((agent) => (
                      <option key={agent.id} value={agent.id}>
                        {agent.name} — {agent.id}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  {tr('URL HTTPS/SSH', 'HTTPS/SSH URL')}
                  <input
                    name="url"
                    required
                    maxLength={2048}
                    placeholder="https://github.com/owner/repo.git"
                  />
                </label>
                <label>
                  {tr('Kredensial (opsional)', 'Credential (optional)')}
                  <select name="credential" defaultValue="">
                    <option value="">
                      {tr('Tanpa kredensial', 'No credential')}
                    </option>
                    {credentials.map((credential) => (
                      <option key={credential.id} value={credential.id}>
                        {credential.name} ({credential.kind})
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  {tr('Branch default (opsional)', 'Default branch (optional)')}
                  <input name="branch" maxLength={255} placeholder="main" />
                </label>
                <button
                  className="button button-primary"
                  type="submit"
                  disabled={busy}
                >
                  {tr('Daftarkan repositori', 'Register repository')}
                </button>
              </form>
            ) : (
              <p>
                <a href="/server" className="account-link">
                  {tr('Hubungkan agent Linux', 'Connect a Linux agent')}
                </a>{' '}
                {tr(
                  'sebelum mendaftarkan repositori.',
                  'before registering a repository.',
                )}
              </p>
            )}
            {!repositories.length && (
              <p>
                {tr(
                  'Belum ada repositori terdaftar.',
                  'No repositories registered yet.',
                )}
              </p>
            )}
            {repositories.map((repository) => (
              <article className="settings-audit" key={repository.id}>
                <h3>{repository.name}</h3>
                <p>
                  <code>{repository.url}</code>
                </p>
                <p>
                  {tr('Agent', 'Agent')}:{' '}
                  {agents.find((agent) => agent.id === repository.agent_id)
                    ?.name ?? repository.agent_id}
                  {repository.default_branch &&
                    ` · ${repository.default_branch}`}
                </p>
                <form
                  className="settings-editor"
                  onSubmit={(event) => void startScan(event, repository)}
                >
                  <label>
                    {tr(
                      'Branch, tag, atau commit (opsional)',
                      'Branch, tag, or commit (optional)',
                    )}
                    <input
                      name="ref"
                      maxLength={255}
                      defaultValue={repository.default_branch}
                      placeholder={tr('contoh: main', 'e.g. main')}
                    />
                  </label>
                  <button
                    className="button button-secondary"
                    type="submit"
                    disabled={busy}
                  >
                    {tr('Pindai pohon terkini', 'Scan current tree')}
                  </button>
                </form>
                {scans[repository.id]?.length ? (
                  <div>
                    {scans[repository.id].slice(0, 5).map((scan) => (
                      <div className="settings-audit" key={scan.id}>
                        <p>
                          {tr(...scanLabels[scan.status])} ·{' '}
                          <code>
                            {scan.ref || repository.default_branch || 'default'}
                          </code>
                          {scan.resolved_commit &&
                            ` · ${scan.resolved_commit.slice(0, 12)}`}
                          {` · ${scan.files_processed} ${tr('file', 'files')}`}
                          {` · ${scan.findings_count} ${tr('temuan', 'findings')}`}
                          {scan.error_code && ` · ${scan.error_code}`}
                        </p>
                        {(scan.status === 'completed' ||
                          scan.status === 'partial') &&
                          scan.findings_count > 0 && (
                            <button
                              className="button button-secondary"
                              type="button"
                              onClick={() =>
                                void showScan(repository.id, scan.id)
                              }
                            >
                              {tr('Lihat temuan', 'View findings')}
                            </button>
                          )}
                        {scanDetails[scan.id] && (
                          <div>
                            {scanDetails[scan.id].findings.map(
                              (finding, index) => (
                                <p
                                  key={`${finding.path}-${finding.rule_id}-${finding.line}-${index}`}
                                >
                                  <code>{finding.path}</code>
                                  {finding.line > 0 &&
                                    `:${finding.line}`} — {finding.rule_id} (
                                  {finding.severity}/{finding.confidence}){' '}
                                  <code>
                                    {finding.blob_sha256.slice(0, 12)}
                                  </code>
                                </p>
                              ),
                            )}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                ) : (
                  <p>
                    {tr(
                      'Belum ada scan untuk repositori ini.',
                      'No scans for this repository yet.',
                    )}
                  </p>
                )}
                {confirmDisable === repository.id ? (
                  <div className="settings-actions">
                    <button
                      className="button button-primary"
                      type="button"
                      disabled={busy}
                      onClick={() => void disableRepository(repository.id)}
                    >
                      {tr('Ya, nonaktifkan', 'Yes, disable')}
                    </button>
                    <button
                      className="button button-secondary"
                      type="button"
                      onClick={() => setConfirmDisable('')}
                    >
                      {tr('Kembali', 'Back')}
                    </button>
                  </div>
                ) : (
                  <div className="settings-actions">
                    <button
                      className="button button-secondary"
                      type="button"
                      onClick={() => setConfirmDisable(repository.id)}
                    >
                      {tr('Nonaktifkan', 'Disable')}
                    </button>
                  </div>
                )}
              </article>
            ))}
          </section>

          <section className="settings-card">
            <h2>{tr('Allowlist host agent', 'Agent host allowlist')}</h2>
            <p className="settings-description">
              {tr(
                'Host lokal, privat, atau tanpa domain harus diizinkan secara eksplisit per agent, satu host per baris.',
                'Local, private, or single-label hosts must be explicitly allowed per agent, one host per line.',
              )}
            </p>
            <form
              className="settings-editor"
              onSubmit={(event) => void saveAllowlist(event)}
            >
              <label>
                {tr('Agent', 'Agent')}
                <select
                  value={allowlistAgent}
                  onChange={(event) =>
                    void selectAllowlistAgent(event.target.value)
                  }
                >
                  <option value="">{tr('Pilih agent', 'Select agent')}</option>
                  {agents.map((agent) => (
                    <option key={agent.id} value={agent.id}>
                      {agent.name} — {agent.id}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                {tr('Host diizinkan', 'Allowed hosts')}
                <textarea
                  value={allowlist}
                  onChange={(event) => setAllowlist(event.target.value)}
                  rows={4}
                  placeholder={'git.example.com\n192.168.1.10'}
                />
              </label>
              <button
                className="button button-primary"
                type="submit"
                disabled={busy || !allowlistAgent}
              >
                {tr('Simpan allowlist', 'Save allowlist')}
              </button>
            </form>
          </section>
        </>
      )}
    </AdminLayout>
  )
}
