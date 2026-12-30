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
type GitScanSummary = Schema['GitScanSummary']
type GitWebhookConfig = Schema['GitWebhookConfig']
type GitWebhookResult = Schema['GitWebhookResult']
type GitPRReport = Schema['GitPRReport']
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
  const [scanTotals, setScanTotals] = useState<Record<string, number>>({})
  const [scanFilters, setScanFilters] = useState<Record<string, string>>({})
  const [scanVisible, setScanVisible] = useState<Record<string, number>>({})
  const [findingFilters, setFindingFilters] = useState<Record<string, string>>(
    {},
  )
  const [scanDetails, setScanDetails] = useState<Record<string, GitScanDetail>>(
    {},
  )
  const [summary, setSummary] = useState<GitScanSummary>()
  const [webhookSecret, setWebhookSecret] = useState<{
    repositoryID: string
    path: string
    secret: string
  }>()
  const [allowlistAgent, setAllowlistAgent] = useState('')
  const [allowlist, setAllowlist] = useState('')
  const [knownHostsAgent, setKnownHostsAgent] = useState('')
  const [knownHosts, setKnownHosts] = useState('')
  const [rotating, setRotating] = useState('')
  const [confirmRevoke, setConfirmRevoke] = useState('')
  const [confirmDisable, setConfirmDisable] = useState('')
  const [editingRepository, setEditingRepository] = useState('')
  const [webhookDeliveries, setWebhookDeliveries] = useState<
    Record<string, Schema['GitWebhookDelivery'][]>
  >({})
  const [prReports, setPrReports] = useState<Record<string, GitPRReport[]>>({})
  const [grants, setGrants] = useState<Record<string, Schema['GitGrantList']>>(
    {},
  )
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [access, setAccess] = useState<
    'loading' | 'ready' | 'login' | 'inactive'
  >(window.location.protocol === 'https:' ? 'loading' : 'inactive')

  async function load(signal?: AbortSignal) {
    const [credentialPage, repositoryPage, agentPage, summaryResult] =
      await Promise.all([
        apiRequest<Schema['GitCredentialList']>('git/credentials', { signal }),
        apiRequest<Schema['GitRepositoryList']>('git/repositories', {
          signal,
        }),
        apiRequest<Schema['AgentPage']>('agents?limit=100', { signal }),
        apiRequest<GitScanSummary>('git/summary', { signal }),
      ])
    setCredentials(credentialPage.items)
    setRepositories(repositoryPage.items)
    setAgents(agentPage.items.filter((agent) => !agent.revoked_at))
    setSummary(summaryResult)
    const entries = await Promise.all(
      repositoryPage.items.map(async (repository) => {
        const page = await apiRequest<Schema['GitScanList']>(
          `git/repositories/${repository.id}/scans?limit=50`,
          { signal },
        )
        return [repository.id, page] as const
      }),
    )
    setScans(Object.fromEntries(entries.map(([id, page]) => [id, page.items])))
    setScanTotals(
      Object.fromEntries(entries.map(([id, page]) => [id, page.total])),
    )
  }

  async function loadScans(
    repositoryID: string,
    options: { append?: boolean; status?: string } = {},
  ) {
    const status = options.status ?? scanFilters[repositoryID] ?? ''
    const offset = options.append ? (scans[repositoryID]?.length ?? 0) : 0
    const params = new URLSearchParams({ limit: '50', offset: String(offset) })
    if (status) params.set('status', status)
    const page = await apiRequest<Schema['GitScanList']>(
      `git/repositories/${repositoryID}/scans?${params.toString()}`,
    )
    setScans((current) => ({
      ...current,
      [repositoryID]: options.append
        ? [...(current[repositoryID] ?? []), ...page.items]
        : page.items,
    }))
    setScanTotals((current) => ({ ...current, [repositoryID]: page.total }))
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
          pr_provider: String(fields.get('provider') ?? 'auto'),
          scan_interval_minutes: Number(fields.get('interval') ?? 0),
          history_commit_limit: Number(fields.get('history_limit') ?? 100),
          scan_retention_days: Number(fields.get('retention') ?? 0),
        },
      })
      setNotice(
        tr(
          `Repositori ${repository.name} terdaftar dan siap dipindai.`,
          `Repository ${repository.name} registered and ready to scan.`,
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
      const includeHistory = fields.get('include_history') === 'on'
      const scan = await apiRequest<GitScan>(
        `git/repositories/${repository.id}/scans`,
        {
          method: 'POST',
          csrf: session.csrf_token,
          body: {
            ref: String(fields.get('ref') ?? ''),
            include_history: includeHistory,
          },
        },
      )
      setNotice(
        includeHistory
          ? tr(
              `Scan riwayat ${scan.id} diantrikan (maksimal 100 commit). Agent akan clone terisolasi dan memindai blob unik per commit.`,
              `History scan ${scan.id} queued (up to 100 commits). The agent will clone in isolation and scan unique blobs per commit.`,
            )
          : tr(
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

  async function testRepository(repository: Repository) {
    if (session?.role !== 'admin') return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const scan = await apiRequest<GitScan>(
        `git/repositories/${repository.id}/test`,
        { method: 'POST', csrf: session.csrf_token },
      )
      setNotice(
        tr(
          `Scan uji ${scan.id} diantrikan; hasil clone tampil di daftar scan.`,
          `Test scan ${scan.id} queued; clone result appears in the scan list.`,
        ),
      )
      await load()
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function showScan(
    repositoryID: string,
    scanID: string,
    severity?: string,
  ) {
    setError('')
    try {
      const selected =
        severity === undefined ? (findingFilters[scanID] ?? '') : severity
      setFindingFilters((current) => ({
        ...current,
        [scanID]: selected,
      }))
      const query = selected ? `?severity=${encodeURIComponent(selected)}` : ''
      const detail = await apiRequest<GitScanDetail>(
        `git/repositories/${repositoryID}/scans/${scanID}${query}`,
      )
      setScanDetails((current) => ({ ...current, [scanID]: detail }))
    } catch (cause) {
      setError(message(cause, tr))
    }
  }

  async function cancelScan(repositoryID: string, scanID: string) {
    if (session?.role !== 'admin') return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await apiRequest<GitScan>(
        `git/repositories/${repositoryID}/scans/${scanID}/cancel`,
        { method: 'POST', csrf: session.csrf_token },
      )
      setNotice(tr('Scan dibatalkan.', 'Scan canceled.'))
      await load()
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function retryScan(repositoryID: string, scanID: string) {
    if (session?.role !== 'admin') return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const scan = await apiRequest<GitScan>(
        `git/repositories/${repositoryID}/scans/${scanID}/retry`,
        { method: 'POST', csrf: session.csrf_token },
      )
      setNotice(
        tr(
          `Scan ulang ${scan.id} diantrikan.`,
          `Retry scan ${scan.id} queued.`,
        ),
      )
      await load()
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function filterScans(repositoryID: string, status: string) {
    setError('')
    setScanFilters((current) => ({ ...current, [repositoryID]: status }))
    setScanVisible((current) => ({ ...current, [repositoryID]: 5 }))
    try {
      await loadScans(repositoryID, { status })
    } catch (cause) {
      setError(message(cause, tr))
    }
  }

  async function updateRepository(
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
      const updated = await apiRequest<Repository>(
        `git/repositories/${repository.id}`,
        {
          method: 'PUT',
          csrf: session.csrf_token,
          body: {
            name: String(fields.get('name')),
            url: String(fields.get('url')),
            credential_id: String(fields.get('credential') ?? ''),
            default_branch: String(fields.get('branch') ?? ''),
            pr_provider: String(fields.get('provider') ?? 'auto'),
            scan_interval_minutes: Number(fields.get('interval') ?? 0),
            history_commit_limit: Number(fields.get('history_limit') ?? 100),
            scan_retention_days: Number(fields.get('retention') ?? 0),
          },
        },
      )
      setEditingRepository('')
      setNotice(
        tr(
          `Repositori ${updated.name} diperbarui.`,
          `Repository ${updated.name} updated.`,
        ),
      )
      await load()
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function loadWebhooks(repositoryID: string) {
    setError('')
    try {
      const result = await apiRequest<Schema['GitWebhookDeliveryList']>(
        `git/repositories/${repositoryID}/webhooks?limit=20`,
      )
      setWebhookDeliveries((current) => ({
        ...current,
        [repositoryID]: result.items,
      }))
    } catch (cause) {
      setError(message(cause, tr))
    }
  }

  async function loadPRReports(repositoryID: string) {
    setError('')
    try {
      const result = await apiRequest<Schema['GitPRReportList']>(
        `git/repositories/${repositoryID}/pr-reports?limit=20`,
      )
      setPrReports((current) => ({
        ...current,
        [repositoryID]: result.items,
      }))
    } catch (cause) {
      setError(message(cause, tr))
    }
  }

  async function loadGrants(repositoryID: string) {
    setError('')
    try {
      const result = await apiRequest<Schema['GitGrantList']>(
        `git/repositories/${repositoryID}/grants`,
      )
      setGrants((current) => ({ ...current, [repositoryID]: result }))
    } catch (cause) {
      setError(message(cause, tr))
    }
  }

  async function saveGrants(
    event: FormEvent<HTMLFormElement>,
    repositoryID: string,
  ) {
    event.preventDefault()
    if (session?.role !== 'admin') return
    const list = grants[repositoryID]
    if (!list) return
    const fields = new FormData(event.currentTarget)
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const result = await apiRequest<Schema['GitGrantList']>(
        `git/repositories/${repositoryID}/grants`,
        {
          method: 'PUT',
          csrf: session.csrf_token,
          body: {
            items: list.items.map((item) => ({
              user_id: item.user_id,
              capability: String(fields.get(`grant-${item.user_id}`) ?? ''),
            })),
          },
        },
      )
      setGrants((current) => ({ ...current, [repositoryID]: result }))
      setNotice(tr('Hak akses operator disimpan.', 'Operator grants saved.'))
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function retryPRReport(repositoryID: string, scanID: string) {
    if (session?.role !== 'admin') return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const result = await apiRequest<GitPRReport>(
        `git/repositories/${repositoryID}/pr-reports/${encodeURIComponent(scanID)}/retry`,
        { method: 'POST', csrf: session.csrf_token },
      )
      setNotice(
        tr(
          `Laporan PR diantrikan ulang untuk scan ${result.scan_id}.`,
          `PR report requeued for scan ${result.scan_id}.`,
        ),
      )
      await loadPRReports(repositoryID)
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function retryWebhook(repositoryID: string, deliveryID: string) {
    if (session?.role !== 'admin') return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const result = await apiRequest<GitWebhookResult>(
        `git/repositories/${repositoryID}/webhooks/${encodeURIComponent(deliveryID)}/retry`,
        { method: 'POST', csrf: session.csrf_token },
      )
      setNotice(
        tr(
          `Webhook diantrikan ulang sebagai scan ${result.scan_id}.`,
          `Webhook retried as scan ${result.scan_id}.`,
        ),
      )
      await load()
      await loadWebhooks(repositoryID)
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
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

  async function selectKnownHostsAgent(agentId: string) {
    setKnownHostsAgent(agentId)
    setError('')
    if (!agentId) {
      setKnownHosts('')
      return
    }
    setBusy(true)
    try {
      const result = await apiRequest<Schema['GitKnownHosts']>(
        `git/agents/${agentId}/known-hosts`,
      )
      setKnownHosts(result.known_hosts)
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function saveKnownHosts(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (session?.role !== 'admin' || !knownHostsAgent) return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await apiRequest<Schema['GitKnownHosts']>(
        `git/agents/${knownHostsAgent}/known-hosts`,
        {
          method: 'PUT',
          csrf: session.csrf_token,
          body: { known_hosts: knownHosts },
        },
      )
      setNotice(
        tr(
          'known_hosts SSH agent diperbarui dan akan dikirim lewat lease mTLS.',
          'Agent SSH known_hosts updated and will be delivered in the mTLS lease.',
        ),
      )
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function enableWebhook(repository: Repository) {
    if (session?.role !== 'admin') return
    setBusy(true)
    setError('')
    setNotice('')
    setWebhookSecret(undefined)
    try {
      const result = await apiRequest<GitWebhookConfig>(
        `git/repositories/${repository.id}/webhook`,
        { method: 'POST', csrf: session.csrf_token },
      )
      setWebhookSecret({
        repositoryID: repository.id,
        path: result.path ?? '',
        secret: result.secret ?? '',
      })
      setNotice(
        tr(
          'Webhook PR diaktifkan. Simpan secret sekarang; secret tidak ditampilkan lagi.',
          'PR webhook enabled. Save the secret now; it is not shown again.',
        ),
      )
      await load()
    } catch (cause) {
      setError(message(cause, tr))
    } finally {
      setBusy(false)
    }
  }

  async function disableWebhook(repository: Repository) {
    if (session?.role !== 'admin') return
    setBusy(true)
    setError('')
    setNotice('')
    setWebhookSecret(undefined)
    try {
      await apiRequest<void>(`git/repositories/${repository.id}/webhook`, {
        method: 'DELETE',
        csrf: session.csrf_token,
      })
      setNotice(tr('Webhook PR dinonaktifkan.', 'PR webhook disabled.'))
      await load()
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
          'Agent melakukan clone terisolasi lalu memindai pohon terkini atau hingga 100 commit riwayat melalui worker sandbox. Kode repositori, hook, submodule, LFS, dan symlink tidak dieksekusi.',
          'The agent clones in isolation and scans the current tree or up to 100 commits of history through the worker sandbox. Repository code, hooks, submodules, LFS, and symlinks are never executed.',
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
      {webhookSecret && (
        <section className="settings-card" role="status">
          <h2>{tr('Secret webhook PR', 'PR webhook secret')}</h2>
          <p className="settings-description">
            {tr(
              'Kirim event GitHub, GitLab, atau Bitbucket ke URL berikut. GitHub/Bitbucket memakai tanda tangan HMAC (X-Hub-Signature-256/X-Hub-Signature), GitLab memakai X-Gitlab-Token, dan header ID pengiriman provider wajib untuk perlindungan replay. Secret hanya ditampilkan sekali.',
              'Send GitHub, GitLab, or Bitbucket events to the URL below. GitHub/Bitbucket use HMAC signatures (X-Hub-Signature-256/X-Hub-Signature), GitLab uses X-Gitlab-Token, and a provider delivery ID header is required for replay protection. The secret is shown only once.',
            )}
          </p>
          <p>
            <code>{`${window.location.origin}${webhookSecret.path}`}</code>
          </p>
          <p>
            <code>{webhookSecret.secret}</code>
          </p>
          <button
            className="button button-secondary"
            type="button"
            onClick={() => setWebhookSecret(undefined)}
          >
            {tr('Sudah disimpan', 'Saved')}
          </button>
        </section>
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
            {summary && (
              <p className="settings-description">
                {tr('Ringkasan scan', 'Scan summary')}: {summary.queued}{' '}
                {tr('menunggu', 'queued')} · {summary.running}{' '}
                {tr('berjalan', 'running')} · {summary.completed}{' '}
                {tr('selesai', 'completed')} · {summary.partial}{' '}
                {tr('parsial', 'partial')} · {summary.failed}{' '}
                {tr('gagal', 'failed')} · {summary.findings}{' '}
                {tr('temuan', 'findings')} · {summary.failed_last_24h}{' '}
                {tr('gagal/parsial 24 jam', 'failed/partial in 24h')} ·{' '}
                {tr('cache blob', 'blob cache')} {summary.cache_entries}{' '}
                {tr('entri', 'entries')} (
                {Math.round(summary.cache_bytes / 1024)} KiB
                {summary.cache_stale_entries > 0
                  ? ` · ${summary.cache_stale_entries} ${tr('kedaluwarsa', 'expired')}`
                  : ''}
                )
              </p>
            )}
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
                <label>
                  {tr('Provider PR', 'PR provider')}
                  <select name="provider" defaultValue="auto">
                    <option value="auto">{tr('Otomatis', 'Auto')}</option>
                    <option value="github">GitHub</option>
                    <option value="gitlab">GitLab</option>
                    <option value="bitbucket_cloud">Bitbucket Cloud</option>
                    <option value="bitbucket_server">Bitbucket Server</option>
                  </select>
                </label>
                <label>
                  {tr(
                    'Interval scan otomatis (menit, 0=nonaktif)',
                    'Auto scan interval (minutes, 0=off)',
                  )}
                  <input
                    name="interval"
                    type="number"
                    min={0}
                    max={10080}
                    defaultValue={0}
                    placeholder="0"
                  />
                </label>
                <label>
                  {tr(
                    'Batas riwayat commit (1-100)',
                    'Commit history limit (1-100)',
                  )}
                  <input
                    name="history_limit"
                    type="number"
                    min={1}
                    max={100}
                    defaultValue={100}
                    placeholder="100"
                  />
                </label>
                <label>
                  {tr(
                    'Retensi scan (hari, 0=global)',
                    'Scan retention (days, 0=global)',
                  )}
                  <input
                    name="retention"
                    type="number"
                    min={0}
                    max={3650}
                    defaultValue={0}
                    placeholder="0"
                  />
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
                  {` · ${tr('riwayat', 'history')} ${repository.history_commit_limit}`}
                  {` · ${tr('retensi', 'retention')} ${
                    repository.scan_retention_days || tr('global', 'global')
                  }`}
                  {repository.scan_interval_minutes > 0 &&
                    ` · ${tr('otomatis', 'auto')} ${repository.scan_interval_minutes}m`}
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
                  <label>
                    <input name="include_history" type="checkbox" />{' '}
                    {tr(
                      'Pindai riwayat commit (maks. 100 commit)',
                      'Scan commit history (up to 100 commits)',
                    )}
                  </label>
                  <button
                    className="button button-secondary"
                    type="submit"
                    disabled={busy}
                  >
                    {tr('Mulai scan', 'Start scan')}
                  </button>
                  <button
                    className="button button-secondary"
                    type="button"
                    disabled={busy}
                    onClick={() => void testRepository(repository)}
                  >
                    {tr('Uji koneksi', 'Test connection')}
                  </button>
                  <button
                    className="button button-secondary"
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      setEditingRepository(
                        editingRepository === repository.id
                          ? ''
                          : repository.id,
                      )
                    }
                  >
                    {tr('Ubah', 'Edit')}
                  </button>
                  <button
                    className="button button-secondary"
                    type="button"
                    disabled={busy}
                    onClick={() => void loadWebhooks(repository.id)}
                  >
                    {tr('Log webhook', 'Webhook log')}
                  </button>
                  <button
                    className="button button-secondary"
                    type="button"
                    disabled={busy}
                    onClick={() => void loadPRReports(repository.id)}
                  >
                    {tr('Laporan PR', 'PR reports')}
                  </button>
                  <button
                    className="button button-secondary"
                    type="button"
                    disabled={busy}
                    onClick={() => void loadGrants(repository.id)}
                  >
                    {tr('Hak akses', 'Access grants')}
                  </button>
                </form>
                {editingRepository === repository.id && (
                  <form
                    className="settings-editor"
                    onSubmit={(event) =>
                      void updateRepository(event, repository)
                    }
                  >
                    <label>
                      {tr('Nama repositori', 'Repository name')}
                      <input
                        name="name"
                        required
                        maxLength={128}
                        defaultValue={repository.name}
                        placeholder="Aplikasi utama"
                      />
                    </label>
                    <label>
                      {tr('URL HTTPS/SSH', 'HTTPS/SSH URL')}
                      <input
                        name="url"
                        required
                        maxLength={2048}
                        defaultValue={repository.url}
                        placeholder="https://github.com/owner/repo.git"
                      />
                    </label>
                    <label>
                      {tr('Kredensial (opsional)', 'Credential (optional)')}
                      <select
                        name="credential"
                        defaultValue={repository.credential_id}
                      >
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
                      {tr('Branch default', 'Default branch')}
                      <input
                        name="branch"
                        maxLength={255}
                        defaultValue={repository.default_branch}
                        placeholder="main"
                      />
                    </label>
                    <label>
                      {tr('Provider PR', 'PR provider')}
                      <select
                        name="provider"
                        defaultValue={repository.pr_provider}
                      >
                        <option value="auto">{tr('Otomatis', 'Auto')}</option>
                        <option value="github">GitHub</option>
                        <option value="gitlab">GitLab</option>
                        <option value="bitbucket_cloud">Bitbucket Cloud</option>
                        <option value="bitbucket_server">
                          Bitbucket Server
                        </option>
                      </select>
                    </label>
                    <label>
                      {tr(
                        'Interval scan otomatis (menit, 0=nonaktif)',
                        'Auto scan interval (minutes, 0=off)',
                      )}
                      <input
                        name="interval"
                        type="number"
                        min={0}
                        max={10080}
                        defaultValue={repository.scan_interval_minutes}
                        placeholder="0"
                      />
                    </label>
                    <label>
                      {tr(
                        'Batas riwayat commit (1-100)',
                        'Commit history limit (1-100)',
                      )}
                      <input
                        name="history_limit"
                        type="number"
                        min={1}
                        max={100}
                        defaultValue={repository.history_commit_limit}
                        placeholder="100"
                      />
                    </label>
                    <label>
                      {tr(
                        'Retensi scan (hari, 0=global)',
                        'Scan retention (days, 0=global)',
                      )}
                      <input
                        name="retention"
                        type="number"
                        min={0}
                        max={3650}
                        defaultValue={repository.scan_retention_days}
                        placeholder="0"
                      />
                    </label>
                    <button
                      className="button button-primary"
                      type="submit"
                      disabled={busy}
                    >
                      {tr('Simpan perubahan', 'Save changes')}
                    </button>
                  </form>
                )}
                {grants[repository.id] && (
                  <form
                    className="settings-audit"
                    onSubmit={(event) => void saveGrants(event, repository.id)}
                  >
                    <h4>{tr('Hak akses operator', 'Operator grants')}</h4>
                    {grants[repository.id].items.length === 0 && (
                      <p>
                        {tr(
                          'Belum ada operator aktif untuk diberi akses.',
                          'No active operators available to grant access.',
                        )}
                      </p>
                    )}
                    {grants[repository.id].items.map((item) => (
                      <label key={item.user_id}>
                        {item.login} ({item.role}){' '}
                        <select
                          name={`grant-${item.user_id}`}
                          defaultValue={item.capability}
                        >
                          <option value="">
                            {tr('Tidak ada akses', 'No access')}
                          </option>
                          <option value="read">
                            {tr('Baca temuan', 'Read findings')}
                          </option>
                          <option value="triage">
                            {tr('Triase dan rencana', 'Triage and plans')}
                          </option>
                        </select>
                      </label>
                    ))}
                    {grants[repository.id].items.length > 0 && (
                      <button
                        className="button button-primary"
                        type="submit"
                        disabled={busy}
                      >
                        {tr('Simpan hak akses', 'Save grants')}
                      </button>
                    )}
                  </form>
                )}
                {prReports[repository.id] && (
                  <div className="settings-audit">
                    <h4>{tr('Laporan PR terbaru', 'Recent PR reports')}</h4>
                    {prReports[repository.id].length === 0 && (
                      <p>{tr('Belum ada laporan PR.', 'No PR reports yet.')}</p>
                    )}
                    {prReports[repository.id].map((report) => (
                      <p key={report.scan_id}>
                        <code>{report.scan_id.slice(0, 8)}</code> · PR #
                        {report.pull_request_number} · {report.ref} ·{' '}
                        {report.status} ({report.attempts}{' '}
                        {tr('percobaan', 'attempts')})
                        {report.last_error && ` · ${report.last_error}`}{' '}
                        {report.status !== 'processing' && (
                          <button
                            className="button button-secondary"
                            type="button"
                            disabled={busy}
                            onClick={() =>
                              void retryPRReport(repository.id, report.scan_id)
                            }
                          >
                            {tr('Ulangi laporan', 'Retry report')}
                          </button>
                        )}
                      </p>
                    ))}
                  </div>
                )}
                {webhookDeliveries[repository.id] && (
                  <div className="settings-audit">
                    <h4>
                      {tr(
                        'Pengiriman webhook terbaru',
                        'Recent webhook deliveries',
                      )}
                    </h4>
                    {webhookDeliveries[repository.id].length === 0 && (
                      <p>{tr('Belum ada pengiriman.', 'No deliveries yet.')}</p>
                    )}
                    {webhookDeliveries[repository.id].map((delivery) => (
                      <p key={delivery.delivery_id}>
                        <code>{delivery.delivery_id}</code> - {delivery.event} -{' '}
                        {delivery.ref || '-'} - {delivery.outcome}
                        {delivery.ref && (
                          <button
                            className="button button-secondary"
                            type="button"
                            disabled={busy}
                            onClick={() =>
                              void retryWebhook(
                                repository.id,
                                delivery.delivery_id,
                              )
                            }
                          >
                            {tr('Ulangi', 'Retry')}
                          </button>
                        )}
                      </p>
                    ))}
                  </div>
                )}
                <label>
                  {tr('Filter status scan', 'Scan status filter')}
                  <select
                    value={scanFilters[repository.id] ?? ''}
                    onChange={(event) =>
                      void filterScans(repository.id, event.target.value)
                    }
                  >
                    <option value="">
                      {tr('Semua status', 'All statuses')}
                    </option>
                    {Object.entries(scanLabels).map(([value, label]) => (
                      <option key={value} value={value}>
                        {tr(label[0], label[1])}
                      </option>
                    ))}
                  </select>
                </label>
                {scans[repository.id]?.length ? (
                  <div>
                    {scans[repository.id]
                      .slice(0, scanVisible[repository.id] ?? 5)
                      .map((scan) => (
                        <div className="settings-audit" key={scan.id}>
                          <p>
                            {tr(...scanLabels[scan.status])} ·{' '}
                            <code>
                              {scan.ref ||
                                repository.default_branch ||
                                'default'}
                            </code>
                            {` · ${
                              scan.include_history
                                ? tr('riwayat', 'history')
                                : tr('pohon terkini', 'current tree')
                            }`}
                            {scan.resolved_commit &&
                              ` · ${scan.resolved_commit.slice(0, 12)}`}
                            {scan.pull_request_number &&
                              ` · PR #${scan.pull_request_number}`}
                            {scan.base_sha &&
                              ` · diff ${scan.base_sha.slice(0, 8)}..${(scan.head_sha || scan.resolved_commit || '').slice(0, 8)}`}
                            {` · ${scan.files_processed} ${tr('file', 'files')}`}
                            {` · ${scan.findings_count} ${tr('temuan', 'findings')}`}
                            {scan.coverage && ` · ${scan.coverage}`}
                            {scan.error_code && ` · ${scan.error_code}`}
                          </p>
                          <div className="settings-actions">
                            {(scan.status === 'completed' ||
                              scan.status === 'partial') && (
                              <>
                                {scan.findings_count > 0 && (
                                  <select
                                    value={findingFilters[scan.id] ?? ''}
                                    onChange={(event) =>
                                      void showScan(
                                        repository.id,
                                        scan.id,
                                        event.target.value,
                                      )
                                    }
                                  >
                                    <option value="">
                                      {tr('Semua tingkat', 'All severities')}
                                    </option>
                                    <option value="critical">
                                      {tr('Kritis', 'Critical')}
                                    </option>
                                    <option value="high">
                                      {tr('Tinggi', 'High')}
                                    </option>
                                    <option value="medium">
                                      {tr('Sedang', 'Medium')}
                                    </option>
                                    <option value="low">
                                      {tr('Rendah', 'Low')}
                                    </option>
                                    <option value="info">
                                      {tr('Info', 'Info')}
                                    </option>
                                  </select>
                                )}
                                <button
                                  className="button button-secondary"
                                  type="button"
                                  onClick={() =>
                                    void showScan(repository.id, scan.id)
                                  }
                                >
                                  {tr('Lihat temuan', 'View findings')}
                                </button>
                              </>
                            )}
                            {(scan.status === 'queued' ||
                              scan.status === 'running') && (
                              <button
                                className="button button-secondary"
                                type="button"
                                disabled={busy}
                                onClick={() =>
                                  void cancelScan(repository.id, scan.id)
                                }
                              >
                                {tr('Batalkan', 'Cancel')}
                              </button>
                            )}
                            {scan.status !== 'queued' &&
                              scan.status !== 'running' && (
                                <button
                                  className="button button-secondary"
                                  type="button"
                                  disabled={busy}
                                  onClick={() =>
                                    void retryScan(repository.id, scan.id)
                                  }
                                >
                                  {tr('Ulangi', 'Retry')}
                                </button>
                              )}
                          </div>
                          {scanDetails[scan.id] && (
                            <div>
                              <p>
                                {tr('Menampilkan', 'Showing')}{' '}
                                {scanDetails[scan.id].findings.length} /{' '}
                                {scanDetails[scan.id].total_findings}{' '}
                                {tr('temuan', 'findings')}
                                {' · '}
                                {scanDetails[scan.id].components.length}{' '}
                                {tr('komponen', 'components')}
                                {' · '}
                                {
                                  scanDetails[scan.id].vulnerabilities.length
                                }{' '}
                                {tr('kerentanan', 'vulnerabilities')}
                              </p>
                              {scanDetails[scan.id].vulnerabilities.length >
                                0 && (
                                <div>
                                  <p>
                                    <strong>
                                      {tr(
                                        'Kerentanan dependency lockfile',
                                        'Lockfile dependency vulnerabilities',
                                      )}
                                    </strong>
                                  </p>
                                  {scanDetails[scan.id].vulnerabilities.map(
                                    (item, index) => (
                                      <p
                                        key={`${item.advisory_id}-${item.package_name}-${index}`}
                                      >
                                        <code>{item.location}</code> ·{' '}
                                        {item.package_name}@
                                        {item.package_version} ·{' '}
                                        <code>{item.advisory_id}</code> (
                                        {item.applicability}/{item.severity})
                                        {item.fixed_version &&
                                          ` · ${tr('perbaikan', 'fix')} ${item.fixed_version}`}
                                      </p>
                                    ),
                                  )}
                                </div>
                              )}
                              {scanDetails[scan.id].components.length > 0 && (
                                <details>
                                  <summary>
                                    {tr(
                                      'Inventaris komponen Git',
                                      'Git component inventory',
                                    )}
                                  </summary>
                                  {scanDetails[scan.id].components
                                    .slice(0, 100)
                                    .map((item) => (
                                      <p
                                        key={`${item.ecosystem}-${item.package_name}-${item.version}-${item.location}`}
                                      >
                                        {item.ecosystem} · {item.package_name}@
                                        {item.version} · {item.location} ·{' '}
                                        {item.dependency_kind}
                                      </p>
                                    ))}
                                </details>
                              )}
                              {(() => {
                                const grouped = new Map<
                                  string,
                                  GitScanDetail['findings']
                                >()
                                for (const finding of scanDetails[scan.id]
                                  .findings) {
                                  const key =
                                    finding.commit_sha ||
                                    scan.resolved_commit ||
                                    ''
                                  const list = grouped.get(key) ?? []
                                  list.push(finding)
                                  grouped.set(key, list)
                                }
                                return [...grouped.entries()].map(
                                  ([commit, findings]) => (
                                    <div key={commit || 'current'}>
                                      <p>
                                        <strong>
                                          {tr('Commit', 'Commit')}{' '}
                                          <code>
                                            {commit.slice(0, 12) || 'HEAD'}
                                          </code>
                                        </strong>
                                      </p>
                                      {findings.map((finding, index) => (
                                        <p
                                          key={`${commit}-${finding.path}-${finding.rule_id}-${finding.line}-${index}`}
                                        >
                                          <code>{finding.path}</code>
                                          {finding.line > 0 &&
                                            `:${finding.line}`}{' '}
                                          - {finding.rule_id} (
                                          {finding.severity}/
                                          {finding.confidence}){' '}
                                          <code>
                                            {finding.blob_sha256.slice(0, 12)}
                                          </code>
                                        </p>
                                      ))}
                                    </div>
                                  ),
                                )
                              })()}
                            </div>
                          )}
                        </div>
                      ))}
                    {(scanVisible[repository.id] ?? 5) <
                      scans[repository.id].length && (
                      <button
                        className="button button-secondary"
                        type="button"
                        onClick={() =>
                          setScanVisible((current) => ({
                            ...current,
                            [repository.id]: (current[repository.id] ?? 5) + 5,
                          }))
                        }
                      >
                        {tr('Tampilkan lebih banyak', 'Show more')}
                      </button>
                    )}
                    {scans[repository.id].length <
                      (scanTotals[repository.id] ??
                        scans[repository.id].length) && (
                      <button
                        className="button button-secondary"
                        type="button"
                        disabled={busy}
                        onClick={() =>
                          void loadScans(repository.id, {
                            append: true,
                            status: scanFilters[repository.id] ?? '',
                          })
                        }
                      >
                        {tr(
                          'Muat lebih banyak dari server',
                          'Load more from server',
                        )}
                      </button>
                    )}
                  </div>
                ) : (
                  <p>
                    {tr(
                      'Belum ada scan untuk repositori ini.',
                      'No scans for this repository yet.',
                    )}
                  </p>
                )}
                <p>
                  {repository.webhook_enabled
                    ? tr(
                        `Webhook PR aktif di ${window.location.origin}/api/v1/git/webhooks/${repository.id}`,
                        `PR webhook active at ${window.location.origin}/api/v1/git/webhooks/${repository.id}`,
                      )
                    : tr(
                        'Webhook PR belum aktif.',
                        'PR webhook is not enabled.',
                      )}
                </p>
                <div className="settings-actions">
                  <button
                    className="button button-secondary"
                    type="button"
                    disabled={busy}
                    onClick={() => void enableWebhook(repository)}
                  >
                    {repository.webhook_enabled
                      ? tr('Buat ulang kunci webhook', 'Rotate webhook key')
                      : tr('Aktifkan webhook PR', 'Enable PR webhook')}
                  </button>
                  {repository.webhook_enabled && (
                    <button
                      className="button button-secondary"
                      type="button"
                      disabled={busy}
                      onClick={() => void disableWebhook(repository)}
                    >
                      {tr('Nonaktifkan webhook', 'Disable webhook')}
                    </button>
                  )}
                </div>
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
            <h2>{tr('Known hosts SSH agent', 'Agent SSH known hosts')}</h2>
            <p className="settings-description">
              {tr(
                'Host key SSH yang dipin per agent; isi ini dikirim melalui lease mTLS dan menggantikan berkas HEEMALSCAN_GIT_KNOWN_HOSTS bila tidak kosong.',
                'Pinned SSH host keys per agent; this content is delivered in the mTLS lease and takes precedence over the HEEMALSCAN_GIT_KNOWN_HOSTS file when non-empty.',
              )}
            </p>
            <form
              className="settings-editor"
              onSubmit={(event) => void saveKnownHosts(event)}
            >
              <label>
                {tr('Agent', 'Agent')}
                <select
                  value={knownHostsAgent}
                  onChange={(event) =>
                    void selectKnownHostsAgent(event.target.value)
                  }
                >
                  <option value="">{tr('Pilih agent', 'Select agent')}</option>
                  {agents.map((agent) => (
                    <option key={agent.id} value={agent.id}>
                      {agent.name} - {agent.id}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                {tr('Baris known_hosts', 'known_hosts lines')}
                <textarea
                  value={knownHosts}
                  onChange={(event) => setKnownHosts(event.target.value)}
                  rows={5}
                  placeholder={
                    '[git.example.com]:22 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...'
                  }
                />
              </label>
              <button
                className="button button-primary"
                type="submit"
                disabled={busy || !knownHostsAgent}
              >
                {tr('Simpan known hosts', 'Save known hosts')}
              </button>
            </form>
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
