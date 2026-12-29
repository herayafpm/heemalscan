import { useEffect, useState, type FormEvent } from 'react'
import { accountAPI, AuthRequestError, type Session } from './api/auth'
import { getSystemStatus } from './api/system'
import { useLanguage, useText } from './i18n'
import './account.css'

type Availability = 'checking' | 'available' | 'unavailable' | 'insecure'
type Step =
  | { kind: 'login' }
  | { kind: 'mfa'; challenge: string }
  | { kind: 'token' }
  | { kind: 'setup'; token: string; secret: string }
  | { kind: 'recovery'; codes: string[] }
  | { kind: 'session'; session: Session }

const roles = { admin: 'Administrator', operator: 'Operator', viewer: 'Viewer' }

export default function AccountPage({ setup }: { setup: boolean }) {
  const { tr } = useText()
  const { lang, setLang } = useLanguage()
  const [availability, setAvailability] = useState<Availability>(
    window.location.protocol === 'https:' ? 'checking' : 'insecure',
  )
  const [step, setStep] = useState<Step>(
    setup ? { kind: 'token' } : { kind: 'login' },
  )
  const [method, setMethod] = useState<'totp' | 'recovery_code'>('totp')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (window.location.protocol !== 'https:') return
    const controller = new AbortController()
    void getSystemStatus(controller.signal)
      .then(async (status) => {
        if (status.stage !== 'authenticated') {
          setAvailability('unavailable')
          return
        }
        if (!setup) {
          try {
            const session = await accountAPI.session(controller.signal)
            setStep({ kind: 'session', session })
          } catch (cause) {
            if (!(cause instanceof AuthRequestError && cause.status === 401))
              throw cause
          }
        }
        setAvailability('available')
      })
      .catch(() => {
        if (!controller.signal.aborted) setAvailability('unavailable')
      })
    return () => controller.abort()
  }, [setup])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    const form = event.currentTarget
    const data = new FormData(form)
    const field = (name: string) => String(data.get(name) ?? '')
    setBusy(true)
    setError('')
    try {
      switch (step.kind) {
        case 'login': {
          const result = await accountAPI.login({
            login: field('login'),
            password: field('password'),
          })
          form.reset()
          setMethod('totp')
          setStep({ kind: 'mfa', challenge: result.challenge_token })
          break
        }
        case 'mfa': {
          const session = await accountAPI.verify({
            challenge_token: step.challenge,
            method,
            code: field('code'),
          })
          form.reset()
          setStep({ kind: 'session', session })
          break
        }
        case 'token': {
          const token = field('token').trim()
          const result = await accountAPI.setup({ token })
          form.reset()
          setStep({ kind: 'setup', token, secret: result.totp_secret })
          break
        }
        case 'setup': {
          const result = await accountAPI.finishSetup({
            token: step.token,
            login: field('login'),
            password: field('password'),
            code: field('code'),
          })
          form.reset()
          setStep({ kind: 'recovery', codes: result.recovery_codes })
          break
        }
        case 'session':
          await accountAPI.logout(step.session.csrf_token)
          setStep({ kind: 'login' })
          break
        case 'recovery':
          break
      }
    } catch (cause) {
      setError(
        cause instanceof AuthRequestError
          ? cause.message
          : tr(
              'Layanan tidak dapat dihubungi. Coba lagi.',
              'The service cannot be reached. Try again.',
            ),
      )
    } finally {
      setBusy(false)
    }
  }

  const title = {
    login: tr('Masuk', 'Sign in'),
    mfa: tr('Verifikasi dua langkah', 'Two-step verification'),
    token: tr('Siapkan akun', 'Set up account'),
    setup: tr('Aktifkan autentikator', 'Enable authenticator'),
    recovery: tr('Simpan kode pemulihan', 'Save recovery codes'),
    session: tr('Akun Anda', 'Your account'),
  }[step.kind]

  return (
    <div className="account-shell account-shell-auth">
      <aside className="account-aside">
        <a href="/" className="account-brand account-brand-light">
          <span className="account-mark" aria-hidden="true">
            <img src="/favicon.svg" alt="" width="38" height="38" />
          </span>
          HeemalScan
        </a>
        <div className="account-aside-copy">
          <p className="eyebrow">{tr('PUSAT KEAMANAN', 'SECURITY CENTER')}</p>
          <h2>
            {tr(
              'Keamanan server dan proyek, lebih tenang dan terkendali.',
              'Server and project security, calmer and in control.',
            )}
          </h2>
          <p>
            {tr(
              'Satu ruang kerja untuk memantau agent, meninjau temuan, dan menangani insiden tanpa membebani tim Anda.',
              'One workspace to monitor agents, review findings, and handle incidents without overburdening your team.',
            )}
          </p>
          <ul className="account-points">
            <li>
              {tr(
                'Agent Linux dengan isolasi worker',
                'Linux agents with worker isolation',
              )}
            </li>
            <li>
              {tr(
                'Observasi sebelum karantina otomatis',
                'Observation before automatic quarantine',
              )}
            </li>
            <li>
              {tr(
                'Backup terenkripsi dan pembaruan bertanda tangan',
                'Encrypted backups and signed updates',
              )}
            </li>
          </ul>
        </div>
        <span className="account-aside-foot">SELF-HOSTED · LOCAL-FIRST</span>
      </aside>
      <div className="account-content">
        <header className="account-header">
          <a href="/" className="account-brand account-brand-mobile">
            HeemalScan
          </a>
          <button
            type="button"
            className="account-link account-text-button"
            onClick={() => setLang(lang === 'id' ? 'en' : 'id')}
            aria-label={
              lang === 'id'
                ? 'Switch language to English'
                : 'Ganti bahasa ke Bahasa Indonesia'
            }
          >
            {lang === 'id' ? 'English' : 'Bahasa Indonesia'}
          </button>
          <a href="/" className="account-link">
            {tr('Ringkasan layanan', 'Service summary')}
          </a>
        </header>
        <main className="account-main">
          <section className="account-card" aria-labelledby="account-title">
            <p className="account-kicker">
              {tr('AKSES AMAN', 'SECURE ACCESS')}
            </p>
            <h1 id="account-title">{title}</h1>
            {availability === 'insecure' && (
              <p role="status">
                {tr(
                  'Buka alamat HTTPS instalasi HeemalScan untuk mengelola akun.',
                  'Open the HTTPS address of your HeemalScan installation to manage accounts.',
                )}
              </p>
            )}
            {availability === 'checking' && (
              <p role="status">
                {tr('Memeriksa layanan akun…', 'Checking account service…')}
              </p>
            )}
            {availability === 'unavailable' && (
              <p role="status">
                {tr(
                  'Layanan akun belum tersedia. Periksa konfigurasi PostgreSQL dan server HTTPS.',
                  'The account service is not available yet. Check the PostgreSQL configuration and HTTPS server.',
                )}
              </p>
            )}
            {error && (
              <p className="account-error" role="alert">
                {error}
              </p>
            )}
            {availability === 'available' && step.kind === 'recovery' && (
              <>
                <p>
                  {tr(
                    'Setiap kode hanya bisa digunakan sekali. Simpan kode ini sebelum menutup halaman.',
                    'Each code can only be used once. Save these codes before closing the page.',
                  )}
                </p>
                <ul className="recovery-list">
                  {step.codes.map((code) => (
                    <li key={code}>
                      <code>{code}</code>
                    </li>
                  ))}
                </ul>
                <a className="button button-primary" href="/masuk">
                  {tr('Lanjut ke halaman masuk', 'Continue to sign-in page')}
                </a>
              </>
            )}
            {availability === 'available' && step.kind !== 'recovery' && (
              <form key={step.kind} onSubmit={submit} className="account-form">
                {step.kind === 'login' && (
                  <>
                    <label>
                      {tr('Nama akun', 'Account name')}
                      <input
                        name="login"
                        autoComplete="username"
                        placeholder={tr(
                          'Masukkan nama akun',
                          'Enter account name',
                        )}
                        required
                        maxLength={64}
                      />
                    </label>
                    <label>
                      {tr('Kata sandi', 'Password')}
                      <input
                        name="password"
                        type="password"
                        autoComplete="current-password"
                        placeholder={tr(
                          'Masukkan kata sandi',
                          'Enter password',
                        )}
                        required
                        maxLength={1024}
                      />
                    </label>
                    <button className="button button-primary" disabled={busy}>
                      {busy
                        ? tr('Memeriksa…', 'Checking…')
                        : tr('Lanjutkan', 'Continue')}
                    </button>
                    <a className="account-link" href="/siapkan">
                      {tr(
                        'Saya memiliki token penyiapan',
                        'I have a setup token',
                      )}
                    </a>
                  </>
                )}
                {step.kind === 'mfa' && (
                  <>
                    <label>
                      {tr('Metode', 'Method')}
                      <select
                        value={method}
                        disabled={busy}
                        onChange={(event) => {
                          setMethod(
                            event.target.value === 'totp'
                              ? 'totp'
                              : 'recovery_code',
                          )
                          setError('')
                        }}
                      >
                        <option value="totp">
                          {tr('Aplikasi autentikator', 'Authenticator app')}
                        </option>
                        <option value="recovery_code">
                          {tr('Kode pemulihan', 'Recovery code')}
                        </option>
                      </select>
                    </label>
                    <label>
                      {method === 'totp'
                        ? tr('Kode enam digit', 'Six-digit code')
                        : tr('Kode pemulihan', 'Recovery code')}
                      <input
                        key={method}
                        name="code"
                        inputMode={method === 'totp' ? 'numeric' : 'text'}
                        autoComplete="one-time-code"
                        placeholder={
                          method === 'totp'
                            ? '000000'
                            : tr(
                                'Kode pemulihan 26 karakter',
                                '26-character recovery code',
                              )
                        }
                        required
                        pattern={
                          method === 'totp' ? '[0-9]{6}' : '[A-Za-z2-7]{26}'
                        }
                      />
                    </label>
                    <button className="button button-primary" disabled={busy}>
                      {busy
                        ? tr('Memeriksa…', 'Checking…')
                        : tr('Verifikasi', 'Verify')}
                    </button>
                    <button
                      type="button"
                      className="account-link account-text-button"
                      disabled={busy}
                      onClick={() => {
                        setError('')
                        setStep({ kind: 'login' })
                      }}
                    >
                      {tr('Kembali ke login', 'Back to sign in')}
                    </button>
                  </>
                )}
                {step.kind === 'token' && (
                  <>
                    <p>
                      {tr(
                        'Masukkan token satu kali dari administrator atau terminal instalasi.',
                        'Enter the one-time token from the administrator or installation terminal.',
                      )}
                    </p>
                    <label>
                      {tr('Token penyiapan', 'Setup token')}
                      <input
                        name="token"
                        type="password"
                        autoComplete="off"
                        placeholder={tr(
                          'Tempel token penyiapan',
                          'Paste setup token',
                        )}
                        required
                        minLength={43}
                        maxLength={43}
                      />
                    </label>
                    <button className="button button-primary" disabled={busy}>
                      {busy
                        ? tr('Memeriksa…', 'Checking…')
                        : tr('Lanjutkan', 'Continue')}
                    </button>
                    <a className="account-link" href="/masuk">
                      {tr('Kembali ke halaman masuk', 'Back to sign-in page')}
                    </a>
                  </>
                )}
                {step.kind === 'setup' && (
                  <>
                    <p>
                      {tr(
                        'Tambahkan kunci ini ke aplikasi autentikator dengan pengaturan TOTP enam digit dan interval 30 detik.',
                        'Add this key to your authenticator app with six-digit TOTP settings and a 30-second interval.',
                      )}
                    </p>
                    <code className="totp-secret">{step.secret}</code>
                    <label>
                      {tr('Nama akun', 'Account name')}
                      <input
                        name="login"
                        autoComplete="username"
                        placeholder={tr('contoh: admin', 'e.g. admin')}
                        required
                        minLength={3}
                        maxLength={64}
                        pattern="[A-Za-z0-9][A-Za-z0-9_.@\-]{2,63}"
                      />
                    </label>
                    <label>
                      {tr('Kata sandi baru', 'New password')}
                      <input
                        name="password"
                        type="password"
                        autoComplete="new-password"
                        placeholder={tr(
                          'Minimal 12 karakter',
                          'At least 12 characters',
                        )}
                        required
                        minLength={12}
                        maxLength={1024}
                      />
                    </label>
                    <label>
                      {tr('Kode dari autentikator', 'Authenticator code')}
                      <input
                        name="code"
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        placeholder="000000"
                        required
                        pattern="[0-9]{6}"
                      />
                    </label>
                    <button className="button button-primary" disabled={busy}>
                      {busy
                        ? tr('Membuat akun…', 'Creating account…')
                        : tr('Buat akun', 'Create account')}
                    </button>
                  </>
                )}
                {step.kind === 'session' && (
                  <>
                    <p>
                      {tr('Anda masuk sebagai', 'You are signed in as')}{' '}
                      <strong>{roles[step.session.role]}</strong>.
                    </p>
                    <a className="button button-primary" href="/">
                      {tr('Buka ringkasan', 'Open summary')}
                    </a>
                    <button className="button button-secondary" disabled={busy}>
                      {busy
                        ? tr('Menutup sesi…', 'Signing out…')
                        : tr('Keluar', 'Sign out')}
                    </button>
                  </>
                )}
              </form>
            )}
          </section>
        </main>
      </div>
    </div>
  )
}
