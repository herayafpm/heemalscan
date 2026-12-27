import { useEffect, useState, type FormEvent } from 'react'
import { accountAPI, AuthRequestError, type Session } from './api/auth'
import { getSystemStatus } from './api/system'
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
          : 'Layanan tidak dapat dihubungi. Coba lagi.',
      )
    } finally {
      setBusy(false)
    }
  }

  const title = {
    login: 'Masuk',
    mfa: 'Verifikasi dua langkah',
    token: 'Siapkan akun',
    setup: 'Aktifkan autentikator',
    recovery: 'Simpan kode pemulihan',
    session: 'Akun Anda',
  }[step.kind]

  return (
    <div className="account-shell account-shell-auth">
      <aside className="account-aside">
        <a href="/" className="account-brand account-brand-light">
          <span className="account-mark" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none">
              <path
                d="M12 3 20 6v6c0 5-8 9-8 9s-8-4-8-9V6z M8 12h8 M12 8v8"
                stroke="currentColor"
                strokeWidth="1.6"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </span>
          HeemalScan
        </a>
        <div className="account-aside-copy">
          <p className="eyebrow">PUSAT KEAMANAN</p>
          <h2>Keamanan server dan proyek, lebih tenang dan terkendali.</h2>
          <p>
            Satu ruang kerja untuk memantau agent, meninjau temuan, dan
            menangani insiden tanpa membebani tim Anda.
          </p>
          <ul className="account-points">
            <li>Agent Linux dengan isolasi worker</li>
            <li>Observasi sebelum karantina otomatis</li>
            <li>Backup terenkripsi dan pembaruan bertanda tangan</li>
          </ul>
        </div>
        <span className="account-aside-foot">SELF-HOSTED · LOCAL-FIRST</span>
      </aside>
      <div className="account-content">
        <header className="account-header">
          <a href="/" className="account-brand account-brand-mobile">
            HeemalScan
          </a>
          <a href="/" className="account-link">
            Ringkasan layanan
          </a>
        </header>
        <main className="account-main">
          <section className="account-card" aria-labelledby="account-title">
            <p className="account-kicker">AKSES AMAN</p>
            <h1 id="account-title">{title}</h1>
            {availability === 'insecure' && (
              <p role="status">
                Buka alamat HTTPS instalasi HeemalScan untuk mengelola akun.
              </p>
            )}
            {availability === 'checking' && (
              <p role="status">Memeriksa layanan akun…</p>
            )}
            {availability === 'unavailable' && (
              <p role="status">
                Layanan akun belum tersedia. Periksa konfigurasi PostgreSQL dan
                server HTTPS.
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
                  Setiap kode hanya bisa digunakan sekali. Simpan kode ini
                  sebelum menutup halaman.
                </p>
                <ul className="recovery-list">
                  {step.codes.map((code) => (
                    <li key={code}>
                      <code>{code}</code>
                    </li>
                  ))}
                </ul>
                <a className="button button-primary" href="/masuk">
                  Lanjut ke halaman masuk
                </a>
              </>
            )}
            {availability === 'available' && step.kind !== 'recovery' && (
              <form key={step.kind} onSubmit={submit} className="account-form">
                {step.kind === 'login' && (
                  <>
                    <label>
                      Nama akun
                      <input
                        name="login"
                        autoComplete="username"
                        required
                        maxLength={64}
                      />
                    </label>
                    <label>
                      Kata sandi
                      <input
                        name="password"
                        type="password"
                        autoComplete="current-password"
                        required
                        maxLength={1024}
                      />
                    </label>
                    <button className="button button-primary" disabled={busy}>
                      {busy ? 'Memeriksa…' : 'Lanjutkan'}
                    </button>
                    <a className="account-link" href="/siapkan">
                      Saya memiliki token penyiapan
                    </a>
                  </>
                )}
                {step.kind === 'mfa' && (
                  <>
                    <label>
                      Metode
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
                        <option value="totp">Aplikasi autentikator</option>
                        <option value="recovery_code">Kode pemulihan</option>
                      </select>
                    </label>
                    <label>
                      {method === 'totp' ? 'Kode enam digit' : 'Kode pemulihan'}
                      <input
                        key={method}
                        name="code"
                        inputMode={method === 'totp' ? 'numeric' : 'text'}
                        autoComplete="one-time-code"
                        required
                        pattern={
                          method === 'totp' ? '[0-9]{6}' : '[A-Za-z2-7]{26}'
                        }
                      />
                    </label>
                    <button className="button button-primary" disabled={busy}>
                      {busy ? 'Memeriksa…' : 'Verifikasi'}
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
                      Kembali ke login
                    </button>
                  </>
                )}
                {step.kind === 'token' && (
                  <>
                    <p>
                      Masukkan token satu kali dari administrator atau terminal
                      instalasi.
                    </p>
                    <label>
                      Token penyiapan
                      <input
                        name="token"
                        type="password"
                        autoComplete="off"
                        required
                        minLength={43}
                        maxLength={43}
                      />
                    </label>
                    <button className="button button-primary" disabled={busy}>
                      {busy ? 'Memeriksa…' : 'Lanjutkan'}
                    </button>
                    <a className="account-link" href="/masuk">
                      Kembali ke halaman masuk
                    </a>
                  </>
                )}
                {step.kind === 'setup' && (
                  <>
                    <p>
                      Tambahkan kunci ini ke aplikasi autentikator dengan
                      pengaturan TOTP enam digit dan interval 30 detik.
                    </p>
                    <code className="totp-secret">{step.secret}</code>
                    <label>
                      Nama akun
                      <input
                        name="login"
                        autoComplete="username"
                        required
                        minLength={3}
                        maxLength={64}
                        pattern="[A-Za-z0-9][A-Za-z0-9_.@\-]{2,63}"
                      />
                    </label>
                    <label>
                      Kata sandi baru
                      <input
                        name="password"
                        type="password"
                        autoComplete="new-password"
                        required
                        minLength={12}
                        maxLength={1024}
                      />
                    </label>
                    <label>
                      Kode dari autentikator
                      <input
                        name="code"
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        required
                        pattern="[0-9]{6}"
                      />
                    </label>
                    <button className="button button-primary" disabled={busy}>
                      {busy ? 'Membuat akun…' : 'Buat akun'}
                    </button>
                  </>
                )}
                {step.kind === 'session' && (
                  <>
                    <p>
                      Anda masuk sebagai{' '}
                      <strong>{roles[step.session.role]}</strong>.
                    </p>
                    <a className="button button-primary" href="/">
                      Buka ringkasan
                    </a>
                    <button className="button button-secondary" disabled={busy}>
                      {busy ? 'Menutup sesi…' : 'Keluar'}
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
