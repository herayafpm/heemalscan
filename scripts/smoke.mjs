import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const executable = resolve(
  root,
  'dist',
  `${process.platform}-${process.arch}`,
  `heemalscan-server${process.platform === 'win32' ? '.exe' : ''}`,
)
const server = spawn(executable, ['--listen', '127.0.0.1:0'], {
  cwd: root,
  stdio: ['ignore', 'pipe', 'pipe'],
  windowsHide: true,
})
let stderr = ''
server.stderr.on('data', (chunk) => {
  stderr += chunk.toString()
})
try {
  const url = await new Promise((resolveURL, reject) => {
    const timeout = setTimeout(
      () => reject(new Error('Server startup timeout')),
      15000,
    )
    let output = ''
    server.once('error', (error) => {
      clearTimeout(timeout)
      reject(error)
    })
    server.once('exit', (code) => {
      clearTimeout(timeout)
      reject(new Error(`Server exited: ${code} ${stderr}`))
    })
    server.stdout.on('data', (chunk) => {
      output += chunk.toString()
      const match = output.match(/HeemalScan: (http:\/\/[^\s]+)/)
      if (match) {
        clearTimeout(timeout)
        resolveURL(match[1])
      }
    })
  })
  const request = (path) =>
    fetch(`${url}${path}`, { signal: AbortSignal.timeout(5000) })
  const home = await request('/')
  assert.equal(home.status, 200)
  const html = await home.text()
  assert.match(html, /HeemalScan/)
  assert.ok(
    home.headers.get('content-security-policy')?.includes("default-src 'self'"),
  )
  const asset = html.match(/src="(\/assets\/[^" ]+\.js)"/)
  assert.ok(asset, 'Dashboard must load a built JS asset')
  const script = await request(asset[1])
  assert.equal(script.status, 200)
  assert.match(script.headers.get('content-type'), /javascript/)
  const status = await (await request('/api/v1/system/status')).json()
  assert.equal(status.protection, 'not_active')
  assert.equal(status.stage, 'foundation')
  assert.equal((await request('/health/live')).status, 200)
  assert.equal((await request('/health/ready')).status, 503)
  assert.equal((await request('/setup')).status, 200)
  assert.equal((await request('/masuk')).status, 200)
  assert.equal((await request('/siapkan')).status, 200)
  assert.equal((await request('/pengaturan')).status, 200)
  assert.equal((await request('/server')).status, 200)
  assert.equal((await request('/pekerjaan')).status, 200)
  assert.equal((await request('/target')).status, 200)
  assert.equal((await request('/unggah')).status, 200)
  assert.equal((await request('/karantina')).status, 200)
  assert.equal((await request('/temuan')).status, 200)
  assert.equal((await request('/inventaris')).status, 200)
  assert.equal((await request('/advisori')).status, 200)
  assert.equal((await request('/kerentanan')).status, 200)
  assert.equal((await request('/perbaikan')).status, 200)
  assert.equal((await request('/lisensi')).status, 200)
  assert.equal((await request('/pembaruan')).status, 200)
  assert.equal((await request('/notifikasi')).status, 200)
  assert.equal((await request('/assets/missing.js')).status, 404)
  const missingAPI = await request('/api/v1/does-not-exist')
  assert.equal(missingAPI.status, 404)
  assert.match(missingAPI.headers.get('content-type'), /application\/json/)
  console.log(
    'PASS: embedded dashboard, assets, API, readiness, and missing-route behavior.',
  )
} catch (error) {
  console.error(error)
  process.exitCode = 1
} finally {
  if (server.pid && server.exitCode === null) {
    const exited = new Promise((resolveExit) =>
      server.once('exit', resolveExit),
    )
    server.kill('SIGTERM')
    const force = setTimeout(() => server.kill('SIGKILL'), 5000)
    await exited
    clearTimeout(force)
  }
}
