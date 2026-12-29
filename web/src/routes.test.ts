import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolvePage, routes } from './routes.ts'

test('daftar rute sama dengan halaman dasbor yang dilayani server', () => {
  const server = readFileSync(
    new URL('../../internal/server/server.go', import.meta.url),
    'utf8',
  )
  const match = server.match(
    /var dashboardPages = map\[string\]bool\{([\s\S]*?)\}/,
  )
  assert.ok(
    match,
    'dashboardPages tidak ditemukan di internal/server/server.go',
  )
  const served = [...match[1].matchAll(/"([^"]+)":\s*true/g)].map(
    (entry) => entry[1],
  )
  assert.ok(served.length > 0)
  assert.deepEqual(routes.map((route) => route.path).sort(), served.sort())
})

test('resolvePage memetakan setiap rute ke halaman yang benar', () => {
  assert.equal(resolvePage('/'), 'dashboard')
  assert.equal(resolvePage('/setup'), 'dashboard')
  assert.equal(resolvePage('/masuk'), 'login')
  assert.equal(resolvePage('/siapkan'), 'account-setup')
  assert.equal(resolvePage('/pengaturan'), 'settings')
  assert.equal(resolvePage('/server'), 'agents')
  assert.equal(resolvePage('/pekerjaan'), 'jobs')
  assert.equal(resolvePage('/target'), 'targets')
  assert.equal(resolvePage('/git'), 'git')
  assert.equal(resolvePage('/unggah'), 'uploads')
  assert.equal(resolvePage('/karantina'), 'quarantine')
  assert.equal(resolvePage('/temuan'), 'findings')
  assert.equal(resolvePage('/inventaris'), 'inventory')
  assert.equal(resolvePage('/advisori'), 'advisories')
  assert.equal(resolvePage('/kerentanan'), 'vulnerabilities')
  assert.equal(resolvePage('/perbaikan'), 'remediation')
  assert.equal(resolvePage('/lisensi'), 'license')
  assert.equal(resolvePage('/pembaruan'), 'updates')
  assert.equal(resolvePage('/notifikasi'), 'notifications')
})

test('resolvePage mengembalikan not-found untuk alamat di luar daftar', () => {
  for (const pathname of [
    '/tidak-ada',
    '/notifikasi/',
    '/notifikasi/lain',
    '/api/v1/system/status',
    '',
  ]) {
    assert.equal(resolvePage(pathname), 'not-found', pathname)
  }
})

test('setiap path unik dan dapat di-resolve kembali', () => {
  const paths = routes.map((route) => route.path)
  assert.equal(new Set(paths).size, paths.length)
  for (const route of routes) {
    assert.equal(resolvePage(route.path), route.page)
  }
})
