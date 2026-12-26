import assert from 'node:assert/strict'
import { afterEach, test } from 'node:test'
import { getSystemStatus } from './system.ts'

const originalFetch = globalThis.fetch

afterEach(() => {
  globalThis.fetch = originalFetch
})

function statusPayload(overrides: Record<string, unknown> = {}) {
  return {
    stage: 'authenticated',
    protection: 'per_target',
    build: {
      version: '0.1.0-dev',
      commit: 'abc123',
      go: 'go1.27.4',
      os: 'linux',
      arch: 'amd64',
    },
    components: [
      { id: 'api', status: 'available' },
      { id: 'agent', status: 'available' },
      { id: 'licensing', status: 'not_configured' },
    ],
    checked_at: '2026-12-01T10:00:00Z',
    ...overrides,
  }
}

function mockFetch(payload: unknown, status = 200) {
  globalThis.fetch = (async () =>
    new Response(JSON.stringify(payload), {
      status,
      headers: { 'Content-Type': 'application/json' },
    })) as typeof fetch
}

test('getSystemStatus menerima status dengan perlindungan per_target', async () => {
  mockFetch(statusPayload({ protection: 'per_target' }))
  const status = await getSystemStatus(new AbortController().signal)
  assert.equal(status.protection, 'per_target')
  assert.equal(status.stage, 'authenticated')
})

test('getSystemStatus menerima status fondasi dengan perlindungan not_active', async () => {
  mockFetch(
    statusPayload({
      stage: 'foundation',
      protection: 'not_active',
      components: [{ id: 'api', status: 'not_implemented' }],
    }),
  )
  const status = await getSystemStatus(new AbortController().signal)
  assert.equal(status.protection, 'not_active')
  assert.equal(status.stage, 'foundation')
})

test('getSystemStatus menolak nilai perlindungan yang tidak dikenal', async () => {
  mockFetch(statusPayload({ protection: 'active' }))
  await assert.rejects(
    getSystemStatus(new AbortController().signal),
    /Respons status tidak dapat dibaca/,
  )
})

test('getSystemStatus menolak status komponen yang tidak dikenal', async () => {
  mockFetch(statusPayload({ components: [{ id: 'api', status: 'degraded' }] }))
  await assert.rejects(
    getSystemStatus(new AbortController().signal),
    /Respons status tidak dapat dibaca/,
  )
})

test('getSystemStatus menolak tahap yang tidak dikenal', async () => {
  mockFetch(statusPayload({ stage: 'future' }))
  await assert.rejects(
    getSystemStatus(new AbortController().signal),
    /Respons status tidak dapat dibaca/,
  )
})

test('getSystemStatus melaporkan kegagalan HTTP', async () => {
  mockFetch({ code: 'internal', message: 'gagal' }, 503)
  await assert.rejects(
    getSystemStatus(new AbortController().signal),
    /Layanan pusat belum dapat dihubungi/,
  )
})
