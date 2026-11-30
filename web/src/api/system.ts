import type { operations } from './schema.generated'

export type SystemStatus =
  operations['getSystemStatus']['responses'][200]['content']['application/json']

export async function getSystemStatus(
  signal: AbortSignal,
): Promise<SystemStatus> {
  const response = await fetch('/api/v1/system/status', {
    signal,
    headers: { Accept: 'application/json' },
    cache: 'no-store',
  })
  if (!response.ok) throw new Error('Layanan pusat belum dapat dihubungi.')
  const data: unknown = await response.json()
  if (!isSystemStatus(data))
    throw new Error('Respons status tidak dapat dibaca.')
  return data
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function isSystemStatus(value: unknown): value is SystemStatus {
  if (!isRecord(value) || !isRecord(value.build)) return false
  const build = value.build
  return (
    (value.stage === 'foundation' || value.stage === 'authenticated') &&
    value.protection === 'not_active' &&
    ['version', 'commit', 'go', 'os', 'arch'].every(
      (key) => typeof build[key] === 'string',
    ) &&
    typeof value.checked_at === 'string' &&
    !Number.isNaN(Date.parse(value.checked_at)) &&
    Array.isArray(value.components) &&
    value.components.every(
      (component: unknown) =>
        isRecord(component) &&
        typeof component.id === 'string' &&
        ['available', 'not_configured', 'not_implemented', 'unavailable'].some(
          (state) => state === component.status,
        ),
    )
  )
}
