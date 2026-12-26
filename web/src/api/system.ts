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

const stages = ['foundation', 'authenticated'] as const
const protections = ['not_active', 'per_target'] as const
const componentStates = [
  'available',
  'not_configured',
  'not_implemented',
  'unavailable',
] as const

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function oneOf<T extends string>(
  value: unknown,
  allowed: readonly T[],
): value is T {
  return (
    typeof value === 'string' && (allowed as readonly string[]).includes(value)
  )
}

function isSystemStatus(value: unknown): value is SystemStatus {
  if (!isRecord(value) || !isRecord(value.build)) return false
  const build = value.build
  return (
    oneOf(value.stage, stages) &&
    oneOf(value.protection, protections) &&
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
        oneOf(component.status, componentStates),
    )
  )
}
