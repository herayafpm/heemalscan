import type { components } from './schema.generated'

type Schema = components['schemas']
export type Session = Schema['Session']

export class AuthRequestError extends Error {
  readonly status: number

  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export async function apiRequest<T>(
  path: string,
  options: {
    body?: object
    csrf?: string
    idempotency?: string
    method?: 'POST' | 'PUT' | 'DELETE'
    signal?: AbortSignal
  } = {},
): Promise<T> {
  const headers = new Headers({ Accept: 'application/json' })
  const form = options.body instanceof FormData ? options.body : undefined
  const binary = options.body instanceof Blob ? options.body : undefined
  if (binary) headers.set('Content-Type', 'application/octet-stream')
  else if (options.body && !form)
    headers.set('Content-Type', 'application/json')
  if (options.csrf) headers.set('X-CSRF-Token', options.csrf)
  if (options.idempotency) headers.set('Idempotency-Key', options.idempotency)
  const response = await fetch(`/api/v1/${path}`, {
    method: options.method ?? 'GET',
    headers,
    body:
      form ??
      binary ??
      (options.body ? JSON.stringify(options.body) : undefined),
    cache: 'no-store',
    credentials: 'same-origin',
    signal: options.signal,
  })
  if (!response.ok) {
    const error: Partial<Schema['Error']> | undefined = await response
      .json()
      .catch(() => undefined)
    throw new AuthRequestError(
      response.status,
      error?.message ?? 'Layanan tidak dapat dihubungi.',
    )
  }
  if (response.status === 204) return undefined as T
  return response.json() as Promise<T>
}

function request<T>(path: string, options: Parameters<typeof apiRequest>[1]) {
  return apiRequest<T>(`auth/${path}`, options)
}

export const accountAPI = {
  session: (signal: AbortSignal) => request<Session>('session', { signal }),
  login: (body: Schema['Login']) =>
    request<Schema['LoginChallenge']>('login', { method: 'POST', body }),
  verify: (body: Schema['Mfa']) =>
    request<Session>('mfa/verify', { method: 'POST', body }),
  setup: (body: Schema['SetupStart']) =>
    request<Schema['SetupSecret']>('setup/start', { method: 'POST', body }),
  finishSetup: (body: Schema['SetupFinish']) =>
    request<Schema['SetupRecovery']>('setup/finish', { method: 'POST', body }),
  logout: (csrf: string) => request<void>('logout', { method: 'POST', csrf }),
}
