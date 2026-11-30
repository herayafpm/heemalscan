import { apiRequest } from './auth'
import type { components } from './schema.generated'

type Schema = components['schemas']
export type Scope = Schema['ConfigurationScope']
export type Field = Schema['ConfigurationField']
export type Value = Schema['ConfigurationValue']
export type Revision = Schema['ConfigurationRevision']
export type Catalog = Schema['ConfigurationSchema']
export type AuditPage = Schema['ConfigurationAuditPage']

function scopePath(scope: Scope, id?: string) {
  const query = id ? `?${new URLSearchParams({ id })}` : ''
  return `configuration/${scope}${query}`
}

export const configurationAPI = {
  catalog: (signal: AbortSignal) =>
    apiRequest<Catalog>('configuration/schema', { signal }),
  get: (scope: Scope, id?: string, signal?: AbortSignal) =>
    apiRequest<Revision>(scopePath(scope, id), { signal }),
  save: (revision: Revision, overrides: Revision['overrides'], csrf: string) =>
    apiRequest<Revision>(scopePath(revision.scope, revision.id), {
      method: 'PUT',
      csrf,
      body: {
        expected_version: revision.version,
        overrides,
      } satisfies Schema['ConfigurationSave'],
    }),
  audit: (cursor?: string, signal?: AbortSignal) =>
    apiRequest<AuditPage>(
      `audit-events?${new URLSearchParams(cursor ? { cursor, limit: '10' } : { limit: '10' })}`,
      { signal },
    ),
}
