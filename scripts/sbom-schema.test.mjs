import assert from 'node:assert/strict'
import test from 'node:test'
import { buildDocuments } from './sbom.mjs'
import { createValidators, validateDocument } from './validate-sbom.mjs'

test('built CycloneDX and SPDX documents match upstream JSON schemas', () => {
  const { cdx, spdx } = buildDocuments({
    version: '0.12.0',
    timestamp: '2026-12-28T00:00:00Z',
    commit: 'deadbeef',
    goModules: [
      {
        name: 'golang.org/x/sys',
        version: 'v0.51.0',
        sum: 'h1:def=',
        binaries: ['dist/linux-amd64/heemalscan-server'],
        license: 'BSD-3-Clause',
      },
    ],
    npmPackages: [
      {
        name: '@heemalscan/web',
        version: '0.12.0',
        resolved: 'https://registry.npmjs.org/@heemalscan/web/-/web-0.12.0.tgz',
        hashes: [
          {
            alg: 'SHA-512',
            content: 'a'.repeat(128),
          },
        ],
        license: 'Apache-2.0',
        dev: false,
        optional: false,
      },
      {
        name: 'dual-license-fixture',
        version: '1.0.0',
        resolved: '',
        hashes: [],
        license: '(MIT OR Apache-2.0)',
        dev: true,
        optional: false,
      },
    ],
  })
  const validators = createValidators()
  const cdxResult = validateDocument(cdx, validators)
  assert.equal(
    cdxResult.ok,
    true,
    `${cdxResult.kind}: ${JSON.stringify(cdxResult.errors)}`,
  )
  assert.equal(cdxResult.kind, 'CycloneDX')
  const spdxResult = validateDocument(spdx, validators)
  assert.equal(
    spdxResult.ok,
    true,
    `${spdxResult.kind}: ${JSON.stringify(spdxResult.errors)}`,
  )
  assert.equal(spdxResult.kind, 'SPDX')
})

test('validator rejects documents that are neither CycloneDX nor SPDX', () => {
  const result = validateDocument({ name: 'not-an-sbom' })
  assert.equal(result.ok, false)
  assert.equal(result.kind, 'unknown')
})
