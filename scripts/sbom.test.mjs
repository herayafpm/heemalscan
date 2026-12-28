import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildDocuments,
  classifyLicense,
  parseGoVersionOutput,
  parseNpmLock,
} from './sbom.mjs'

test('classifyLicense recognizes common SPDX license texts', () => {
  assert.equal(
    classifyLicense('Apache License\nVersion 2.0, January 2004'),
    'Apache-2.0',
  )
  assert.equal(
    classifyLicense(
      'MIT License\n\nPermission is hereby granted, free of charge',
    ),
    'MIT',
  )
  assert.equal(
    classifyLicense(
      'Redistribution and use in source and binary forms... Neither the name of the copyright holder',
    ),
    'BSD-3-Clause',
  )
  assert.equal(
    classifyLicense(
      'Redistribution and use in source and binary forms, with or without modification',
    ),
    'BSD-2-Clause',
  )
  assert.equal(
    classifyLicense(
      'Permission to use, copy, modify, and/or distribute this software for any purpose',
    ),
    'ISC',
  )
  assert.equal(classifyLicense('All rights reserved'), '')
})

test('parseGoVersionOutput reads module dependencies', () => {
  const output = [
    './bin: go1.27.5',
    '\tpath\texample.test/cmd',
    '\tmod\texample.test/app\tv1.2.3',
    '\tdep\tgithub.com/jackc/pgx/v5\tv5.14.0\th1:abc=',
    '\tdep\tgolang.org/x/sys\tv0.51.0\th1:def=',
    '\tbuild\t-buildmode=exe',
    '',
  ].join('\n')
  assert.deepEqual(parseGoVersionOutput(output), [
    { name: 'github.com/jackc/pgx/v5', version: 'v5.14.0', sum: 'h1:abc=' },
    { name: 'golang.org/x/sys', version: 'v0.51.0', sum: 'h1:def=' },
  ])
})

test('parseNpmLock deduplicates and decodes integrity hashes', () => {
  const lock = {
    packages: {
      '': { name: 'root' },
      'node_modules/react': {
        version: '19.2.0',
        resolved: 'https://registry.npmjs.org/react/-/react-19.2.0.tgz',
        integrity: 'sha512-YWJj',
      },
      'node_modules/a/node_modules/react': {
        version: '19.2.0',
        integrity: 'sha512-YWJj',
      },
      'node_modules/link': { link: true },
      'node_modules/dev-only': { version: '1.0.0', dev: true },
    },
  }
  const manifests = {
    'node_modules/react': { license: 'MIT' },
    'node_modules/dev-only': { license: { type: 'ISC' } },
  }
  assert.deepEqual(
    parseNpmLock(lock, (key) => manifests[key] ?? null),
    [
      {
        name: 'dev-only',
        version: '1.0.0',
        resolved: '',
        hashes: [],
        license: 'ISC',
        dev: true,
        optional: false,
      },
      {
        name: 'react',
        version: '19.2.0',
        resolved: 'https://registry.npmjs.org/react/-/react-19.2.0.tgz',
        hashes: [{ alg: 'SHA-512', content: '616263' }],
        license: 'MIT',
        dev: false,
        optional: false,
      },
    ],
  )
})

test('buildDocuments creates deterministic CycloneDX and SPDX documents', () => {
  const input = {
    version: '0.3.0',
    timestamp: '2026-12-28T00:00:00Z',
    commit: 'deadbeef',
    goModules: [
      {
        name: 'golang.org/x/sys',
        version: 'v0.51.0',
        sum: 'h1:def=',
        binaries: ['dist/linux-amd64/heemalscan-server'],
      },
    ],
    npmPackages: [
      {
        name: '@heemalscan/web',
        version: '0.3.0',
        resolved: '',
        hashes: [],
        license: 'Apache-2.0',
        dev: false,
        optional: false,
      },
    ],
  }
  const first = buildDocuments(input)
  const second = buildDocuments(input)
  assert.deepEqual(first, second)
  assert.equal(first.cdx.bomFormat, 'CycloneDX')
  assert.equal(first.cdx.specVersion, '1.5')
  assert.equal(
    first.cdx.metadata.component.purl,
    'pkg:github/herayafpm/heemalscan@0.3.0',
  )
  assert.equal(first.cdx.components.length, 2)
  assert.ok(
    first.cdx.components.some(
      (item) => item.purl === 'pkg:golang/golang.org/x/sys@v0.51.0',
    ),
  )
  const npmComponent = first.cdx.components.find(
    (item) => item.purl === 'pkg:npm/%40heemalscan/web@0.3.0',
  )
  assert.ok(npmComponent)
  assert.deepEqual(npmComponent.licenses, [{ license: { id: 'Apache-2.0' } }])
  assert.equal(
    first.spdx.packages.find((item) => item.name === '@heemalscan/web')
      .licenseDeclared,
    'Apache-2.0',
  )
  assert.equal(first.spdx.spdxVersion, 'SPDX-2.3')
  assert.equal(first.spdx.dataLicense, 'CC0-1.0')
  assert.equal(first.spdx.packages.length, 3)
  assert.equal(
    first.spdx.relationships.filter(
      (item) => item.relationshipType === 'DESCRIBES',
    ).length,
    1,
  )
  assert.equal(
    first.spdx.relationships.filter(
      (item) => item.relationshipType === 'DEPENDS_ON',
    ).length,
    2,
  )
  assert.match(first.spdx.documentNamespace, /\/0\.3\.0\/[0-9a-f]{16}$/)
})
