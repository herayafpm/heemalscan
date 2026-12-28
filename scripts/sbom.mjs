#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const skippedExtensions =
  /\.(deb|rpm|txt|json|map|sha256|sig|asc|gz|bz2|xz|zip)$/i

export function parseGoVersionOutput(output) {
  const dependencies = []
  for (const line of output.split(/\r?\n/)) {
    const fields = line.trim().split('\t')
    if (fields[0] !== 'dep' || fields.length < 4) continue
    const [, name, version, sum = ''] = fields
    if (!name || !version) continue
    dependencies.push({ name, version, sum })
  }
  return dependencies
}

export function classifyLicense(text) {
  const normalized = String(text ?? '')
    .toLowerCase()
    .replace(/\s+/g, ' ')
  if (!normalized) return ''
  if (
    normalized.includes('apache license') &&
    normalized.includes('version 2.0')
  ) {
    return 'Apache-2.0'
  }
  if (
    normalized.includes('mozilla public license') &&
    normalized.includes('version 2.0')
  ) {
    return 'MPL-2.0'
  }
  if (
    normalized.includes('permission is hereby granted, free of charge') ||
    normalized.startsWith('mit license')
  ) {
    return 'MIT'
  }
  if (
    normalized.includes('redistribution and use in source and binary forms')
  ) {
    if (
      normalized.includes('neither the name') ||
      normalized.includes('may be used to endorse or promote')
    ) {
      return 'BSD-3-Clause'
    }
    return 'BSD-2-Clause'
  }
  if (
    normalized.includes(
      'permission to use, copy, modify, and/or distribute this software for any purpose',
    )
  ) {
    return 'ISC'
  }
  if (
    normalized.includes(
      'this is free and unencumbered software released into the public domain',
    )
  ) {
    return 'Unlicense'
  }
  return ''
}

export function parseNpmLock(lock, manifestFor = () => null) {
  const packages = new Map()
  for (const [key, value] of Object.entries(lock.packages ?? {})) {
    const marker = 'node_modules/'
    const index = key.lastIndexOf(marker)
    if (index < 0 || !value || typeof value !== 'object' || !value.version) {
      continue
    }
    const name = key.slice(index + marker.length)
    if (!name || value.link) continue
    const identity = `${name}@${value.version}`
    if (packages.has(identity)) continue
    const hashes = []
    if (typeof value.integrity === 'string') {
      for (const part of value.integrity.split(/\s+/)) {
        const [algorithm, encoded] = part.split('-', 2)
        if (!encoded || !['sha512', 'sha256', 'sha1'].includes(algorithm)) {
          continue
        }
        hashes.push({
          alg: algorithm.toUpperCase().replace('SHA', 'SHA-'),
          content: Buffer.from(encoded, 'base64').toString('hex'),
        })
      }
    }
    const manifest = manifestFor(key)
    const declared = manifest?.license
    const license =
      typeof declared === 'string'
        ? declared.trim()
        : typeof declared?.type === 'string'
          ? declared.type.trim()
          : ''
    packages.set(identity, {
      name,
      version: value.version,
      resolved: typeof value.resolved === 'string' ? value.resolved : '',
      hashes,
      license,
      dev: Boolean(value.dev),
      optional: Boolean(value.optional),
    })
  }
  return [...packages.values()].sort((a, b) =>
    `${a.name}@${a.version}`.localeCompare(`${b.name}@${b.version}`),
  )
}

export function collectArtifacts(paths) {
  const files = []
  const visit = (path) => {
    const info = statSync(path)
    if (info.isDirectory()) {
      for (const entry of readdirSync(path).sort()) {
        visit(join(path, entry))
      }
      return
    }
    if (!info.isFile() || info.size > 256 * 1024 * 1024) return
    if (skippedExtensions.test(path)) return
    files.push(path)
  }
  for (const path of paths) {
    if (existsSync(path)) visit(resolve(path))
  }
  return files
}

export function collectGoModuleLicenses(runner = spawnSync) {
  const result = runner(
    'go',
    ['list', '-m', '-f', '{{.Path}}\t{{.Version}}\t{{.Dir}}', 'all'],
    { cwd: root, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 },
  )
  const licenses = new Map()
  if (result.error || result.status !== 0) return licenses
  for (const line of result.stdout.split(/\r?\n/)) {
    const [modulePath, version, directory] = line.split('\t')
    if (!modulePath || !version || !directory) continue
    for (const filename of [
      'LICENSE',
      'LICENSE.txt',
      'LICENSE.md',
      'COPYING',
      'COPYING.txt',
      'LICENSE-MIT',
      'LICENSE-APACHE',
    ]) {
      let text
      try {
        text = readFileSync(join(directory, filename), 'utf8')
      } catch {
        continue
      }
      const license = classifyLicense(text)
      if (license) {
        licenses.set(`${modulePath}@${version}`, license)
        break
      }
    }
  }
  return licenses
}

export function collectGoDependencies(files, runner = spawnSync) {
  const modules = new Map()
  for (const file of files) {
    const result = runner('go', ['version', '-m', file], {
      cwd: root,
      encoding: 'utf8',
    })
    if (result.error || result.status !== 0) continue
    const relative = file.startsWith(root)
      ? file.slice(root.length + 1).replaceAll('\\', '/')
      : file
    for (const dependency of parseGoVersionOutput(result.stdout)) {
      const key = `${dependency.name}@${dependency.version}`
      const existing = modules.get(key) ?? {
        ...dependency,
        binaries: new Set(),
      }
      existing.binaries.add(relative)
      modules.set(key, existing)
    }
  }
  return [...modules.values()]
    .map((module) => ({
      ...module,
      binaries: [...module.binaries].sort(),
    }))
    .sort((a, b) =>
      `${a.name}@${a.version}`.localeCompare(`${b.name}@${b.version}`),
    )
}

function purl(type, name, version) {
  const encoded = name
    .split('/')
    .map((part) => encodeURIComponent(part))
    .join('/')
  return `pkg:${type}/${encoded}@${encodeURIComponent(version)}`
}

function deterministicUuid(seed) {
  const bytes = createHash('sha256').update(seed).digest().subarray(0, 16)
  bytes[6] = (bytes[6] & 0x0f) | 0x40
  bytes[8] = (bytes[8] & 0x3f) | 0x80
  const hex = bytes.toString('hex')
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

export function buildDocuments({
  version,
  timestamp,
  commit = '',
  goModules,
  npmPackages,
}) {
  const components = [
    ...goModules.map((module) => ({
      type: 'library',
      ecosystem: 'golang',
      name: module.name,
      version: module.version,
      purl: purl('golang', module.name, module.version),
      properties: [
        ...(module.sum
          ? [{ name: 'heemalscan:go_sum', value: module.sum }]
          : []),
        {
          name: 'heemalscan:binaries',
          value: (module.binaries ?? []).join(','),
        },
        ...(module.license
          ? [
              {
                name: 'heemalscan:license_source',
                value: 'module LICENSE file',
              },
            ]
          : []),
        { name: 'heemalscan:source', value: 'go version -m' },
      ],
      license: module.license ?? '',
      hashes: [],
    })),
    ...npmPackages.map((pkg) => ({
      type: 'library',
      ecosystem: 'npm',
      name: pkg.name,
      version: pkg.version,
      purl: purl('npm', pkg.name, pkg.version),
      properties: [
        ...(pkg.resolved
          ? [{ name: 'heemalscan:resolved', value: pkg.resolved }]
          : []),
        ...(pkg.license
          ? [{ name: 'heemalscan:license', value: pkg.license }]
          : []),
        { name: 'heemalscan:dev', value: String(pkg.dev) },
        { name: 'heemalscan:optional', value: String(pkg.optional) },
        { name: 'heemalscan:source', value: 'package-lock.json' },
      ],
      license: pkg.license ?? '',
      hashes: pkg.hashes ?? [],
    })),
  ].sort((a, b) =>
    `${a.ecosystem}:${a.name}@${a.version}`.localeCompare(
      `${b.ecosystem}:${b.name}@${b.version}`,
    ),
  )
  const seed = JSON.stringify(
    components.map((item) => [item.purl, item.hashes, item.properties]),
  )
  const digest = createHash('sha256').update(seed).digest('hex')
  const mainPurl = purl('github', 'herayafpm/heemalscan', version)
  const metadataComponent = {
    type: 'application',
    'bom-ref': mainPurl,
    name: 'heemalscan',
    version,
    purl: mainPurl,
    licenses: [{ license: { id: 'Apache-2.0' } }],
    externalReferences: [
      {
        type: 'vcs',
        url: 'https://github.com/herayafpm/heemalscan',
      },
    ],
    properties: [
      ...(commit ? [{ name: 'heemalscan:commit', value: commit }] : []),
      { name: 'heemalscan:go_modules', value: String(goModules.length) },
      { name: 'heemalscan:npm_packages', value: String(npmPackages.length) },
    ],
  }
  const cdx = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${deterministicUuid(seed)}`,
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: 'application',
            name: 'heemalscan-sbom',
            version,
          },
        ],
      },
      component: metadataComponent,
    },
    components: components.map((component) => ({
      type: component.type,
      'bom-ref': component.purl,
      name: component.name,
      version: component.version,
      purl: component.purl,
      scope: 'required',
      ...(component.license
        ? {
            licenses: [
              /^[A-Za-z0-9.+-]+$/.test(component.license)
                ? { license: { id: component.license } }
                : { license: { name: component.license } },
            ],
          }
        : {}),
      ...(component.hashes.length > 0 ? { hashes: component.hashes } : {}),
      properties: component.properties,
    })),
  }

  const mainSpdx = 'SPDXRef-Package-heemalscan'
  const spdxPackages = [
    {
      SPDXID: mainSpdx,
      name: 'heemalscan',
      versionInfo: version,
      downloadLocation: 'NOASSERTION',
      filesAnalyzed: false,
      licenseConcluded: 'Apache-2.0',
      licenseDeclared: 'Apache-2.0',
      homepage: 'https://github.com/herayafpm/heemalscan',
      externalRefs: [
        {
          referenceCategory: 'PACKAGE-MANAGER',
          referenceType: 'purl',
          referenceLocator: mainPurl,
        },
      ],
    },
  ]
  const relationships = [
    {
      spdxElementId: 'SPDXRef-DOCUMENT',
      relationshipType: 'DESCRIBES',
      relatedSpdxElement: mainSpdx,
    },
  ]
  components.forEach((component, index) => {
    const id = `SPDXRef-Package-${component.ecosystem}-${index + 1}`
    spdxPackages.push({
      SPDXID: id,
      name: component.name,
      versionInfo: component.version,
      downloadLocation: 'NOASSERTION',
      filesAnalyzed: false,
      licenseConcluded: component.license || 'NOASSERTION',
      licenseDeclared: component.license || 'NOASSERTION',
      sourceInfo: component.properties
        .map((property) => `${property.name}=${property.value}`)
        .join('; '),
      externalRefs: [
        {
          referenceCategory: 'PACKAGE-MANAGER',
          referenceType: 'purl',
          referenceLocator: component.purl,
        },
      ],
    })
    relationships.push({
      spdxElementId: mainSpdx,
      relationshipType: 'DEPENDS_ON',
      relatedSpdxElement: id,
    })
  })
  const spdx = {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: `heemalscan-${version}`,
    documentNamespace: `https://github.com/herayafpm/heemalscan/sbom/${version}/${digest.slice(0, 16)}`,
    creationInfo: {
      created: timestamp,
      creators: ['Tool: heemalscan-sbom', 'Organization: Herayafpm'],
    },
    packages: spdxPackages,
    relationships,
  }
  return { cdx, spdx }
}

function argumentValue(args, name, fallback) {
  const index = args.indexOf(name)
  if (index < 0) return fallback
  if (index + 1 >= args.length) throw new Error(`${name} memerlukan nilai`)
  return args[index + 1]
}

function main(args) {
  const packageVersion = JSON.parse(
    readFileSync(join(root, 'package.json'), 'utf8'),
  ).version
  const version = argumentValue(args, '--version', packageVersion)
  const output = resolve(
    root,
    argumentValue(args, '--out', join('dist', 'sbom')),
  )
  const timestamp = argumentValue(
    args,
    '--timestamp',
    process.env.SOURCE_DATE_EPOCH
      ? new Date(Number(process.env.SOURCE_DATE_EPOCH) * 1000)
          .toISOString()
          .replace(/\.\d{3}Z$/, 'Z')
      : new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
  )
  const commit =
    spawnSync('git', ['rev-parse', '--verify', 'HEAD'], {
      cwd: root,
      encoding: 'utf8',
    }).stdout?.trim() ?? ''
  const optionIndexes = new Set()
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith('--')) {
      optionIndexes.add(i)
      optionIndexes.add(i + 1)
      i++
    }
  }
  const paths = args.filter((_, index) => !optionIndexes.has(index))
  if (paths.length === 0) {
    throw new Error('Gunakan: scripts/sbom.mjs --out DIR [--version V] PATH...')
  }
  const files = collectArtifacts(paths)
  if (files.length === 0) throw new Error('Tidak ada artefak yang ditemukan')
  const moduleLicenses = collectGoModuleLicenses()
  const goModules = collectGoDependencies(files).map((module) => ({
    ...module,
    license: moduleLicenses.get(`${module.name}@${module.version}`) ?? '',
  }))
  if (goModules.length === 0) {
    throw new Error('Tidak ada dependensi Go yang terbaca dari artefak')
  }
  const npmPackages = parseNpmLock(
    JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')),
    (key) => {
      try {
        return JSON.parse(readFileSync(join(root, key, 'package.json'), 'utf8'))
      } catch {
        return null
      }
    },
  )
  const { cdx, spdx } = buildDocuments({
    version,
    timestamp,
    commit,
    goModules,
    npmPackages,
  })
  mkdirSync(output, { recursive: true })
  const cdxPath = join(output, `heemalscan-${version}.cdx.json`)
  const spdxPath = join(output, `heemalscan-${version}.spdx.json`)
  writeFileSync(cdxPath, `${JSON.stringify(cdx, null, 2)}\n`)
  writeFileSync(spdxPath, `${JSON.stringify(spdx, null, 2)}\n`)
  console.log(
    JSON.stringify({
      version,
      artifacts: files.length,
      go_modules: goModules.length,
      npm_packages: npmPackages.length,
      cyclonedx: cdxPath,
      spdx: spdxPath,
    }),
  )
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href
) {
  try {
    main(process.argv.slice(2))
  } catch (error) {
    console.error(error instanceof Error ? error.message : error)
    process.exitCode = 1
  }
}
