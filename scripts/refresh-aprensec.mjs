#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')

export function catalogVersionFromDate(value) {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value ?? '')
  if (!match) return ''
  return `${match[1]}.${Number(match[2])}.${Number(match[3])}`
}

export function catalogSerialFromDate(value) {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value ?? '')
  if (!match) return 0
  return Number(`${match[1]}${match[2]}${match[3]}`)
}

export function deriveCatalogDefaults(listedMax, now = new Date()) {
  const date = /^\d{4}-\d{2}-\d{2}$/.test(listedMax ?? '')
    ? listedMax
    : now.toISOString().slice(0, 10)
  return {
    version: catalogVersionFromDate(date),
    serial: catalogSerialFromDate(date),
  }
}

function argumentValue(argv, name) {
  const values = []
  for (let index = 0; index < argv.length; index++) {
    if (argv[index] !== name) continue
    if (index + 1 >= argv.length) throw new Error(`${name} memerlukan nilai`)
    values.push(argv[index + 1])
    index++
  }
  if (values.length > 1) throw new Error(`${name} diberikan lebih dari sekali`)
  return values[0]
}

function knownArguments(argv) {
  const supported = new Set([
    '--out',
    '--package',
    '--private-key',
    '--public-key',
    '--key-id',
    '--minimum-engine',
    '--version',
    '--serial',
    '--url',
  ])
  for (let index = 0; index < argv.length; index += 2) {
    if (!supported.has(argv[index])) {
      throw new Error(`Argumen tidak dikenal: ${argv[index]}`)
    }
  }
}

function run(command, args) {
  const result = spawnSync(command, args, {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  })
  if (result.error) throw result.error
  if (result.status !== 0) {
    throw new Error(
      `${command} ${args[0] ?? ''} gagal (${result.status}): ${(result.stderr ?? '').trim()}`,
    )
  }
  return result.stdout
}

function jsonOutput(output, label) {
  try {
    return JSON.parse(output)
  } catch (error) {
    throw new Error(`Keluaran JSON ${label} tidak valid: ${error.message}`, {
      cause: error,
    })
  }
}

function sha256File(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex')
}

export function runRefresh(argv) {
  knownArguments(argv)
  const outValue = argumentValue(argv, '--out')
  if (!outValue) throw new Error('Gunakan --out DIREKTORI')
  const out = resolve(outValue)
  const packageBinary = resolve(
    argumentValue(argv, '--package') ??
      process.env.HEEMALSCAN_UPDATE_PACKAGE ??
      join(root, 'dist', 'issuer', 'linux-amd64', 'heemalscan-update-package'),
  )
  if (!existsSync(packageBinary)) {
    throw new Error(`Binary update-package tidak ditemukan: ${packageBinary}`)
  }
  const privateKeyValue =
    argumentValue(argv, '--private-key') ??
    process.env.HEEMALSCAN_UPDATE_SIGNING_KEY ??
    ''
  const privateKey = privateKeyValue ? resolve(privateKeyValue) : ''
  if (privateKey && !existsSync(privateKey)) {
    throw new Error(`Private key tidak ditemukan: ${privateKey}`)
  }
  const publicKeyValue =
    argumentValue(argv, '--public-key') ??
    process.env.HEEMALSCAN_UPDATE_PUBLIC_KEY ??
    ''
  const publicKey = publicKeyValue ? resolve(publicKeyValue) : ''
  if (publicKey && !existsSync(publicKey)) {
    throw new Error(`Public key tidak ditemukan: ${publicKey}`)
  }
  const keyId =
    argumentValue(argv, '--key-id') ??
    process.env.HEEMALSCAN_UPDATE_KEY_ID ??
    'update-1'
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(keyId)) {
    throw new Error(`Key ID tidak valid: ${keyId}`)
  }
  const packageVersion = JSON.parse(
    readFileSync(join(root, 'package.json'), 'utf8'),
  ).version
  const minimumEngine =
    argumentValue(argv, '--minimum-engine') ??
    process.env.HEEMALSCAN_MINIMUM_ENGINE ??
    packageVersion
  const url = argumentValue(argv, '--url')
  mkdirSync(out, { recursive: true })
  const registry = join(out, 'aprensec.hsreg')
  const catalog = join(out, 'malware-hashes.txt')
  const packagePath = join(out, 'malware-hashes.hsupdate')
  const metadataPath = join(out, 'aprensec-catalog.json')
  const publicKeyOut = join(out, `heemalscan-${keyId}.pem`)

  const fetchArgs = ['catalog', 'fetch', '--registry', registry]
  if (url) fetchArgs.push('--url', url)
  const fetched = jsonOutput(run(packageBinary, fetchArgs), 'catalog fetch')
  const defaults = deriveCatalogDefaults(fetched.listed_max)
  const versionValue =
    argumentValue(argv, '--version') ??
    process.env.HEEMALSCAN_CATALOG_VERSION ??
    defaults.version
  const serialValue =
    argumentValue(argv, '--serial') ??
    process.env.HEEMALSCAN_CATALOG_SERIAL ??
    String(defaults.serial)
  if (!/^[0-9]+$/.test(serialValue)) {
    throw new Error(`Serial katalog tidak valid: ${serialValue}`)
  }
  const serial = Number(serialValue)
  if (!Number.isSafeInteger(serial) || serial < 1) {
    throw new Error(`Serial katalog di luar jangkauan: ${serialValue}`)
  }

  rmSync(catalog, { force: true })
  const summary = jsonOutput(
    run(packageBinary, [
      'catalog',
      'build',
      '--version',
      versionValue,
      '--out',
      catalog,
      registry,
    ]),
    'catalog build',
  )

  let signed = false
  let manifest = null
  let publicKeyFile = ''
  rmSync(packagePath, { force: true })
  rmSync(publicKeyOut, { force: true })
  if (privateKey) {
    if (publicKey) {
      writeFileSync(publicKeyOut, readFileSync(publicKey), { mode: 0o644 })
    } else {
      run('openssl', [
        'pkey',
        '-in',
        privateKey,
        '-pubout',
        '-out',
        publicKeyOut,
      ])
    }
    publicKeyFile = `heemalscan-${keyId}.pem`
    const releasedAt =
      process.env.HEEMALSCAN_RELEASED_AT ||
      new Date().toISOString().replace(/\.\d{3}Z$/, 'Z')
    run(packageBinary, [
      'pack',
      '--kind',
      'signatures',
      '--channel',
      'malware-hashes',
      '--version',
      versionValue,
      '--serial',
      String(serial),
      '--released-at',
      releasedAt,
      '--minimum-engine',
      minimumEngine,
      '--provenance',
      'aprensec/CC0-1.0',
      '--key-id',
      keyId,
      '--private-key',
      privateKey,
      '--payload',
      catalog,
      '--out',
      packagePath,
    ])
    manifest = jsonOutput(
      run(packageBinary, [
        'verify',
        '--package',
        packagePath,
        '--trust',
        `${keyId}=${publicKeyOut}`,
        '--engine',
        minimumEngine,
      ]),
      'verify',
    )
    signed = true
  }

  const metadata = {
    schema: 1,
    feed: fetched.feed ?? 'aprensec',
    license: fetched.license,
    feed_url: fetched.url,
    feed_sha256: fetched.sha256,
    feed_entries: fetched.entries,
    feed_listed_max: fetched.listed_max ?? '',
    added: fetched.added,
    skipped: fetched.skipped,
    catalog_entries: summary.entries,
    by_source: summary.by_source,
    overridden: summary.overridden,
    catalog_version: versionValue,
    catalog_serial: serial,
    minimum_engine: minimumEngine,
    released_at: manifest?.released_at ?? '',
    key_id: signed ? keyId : '',
    signed,
    files: {
      catalog: 'malware-hashes.txt',
      catalog_sha256: sha256File(catalog),
      ...(signed
        ? {
            package: 'malware-hashes.hsupdate',
            package_sha256: sha256File(packagePath),
            public_key: publicKeyFile,
          }
        : {}),
    },
  }
  writeFileSync(metadataPath, `${JSON.stringify(metadata, null, 2)}\n`)
  return metadata
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href
) {
  try {
    const metadata = runRefresh(process.argv.slice(2))
    console.log(JSON.stringify(metadata))
  } catch (error) {
    console.error(error instanceof Error ? error.message : error)
    process.exitCode = 1
  }
}
