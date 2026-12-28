#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { createHash } from 'node:crypto'
import { basename, dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { readFileSync } from 'node:fs'
import { gzipSync } from 'node:zlib'

function hashFile(path, algorithm) {
  return createHash(algorithm).update(readFileSync(path)).digest('hex')
}

export function parseControl(text) {
  const fields = {}
  let current = ''
  for (const line of text.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && current) {
      fields[current] += `\n${line}`
      continue
    }
    const match = /^([A-Za-z0-9-]+):\s?(.*)$/.exec(line)
    if (!match) continue
    current = match[1]
    fields[current] = match[2]
  }
  return fields
}

export function releaseText({ date, files }) {
  const blocks = { MD5Sum: [], SHA1: [], SHA256: [] }
  for (const file of files) {
    blocks.MD5Sum.push(
      ` ${file.md5} ${String(file.size).padStart(15)} ${file.name}`,
    )
    blocks.SHA1.push(
      ` ${file.sha1} ${String(file.size).padStart(15)} ${file.name}`,
    )
    blocks.SHA256.push(
      ` ${file.sha256} ${String(file.size).padStart(15)} ${file.name}`,
    )
  }
  return [
    'Origin: HeemalScan',
    'Label: HeemalScan',
    'Suite: stable',
    'Codename: stable',
    'Architectures: amd64 arm64',
    'Components: main',
    'Description: HeemalScan packages',
    `Date: ${date}`,
    'MD5Sum:',
    ...blocks.MD5Sum,
    'SHA1:',
    ...blocks.SHA1,
    'SHA256:',
    ...blocks.SHA256,
    '',
  ].join('\n')
}

function collectDebs(paths) {
  const debs = []
  for (const path of paths) {
    const info = statSync(path)
    if (info.isDirectory()) {
      for (const entry of readdirSync(path).sort()) {
        if (entry.endsWith('.deb')) debs.push(join(path, entry))
      }
    } else if (path.endsWith('.deb')) {
      debs.push(path)
    }
  }
  return [...new Set(debs)].sort()
}

function argumentValues(argv, name) {
  const values = []
  for (let index = 0; index < argv.length; index++) {
    if (argv[index] === name) {
      if (index + 1 >= argv.length) throw new Error(`${name} memerlukan nilai`)
      values.push(argv[++index])
    }
  }
  return values
}

function singleArgument(argv, name) {
  const values = argumentValues(argv, name)
  if (values.length > 1) throw new Error(`${name} diberikan lebih dari sekali`)
  return values[0]
}

function main(argv) {
  const outValue = singleArgument(argv, '--out')
  if (!outValue) {
    throw new Error(
      'Gunakan: scripts/apt-repo.mjs --out DIR [--gpg-home DIR] DEB...',
    )
  }
  const gpgHome = singleArgument(argv, '--gpg-home')
  const inputPaths = argv.filter((value, index) => {
    if (value.startsWith('--')) return false
    if (index > 0 && argv[index - 1].startsWith('--')) return false
    return true
  })
  if (inputPaths.length === 0) throw new Error('Tidak ada berkas .deb')
  const debs = collectDebs(inputPaths.map((path) => resolve(path)))
  if (debs.length === 0) throw new Error('Tidak ada paket .deb yang ditemukan')
  const out = resolve(outValue)
  rmSync(out, { recursive: true, force: true })
  const dist = join(out, 'dists', 'stable')
  const stanzas = { amd64: [], arm64: [] }
  for (const deb of debs) {
    const result = spawnSync('dpkg-deb', ['-f', deb], { encoding: 'utf8' })
    if (result.error) throw result.error
    if (result.status !== 0) {
      throw new Error(`dpkg-deb gagal membaca ${deb}: ${result.stderr}`)
    }
    const fields = parseControl(result.stdout)
    const pkg = fields.Package
    const version = fields.Version
    const arch = fields.Architecture
    if (!pkg || !version || !stanzas[arch]) {
      throw new Error(
        `Paket ${basename(deb)} tidak memiliki Package/Version/Architecture yang didukung`,
      )
    }
    const filename = basename(deb)
    const pool = join('pool', 'main', pkg[0], pkg, filename)
    const target = join(out, pool)
    mkdirSync(dirname(target), { recursive: true })
    copyFileSync(deb, target)
    const control = result.stdout.trim().replace(/\r\n/g, '\n')
    stanzas[arch].push(
      [
        control,
        `Filename: ${pool.replaceAll('\\', '/')}`,
        `Size: ${statSync(target).size}`,
        `MD5sum: ${hashFile(target, 'md5')}`,
        `SHA1: ${hashFile(target, 'sha1')}`,
        `SHA256: ${hashFile(target, 'sha256')}`,
      ].join('\n'),
    )
  }
  const releaseFiles = []
  for (const arch of ['amd64', 'arm64']) {
    const dir = join(dist, 'main', `binary-${arch}`)
    mkdirSync(dir, { recursive: true })
    const text = `${stanzas[arch].sort().join('\n\n')}\n`
    const packages = join(dir, 'Packages')
    writeFileSync(packages, text)
    const gz = gzipSync(Buffer.from(text), { level: 9 })
    writeFileSync(join(dir, 'Packages.gz'), gz)
    for (const [name, path] of [
      [`main/binary-${arch}/Packages`, packages],
      [`main/binary-${arch}/Packages.gz`, join(dir, 'Packages.gz')],
    ]) {
      releaseFiles.push({
        name,
        size: statSync(path).size,
        md5: hashFile(path, 'md5'),
        sha1: hashFile(path, 'sha1'),
        sha256: hashFile(path, 'sha256'),
      })
    }
  }
  const release = join(dist, 'Release')
  writeFileSync(
    release,
    releaseText({ date: new Date().toUTCString(), files: releaseFiles }),
  )
  if (gpgHome) {
    const env = { ...process.env, GNUPGHOME: resolve(gpgHome) }
    for (const args of [
      [
        '--batch',
        '--yes',
        '--pinentry-mode',
        'loopback',
        '--passphrase',
        '',
        '--digest-algo',
        'SHA256',
        '--clearsign',
        '--output',
        join(dist, 'InRelease'),
        release,
      ],
      [
        '--batch',
        '--yes',
        '--pinentry-mode',
        'loopback',
        '--passphrase',
        '',
        '--digest-algo',
        'SHA256',
        '--armor',
        '--detach-sign',
        '--output',
        join(dist, 'Release.gpg'),
        release,
      ],
    ]) {
      const result = spawnSync('gpg', args, { env, encoding: 'utf8' })
      if (result.error) throw result.error
      if (result.status !== 0) {
        throw new Error(`gpg gagal menandatangani Release: ${result.stderr}`)
      }
    }
  }
  writeFileSync(join(out, '.nojekyll'), '')
  console.log(
    JSON.stringify({
      output: out,
      packages: debs.length,
      amd64: stanzas.amd64.length,
      arm64: stanzas.arm64.length,
      signed: Boolean(gpgHome),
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
