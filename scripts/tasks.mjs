import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const npmCLI = process.env.npm_execpath
const task = process.argv[2]
const components = [
  'server',
  'worker',
  'agent',
  'quarantine',
  'advisory',
  'backup',
  'upgrade',
]
const goPackages = ['./cmd/...', './config', './internal/...', './web']
const formatFiles = [
  'web/src',
  'web/index.html',
  'web/public',
  'web/*.json',
  'web/vite.config.ts',
  'scripts',
  '*.mjs',
  'package.json',
  '.prettierrc.json',
  '.github/workflows',
  'api/openapi.json',
  'internal/detect/*.json',
]

function run(command, args, extra = {}) {
  const result = spawnSync(command, args, {
    cwd: root,
    stdio: 'inherit',
    ...extra,
  })
  if (result.error) throw result.error
  if (result.status !== 0)
    throw new Error(`${command} failed (${result.status ?? result.signal})`)
}

function npm(args) {
  if (!npmCLI)
    throw new Error(
      'Jalankan melalui npm run agar npm CLI dapat ditemukan secara portabel.',
    )
  run(process.execPath, [npmCLI, ...args])
}

function goFiles(directory = root) {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    if (['.git', 'node_modules', 'dist', '.cache'].includes(entry.name))
      return []
    const full = join(directory, entry.name)
    if (entry.isDirectory()) return goFiles(full)
    return entry.name.endsWith('.go') ? [full] : []
  })
}

function ensureDashboard() {
  if (!existsSync(join(root, 'web/dist/index.html'))) npm(['run', 'build:web'])
}

function format(check) {
  const files = goFiles()
  if (check) {
    const result = spawnSync('gofmt', ['-l', ...files], {
      cwd: root,
      encoding: 'utf8',
    })
    if (result.error) throw result.error
    if (result.status !== 0 || result.stdout.trim())
      throw new Error(
        `Go formatting required:\n${result.stdout}${result.stderr}`,
      )
  } else {
    run('gofmt', ['-w', ...files])
  }
  npm(['exec', '--', 'prettier', check ? '--check' : '--write', ...formatFiles])
}

function lint() {
  ensureDashboard()
  run('go', ['vet', ...goPackages])
  npm(['exec', '--', 'eslint', '.'])
  npm(['run', 'typecheck', '--workspace', '@heemalscan/web'])
}

function buildGo(linux, issuer = false, arch = 'amd64') {
  const env = { ...process.env, CGO_ENABLED: '0' }
  if (linux) {
    env.GOOS = 'linux'
    env.GOARCH = arch
  } else {
    delete env.GOOS
    delete env.GOARCH
  }
  const platform = linux
    ? `linux-${arch}`
    : `${process.platform}-${process.arch}`
  const outputDir = issuer
    ? join(root, 'dist', 'issuer', platform)
    : join(root, 'dist', platform)
  mkdirSync(outputDir, { recursive: true })
  const commitResult = spawnSync('git', ['rev-parse', '--verify', 'HEAD'], {
    cwd: root,
    encoding: 'utf8',
  })
  const commit =
    commitResult.status === 0 ? commitResult.stdout.trim() : 'uncommitted'
  const version = JSON.parse(
    readFileSync(join(root, 'package.json'), 'utf8'),
  ).version
  const hashes = []
  const binaries = issuer
    ? ['license-issuer', 'license-service', 'update-package']
    : components
  for (const component of binaries) {
    const name = `heemalscan-${component}${!linux && process.platform === 'win32' ? '.exe' : ''}`
    const output = join(outputDir, name)
    run(
      'go',
      [
        'build',
        '-trimpath',
        '-ldflags',
        `-s -w -X github.com/herayafpm/heemalscan/internal/buildinfo.Version=${version} -X github.com/herayafpm/heemalscan/internal/buildinfo.Commit=${commit}`,
        '-o',
        output,
        `./cmd/${component}`,
      ],
      { env },
    )
    hashes.push(
      `${createHash('sha256').update(readFileSync(output)).digest('hex')}  ${name}`,
    )
  }
  const notices = buildNotices(env, binaries)
  writeFileSync(join(outputDir, 'THIRD-PARTY-NOTICES.txt'), notices)
  hashes.push(
    `${createHash('sha256').update(notices).digest('hex')}  THIRD-PARTY-NOTICES.txt`,
  )
  writeFileSync(join(outputDir, 'SHA256SUMS'), `${hashes.join('\n')}\n`)
  console.log(`Build selesai: ${outputDir}`)
}

function buildNotices(env, binaries) {
  const template =
    '{{with .Module}}{{if not .Main}}{{printf "%s\\t%s\\t%s" .Path .Version .Dir}}{{end}}{{end}}'
  const result = spawnSync(
    'go',
    [
      'list',
      '-deps',
      '-f',
      template,
      ...binaries.map((name) => `./cmd/${name}`),
    ],
    { cwd: root, env, encoding: 'utf8' },
  )
  if (result.error) throw result.error
  if (result.status !== 0)
    throw new Error('Tidak dapat membaca lisensi dependency Go.')
  const modules = [
    ...new Set(result.stdout.split(/\r?\n/).filter(Boolean)),
  ].sort()
  const goNotices = modules.map((line) => {
    const [name, version, directory] = line.split('\t')
    return `${name} ${version}\n\n${readFileSync(join(directory, 'LICENSE'), 'utf8').trim()}`
  })
  const base = readFileSync(
    join(root, 'THIRD-PARTY-NOTICES.txt'),
    'utf8',
  ).trim()
  return [base, ...goNotices, ''].join('\n\n')
}

try {
  switch (task) {
    case 'format':
      format(false)
      break
    case 'format-check':
      format(true)
      break
    case 'lint':
      lint()
      break
    case 'build':
      npm(['run', 'build:web'])
      buildGo(false)
      break
    case 'build-linux':
      npm(['run', 'build:web'])
      buildGo(true)
      break
    case 'build-linux-arm64':
      npm(['run', 'build:web'])
      buildGo(true, false, 'arm64')
      break
    case 'build-issuer':
      buildGo(false, true)
      break
    case 'build-issuer-linux':
      buildGo(true, true)
      break
    case 'build-issuer-linux-arm64':
      buildGo(true, true, 'arm64')
      break
    case 'test':
      ensureDashboard()
      run('go', ['test', ...goPackages])
      npm(['run', 'test', '--workspace', '@heemalscan/web'])
      run(process.execPath, [
        '--test',
        'scripts/sbom.test.mjs',
        'scripts/sbom-schema.test.mjs',
        'scripts/refresh-aprensec.test.mjs',
        'scripts/apt-repo.test.mjs',
      ])
      break
    case 'check':
      npm(['run', 'api:check'])
      npm(['run', 'build:web'])
      format(true)
      lint()
      run('go', ['test', ...goPackages])
      npm(['run', 'test', '--workspace', '@heemalscan/web'])
      run(process.execPath, [
        '--test',
        'scripts/sbom.test.mjs',
        'scripts/sbom-schema.test.mjs',
        'scripts/refresh-aprensec.test.mjs',
        'scripts/apt-repo.test.mjs',
      ])
      buildGo(false)
      run(process.execPath, ['scripts/smoke.mjs'])
      break
    default:
      throw new Error(`Task tidak dikenal: ${task}`)
  }
} catch (error) {
  console.error(error instanceof Error ? error.message : error)
  process.exitCode = 1
}
