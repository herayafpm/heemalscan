import { readFileSync, readdirSync, statSync } from 'node:fs'
import { basename, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import Ajv from 'ajv'

const schemaRoot = new URL('./schemas/', import.meta.url)

function schemaPath(name) {
  const directory = name.endsWith('spdx-2.3.schema.json')
    ? 'spdx/'
    : 'cyclonedx/'
  return new URL(`${directory}${name}`, schemaRoot)
}

export function createValidators() {
  const ajv = new Ajv({
    allErrors: true,
    schemaId: 'auto',
    unknownFormats: 'ignore',
    logger: false,
  })
  for (const name of [
    'spdx.schema.json',
    'jsf-0.82.schema.json',
    'bom-1.5.schema.json',
    'spdx-2.3.schema.json',
  ]) {
    ajv.addSchema(JSON.parse(readFileSync(schemaPath(name), 'utf8')), name)
  }
  return {
    cdx: ajv.getSchema('bom-1.5.schema.json'),
    spdx: ajv.getSchema('spdx-2.3.schema.json'),
  }
}

export function validateDocument(document, validators = createValidators()) {
  if (document?.bomFormat === 'CycloneDX') {
    const ok = validators.cdx(document)
    return { kind: 'CycloneDX', ok, errors: ok ? [] : validators.cdx.errors }
  }
  if (typeof document?.spdxVersion === 'string') {
    const ok = validators.spdx(document)
    return { kind: 'SPDX', ok, errors: ok ? [] : validators.spdx.errors }
  }
  return {
    kind: 'unknown',
    ok: false,
    errors: [{ message: 'Dokumen bukan CycloneDX atau SPDX.' }],
  }
}

function expandInputs(inputs) {
  const files = []
  for (const input of inputs) {
    if (statSync(input).isDirectory()) {
      for (const name of readdirSync(input).sort()) {
        if (name.endsWith('.cdx.json') || name.endsWith('.spdx.json')) {
          files.push(join(input, name))
        }
      }
    } else {
      files.push(input)
    }
  }
  return files
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const inputs = process.argv.slice(2)
  if (inputs.length === 0) {
    console.error(
      'Gunakan: node scripts/validate-sbom.mjs FILE_ATAU_DIREKTORI_SBOM...',
    )
    process.exit(2)
  }
  const files = expandInputs(inputs)
  if (files.length === 0) {
    console.error('Tidak ada dokumen SBOM yang ditemukan.')
    process.exit(1)
  }
  const validators = createValidators()
  let failed = 0
  for (const file of files) {
    const result = validateDocument(
      JSON.parse(readFileSync(file, 'utf8')),
      validators,
    )
    if (result.ok) {
      console.log(`OK ${basename(file)} (${result.kind})`)
    } else {
      failed += 1
      console.error(`GAGAL ${basename(file)} (${result.kind})`)
      for (const error of (result.errors ?? []).slice(0, 10)) {
        console.error(
          `  ${error.instancePath || '/'} ${error.message ?? ''}`.trimEnd(),
        )
      }
    }
  }
  if (failed > 0) {
    console.error(`${failed} dari ${files.length} dokumen SBOM tidak valid.`)
    process.exit(1)
  }
}
