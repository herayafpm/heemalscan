import assert from 'node:assert/strict'
import { readFile, writeFile } from 'node:fs/promises'
import openapiTS, { astToString } from 'openapi-typescript'

const spec = new URL('../api/openapi.json', import.meta.url)
const output = new URL('../web/src/api/schema.generated.ts', import.meta.url)
const generated = astToString(await openapiTS(spec, { alphabetize: true }))
const banner =
  '// Dihasilkan dari api/openapi.json oleh npm run api:generate.\n'
const content = banner + generated
if (process.argv.includes('--check')) {
  const existing = await readFile(output, 'utf8')
  assert.equal(
    existing.replaceAll('\r\n', '\n'),
    content,
    'Jalankan npm run api:generate untuk memperbarui tipe API.',
  )
} else {
  await writeFile(output, content, 'utf8')
}
