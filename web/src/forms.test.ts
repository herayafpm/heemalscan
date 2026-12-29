import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { test } from 'node:test'

function openingTags(source: string, name: 'input' | 'textarea'): string[] {
  const tags: string[] = []
  const prefix = '<' + name
  let index = 0
  while ((index = source.indexOf(prefix, index)) >= 0) {
    const next = source[index + prefix.length] ?? ''
    if (!/[\s/>]/.test(next)) {
      index += prefix.length
      continue
    }
    let cursor = index + prefix.length
    let depth = 0
    let quote = ''
    while (cursor < source.length) {
      const char = source[cursor]
      if (quote) {
        if (char === quote && source[cursor - 1] !== '\\') quote = ''
      } else if (char === '"' || char === "'" || char === '`') {
        quote = char
      } else if (char === '{') {
        depth += 1
      } else if (char === '}') {
        depth -= 1
      } else if (char === '>' && depth === 0) {
        tags.push(source.slice(index, cursor + 1))
        cursor += 1
        break
      }
      cursor += 1
    }
    index = cursor
  }
  return tags
}

test('semua input dan textarea teks memiliki placeholder', () => {
  const directory = new URL('./', import.meta.url)
  const failures: string[] = []
  for (const file of readdirSync(directory)) {
    if (!file.endsWith('.tsx')) continue
    const source = readFileSync(new URL(file, directory), 'utf8')
    for (const name of ['input', 'textarea'] as const) {
      for (const tag of openingTags(source, name)) {
        if (name === 'input' && /\btype="checkbox"/.test(tag)) continue
        if (!/\bplaceholder=/.test(tag)) {
          failures.push(`${file}: ${tag.replace(/\s+/g, ' ').slice(0, 120)}`)
        }
      }
    }
  }
  assert.deepEqual(failures, [])
})
