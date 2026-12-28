import assert from 'node:assert/strict'
import test from 'node:test'
import { parseControl, releaseText } from './apt-repo.mjs'

test('parseControl reads Debian control stanzas', () => {
  const fields = parseControl(
    [
      'Package: heemalscan-server',
      'Version: 0.3.0',
      'Description: first line',
      ' second line',
      '',
    ].join('\n'),
  )
  assert.equal(fields.Package, 'heemalscan-server')
  assert.equal(fields.Version, '0.3.0')
  assert.equal(fields.Description, 'first line\n second line')
})

test('releaseText renders signed repository checksums', () => {
  const text = releaseText({
    date: 'Mon, 28 Dec 2026 00:00:00 GMT',
    files: [
      {
        name: 'main/binary-amd64/Packages',
        size: 123,
        md5: 'a'.repeat(32),
        sha1: 'b'.repeat(40),
        sha256: 'c'.repeat(64),
      },
    ],
  })
  assert.match(text, /^Origin: HeemalScan$/m)
  assert.match(text, /^Architectures: amd64 arm64$/m)
  assert.match(text, /^MD5Sum:\n a{32} +123 main\/binary-amd64\/Packages$/m)
  assert.match(text, /^SHA256:\n c{64} +123 main\/binary-amd64\/Packages$/m)
})
