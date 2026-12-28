import assert from 'node:assert/strict'
import test from 'node:test'
import {
  catalogSerialFromDate,
  catalogVersionFromDate,
  deriveCatalogDefaults,
} from './refresh-aprensec.mjs'

test('catalogVersionFromDate creates SemVer-compatible date versions', () => {
  assert.equal(catalogVersionFromDate('2026-12-28'), '2026.12.28')
  assert.equal(catalogVersionFromDate('2027-01-05'), '2027.1.5')
  assert.equal(catalogVersionFromDate('invalid'), '')
})

test('catalogSerialFromDate returns a numeric date serial', () => {
  assert.equal(catalogSerialFromDate('2026-12-28'), 20261228)
  assert.equal(catalogSerialFromDate('2027-01-05'), 20270105)
  assert.equal(catalogSerialFromDate(''), 0)
})

test('deriveCatalogDefaults falls back to current UTC date', () => {
  const now = new Date('2027-02-03T04:05:06Z')
  assert.deepEqual(deriveCatalogDefaults('2026-12-28', now), {
    version: '2026.12.28',
    serial: 20261228,
  })
  assert.deepEqual(deriveCatalogDefaults('', now), {
    version: '2027.2.3',
    serial: 20270203,
  })
  assert.deepEqual(deriveCatalogDefaults('bukan-tanggal', now), {
    version: '2027.2.3',
    serial: 20270203,
  })
})
