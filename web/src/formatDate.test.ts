import assert from 'node:assert/strict'
import test from 'node:test'
import {
  formatDate,
  formatTime,
  getTimeZone,
  setTimeZone,
} from './formatDate.ts'

test('formatDate memakai Asia/Jakarta sebagai bawaan', () => {
  setTimeZone('Asia/Jakarta')
  assert.equal(getTimeZone(), 'Asia/Jakarta')
  assert.equal(formatDate('2026-12-26T10:00:00Z'), '26 Des 2026, 17.00.00 WIB')
  assert.equal(formatTime('2026-12-26T10:00:00Z'), '17.00.00 WIB')
})

test('formatDate mengikuti zona waktu yang dikonfigurasi', () => {
  setTimeZone('UTC')
  assert.equal(getTimeZone(), 'UTC')
  assert.equal(formatDate('2026-12-26T10:00:00Z'), '26 Des 2026, 10.00.00 UTC')
  assert.equal(formatTime('2026-12-26T10:00:00Z'), '10.00.00 UTC')
})

test('formatDate menolak zona waktu tidak valid dan tanggal rusak', () => {
  setTimeZone('America/New_York')
  assert.match(formatDate('2026-12-26T10:00:00Z'), /05\.00\.00 EST$/)
  setTimeZone('Mars/Olympus')
  assert.equal(getTimeZone(), 'Asia/Jakarta')
  assert.equal(formatDate('bukan tanggal'), '—')
  assert.equal(formatTime('bukan tanggal'), '—')
})
