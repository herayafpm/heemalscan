const defaultTimeZone = 'Asia/Jakarta'

function dateFormatter(timeZone: string) {
  return new Intl.DateTimeFormat('id-ID', {
    dateStyle: 'medium',
    timeStyle: 'long',
    timeZone,
  })
}

function timeFormatter(timeZone: string) {
  return new Intl.DateTimeFormat('id-ID', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    timeZone,
    timeZoneName: 'short',
  })
}

let currentTimeZone = defaultTimeZone
let formatDateTime = dateFormatter(defaultTimeZone)
let formatDateTimeOnly = timeFormatter(defaultTimeZone)

export function setTimeZone(value: string) {
  try {
    const nextDate = dateFormatter(value)
    const nextTime = timeFormatter(value)
    currentTimeZone = value
    formatDateTime = nextDate
    formatDateTimeOnly = nextTime
  } catch {
    currentTimeZone = defaultTimeZone
    formatDateTime = dateFormatter(defaultTimeZone)
    formatDateTimeOnly = timeFormatter(defaultTimeZone)
  }
}

export function getTimeZone() {
  return currentTimeZone
}

export function formatDate(value: string) {
  const timestamp = new Date(value)
  return Number.isFinite(timestamp.getTime())
    ? formatDateTime.format(timestamp)
    : '—'
}

export function formatTime(value: string) {
  const timestamp = new Date(value)
  return Number.isFinite(timestamp.getTime())
    ? formatDateTimeOnly.format(timestamp)
    : '—'
}

if (typeof document !== 'undefined') {
  const configured = document
    .querySelector('meta[name="heemalscan-timezone"]')
    ?.getAttribute('content')
  setTimeZone(configured || defaultTimeZone)
}
