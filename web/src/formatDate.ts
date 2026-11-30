const dateAndTime = new Intl.DateTimeFormat('id-ID', {
  dateStyle: 'medium',
  timeStyle: 'medium',
  timeZone: 'Asia/Jakarta',
})

export function formatDate(value: string) {
  const timestamp = new Date(value)
  return Number.isFinite(timestamp.getTime())
    ? `${dateAndTime.format(timestamp)} WIB`
    : '—'
}
