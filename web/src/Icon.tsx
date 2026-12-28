export type IconName =
  | 'shield'
  | 'grid'
  | 'server'
  | 'scan'
  | 'box'
  | 'key'
  | 'settings'
  | 'refresh'
  | 'check'
  | 'clock'

const paths: Record<IconName, string> = {
  shield: 'M12 3 20 6v6c0 5-8 9-8 9s-8-4-8-9V6z M8 12h8 M12 8v8',
  grid: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  server: 'M4 3h16v7H4z M4 14h16v7H4z M7 6h1 M7 17h1 M12 6h5 M12 17h5',
  scan: 'M8 3H3v5 M16 3h5v5 M21 16v5h-5 M8 21H3v-5 M3 12h18 M8 8h8v8H8z',
  box: 'm3 7 9-4 9 4v10l-9 4-9-4z M3 7l9 4 9-4 M12 11v10',
  key: 'M14 14a6 6 0 1 0-4-4L3 17v4h4v-3h3z M16 7h.01',
  settings: 'M4 7h16 M4 17h16 M8 4v6 M16 14v6',
  refresh:
    'M20 7v5h-5 M4 17v-5h5 M6 7a7 7 0 0 1 12-2l2 3 M4 16l2 3a7 7 0 0 0 12-2',
  check: 'm5 12 4 4L19 6',
  clock: 'M12 8v5l3 2 M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0',
}

export function Icon({
  name,
  className = '',
}: {
  name: IconName
  className?: string
}) {
  return (
    <svg
      className={`icon ${className}`}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={paths[name]} />
    </svg>
  )
}
