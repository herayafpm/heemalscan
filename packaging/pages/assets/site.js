const translations = {
  id: {
    'meta.title': 'HeemalScan — Keamanan file dan server self-hosted',
    'meta.description':
      'HeemalScan adalah platform keamanan self-hosted untuk memindai file dan proyek, mengelola kerentanan, mengkarantina malware, dan menjaga bukti tetap di infrastruktur Anda.',
    'a11y.skip': 'Lewati ke konten',
    'nav.aria': 'Navigasi utama',
    'nav.features': 'Fitur',
    'nav.screens': 'Tampilan',
    'nav.architecture': 'Arsitektur',
    'nav.install': 'Pasang',
    'nav.catalog': 'Katalog Hash',
    'nav.integrity': 'Integritas',
    'nav.github': 'GitHub',
    'nav.menu': 'Buka menu',
    'lang.aria': 'Ganti ke Bahasa Inggris',
    'hero.badge': 'Open source · Apache-2.0 · v0.11.0',
    'hero.titleA': 'Keamanan file dan server',
    'hero.titleB': 'yang tetap di bawah kendali Anda.',
    'hero.lead':
      'HeemalScan memindai kode proyek, mengelola kerentanan, mengkarantina malware, dan menjaga bukti — semuanya di infrastruktur Anda sendiri, dengan agent Linux yang terisolasi dan pembaruan bertanda tangan.',
    'hero.ctaRelease': 'Unduh rilis terbaru',
    'hero.ctaInstall': 'Pasang via APT',
    'hero.fact1': 'Self-hosted: source code tidak meninggalkan host',
    'hero.fact2':
      'Agent Linux dengan mTLS, SQLite spool, dan worker terisolasi',
    'hero.fact3': 'Rilis bertanda tangan Sigstore, SBOM, dan katalog hash CC0',
    'hero.floatA.title': 'Katalog hash bertanda tangan',
    'hero.floatA.text': 'Hash exact-match dengan bukti SHA-256',
    'hero.floatB.title': 'Agent terisolasi',
    'hero.floatB.text': 'mTLS · Landlock · seccomp · cgroup v2',
    'shot.zoom': 'Perbesar',
    'trust.1.title': 'Local-first',
    'trust.1.text': 'Hanya bukti minimum yang dikirim ke pusat.',
    'trust.2.title': 'Worker terisolasi',
    'trust.2.text': 'UID/GID khusus, Landlock, seccomp, cgroup v2.',
    'trust.3.title': 'Komunikasi mTLS',
    'trust.3.text': 'Agent keluar saja dengan sertifikat per instalasi.',
    'trust.4.title': 'Open source',
    'trust.4.text': 'Apache-2.0, dapat diaudit dan di-host sendiri.',
    'features.kicker': 'Kemampuan inti',
    'features.title': 'Satu ruang kerja untuk keamanan file dan server',
    'features.lead':
      'Dari pemindaian file hingga respons, semuanya dirancang agar operator tetap memegang kendali.',
    'features.1.title': 'Deteksi berlapis',
    'features.1.text':
      'Aturan heuristik untuk PHP, JavaScript/TypeScript, dan Python, deteksi secret, inspeksi arsip, serta katalog hash exact-match.',
    'features.2.title': 'Karantina dengan bukti',
    'features.2.text':
      'Pindahkan file berisiko ke karantina, pulihkan atau hapus dengan jejak audit, whitelist, dan kuota per target.',
    'features.3.title': 'Inventaris & kerentanan',
    'features.3.text':
      'Kenali dependency, runtime, dan paket sistem, lalu cocokkan dengan advisori OSV dan OVAL Ubuntu hingga rencana perbaikan.',
    'features.4.title': 'Agent Linux tahan putus',
    'features.4.text':
      'Koneksi keluar mTLS, antrean SQLite persisten, pemindaian paralel, dan mode offline saat pusat tidak tersedia.',
    'features.5.title': 'Signature & update bertanda tangan',
    'features.5.text':
      'Paket aturan, katalog hash, advisori, software, dan upgrade diverifikasi dengan kunci Ed25519 sebelum dipakai.',
    'features.6.title': 'Operasi siap pakai',
    'features.6.text':
      'Paket .deb Ubuntu/Debian dan .rpm Fedora/RHEL, repositori APT, SBOM CycloneDX/SPDX tervalidasi skema, backup terenkripsi, dan notifikasi webhook/email.',
    'screens.kicker': 'Tampilan',
    'screens.title': 'Dasbor yang tenang, jelas, dan dwibahasa',
    'screens.lead':
      'Antarmuka Indonesia/Inggris dengan navigasi konsisten di seluruh halaman admin, latar konten terang, dan sidebar gelap yang mudah dipindai.',
    'screens.note':
      'Klik gambar untuk memperbesar. Semua tangkapan layar berasal dari dasbor HeemalScan.',
    'shot1.title': 'Ringkasan pusat keamanan',
    'shot1.text':
      'Status layanan, kesiapan perlindungan, dan langkah pertama dalam satu tampilan.',
    'shot2.title': 'Masuk aman',
    'shot2.text':
      'MFA TOTP, kode pemulihan sekali pakai, dan alur penyiapan awal.',
    'shot3.title': 'Responsif di ponsel',
    'shot3.text': 'Dasbor tetap nyaman dibaca dari perangkat mobile.',
    'shot4.title': 'Manajemen repositori Git',
    'shot4.text':
      'Kredensial terenkripsi, allowlist host agent, dan metadata repositori dalam satu halaman.',
    'alt.dashboard': 'Dasbor HeemalScan menampilkan ringkasan pusat keamanan',
    'alt.login': 'Halaman masuk HeemalScan dengan MFA',
    'alt.mobile': 'Dasbor HeemalScan pada layar ponsel',
    'alt.git': 'Halaman Manajemen Repositori Git HeemalScan',
    'arch.kicker': 'Arsitektur',
    'arch.title': 'Terpisah, terisolasi, dan tetap sederhana',
    'arch.lead':
      'Pusat tidak membaca filesystem agent secara langsung; agent hanya mengirim bukti minimum yang dibutuhkan kebijakan.',
    'arch.1.title': 'Pusat',
    'arch.1.text':
      'Dasbor HTTPS, API, PostgreSQL, antrean job, dan upload worker dalam satu layanan.',
    'arch.2.title': 'Agent',
    'arch.2.text':
      'Koneksi keluar mTLS, antrean SQLite, dan worker terisolasi untuk setiap pemeriksaan.',
    'arch.3.title': 'Bukti & respons',
    'arch.3.text':
      'Temuan, inventaris, laporan kerentanan, karantina, dan notifikasi yang dapat diaudit.',
    'arch.badge2': 'Ubuntu 26.04 amd64/arm64',
    'arch.badge3': 'Debian 13 amd64',
    'arch.badge5': 'Fedora 43 x86_64 · SELinux Enforcing',
    'arch.badge4': 'Tanpa CDN atau analytics',
    'install.kicker': 'Instalasi',
    'install.title':
      'Mulai dalam hitungan menit di Ubuntu 26.04 atau Debian 13',
    'install.lead':
      'Paket native untuk amd64 dan arm64, dengan repositori APT bertanda tangan atau aset rilis GitHub yang dapat diverifikasi.',
    'install.apt.pill': 'Direkomendasikan',
    'install.apt.title': 'Repositori APT',
    'install.apt.text':
      'Tambahkan keyring dan sumber APT, lalu pasang seperti paket lain.',
    'install.apt.note':
      'Repositori berisi rilis terbaru dan mendukung amd64/arm64. Verifikasi metadata dengan keyring yang diterbitkan di halaman ini.',
    'install.deb.pill': 'Rilis GitHub',
    'install.deb.title': 'Paket .deb & checksum',
    'install.deb.text':
      'Unduh paket dan checksum untuk verifikasi Sigstore serta attestation provenance.',
    'install.deb.latest': 'Rilis terbaru',
    'install.deb.guide': 'Panduan instalasi',
    'copy.label': 'Salin',
    'copy.copied': 'Tersalin',
    'catalog.kicker': 'Katalog hash',
    'catalog.title': 'Hash malware gratis, bertanda tangan, siap diimpor',
    'catalog.lead':
      'Feed Aprensec berlisensi CC0-1.0 menyediakan hash file malware yang diverifikasi penyedia, lengkap dengan nama keluarga. HeemalScan mempublikasikan katalog harian bertanda tangan Ed25519.',
    'catalog.point1': 'Data hash CC0-1.0, tanpa akun atau API key.',
    'catalog.point2':
      'Diperbarui setiap hari setelah 04:30 UTC dan dipublikasikan di halaman ini.',
    'catalog.point3':
      'Verifikasi dengan kunci update-1 lalu impor di menu Pembaruan (butuh fitur lisensi paid_rules).',
    'catalog.meta.version': 'Versi katalog',
    'catalog.meta.entries': 'Entri',
    'catalog.meta.serial': 'Serial',
    'catalog.meta.updated': 'Diperbarui (UTC)',
    'catalog.meta.license': 'Lisensi feed',
    'catalog.download.package': 'Unduh .hsupdate',
    'catalog.download.meta': 'Metadata',
    'catalog.download.pubkey': 'Public key',
    'catalog.verify.label': 'Verifikasi katalog',
    'catalog.footnote':
      'Lisensi CC0-1.0 dan kualitas feed dikelola oleh Aprensec; evaluasi false positive sebelum mengaktifkan karantina otomatis.',
    'catalog.docsLink': 'Pelajari alur signature →',
    'integrity.kicker': 'Integritas rantai pasok',
    'integrity.title': 'Setiap artefak dapat diverifikasi',
    'integrity.lead':
      'Rilis HeemalScan membawa bukti asal dan checksum agar operator tidak perlu percaya buta pada unduhan.',
    'integrity.1.title': 'SHA256SUMS + Sigstore',
    'integrity.1.text':
      'Setiap rilis menandatangani daftar checksum dengan Sigstore keyless dan melampirkan bundle untuk verifikasi.',
    'integrity.2.title': 'Attestation provenance',
    'integrity.2.text':
      'GitHub artifact attestation mengikat setiap aset ke workflow rilis resmi di tag yang sesuai.',
    'integrity.3.title': 'SBOM CycloneDX & SPDX',
    'integrity.3.text':
      'CycloneDX 1.5 dan SPDX 2.3 mencantumkan modul Go yang tertaut ke binary dan paket npm yang dikunci.',
    'integrity.4.title': 'Kunci publik terbuka',
    'integrity.4.text':
      'Kunci update-1 dan keyring APT tersedia publik; kunci privat tersimpan di secret repositori dan backup offline penerbit.',
    'cta.title': 'Siap mengamankan server dan proyek Anda?',
    'cta.text':
      'Coba HeemalScan di lingkungan sendiri, mulai dari satu proyek atau satu server Ubuntu/Debian.',
    'cta.release': 'Unduh v0.11.0',
    'cta.docs': 'Baca dokumentasi',
    'footer.tagline':
      'Keamanan file, server, dan rantai pasok yang tetap di bawah kendali Anda.',
    'footer.badge2': 'Self-hosted',
    'footer.project': 'Proyek',
    'footer.releases': 'Rilis',
    'footer.changelog': 'Changelog',
    'footer.validation': 'Catatan validasi',
    'footer.discussions': 'Diskusi',
    'footer.docs': 'Dokumentasi',
    'footer.install': 'Instalasi',
    'footer.signatures': 'Katalog & signature',
    'footer.architecture': 'Arsitektur',
    'footer.security': 'Keamanan',
    'footer.community': 'Komunitas',
    'footer.github': 'GitHub',
    'footer.issues': 'Issues',
    'footer.contributing': 'Berkontribusi',
    'footer.report': 'Lapor kerentanan',
    'footer.built': 'Dibangun dengan Go · React · PostgreSQL',
    'lightbox.aria': 'Pratinjau tangkapan layar',
    'lightbox.close': 'Tutup',
  },
  en: {
    'meta.title': 'HeemalScan — Self-hosted file and server security',
    'meta.description':
      'HeemalScan is a self-hosted security platform to scan files and projects, manage vulnerabilities, quarantine malware, and keep evidence in your own infrastructure.',
    'a11y.skip': 'Skip to content',
    'nav.aria': 'Main navigation',
    'nav.features': 'Features',
    'nav.screens': 'Screenshots',
    'nav.architecture': 'Architecture',
    'nav.install': 'Install',
    'nav.catalog': 'Hash Catalog',
    'nav.integrity': 'Integrity',
    'nav.github': 'GitHub',
    'nav.menu': 'Open menu',
    'lang.aria': 'Switch to Indonesian',
    'hero.badge': 'Open source · Apache-2.0 · v0.11.0',
    'hero.titleA': 'File and server security',
    'hero.titleB': 'that stays under your control.',
    'hero.lead':
      'HeemalScan scans project code, manages vulnerabilities, quarantines malware, and preserves evidence — all inside your own infrastructure, with isolated Linux agents and signed updates.',
    'hero.ctaRelease': 'Download latest release',
    'hero.ctaInstall': 'Install via APT',
    'hero.fact1': 'Self-hosted: source code never leaves the host',
    'hero.fact2': 'Linux agent with mTLS, SQLite spool, and isolated workers',
    'hero.fact3': 'Sigstore-signed releases, SBOMs, and a CC0 hash catalog',
    'hero.floatA.title': 'Signed hash catalog',
    'hero.floatA.text': 'Exact-match hashes with SHA-256 evidence',
    'hero.floatB.title': 'Isolated agent',
    'hero.floatB.text': 'mTLS · Landlock · seccomp · cgroup v2',
    'shot.zoom': 'Enlarge',
    'trust.1.title': 'Local-first',
    'trust.1.text': 'Only the minimum evidence is sent to the center.',
    'trust.2.title': 'Isolated worker',
    'trust.2.text': 'Dedicated UID/GID, Landlock, seccomp, cgroup v2.',
    'trust.3.title': 'mTLS communication',
    'trust.3.text': 'Outbound-only agent with per-installation certificates.',
    'trust.4.title': 'Open source',
    'trust.4.text': 'Apache-2.0, auditable and self-hostable.',
    'features.kicker': 'Core capabilities',
    'features.title': 'One workspace for file and server security',
    'features.lead':
      'From file scanning to response, everything is designed to keep operators in control.',
    'features.1.title': 'Layered detection',
    'features.1.text':
      'Heuristic rules for PHP, JavaScript/TypeScript, and Python, secret detection, archive inspection, and an exact-match hash catalog.',
    'features.2.title': 'Quarantine with evidence',
    'features.2.text':
      'Move risky files to quarantine, restore or delete with audit trails, whitelists, and per-target quotas.',
    'features.3.title': 'Inventory & vulnerabilities',
    'features.3.text':
      'Discover dependencies, runtimes, and system packages, then match them against OSV and Ubuntu OVAL advisories through remediation plans.',
    'features.4.title': 'Resilient Linux agent',
    'features.4.text':
      'Outbound mTLS, persistent SQLite queue, parallel scans, and offline mode when the center is unavailable.',
    'features.5.title': 'Signed signatures & updates',
    'features.5.text':
      'Rule packages, hash catalogs, advisories, software, and upgrades are verified with Ed25519 keys before use.',
    'features.6.title': 'Production-ready operations',
    'features.6.text':
      'Ubuntu/Debian .deb and Fedora/RHEL .rpm packages, APT repository, schema-validated CycloneDX/SPDX SBOMs, encrypted backups, and webhook/email notifications.',
    'screens.kicker': 'Screenshots',
    'screens.title': 'A calm, clear, bilingual dashboard',
    'screens.lead':
      'Indonesian/English interface with consistent navigation across admin pages, a light content background, and a dark sidebar that is easy to scan.',
    'screens.note':
      'Click an image to enlarge it. All screenshots come from the HeemalScan dashboard.',
    'shot1.title': 'Security center overview',
    'shot1.text':
      'Service status, protection readiness, and first steps in one view.',
    'shot2.title': 'Secure sign-in',
    'shot2.text':
      'TOTP MFA, one-time recovery codes, and the initial setup flow.',
    'shot3.title': 'Responsive on mobile',
    'shot3.text': 'The dashboard stays comfortable to read on mobile devices.',
    'shot4.title': 'Git repository management',
    'shot4.text':
      'Encrypted credentials, agent host allowlists, and repository metadata in one page.',
    'alt.dashboard':
      'HeemalScan dashboard showing the security center overview',
    'alt.login': 'HeemalScan sign-in page with MFA',
    'alt.mobile': 'HeemalScan dashboard on a mobile screen',
    'alt.git': 'HeemalScan Git Repositories management page',
    'arch.kicker': 'Architecture',
    'arch.title': 'Separated, isolated, and still simple',
    'arch.lead':
      'The center never reads the agent filesystem directly; the agent only sends the minimum evidence required by policy.',
    'arch.1.title': 'Center',
    'arch.1.text':
      'HTTPS dashboard, API, PostgreSQL, job queue, and upload worker in one service.',
    'arch.2.title': 'Agent',
    'arch.2.text':
      'Outbound mTLS, SQLite queue, and an isolated worker for every inspection.',
    'arch.3.title': 'Evidence & response',
    'arch.3.text':
      'Auditable findings, inventory, vulnerability reports, quarantine, and notifications.',
    'arch.badge2': 'Ubuntu 26.04 amd64/arm64',
    'arch.badge3': 'Debian 13 amd64',
    'arch.badge5': 'Fedora 43 x86_64 · SELinux Enforcing',
    'arch.badge4': 'No CDN or analytics',
    'install.kicker': 'Installation',
    'install.title': 'Start in minutes on Ubuntu 26.04 or Debian 13',
    'install.lead':
      'Native packages for amd64 and arm64, with a signed APT repository or verifiable GitHub release assets.',
    'install.apt.pill': 'Recommended',
    'install.apt.title': 'APT repository',
    'install.apt.text':
      'Add the keyring and APT source, then install like any other package.',
    'install.apt.note':
      'The repository contains the latest release and supports amd64/arm64. Metadata is verified with the keyring published on this page.',
    'install.deb.pill': 'GitHub release',
    'install.deb.title': '.deb packages & checksums',
    'install.deb.text':
      'Download packages and checksums for Sigstore and provenance attestation verification.',
    'install.deb.latest': 'Latest release',
    'install.deb.guide': 'Installation guide',
    'copy.label': 'Copy',
    'copy.copied': 'Copied',
    'catalog.kicker': 'Hash catalog',
    'catalog.title': 'Free malware hashes, signed and ready to import',
    'catalog.lead':
      'The CC0-1.0 Aprensec feed provides provider-verified malware file hashes with family names. HeemalScan publishes a daily Ed25519-signed catalog.',
    'catalog.point1': 'CC0-1.0 hash data, no account or API key required.',
    'catalog.point2':
      'Refreshed daily after 04:30 UTC and published on this page.',
    'catalog.point3':
      'Verify with the update-1 key and import on the Updates page (requires the paid_rules license feature).',
    'catalog.meta.version': 'Catalog version',
    'catalog.meta.entries': 'Entries',
    'catalog.meta.serial': 'Serial',
    'catalog.meta.updated': 'Updated (UTC)',
    'catalog.meta.license': 'Feed license',
    'catalog.download.package': 'Download .hsupdate',
    'catalog.download.meta': 'Metadata',
    'catalog.download.pubkey': 'Public key',
    'catalog.verify.label': 'Verify catalog',
    'catalog.footnote':
      'The CC0-1.0 license and feed quality are managed by Aprensec; evaluate false positives before enabling automatic quarantine.',
    'catalog.docsLink': 'Learn the signature flow →',
    'integrity.kicker': 'Supply-chain integrity',
    'integrity.title': 'Every artifact can be verified',
    'integrity.lead':
      'HeemalScan releases carry provenance and checksums so operators do not have to trust downloads blindly.',
    'integrity.1.title': 'SHA256SUMS + Sigstore',
    'integrity.1.text':
      'Each release signs its checksum list with keyless Sigstore and attaches a bundle for verification.',
    'integrity.2.title': 'Provenance attestation',
    'integrity.2.text':
      'GitHub artifact attestations bind every asset to the official release workflow at the matching tag.',
    'integrity.3.title': 'CycloneDX & SPDX SBOM',
    'integrity.3.text':
      'CycloneDX 1.5 and SPDX 2.3 list the Go modules linked into the binaries and the locked npm packages.',
    'integrity.4.title': 'Public trust keys',
    'integrity.4.text':
      'The update-1 key and APT keyring are public; private keys live in repository secrets and the publisher offline backup.',
    'cta.title': 'Ready to secure your servers and projects?',
    'cta.text':
      'Try HeemalScan in your own environment, starting with one project or one Ubuntu/Debian server.',
    'cta.release': 'Download v0.11.0',
    'cta.docs': 'Read the documentation',
    'footer.tagline':
      'File, server, and supply-chain security that stays under your control.',
    'footer.badge2': 'Self-hosted',
    'footer.project': 'Project',
    'footer.releases': 'Releases',
    'footer.changelog': 'Changelog',
    'footer.validation': 'Validation record',
    'footer.discussions': 'Discussions',
    'footer.docs': 'Documentation',
    'footer.install': 'Installation',
    'footer.signatures': 'Catalog & signatures',
    'footer.architecture': 'Architecture',
    'footer.security': 'Security',
    'footer.community': 'Community',
    'footer.github': 'GitHub',
    'footer.issues': 'Issues',
    'footer.contributing': 'Contributing',
    'footer.report': 'Report a vulnerability',
    'footer.built': 'Built with Go · React · PostgreSQL',
    'lightbox.aria': 'Screenshot preview',
    'lightbox.close': 'Close',
  },
}

const root = document.documentElement
const lightbox = document.getElementById('lightbox')
const lightboxImg = document.getElementById('lightbox-img')
const lightboxCaption = document.getElementById('lightbox-caption')
const lightboxClose = document.getElementById('lightbox-close')
const nav = document.getElementById('primary-nav')
const menuToggle = document.getElementById('menu-toggle')
const langToggle = document.getElementById('lang-toggle')
const localeMap = { id: 'id-ID', en: 'en-US' }

let currentLang = 'id'
let catalogMeta = null
let lightboxKeys = null
let lastFocus = null

function t(key) {
  return translations[currentLang]?.[key] ?? translations.id[key] ?? ''
}

function readInitialLang() {
  try {
    const query = new URLSearchParams(window.location.search).get('lang')
    if (query === 'id' || query === 'en') return query
    const stored = window.localStorage.getItem('heemalscan-lang')
    if (stored === 'id' || stored === 'en') return stored
  } catch {
    // Abbungkan penolakan storage; bahasa default tetap Indonesia.
  }
  return 'id'
}

function formatCatalogMeta() {
  if (!catalogMeta) return
  const locale = localeMap[currentLang]
  const set = (id, value) => {
    const el = document.getElementById(id)
    if (el) el.textContent = value
  }
  set('catalog-version', catalogMeta.catalog_version || '—')
  set(
    'catalog-entries',
    typeof catalogMeta.catalog_entries === 'number'
      ? new Intl.NumberFormat(locale).format(catalogMeta.catalog_entries)
      : String(catalogMeta.catalog_entries ?? '—'),
  )
  set('catalog-serial', String(catalogMeta.catalog_serial ?? '—'))
  set('catalog-license', catalogMeta.license || 'CC0-1.0')
  if (catalogMeta.released_at) {
    const date = new Date(catalogMeta.released_at)
    set(
      'catalog-updated',
      Number.isNaN(date.getTime())
        ? String(catalogMeta.released_at)
        : new Intl.DateTimeFormat(locale, {
            dateStyle: 'medium',
            timeStyle: 'short',
            timeZone: 'UTC',
          }).format(date),
    )
  } else {
    set('catalog-updated', '—')
  }
}

function applyLanguage(lang, { persist = true } = {}) {
  currentLang = lang === 'en' ? 'en' : 'id'
  const dict = translations[currentLang]
  root.lang = currentLang
  document.title = dict['meta.title']

  const description = document.querySelector('meta[name="description"]')
  if (description) description.setAttribute('content', dict['meta.description'])

  for (const el of document.querySelectorAll('[data-i18n]')) {
    const value = dict[el.dataset.i18n]
    if (value != null) el.textContent = value
  }
  for (const el of document.querySelectorAll('[data-i18n-alt]')) {
    const value = dict[el.dataset.i18nAlt]
    if (value != null) el.setAttribute('alt', value)
  }
  for (const el of document.querySelectorAll('[data-i18n-aria]')) {
    const value = dict[el.dataset.i18nAria]
    if (value != null) el.setAttribute('aria-label', value)
  }
  if (lightboxClose) {
    lightboxClose.setAttribute('aria-label', t('lightbox.close'))
  }
  if (langToggle) {
    langToggle.textContent = currentLang === 'id' ? 'EN' : 'ID'
    langToggle.setAttribute('aria-label', t('lang.aria'))
    langToggle.title = t('lang.aria')
  }
  for (const button of document.querySelectorAll('.copy-btn')) {
    if (!button.classList.contains('copied')) {
      button.textContent = t('copy.label')
    }
  }
  if (lightbox && !lightbox.hidden && lightboxKeys) {
    lightboxImg.alt = t(lightboxKeys.altKey)
    lightboxCaption.textContent = t(lightboxKeys.captionKey)
  }
  formatCatalogMeta()

  if (persist) {
    try {
      window.localStorage.setItem('heemalscan-lang', currentLang)
    } catch {
      // Bahasa tetap berfungsi tanpa localStorage.
    }
    try {
      const url = new URL(window.location.href)
      if (currentLang === 'id') url.searchParams.delete('lang')
      else url.searchParams.set('lang', currentLang)
      window.history.replaceState(null, '', url)
    } catch {
      // URL tidak dapat diubah pada konteks tertentu.
    }
  }
}

async function loadCatalogMeta() {
  try {
    const response = await fetch('catalog/heemalscan-malware-hashes.json', {
      cache: 'no-store',
    })
    if (!response.ok) return
    catalogMeta = await response.json()
    formatCatalogMeta()
  } catch {
    // Nilai cadangan tetap ditampilkan jika metadata belum tersedia.
  }
}

function setMenu(open) {
  if (!nav || !menuToggle) return
  nav.classList.toggle('open', open)
  menuToggle.setAttribute('aria-expanded', String(open))
}

function openLightbox(button) {
  if (!lightbox || !lightboxImg || !lightboxCaption) return
  const { lightbox: src, captionKey, altKey } = button.dataset
  if (!src) return
  lightboxKeys = { captionKey: captionKey || '', altKey: altKey || '' }
  lightboxImg.src = src
  lightboxImg.alt = t(lightboxKeys.altKey)
  lightboxCaption.textContent = t(lightboxKeys.captionKey)
  lastFocus = document.activeElement
  lightbox.hidden = false
  document.body.classList.add('no-scroll')
  lightboxClose?.focus()
}

function closeLightbox() {
  if (!lightbox || lightbox.hidden) return
  lightbox.hidden = true
  lightboxImg.src = ''
  lightboxKeys = null
  document.body.classList.remove('no-scroll')
  if (lastFocus && typeof lastFocus.focus === 'function') {
    lastFocus.focus()
  }
}

async function copyText(text) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text)
    return
  }
  const textarea = document.createElement('textarea')
  textarea.value = text
  textarea.setAttribute('readonly', '')
  textarea.style.position = 'fixed'
  textarea.style.opacity = '0'
  document.body.appendChild(textarea)
  textarea.select()
  document.execCommand('copy')
  textarea.remove()
}

function setupReveal() {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return
  if (!('IntersectionObserver' in window)) return
  root.classList.add('js')
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue
        entry.target.classList.add('visible')
        observer.unobserve(entry.target)
      }
    },
    { threshold: 0.12, rootMargin: '0px 0px -36px 0px' },
  )
  for (const el of document.querySelectorAll('.reveal')) {
    observer.observe(el)
  }
}

function setup() {
  applyLanguage(readInitialLang(), { persist: false })
  loadCatalogMeta()

  langToggle?.addEventListener('click', () => {
    applyLanguage(currentLang === 'id' ? 'en' : 'id')
  })

  menuToggle?.addEventListener('click', () => {
    setMenu(!nav?.classList.contains('open'))
  })
  nav?.querySelectorAll('a').forEach((link) => {
    link.addEventListener('click', () => setMenu(false))
  })
  document.addEventListener('click', (event) => {
    if (
      nav?.classList.contains('open') &&
      event.target instanceof Element &&
      !event.target.closest('.site-header')
    ) {
      setMenu(false)
    }
  })
  window.addEventListener('resize', () => {
    if (window.innerWidth > 860) setMenu(false)
  })

  for (const button of document.querySelectorAll('[data-copy]')) {
    button.addEventListener('click', async () => {
      const target = document.getElementById(button.dataset.copy)
      if (!target) return
      try {
        await copyText(target.innerText.trim())
        button.classList.add('copied')
        button.textContent = t('copy.copied')
        window.clearTimeout(button._resetTimer)
        button._resetTimer = window.setTimeout(() => {
          button.classList.remove('copied')
          button.textContent = t('copy.label')
        }, 1800)
      } catch {
        // Clipboard dapat diblokir; pengguna masih dapat menyalin manual.
      }
    })
  }

  for (const button of document.querySelectorAll('[data-lightbox]')) {
    button.addEventListener('click', () => openLightbox(button))
  }
  lightboxClose?.addEventListener('click', closeLightbox)
  lightbox?.addEventListener('click', (event) => {
    if (event.target === lightbox) closeLightbox()
  })

  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return
    setMenu(false)
    closeLightbox()
  })

  setupReveal()
}

setup()
