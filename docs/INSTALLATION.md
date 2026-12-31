# Instalasi native HeemalScan

> **Bahasa Indonesia** | [English](en/INSTALLATION.md)

Paket pusat dan agent ditujukan untuk Ubuntu Server 26.04 LTS dan Debian 13 pada amd64 dan arm64 dengan systemd, cgroup v2 (`cpu`, `memory`, `pids`) dan Landlock ABI 6. Pusat membutuhkan PostgreSQL 15 atau lebih baru. Setiap volume paket dan state memerlukan setidaknya 1 GiB dan 10% ruang kosong. Rencanakan ruang terpisah untuk PostgreSQL, upload, dan karantina sesuai kuota. [Rilis Ubuntu 26.04](https://documentation.ubuntu.com/release-notes/26.04/)

## Siapkan paket

Gunakan artefak dari kanal distribusi tepercaya. Cocokkan `SHA256SUMS` yang diterima melalui kanal itu. Rilis GitHub untuk tag `v*` menyertakan paket `.deb` amd64 dan arm64, binary penerbit Linux amd64, `LICENSE`, `NOTICE`, SBOM CycloneDX dan SPDX, katalog hash Aprensec bertanda tangan (`heemalscan-malware-hashes.hsupdate`), metadata feed, kunci publik `heemalscan-update-1.pem`, keyring APT, `SHA256SUMS`, signature Sigstore `SHA256SUMS.sigstore.json`, dan attestation provenance GitHub sebagai aset rilis yang dibangun oleh workflow [`release.yml`](../.github/workflows/release.yml). Untuk build internal, jalankan `npm run build:linux` lalu `npm run package:deb` pada Linux dengan Node.js dan `dpkg-deb`. Untuk arm64 jalankan `npm run build:linux:arm64` dan `npm run package:deb:arm64`. Hasil ada di `dist/deb` (amd64) dan `dist/deb-arm64` (arm64). Versi aplikasi `0.17.0` menjadi versi Debian `0.17.0`. SBOM rilis dibuat dengan `npm run sbom` dan ditulis ke `dist/sbom/`.

```sh
sha256sum -c --strict SHA256SUMS
sudo apt install ./heemalscan-server_0.17.0_amd64.deb
```

Verifikasi tanda tangan Sigstore dan attestation provenance (memerlukan `cosign` dan GitHub CLI):

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/herayafpm/heemalscan/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
gh attestation verify heemalscan-server_0.17.0_amd64.deb --repo herayafpm/heemalscan
```

SBOM rilis tersedia sebagai `heemalscan-0.17.0.cdx.json` (CycloneDX 1.5) dan `heemalscan-0.17.0.spdx.json` (SPDX 2.3). Keduanya mencantumkan modul Go yang tertaut ke binary rilis beserta paket npm yang dikunci di `package-lock.json`, termasuk lisensi npm yang dideklarasikan dan lisensi dari berkas `LICENSE` modul Go pada cache modul lokal. `npm run sbom:validate` memeriksa dokumen yang dihasilkan terhadap skema JSON resmi CycloneDX 1.5 dan SPDX 2.3 di `scripts/schemas/`; `npm run check` juga menjalankan uji skema tersebut.

### Repositori APT

Rilis juga dipublikasikan ke repositori APT di `https://herayafpm.github.io/heemalscan` untuk `amd64` dan `arm64`. Kunci arsip tersedia di `heemalscan-archive-keyring.asc` pada halaman tersebut dan di aset rilis.

```sh
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://herayafpm.github.io/heemalscan/heemalscan-archive-keyring.asc |
  sudo gpg --dearmor -o /etc/apt/keyrings/heemalscan.gpg
echo 'deb [signed-by=/etc/apt/keyrings/heemalscan.gpg] https://herayafpm.github.io/heemalscan stable main' |
  sudo tee /etc/apt/sources.list.d/heemalscan.list
sudo apt update
sudo apt install heemalscan-server heemalscan-agent
```

Repositori hanya memuat rilis terbaru dan dapat diverifikasi dengan kunci tersebut; paket `.deb` individual tetap tersedia di setiap aset rilis GitHub.

### Paket RPM (Fedora/RHEL-compatible)

Aset rilis juga menyertakan paket RPM `heemalscan-server` dan `heemalscan-agent` untuk `x86_64` dan `aarch64`:

```sh
sudo dnf install ./heemalscan-server-0.17.0-1.x86_64.rpm \
  ./heemalscan-agent-0.17.0-1.x86_64.rpm
```

Nama layanan, akun sistem, direktori konfigurasi, dan path binary sama dengan paket Debian. Siapkan PostgreSQL dan TLS dengan langkah yang sama seperti di atas sesuai lokasi paket Fedora. Instalasi paket, pembuatan akun/direktori, dan binary sudah diuji di container Fedora 43. Lifecycle penuh (preflight, TLS lokal, PostgreSQL, systemd, katalog signature E2E, upload dashboard, heartbeat agent, pemindaian paralel, reinstall, dan remove) lulus di VM KVM Fedora Cloud 43 dan Rocky Linux 10 x86_64 sekali pakai dengan SELinux enforcing; RPM aarch64 dibangun, diuji container, dan diuji smoke, sementara lifecycle VM penuh RPM aarch64 serta distribusi kompatibel RHEL lainnya belum divalidasi.

Pemasangan menyediakan binary, akun layanan, direktori privat, dan unit systemd. Admin memulai layanan setelah penyiapan. Paket pusat memakai database yang dipilih admin. Paket agent menarik dependensi `git` dan `openssh-client`/`openssh-clients` untuk integrasi repositori Git; pemindaian SSH juga memerlukan berkas `known_hosts` yang dikonfigurasi melalui `HEEMALSCAN_GIT_KNOWN_HOSTS` di `/etc/heemalscan-agent/service.env`.

## Pusat standalone

Untuk PostgreSQL lokal baru, pasang `postgresql` dari repositori Ubuntu. Gunakan perintah berikut untuk membuat role biasa dan database khusus. Pilih kata sandi acak yang panjang. Jika instance atau database aplikasi sudah ada, gunakan koneksi yang sudah ditetapkan dan ikuti prosedur migrasi untuk instalasi tersebut.

```sh
sudo apt install postgresql
sudo -u postgres createuser --pwprompt heemalscan
sudo -u postgres createdb --owner=heemalscan heemalscan
PGHOST=127.0.0.1 PGUSER=heemalscan PGDATABASE=heemalscan PGSSLMODE=disable \
  psql -X -W -v ON_ERROR_STOP=1 -f /usr/share/heemalscan-server/migrate.sql
sudo heemalscan-server-admin init --local-tls
sudo sh -c 'umask 077; set -C; > /etc/heemalscan-server/db.env'
sudoedit /etc/heemalscan-server/db.env
```

Isi `db.env` dengan satu baris `HEEMALSCAN_DATABASE_URL=postgresql://heemalscan:KATA_SANDI@127.0.0.1:5432/heemalscan?sslmode=disable`. Encode karakter khusus kata sandi sebagai komponen URL. Simpan `db.env` serta `auth.env` dengan mode `0600 root:root`. `init` membuat kunci autentikasi dan PKI instalasi sekali. Untuk HTTPS lokal, `init --local-tls` juga membuat sertifikat untuk `localhost`, `127.0.0.1`, dan `::1`. Salin hanya `local-ca.crt` ke perangkat admin melalui kanal tepercaya dan percayai CA itu untuk HeemalScan. Kunci CA HTTPS sementara dibuang setelah penerbitan. Untuk mengganti sertifikat lokal sebelum masa berlaku satu tahun, siapkan pasangan TLS baru dan distribusikan CA yang menandatanganinya jika berubah.

```sh
sudo heemalscan-server-admin preflight
sudo systemctl enable --now heemalscan-server.service
sudo curl --fail --cacert /etc/heemalscan-server/tls/local-ca.crt https://127.0.0.1:8080/health/ready
sudo heemalscan-server-admin issue-bootstrap
```

Buka `https://127.0.0.1:8080/siapkan`, masukkan token sekali pakai, buat kata sandi, atur TOTP, lalu simpan kode pemulihan. Untuk akses admin jarak jauh gunakan tunnel `ssh -N -L 8080:127.0.0.1:8080 operator@pusat`. `preflight` memeriksa ketersediaan alamat dashboard dan agent saat pusat berhenti, ruang disk, dukungan cgroup dan Landlock, serta akses akun layanan terhadap TLS dan PKI. Setelah pusat berjalan, periksa `/health/ready` dan `journalctl -u heemalscan-server`.

## Pusat untuk beberapa VPS

1. Jalankan `sudo heemalscan-server-admin init`. Pasang sertifikat HTTPS atau rantai sertifikat sebagai `/etc/heemalscan-server/tls/server.crt`. Pasang private key sebagai `server.key` dengan mode `0640` dan pemilik `root:heemalscan-server`. Sertifikat harus mencakup nama DNS atau IP listener agent dan alamat yang dipakai admin untuk dashboard.
2. Ubah `/etc/heemalscan-server/service.env`. Gunakan `HEEMALSCAN_AGENT_LISTEN=10.0.0.5:8443` dengan IP privat milik pusat. Batasi port agent ke jaringan privat atau alamat VPS yang dikelola. Listener dashboard memakai IP loopback.
3. Untuk PostgreSQL di host lain, gunakan `sslmode=verify-full` pada URL dan beri akun pusat akses baca ke CA PostgreSQL. Pakai konfigurasi TLS yang sama saat menjalankan `psql` dari akun operator. Gunakan `db.env` yang menunjuk ke database yang sama dengan migrasi.
4. Pasang kunci publik penerbit yang diterima melalui kanal tepercaya sebagai `/etc/heemalscan-server/license-trust/ID.pem`. Pasang kunci terpisah untuk paket pembaruan sebagai `/etc/heemalscan-server/update-trust/ID.pem`. File harus dapat dibaca oleh akun pusat dan hanya dapat diubah oleh root. Jika memakai layanan aktivasi HTTPS, isi `HEEMALSCAN_LICENSE_ORIGIN`. Gunakan `license-ca.crt` jika penerbit memakai CA privat. Jalankan preflight saat pusat berhenti, lalu mulai layanan dan aktifkan lisensi. `sudo heemalscan-server-admin license-binding` menampilkan identitas publik yang dibutuhkan penerbit.

`HEEMALSCAN_UPLOAD_MAX_MIB` dan `HEEMALSCAN_UPLOAD_QUOTA_MIB` mengatur batas upload pusat dengan default 100 MiB per file dan 1024 MiB total. Untuk mengambil advisori OSV otomatis, tetapkan `HEEMALSCAN_ADVISORY_ONLINE=true`. Terapkan perubahan dengan restart unit pusat. [Aktivasi lisensi](DATABASE-API.md#aktivasi-lisensi-dan-kuota-agent) · [Pembaruan bertanda tangan](DATABASE-API.md#paket-pembaruan-bertanda-tangan)

## Pasang agent

Gunakan prosedur yang sama pada host pusat untuk standalone. Dalam mode multi-VPS, jalankan langkah berikut pada masing-masing VPS.

```sh
sudo apt install ./heemalscan-agent_0.17.0_amd64.deb
sudo install -m 0644 /path/kunci-penerbit.pem /etc/heemalscan-agent/penerbit.pem
sudo install -m 0644 /path/ca-https-pusat.crt /etc/heemalscan-agent/ca-https-pusat.crt
```

Perintah CA diperlukan ketika sertifikat HTTPS pusat memakai CA privat. Pada host standalone dengan TLS lokal, ambil `local-ca.crt` dari direktori TLS pusat. Dari dashboard, aktifkan lisensi lalu buat token sekali pakai di **Server & agent**. Jalankan perintah dalam Bash dan autentikasi `sudo` sebelum memasukkan token. Buang variabel setelah pendaftaran.

```bash
sudo -v
read -rsp 'Token enrollment: ' enrollment_token
printf '\n'
printf '%s\n' "$enrollment_token" | sudo heemalscan-agent-admin enroll \
  --server https://pusat.example.internal:8443 \
  --server-ca /etc/heemalscan-agent/ca-https-pusat.crt \
  --license-trust penerbit=/etc/heemalscan-agent/penerbit.pem
unset enrollment_token
sudo systemctl enable --now heemalscan-agent.service
```

Untuk pusat dengan CA publik, hilangkan `--server-ca`. Gunakan `https://127.0.0.1:8443` bila agent standalone berjalan satu host dengan pusat. Sertakan `--update-trust ID=/path/pembaruan.pem` saat enrollment atau jalankan `sync` dengan opsi itu setelah agent dihentikan. `heemalscan-agent-admin` menjalankan subperintah dengan akun dan state yang sama seperti layanan. Pengaturan worker agent berada di `/etc/heemalscan-agent/service.env`.

Beri akun `heemalscan-agent` izin baca dan masuk pada folder target serta transit ke path induk. Beri akun `heemalscan-worker` izin masuk pada direktori dan baca pada file yang dipindai. Gunakan ACL yang juga berlaku untuk file baru bila autoscan dibutuhkan. Setelah membuat proposal target di dashboard, hentikan agent dan gunakan `sudo heemalscan-agent-admin approve-target --target UUID --root /srv/proyek`, lalu mulai lagi. Controller diberi kapabilitas penggantian UID dan GID untuk menjalankan worker terisolasi. Akun helper karantina terpisah dan memerlukan izin file serta direktori sesuai target yang disetujui.

Untuk mengaktifkan karantina pada agent, pasang manifest yang divalidasi operator pada `/etc/heemalscan-agent/quarantine/targets.json` dengan kepemilikan `root:heemalscan-quarantine` dan mode `0640`. Jalankan `sudo systemctl start heemalscan-quarantine` dan restart agent. Tinjau kebutuhan izin tulis dan hold directory pada filesystem target sebelum mengaktifkan kebijakan karantina. [Target, ACL dan helper karantina](TARGET-SANDBOX.md)

## Pemasangan ulang, remove, dan purge

- Pemasangan ulang versi yang sama mempertahankan konfigurasi, kunci, database, dan state agent. `apt install --reinstall ./PAKET.deb` menghentikan layanan paket sebelum mengganti binary. Hidupkan kembali unit yang dibutuhkan dan periksa kesehatan setelah selesai. Migrasi SQL dijalankan dengan perintah eksplisit.
- `sudo apt remove heemalscan-agent` atau `sudo apt remove heemalscan-server` menghentikan dan menonaktifkan unit paket. Konfigurasi dan state tetap berada pada `/etc/heemalscan-{server,agent}` dan `/var/lib/heemalscan-{server,agent}` sesuai paket yang dihapus.
- `sudo apt purge heemalscan-agent` atau `sudo apt purge heemalscan-server` menghapus direktori konfigurasi dan state lokal paket tersebut. Ini termasuk identitas, kunci, dan blob karantina pada paket terkait. Paket meminta mount pada atau di dalam direktori itu dilepas lebih dahulu. Backup data yang dibutuhkan dan selesaikan penahanan file pada filesystem proyek sebelum purge. Database, role PostgreSQL, akun layanan yang dirujuk ACL, serta file proyek ditangani terpisah oleh admin.

Jika backup terjadwal sudah aktif, mulai kembali timer setelah pemasangan ulang. Panduan backup mencakup pengujian restore ke host bersih dan pemulihan state karantina. Gunakan prosedur upgrade untuk mengganti versi aplikasi. [Backup dan restore](BACKUP-RESTORE.md) · [Upgrade bertanda tangan](UPGRADE.md)

## Jalankan uji paket

Siapkan VM Ubuntu 26.04 atau Debian 13 amd64 baru dengan PostgreSQL, Python 3, curl, git, dan OpenSSH client/server. Salin kedua `.deb`, binary Linux `heemalscan-license-issuer` dan `heemalscan-update-package`, serta isi `tests/packaging/` ke VM. Uji membuat database fixture, menerbitkan lisensi trial sementara, mengimpor katalog signature sintetis bertanda tangan, menjalankan systemd, dan mencoba remove serta purge. Dengan `HEEMALSCAN_TEST_GIT=1` uji juga menjalankan server Git HTTPS dan SSH lokal, scan riwayat dan commit SHA, repositori jahat sintetis, known_hosts via UI, serta webhook GitHub bertanda tangan dan replay. Gunakan VM yang memang disiapkan untuk dibuang.

```sh
sudo bash lifecycle.sh --disposable-vm \
  heemalscan-server_0.17.0_amd64.deb \
  heemalscan-agent_0.17.0_amd64.deb \
  heemalscan-license-issuer \
  heemalscan-update-package
```

Pembantu reproducible di `tests/packaging/` mencakup pemeriksaan rilis tambahan:

- `deb-container.sh [amd64|arm64]` memasang paket `.deb` yang sudah dibangun di container Ubuntu 26.04 sekali pakai, memeriksa binary, akun, unit, dan izin `service.env`, lalu melakukan purge (memerlukan Docker).
- `rpm-container.sh [x86_64|aarch64]` membangun RPM lalu menjalankan `dnf install`, pemeriksaan binary, akun, unit, izin, dan `rpm -e` di container Fedora 43 sekali pakai (memerlukan Docker).
- `apt-upgrade-vm.sh CLOUD_IMAGE OLD_SERVER_DEB OLD_AGENT_DEB NEW_VERSION [REPO_URL]` menjalankan VM cloud Ubuntu baru dengan KVM, memasang paket lama, mengonfigurasi repositori APT bertanda tangan, dan memverifikasi upgrade ke `NEW_VERSION` (memerlukan `/dev/kvm`, QEMU, cloud-localds, SSH, dan repositori yang sudah memuat versi baru).
- `rpm-vm-run.sh FEDORA_CLOUD_IMAGE` menjalankan VM Fedora Cloud sekali pakai di bawah KVM dan menjalankan `rpm-lifecycle.sh` (instalasi, preflight, TLS lokal, PostgreSQL, systemd, katalog signature E2E, runtime, reinstall, remove, purge manual). Memerlukan `/dev/kvm`, QEMU, cloud-localds, SSH, dan RPM x86_64 yang sudah dibangun.
- `arm64-qemu-smoke.sh` memeriksa artefak arm64/aarch64 yang dibangun lalu menjalankan `--version`, versi protokol/spool, dan unit test Go terpilih di bawah `qemu-aarch64-static` bila runner arm64 native tidak tersedia.
