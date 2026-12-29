#!/usr/bin/env bash
set -euo pipefail
umask 077

if (( $# != 1 )); then
    echo 'Gunakan: verify-key-backup.sh BACKUP.tar.gz.gpg' >&2
    exit 2
fi
backup=$(realpath -- "$1")
repo=$(realpath -- "$(dirname -- "$0")/..")
for command in gpg tar openssl cmp sha256sum mktemp; do
    command -v "$command" >/dev/null || { echo "Perintah tidak tersedia: $command" >&2; exit 2; }
done
[[ -f "$backup" ]] || { echo "Berkas backup tidak ditemukan: $backup" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
decrypt_options=(--quiet --yes --decrypt)
if [[ -n "${HEEMALSCAN_BACKUP_PASSPHRASE_FILE:-}" ]]; then
    [[ -r "$HEEMALSCAN_BACKUP_PASSPHRASE_FILE" ]] || {
        echo "Berkas passphrase tidak dapat dibaca: $HEEMALSCAN_BACKUP_PASSPHRASE_FILE" >&2
        exit 2
    }
    decrypt_options+=(--batch --pinentry-mode loopback
        --passphrase-file "$HEEMALSCAN_BACKUP_PASSPHRASE_FILE")
fi
gpg "${decrypt_options[@]}" --output "$work/keys.tar.gz" "$backup"

expected=(README.txt update-1.key update-1.pem apt-archive.key apt-archive-keyring.asc)
mapfile -t entries < <(tar -tzf "$work/keys.tar.gz" | sort)
if [[ "${entries[*]}" != "$(printf '%s\n' "${expected[@]}" | sort | tr '\n' ' ' | sed 's/ $//')" ]]; then
    echo "Isi arsip tidak sesuai daftar berkas kunci." >&2
    exit 1
fi
install -d -m 0700 "$work/restore"
tar -C "$work/restore" -xzf "$work/keys.tar.gz"
for file in "${expected[@]}"; do
    [[ -f "$work/restore/$file" ]] || { echo "Berkas hilang setelah restore: $file" >&2; exit 1; }
done

if ! cmp -s <(openssl pkey -in "$work/restore/update-1.key" -pubout 2>/dev/null) "$work/restore/update-1.pem"; then
    echo 'Pasangan update-1.key dan update-1.pem pada backup tidak cocok.' >&2
    exit 1
fi
if ! cmp -s "$work/restore/update-1.pem" "$repo/packaging/update-trust/update-1.pem"; then
    echo 'Kunci publik update-1 pada backup berbeda dari repository.' >&2
    exit 1
fi
private_fpr=$(gpg --batch --with-colons --import-options show-only --import "$work/restore/apt-archive.key" |
    awk -F: '$1 == "fpr" {print $10; exit}')
repo_fprs=$(gpg --batch --with-colons --show-keys "$repo/packaging/apt/heemalscan-archive-keyring.asc" |
    awk -F: '$1 == "fpr" {print $10}')
if [[ -z "$private_fpr" ]] || ! grep -Fxq "$private_fpr" <<<"$repo_fprs"; then
    echo 'Kunci GPG APT pada backup tidak cocok dengan keyring repository.' >&2
    exit 1
fi
checksum=$(sha256sum "$backup" | awk '{print $1}')
echo "PASS: backup dapat didekripsi, berisi lima berkas kunci, dan cocok dengan kunci publik repository."
echo "SHA-256 backup: $checksum"
echo "Fingerprint GPG: $private_fpr"
