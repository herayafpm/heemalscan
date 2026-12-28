#!/usr/bin/env bash
set -euo pipefail
umask 077

usage() {
    echo 'Gunakan: backup-signing-keys.sh KEY_DIR [OUTPUT.tar.gz.gpg]' >&2
    exit 2
}

(( $# == 1 || $# == 2 )) || usage
key_dir=$(realpath -- "$1")
out=${2:-"heemalscan-signing-keys-$(date -u +%Y%m%d).tar.gz.gpg"}
files=(README.txt update-1.key update-1.pem apt-archive.key apt-archive-keyring.asc)
for command in gpg tar sha256sum mktemp openssl cmp; do
    command -v "$command" >/dev/null || { echo "Perintah tidak tersedia: $command" >&2; exit 2; }
done
[[ -d "$key_dir" ]] || { echo "Direktori kunci tidak ditemukan: $key_dir" >&2; exit 2; }
for file in "${files[@]}"; do
    [[ -f "$key_dir/$file" ]] || { echo "Berkas kunci tidak lengkap: $key_dir/$file" >&2; exit 2; }
done
out_dir=$(dirname -- "$out")
[[ -d "$out_dir" ]] || { echo "Direktori keluaran tidak ditemukan: $out_dir" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

if ! cmp -s <(openssl pkey -in "$key_dir/update-1.key" -pubout 2>/dev/null) "$key_dir/update-1.pem"; then
    echo 'Kunci publik update-1.pem tidak cocok dengan update-1.key.' >&2
    exit 1
fi
private_fpr=$(gpg --batch --with-colons --import-options show-only --import "$key_dir/apt-archive.key" |
    awk -F: '$1 == "fpr" {print $10; exit}')
public_fprs=$(gpg --batch --with-colons --show-keys "$key_dir/apt-archive-keyring.asc" |
    awk -F: '$1 == "fpr" {print $10}')
if [[ -z "$private_fpr" ]] || ! grep -Fxq "$private_fpr" <<<"$public_fprs"; then
    echo 'Kunci publik apt-archive-keyring.asc tidak cocok dengan apt-archive.key.' >&2
    exit 1
fi

tar -C "$key_dir" -czf "$work/keys.tar.gz" -- "${files[@]}"

gpg_options=(--yes --symmetric --cipher-algo AES256 --s2k-mode 3
    --s2k-digest-algo SHA512 --s2k-count 65011712)
decrypt_options=(--yes --quiet --decrypt)
if [[ -n "${HEEMALSCAN_BACKUP_PASSPHRASE_FILE:-}" ]]; then
    [[ -r "$HEEMALSCAN_BACKUP_PASSPHRASE_FILE" ]] || {
        echo "Berkas passphrase tidak dapat dibaca: $HEEMALSCAN_BACKUP_PASSPHRASE_FILE" >&2
        exit 2
    }
    gpg_options+=(--batch --pinentry-mode loopback
        --passphrase-file "$HEEMALSCAN_BACKUP_PASSPHRASE_FILE")
    decrypt_options+=(--batch --pinentry-mode loopback
        --passphrase-file "$HEEMALSCAN_BACKUP_PASSPHRASE_FILE")
fi
gpg "${gpg_options[@]}" --output "$work/backup.tar.gz.gpg" "$work/keys.tar.gz"

gpg "${decrypt_options[@]}" --output "$work/verify.tar.gz" "$work/backup.tar.gz.gpg"
install -d -m 0700 "$work/verify"
tar -C "$work/verify" -xzf "$work/verify.tar.gz"
for file in "${files[@]}"; do
    cmp -s "$key_dir/$file" "$work/verify/$file" || {
        echo "Verifikasi backup gagal untuk $file." >&2
        exit 1
    }
done

install -m 0600 "$work/backup.tar.gz.gpg" "$out"
checksum=$(sha256sum "$out" | awk '{print $1}')
echo "Backup terenkripsi AES256 ditulis ke $out"
echo "SHA-256: $checksum"
echo 'Simpan passphrase dan salinan berkas ini di lokasi offline/password manager yang terpisah.'
