# Included by lifecycle.sh for the disposable backup and restore integration fixture.
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"; }

create_backups() {
    local old new wrong blob
    object=$(field "$work/recovery-fixture.json" object_id)
    checksum=$(field "$work/recovery-fixture.json" digest)
    blob="$agent_state/quarantine/$object.blob"
    [[ $(sha256sum "$blob" | cut -d ' ' -f1) == "$checksum" ]]
    old=$(heemalscan-server-admin backup keygen "$work/key-old")
    new=$(heemalscan-server-admin backup keygen "$work/key-new")
    wrong=$(heemalscan-server-admin backup keygen "$work/key-unrelated")
    [[ "$old" != "$new" && "$new" != "$wrong" ]]
    for role in server agent; do
        install -d -m 0700 "$work/$role"
        printf 'HEEMALSCAN_BACKUP_DIR=%s/%s\nHEEMALSCAN_BACKUP_RECIPIENTS="%s"\nHEEMALSCAN_BACKUP_KEEP=2\n' \
            "$work" "$role" "$old" > "/etc/heemalscan-$role/backup.env"
        "heemalscan-$role-admin" backup setup > "$work/$role-first.json"
        systemctl is-active --quiet "heemalscan-$role-backup.timer"
        systemctl is-active --quiet "heemalscan-$role.service"
        [[ $(field "$work/$role-first.json" status) == complete ]]
        sed -i "s/HEEMALSCAN_BACKUP_RECIPIENTS=.*/HEEMALSCAN_BACKUP_RECIPIENTS=\"$old $new\"/" "/etc/heemalscan-$role/backup.env"
        "heemalscan-$role-admin" backup run > "$work/$role-rotate.json"
        "heemalscan-$role-admin" backup verify --archive "$(field "$work/$role-rotate.json" archive)" --identity "$work/key-new" \
            --sha256 "$(field "$work/$role-rotate.json" sha256)" >/dev/null
        reject "heemalscan-$role-admin" backup verify --archive "$(field "$work/$role-first.json" archive)" --identity "$work/key-new"
        sed -i "s/HEEMALSCAN_BACKUP_RECIPIENTS=.*/HEEMALSCAN_BACKUP_RECIPIENTS=$new/" "/etc/heemalscan-$role/backup.env"
        "heemalscan-$role-admin" backup run > "$work/$role-latest.json"
        [[ $(find "$work/$role" -maxdepth 1 -name '*.hsbackup' | wc -l) == 2 ]]
        [[ ! -e $(field "$work/$role-first.json" archive) ]]
    done
    reject heemalscan-server-admin backup verify --archive "$(field "$work/server-latest.json" archive)" --identity "$work/key-old"
    heemalscan-server-admin backup coverage "$work/server-latest.json" "$work/agent-latest.json"
    mv -- "$blob" "$work/blob-away"
    reject heemalscan-agent-admin backup run
    heemalscan-agent-admin backup status > "$work/agent-failed.json"
    [[ $(field "$work/agent-failed.json" status) == partial ]]
    heemalscan-agent-admin backup status --last-success > "$work/agent-success.json"
    cmp -- "$work/agent-success.json" "$work/agent-latest.json"
    reject heemalscan-server-admin backup coverage "$work/server-latest.json" "$work/agent-latest.json" "$work/agent-failed.json"
    [[ $(find "$work/agent" -maxdepth 1 -name '*.hsbackup' | wc -l) == 2 && -f $(field "$work/agent-latest.json" archive) ]]
    mv -- "$work/blob-away" "$blob"
    systemctl stop heemalscan-server-backup.timer heemalscan-agent-backup.timer
    if [[ -n ${HEEMALSCAN_TEST_EXPORT:-} ]]; then
        mkdir -m 0700 -- "$HEEMALSCAN_TEST_EXPORT"
        for role in server agent; do
            install -m 0600 -- "$(field "$work/$role-latest.json" archive)" "$HEEMALSCAN_TEST_EXPORT/$role.hsbackup"
            field "$work/$role-latest.json" sha256 > "$HEEMALSCAN_TEST_EXPORT/$role.sha256"
        done
        install -m 0600 -- "$work/key-new" "$work/recovery-fixture.json" "$HEEMALSCAN_TEST_EXPORT/"
        printf '%s %s\n' "$HEEMALSCAN_FIXTURE_WEB_PORT" "$HEEMALSCAN_FIXTURE_AGENT_PORT" > "$HEEMALSCAN_TEST_EXPORT/ports"
    fi
    echo 'PASS: backup terjadwal, rotasi dua penerima, kehilangan kunci, retensi, dan kegagalan parsial.'
}

verify_restore() {
    local destination new_pass restored_ca source_archive source_sha agent_archive agent_sha
    destination=heemalscan_package_recovery
    new_pass=$(openssl rand -hex 24)
    printf '%s\n' "ALTER ROLE $PGUSER PASSWORD '$new_pass';" "CREATE DATABASE $destination OWNER $PGUSER;" |
        runuser -u postgres -- env -u PGHOST -u PGUSER -u PGDATABASE -u PGPASSWORD psql -Xq -v ON_ERROR_STOP=1 -d postgres
    printf 'HEEMALSCAN_DATABASE_URL=postgresql://%s:%s@127.0.0.1:5432/%s?sslmode=disable\n' \
        "$PGUSER" "$new_pass" "$destination" > "$work/restore-db.env"
    apt-get install -y "$server_deb" "$agent_deb"
    source_archive=$(field "$work/server-latest.json" archive)
    source_sha=$(field "$work/server-latest.json" sha256)
    agent_archive=$(field "$work/agent-latest.json" archive)
    agent_sha=$(field "$work/agent-latest.json" sha256)
    reject heemalscan-server-admin backup restore "$work/restore-db.env" --archive "$source_archive" --identity "$work/key-unrelated" --sha256 "$source_sha"
    cp -- "$agent_archive" "$work/corrupt.hsbackup"
    printf 'changed' >> "$work/corrupt.hsbackup"
    reject heemalscan-agent-admin backup restore --archive "$work/corrupt.hsbackup" --identity "$work/key-new" --sha256 "$agent_sha"
    heemalscan-server-admin backup restore "$work/restore-db.env" --archive "$source_archive" --identity "$work/key-new" --sha256 "$source_sha"
    heemalscan-agent-admin backup restore --archive "$agent_archive" --identity "$work/key-new" --sha256 "$agent_sha"
    reject heemalscan-agent-admin backup restore --archive "$agent_archive" --identity "$work/key-new" --sha256 "$agent_sha"
    printf '%s\n' "$record" | sha256sum -c --strict
    [[ $(agent_identity) == "$identity" ]]
    [[ $(sha256sum "$agent_state/quarantine/$object.blob" | cut -d ' ' -f1) == "$checksum" ]]
    [[ $(stat -c '%U:%a' -- "$agent_state/quarantine/$object.blob") == heemalscan-quarantine:600 ]]
    [[ $(PGPASSWORD="$new_pass" psql -d "$destination" -XqAt -v ON_ERROR_STOP=1 -c 'select encode(sha256, '\''hex'\'') from heemalscan.quarantine_items') == "$checksum" ]]
    start_center
    restored_ca="$server/tls/local-ca.crt"
    python3 "$test_dir/recovered.py" "$work/recovery-fixture.json" "$restored_ca"
    heemalscan-agent-admin heartbeat
    heemalscan-agent-admin backup unpack --archive "$agent_archive" --identity "$work/key-new" --sha256 "$agent_sha" --destination "$work/review"
    [[ $(sha256sum "$work/review/state/quarantine/$object.blob" | cut -d ' ' -f1) == "$checksum" ]]
    apt-get purge -y heemalscan-agent heemalscan-server
    runuser -u postgres -- env -u PGHOST -u PGUSER -u PGDATABASE -u PGPASSWORD dropdb "$destination"
    echo 'PASS: restore bersih, login, lisensi, heartbeat agent, metadata dan blob karantina.'
}
