# Included by lifecycle.sh only for disposable upgrade tests.

json_value() {
    python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); print(*(str(v[k]) for k in sys.argv[2:]))' "$@"
}

sign_deb() {
    "$HEEMALSCAN_TEST_UPGRADE/heemalscan-update-package" pack --kind software --channel "$1-linux-amd64" \
        --version "$2" --serial "$3" --minimum-engine 0.1.0-dev --released-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --provenance integration/upgrade --key-id fixture --private-key "$work/update.key" --payload "$4" --out "$work/$5.hsupdate"
}

check_pending() {
    [[ $(psql -XqAt -v ON_ERROR_STOP=1 -c "SELECT status FROM heemalscan.jobs WHERE id='$pending'") == queued ]]
}

exercise_upgrade() {
    local role recipient operation transcript attempt marker before updated_dsn restore_db new_password old_deb inflight base
    # Nomor migrasi dasar ditulis build-upgrade-fixtures.sh; fixture menambah base+1 dan base+2.
    base=$(cat "$HEEMALSCAN_TEST_UPGRADE/migration-base")
    [[ $base =~ ^[0-9]+$ ]]
    recipient=$(heemalscan-server-admin backup keygen "$work/recovery.key")
    for role in server agent; do
        install -d -m 0700 "$work/snapshots-$role"
        printf 'HEEMALSCAN_BACKUP_DIR=%s/snapshots-%s\nHEEMALSCAN_BACKUP_RECIPIENTS=%s\n' "$work" "$role" "$recipient" > "/etc/heemalscan-$role/backup.env"
    done
    sign_deb server 0.1.0-dev 1 "$server_deb" previous-server
    sign_deb agent 0.1.0-dev 1 "$agent_deb" previous-agent
    sign_deb server 0.1.1-dev 2 "$HEEMALSCAN_TEST_UPGRADE/bad-migration.deb" bad-migration
    sign_deb server 0.1.1-dev 3 "$HEEMALSCAN_TEST_UPGRADE/next-server.deb" next-server
    sign_deb agent 0.1.1-dev 2 "$HEEMALSCAN_TEST_UPGRADE/next-agent.deb" next-agent
    sign_deb server 0.1.2-dev 4 "$HEEMALSCAN_TEST_UPGRADE/bad-health.deb" bad-health
    pending=$(psql -XqAt -v ON_ERROR_STOP=1 -c "INSERT INTO heemalscan.jobs(target_id,trigger,profile,available_at)
        SELECT id,'manual','quick',now()+interval '10 minutes' FROM heemalscan.targets WHERE name='Package fixture' RETURNING id")
    [[ -n "$pending" ]]

    cp -- "$work/next-server.hsupdate" "$work/tamper.hsupdate"
    printf 'tampered fixture\n' >> "$work/tamper.hsupdate"
    reject heemalscan-server-admin upgrade apply --candidate "$work/tamper.hsupdate" --previous "$work/previous-server.hsupdate"
    [[ ! -e "$server_state/.maintenance" ]]
    inflight=$(psql -XqAt -v ON_ERROR_STOP=1 -c "INSERT INTO heemalscan.jobs(target_id,trigger,profile,status)
        SELECT target_id,'manual','quick','running' FROM heemalscan.jobs WHERE id='$pending' RETURNING id")
    psql -Xq -v ON_ERROR_STOP=1 -c "INSERT INTO heemalscan.job_attempts(job_id,attempt,lease_token_hash,lease_expires_at)
        VALUES ('$inflight',1,decode(repeat('42',32),'hex'),now()+interval '2 minutes')"
    reject heemalscan-server-admin upgrade apply --candidate "$work/bad-migration.hsupdate" --previous "$work/previous-server.hsupdate" --drain-timeout 1s
    heemalscan-server-admin upgrade status > "$work/status.json"
    [[ $(json_value "$work/status.json" phase package_touched) == 'rolled_back False' ]]
    [[ $(psql -XqAt -c "SELECT status FROM heemalscan.jobs WHERE id='$inflight'") == running ]]
    psql -Xq -v ON_ERROR_STOP=1 -c "UPDATE heemalscan.job_attempts SET finished_at=now(),reported_status='completed' WHERE job_id='$inflight';
        UPDATE heemalscan.jobs SET status='completed',finished_at=now() WHERE id='$inflight'"
    reject heemalscan-server-admin upgrade apply --candidate "$work/bad-migration.hsupdate" --previous "$work/previous-server.hsupdate"
    heemalscan-server-admin upgrade status > "$work/status.json"
    [[ $(json_value "$work/status.json" phase) == rolled_back ]]
    [[ $(psql -XqAt -c 'SELECT max(version) FROM heemalscan.schema_migrations') == "$base" ]]
    [[ $(dpkg-query -W -f='${Version}' heemalscan-server) == 0.1.0~dev && ! -e "$server_state/.maintenance" ]]
    check_pending
    echo 'PASS: paket rusak ditolak dan kesalahan SQL memulihkan paket lama tanpa kehilangan antrean.'

    transcript="$work/interrupted.log"
    heemalscan-server-admin upgrade apply --candidate "$work/next-server.hsupdate" --previous "$work/previous-server.hsupdate" > "$transcript" 2>&1 &
    operation=$!
    for ((attempt=0; attempt<120; attempt++)); do
        if [[ $(psql -XqAt -c "SELECT count(*) FROM pg_stat_activity WHERE application_name='heemalscan-backup' AND state='active' AND wait_event='PgSleep'") == 1 ]]; then break; fi
        if ! kill -0 "$operation" 2>/dev/null; then cat "$transcript" >&2; return 1; fi
        sleep 0.2
    done
    [[ $attempt -lt 120 ]]
    systemctl stop heemalscan-server-upgrade.service
    if wait "$operation"; then echo 'Upgrade fixture tidak terhenti.' >&2; return 1; fi
    marker="$server_state/.maintenance"
    [[ -f "$marker" && $(cat "$marker") == frozen ]]
    [[ $(psql -XqAt -c 'SELECT max(version) FROM heemalscan.schema_migrations') == "$base" ]]
    heemalscan-server-admin upgrade status > "$work/status.json"
    [[ $(json_value "$work/status.json" phase) == migrating ]]
    heemalscan-server-admin upgrade resume > "$work/status.json"
    [[ $(json_value "$work/status.json" phase) == complete && ! -e "$marker" ]]
    [[ $(psql -XqAt -c 'SELECT max(version) FROM heemalscan.schema_migrations') == "$((base + 1))" ]]
    check_pending
    heemalscan-agent-admin upgrade apply --candidate "$work/next-agent.hsupdate" --previous "$work/previous-agent.hsupdate" > "$work/agent-status.json"
    [[ $(json_value "$work/agent-status.json" phase) == complete && $(agent_identity) == "$identity" ]]
    [[ $(dpkg-query -W -f='${Version}' heemalscan-agent) == 0.1.1~dev ]]
    echo 'PASS: interupsi migrasi dapat dilanjutkan dan upgrade agent mempertahankan identitas.'

    reject heemalscan-server-admin upgrade apply --candidate "$work/bad-health.hsupdate" --previous "$work/next-server.hsupdate"
    heemalscan-server-admin upgrade status > "$work/status.json"
    [[ $(json_value "$work/status.json" phase) == restore_required ]]
    [[ -f "$server_state/.upgrade-blocked" && -f "$marker" ]]
    [[ $(psql -XqAt -c 'SELECT max(version) FROM heemalscan.schema_migrations') == "$((base + 2))" ]]
    reject systemctl is-active --quiet heemalscan-server.service
    read -r before updated_dsn < <(python3 - "$work/status.json" <<'PY'
import json,sys
with open(sys.argv[1]) as src:
    backup=json.load(src)["backup"]
    print(backup["archive"], backup["sha256"])
PY
)
    heemalscan-server-admin backup verify --archive "$before" --sha256 "$updated_dsn" --identity "$work/recovery.key"
    old_deb=$(json_value "$work/status.json" previous_deb)
    cp -- "$old_deb" "$work/recovery.deb"
    apt-get purge -y heemalscan-server
    chmod 0644 "$work/recovery.deb"
    apt-get install -y "$work/recovery.deb"
    restore_db=heemalscan_upgrade_recovery
    new_password=$(openssl rand -hex 24)
    printf '%s\n' "CREATE ROLE $restore_db LOGIN PASSWORD '$new_password';" "CREATE DATABASE $restore_db OWNER $restore_db;" |
        runuser -u postgres -- env -u PGHOST -u PGUSER -u PGDATABASE -u PGPASSWORD psql -Xq -v ON_ERROR_STOP=1 -d postgres
    printf 'HEEMALSCAN_DATABASE_URL=postgresql://%s:%s@127.0.0.1:5432/%s?sslmode=disable\n' "$restore_db" "$new_password" "$restore_db" > "$work/upgrade-restore-db.env"
    heemalscan-server-admin backup restore "$work/upgrade-restore-db.env" --archive "$before" --sha256 "$updated_dsn" --identity "$work/recovery.key"
    start_center
    [[ $(PGPASSWORD="$new_password" psql -U "$restore_db" -d "$restore_db" -XqAt -c 'SELECT max(version) FROM heemalscan.schema_migrations') == "$((base + 1))" ]]
    [[ $(PGPASSWORD="$new_password" psql -U "$restore_db" -d "$restore_db" -XqAt -c "SELECT status FROM heemalscan.jobs WHERE id='$pending'") == queued ]]
    echo 'PASS: kegagalan setelah perubahan skema memblokir downgrade dan snapshot memulihkan antrean.'
}
