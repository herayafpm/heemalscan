"""Generate inert fixture data and measure an installed HeemalScan package."""

import argparse
from collections import Counter
import errno
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import sqlite3
import subprocess
import time


QUEUE = Path('/var/lib/heemalscan-agent/identity/queue.sqlite')
VAULT = Path('/var/lib/heemalscan-agent/quarantine')
MARKER = b'HeemalScan HS027 inert quarantine marker\n'
MARKER_MIB = (b'HeemalScan HS027 inert quarantine marker at 1 MiB\n' + (b' ' * 63 + b'\n') * 16384)[:1 << 20]
PNG = bytes.fromhex('89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de'
                    '0000000c49444154789c63606060000000040001f61738550000000049454e44ae426082')


def fixture_root(name):
    return Path('/srv') / ('hs027-' + name)


def dataset(name, count):
    root = fixture_root(name)
    root.mkdir(mode=0o755)
    entries = Counter()
    sizes = Counter()
    kinds = ['php'] * 30 + ['js'] * 25 + ['py'] * 20 + ['json'] * 24 + ['png']
    for i in range(count):
        if i % 100 == 0:
            folder = root / f'group-{i // 100:04d}'
            folder.mkdir(mode=0o755)
        kind = kinds[i % 100]
        if kind == 'png':
            data = PNG
        else:
            partition = (i * 17 + i // 100) % 100
            size = 512 if partition < 70 else 4096 if partition < 95 else 32768
            header = {'php': f'<?php echo "Fixture {i}";\n', 'js': f'export const label = "Fixture {i}";\n',
                      'py': f'label = "Fixture {i}"\n', 'json': f'{{"label": "Fixture {i}"}}\n'}[kind].encode()
            padding = (b' ' * 63 + b'\n') * (size // 64 + 1)
            data = header + padding[:size - len(header)]
        (folder / f'asset-{i:06d}.{kind}').write_bytes(data)
        entries[kind] += 1
        sizes[len(data)] += 1
    return {'files': count, 'bytes': sum(size * n for size, n in sizes.items()),
            'extensions': dict(entries), 'size_histogram_bytes': dict(sizes)}


def read_queue(timeout=1):
    return sqlite3.connect(QUEUE.as_uri() + '?mode=ro', uri=True, timeout=timeout)


def scan(target):
    with read_queue() as db:
        before = dict(db.execute('SELECT path,observed_at FROM file_observations WHERE target_id=?', (target,)))
    start = time.monotonic()
    subprocess.run(['heemalscan-agent-admin', 'sync'], check=True, stdout=subprocess.DEVNULL)
    elapsed = time.monotonic() - start
    with read_queue() as db:
        after = dict(db.execute('SELECT path,observed_at FROM file_observations WHERE target_id=?', (target,)))
        pending = db.execute('SELECT count(*) FROM file_observations WHERE reported=0').fetchone()[0]
        rules = [version for version, in db.execute(
            "SELECT DISTINCT json_extract(payload,'$.analysis.rule_set_version') FROM file_observations WHERE target_id=? ORDER BY 1",
            (target,)) if version]
    reused = sum(path in before and before[path] == stamp for path, stamp in after.items())
    return {'seconds': elapsed, 'rows_before': len(before), 'rows_after': len(after),
            'reused_rows_retained': reused, 'observation_backlog': pending, 'rule_versions_seen': rules}


def resource():
    cpu = [int(n) for n in Path('/proc/stat').read_text().splitlines()[0].split()[1:9]]
    mem = {key: int(value.split()[0]) for key, value in
           (line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines())}
    workers = set()
    for path in Path('/sys/fs/cgroup/system.slice').glob('*/workers/worker-*'):
        try:
            pids = (path / 'pids.max').read_text().strip()
            if pids != 'max':
                workers.add(((path / 'cpu.max').read_text().strip(), (path / 'memory.max').read_text().strip(), pids))
        except OSError as error:
            if error.errno not in (errno.ENOENT, errno.ENODEV):
                raise
    disk = shutil.disk_usage('/var/lib')
    result = {'cpu_ticks': sum(cpu), 'idle_ticks': sum(cpu[3:5]),
              'ram_total_kib': mem['MemTotal'], 'ram_used_kib': mem['MemTotal'] - mem['MemAvailable'],
              'disk_total_bytes': disk.total, 'disk_free_bytes': disk.free, 'worker_limits_seen': sorted(workers),
              'monotonic': time.monotonic()}
    if QUEUE.is_file():
        try:
            with read_queue(0.05) as db:
                result['observation_pending'], result['observation_high_id'] = db.execute(
                    'SELECT count(*) FILTER (WHERE reported=0),COALESCE(max(id),0) FROM file_observations').fetchone()
                result['quarantine_pending'] = db.execute(
                    "SELECT count(*) FROM quarantine_actions WHERE status='contained' AND registered=0").fetchone()[0]
        except sqlite3.OperationalError as error:
            if 'locked' not in str(error):
                raise
    return result


def prepare_quarantine(target):
    user = pwd.getpwnam('heemalscan-quarantine')
    root, hold = fixture_root('uploads'), fixture_root('hold')
    root.mkdir(mode=0o755)
    hold.mkdir(mode=0o700)
    for path in (root, hold):
        os.chown(path, user.pw_uid, user.pw_gid)
    stat = root.stat()
    manifest = Path('/etc/heemalscan-agent/quarantine/targets.json')
    manifest.write_text(json.dumps({'targets': [{'target_id': target, 'root_path': str(root), 'hold_path': str(hold),
                                                 'device': stat.st_dev, 'inode': stat.st_ino}]}))
    os.chown(manifest, 0, user.pw_gid)
    manifest.chmod(0o640)
    subprocess.run(['systemctl', 'start', 'heemalscan-quarantine.service'], check=True)


def offline_state(target):
    root = fixture_root('uploads')
    with read_queue() as db:
        delayed = db.execute("SELECT count(*) FROM file_observations WHERE target_id=? AND path LIKE 'reconnect-%' "
                             "AND json_extract(payload,'$.reason')='quarantine_policy_unavailable'", (target,)).fetchone()[0]
    return {'present': len(list(root.glob('reconnect-*.txt'))), 'policy_delayed': delayed}


def upload(target, prefix, count, sequential):
    user = pwd.getpwnam('heemalscan-quarantine')
    root = fixture_root('uploads')
    sent, local, visible = {}, {}, {}
    backlog = 0
    payload = MARKER_MIB if prefix == 'idle-mib' else MARKER
    expected = hashlib.sha256(payload).hexdigest()
    started = time.monotonic()

    def publish(i):
        name = f'{prefix}-{i:03d}.txt'
        staging = root.parent / f'.hs027-{name}.upload'
        with staging.open('xb') as file:
            file.write(payload)
            os.fchown(file.fileno(), user.pw_uid, user.pw_gid)
            os.fchmod(file.fileno(), 0o644)
            file.flush()
            os.fsync(file.fileno())
        os.replace(staging, root / name)
        sent[name] = time.monotonic()

    def sample(db):
        nonlocal backlog
        rows = db.execute('SELECT path,id,status,registered,sha256,reason FROM quarantine_actions '
                          'WHERE target_id=? AND path LIKE ?', (target, prefix + '-%')).fetchall()
        now = time.monotonic()
        backlog = max(backlog, sum(row[2] == 'contained' and not row[3] for row in rows))
        for name, object_id, status, acknowledged, digest, reason in rows:
            if name not in sent:
                continue
            if status in ('failed', 'partial'):
                raise RuntimeError(f'{name} {status} ({reason})')
            if status != 'contained':
                continue
            if name not in local:
                blob = VAULT / (object_id + '.blob')
                journal = json.loads((VAULT / (object_id + '.json')).read_text())
                if (digest != expected or (root / name).exists() or hashlib.sha256(blob.read_bytes()).hexdigest() != expected or
                        journal['request']['rule_version'] != '1.0.28'):
                    raise RuntimeError(f'invalid quarantine evidence for {name}')
                local[name] = now
            if acknowledged:
                visible.setdefault(name, now)

    def await_count(db, evidence, number, timeout):
        end = time.monotonic() + timeout
        while len(evidence) < number and time.monotonic() < end:
            try:
                sample(db)
            except sqlite3.OperationalError as error:
                if 'locked' not in str(error):
                    raise
            if len(evidence) < number:
                time.sleep(0.025 if evidence is local else 0.1)
        if len(evidence) != number:
            raise RuntimeError(f'{prefix}: expected {number}, confirmed local {len(local)}, center {len(visible)}')

    with read_queue() as db:
        for i in range(count):
            publish(i)
            if sequential:
                await_count(db, local, i + 1, 45)
                await_count(db, visible, i + 1, 30)
        await_count(db, local, count, 180)
        await_count(db, visible, count, 600)
    return {'fixture_bytes': len(payload), 'samples': count, 'publication_span_seconds': max(sent.values()) - min(sent.values()),
            'local_seconds': [local[name] - at for name, at in sent.items()],
            'acknowledged_seconds': [visible[name] - at for name, at in sent.items()],
            'quarantine_backlog_peak': backlog, 'drain_after_last_local_seconds': max(visible.values()) - max(local.values()),
            'last_local_monotonic': max(local.values()), 'last_ack_monotonic': max(visible.values()),
            'total_seconds': max(visible.values()) - started}


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='command', required=True)
    data = sub.add_parser('dataset')
    data.add_argument('name', choices=['cold', 'large', 'cache', 'cache-fixed'])
    data.add_argument('count', type=int, choices=[1000, 10000, 100000])
    sub.add_parser('resource')
    sub.add_parser('scan').add_argument('target')
    sub.add_parser('prepare-quarantine').add_argument('target')
    sub.add_parser('offline-state').add_argument('target')
    uploads = sub.add_parser('upload')
    uploads.add_argument('target')
    uploads.add_argument('prefix', choices=['idle', 'idle-mib', 'burst', 'reconnect'])
    uploads.add_argument('count', type=int, choices=[4, 20, 40, 100])
    uploads.add_argument('--sequential', action='store_true')
    args = parser.parse_args()
    if args.command == 'dataset':
        result = dataset(args.name, args.count)
    elif args.command == 'resource':
        result = resource()
    elif args.command == 'scan':
        result = scan(args.target)
    elif args.command == 'prepare-quarantine':
        result = prepare_quarantine(args.target)
    elif args.command == 'offline-state':
        result = offline_state(args.target)
    else:
        result = upload(args.target, args.prefix, args.count, args.sequential)
    print(json.dumps(result))


if __name__ == '__main__':
    main()
