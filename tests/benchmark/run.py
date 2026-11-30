"""Drive the HS027 benchmark against disposable Ubuntu package installations."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hmac
import http.cookiejar
import json
import math
import os
from pathlib import Path
import secrets
import shlex
import ssl
import subprocess
import time
import urllib.error
import urllib.request
import uuid


PROBE = '/var/tmp/hs027-probe.py'


class Lab:
    def __init__(self, fixture):
        self.fixture = fixture
        self.dashboard = (fixture / 'dashboard').read_text().strip()
        self.output = fixture / 'result.json'
        self.report = json.loads(self.output.read_text()) if self.output.exists() else {}
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=fixture / 'tls-ca.crt')),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )
        self.csrf = None

    def save(self):
        temporary = self.output.with_suffix('.tmp')
        temporary.write_text(json.dumps(self.report, indent=2) + '\n')
        temporary.replace(self.output)

    def command(self, node, *arguments, data=None, timeout=2400):
        port = (self.fixture / str(node) / 'port').read_text().strip()
        flags = ['ssh', '-p', port, '-i', str(self.fixture / 'ssh'), '-o', 'BatchMode=yes',
                 '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=5', '-o', 'StrictHostKeyChecking=yes',
                 '-o', f'UserKnownHostsFile={self.fixture / "known"}', '-o', 'ControlMaster=auto',
                 '-o', 'ControlPersist=45', '-o', f'ControlPath={self.fixture / str(node) / "control"}']
        return subprocess.check_output([*flags, 'ubuntu@127.0.0.1', shlex.join(['sudo', *arguments])],
                                       input=data, timeout=timeout)

    def send(self, node, data, pathname, mode='0644'):
        self.command(node, 'sh', '-ec', 'tmp=$(mktemp); trap \'rm -f "$tmp"\' EXIT; '
                     'cat > "$tmp"; install -m "$1" "$tmp" "$2"', 'sh', mode, pathname, data=data)

    def probe(self, node, *args):
        return json.loads(self.command(node, 'python3', PROBE, *map(str, args), timeout=7200 if args[0] == 'scan' else 2400))

    def request(self, route, expect=200, body=None, method=None, key=None, content_type=None):
        headers = {'Origin': self.dashboard, 'Content-Type': 'application/json'}
        if self.csrf:
            headers['X-CSRF-Token'] = self.csrf
        if key:
            headers['Idempotency-Key'] = key
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        elif body is not None:
            headers['Content-Type'] = content_type or 'application/octet-stream'
        request = urllib.request.Request(self.dashboard + '/api/v1/' + route, body, headers, method=method)
        try:
            with self.opener.open(request, timeout=15) as response:
                if response.status != expect:
                    raise RuntimeError(f'{route}: expected HTTP {expect}, got {response.status}')
                payload = response.read()
                return json.loads(payload) if payload else None
        except urllib.error.HTTPError as error:
            # The response code is sufficient for diagnostics and excludes fixture credentials.
            raise RuntimeError(f'{route}: HTTP {error.code}') from error

    def login(self, first=False):
        state = self.fixture / 'account.json'
        if first:
            token = json.loads((self.fixture / 'bootstrap.json').read_text())['token']
            account = {'login': 'benchmark.fixture', 'password': secrets.token_urlsafe(24)}
            seed = self.request('auth/setup/start', body={'token': token})['totp_secret']
            digest = hmac.digest(base64.b32decode(seed + '=' * (-len(seed) % 8)),
                                 (int(time.time()) // 30).to_bytes(8, 'big'), 'sha1')
            offset = digest[-1] & 15
            code = f'{(int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff) % 1000000:06d}'
            setup = self.request('auth/setup/finish', 201, {**account, 'token': token, 'code': code})
            state.write_text(json.dumps({'account': account, 'codes': setup['recovery_codes']}))
        saved = json.loads(state.read_text())
        challenge = self.request('auth/login', 202, saved['account'])['challenge_token']
        session = self.request('auth/mfa/verify', body={'challenge_token': challenge, 'method': 'recovery_code',
                                                       'code': saved['codes'].pop(0)})
        self.csrf = session['csrf_token']
        state.write_text(json.dumps(saved))

    def configure(self):
        if self.report:
            raise RuntimeError('use a fresh lab for setup')
        source = Path(__file__).with_name('probe.py').read_bytes()
        for node in range(6):
            if self.command(node, 'hostname').decode().strip() != f'heemalscan-bench-{node}':
                raise RuntimeError('unexpected fixture hostname')
        self.login(first=True)
        license_state = self.request('licenses/import', 201, (self.fixture / 'fixture.license').read_bytes())
        if license_state['status'] != 'active':
            raise RuntimeError('fixture license did not activate')
        self.request('updates/import', 201, (self.fixture / 'fixture.hsupdate').read_bytes())
        self.send(0, source, PROBE, '0700')
        agents = []
        for node in range(1, 6):
            self.send(node, source, PROBE, '0700')
            files = [('tls-ca.crt', 'bench-ca.crt'), ('license.pem', 'bench-license.pem'), ('update.pem', 'bench-update.pem')]
            for local, remote in files:
                self.send(node, (self.fixture / local).read_bytes(), '/etc/heemalscan-agent/' + remote)
            token = self.request('agent-enrollment-tokens', 201, {})['token']
            result = self.command(node, 'heemalscan-agent-admin', 'enroll', '--server', 'https://10.127.27.1:8443',
                                  '--server-ca', '/etc/heemalscan-agent/bench-ca.crt', '--name', f'benchmark-agent-{node}',
                                  '--license-trust', 'fixture=/etc/heemalscan-agent/bench-license.pem',
                                  '--update-trust', 'fixture=/etc/heemalscan-agent/bench-update.pem', data=(token + '\n').encode())
            agents.append(str(uuid.UUID(result.decode().strip())))
            print(f'agent {node} enrolled', flush=True)
        self.report.update(started_at=datetime.now(timezone.utc).isoformat(), agents=agents,
                           kernel=self.command(0, 'uname', '-r').decode().strip(),
                           cpu=self.command(0, 'lscpu').decode().splitlines(),
                           engine=json.loads(self.command(0, 'heemalscan-server', '--version')),
                           rules_version='1.0.27', rules_serial=1)
        self.save()

    def create_target(self, node, name):
        data = {'name': f'HS027 {name} {node}', 'kind': 'project', 'root_path': f'/srv/hs027-{name}',
                'agent_id': self.report['agents'][node - 1]}
        return self.request('targets', 201, data, key=f'hs027-target-{name}-{node}')['id']

    def approve(self, node, name, target):
        self.command(node, 'heemalscan-agent-admin', 'approve-target', '--target', target, '--root', f'/srv/hs027-{name}')
        if self.request(f'targets/{target}')['status'] != 'active':
            raise RuntimeError(f'target {name} was not approved')

    def collect(self, tasks, interval=10):
        """Sample center plus active agents while their benchmark operations run."""
        samples = []
        with ThreadPoolExecutor(max_workers=len(tasks) + 2) as pool:
            operations = {node: pool.submit(work) for node, work in tasks.items()}
            while not all(task.done() for task in operations.values()):
                captured = {node: self.probe(node, 'resource') for node in [0, *tasks]}
                samples.append({'seconds': time.monotonic(), 'nodes': captured})
                if len(samples) % max(1, 60 // interval) == 0:
                    print('active checks:', [node for node, task in operations.items() if not task.done()], flush=True)
                if any(task.done() and task.exception() is not None for task in operations.values()):
                    break
                # Poll during long scans so the session stays active.
                self.request('jobs?limit=10')
                time.sleep(interval)
            results = {node: future.result() for node, future in operations.items()}
        return results, summarize_resources(samples)

    def scan(self, name, nodes, count, warm=False, retry=False):
        datasets, targets = {}, {}
        if not warm and not retry:
            with ThreadPoolExecutor(max_workers=len(nodes)) as pool:
                futures = {node: pool.submit(self.probe, node, 'dataset', name, count) for node in nodes}
                datasets = {node: future.result() for node, future in futures.items()}
            for node in nodes:
                targets[node] = self.create_target(node, name)
                self.approve(node, name, targets[node])
            # Files must be older than the default stability window at the start of a full scan.
            time.sleep(3)
        else:
            targets = {node: self.report[name]['jobs'][str(node)]['target'] for node in nodes}
            datasets = {node: self.report[name]['datasets'][str(node)] for node in nodes}
        profile = 'quick' if name.startswith('cache') else 'full'
        phase = name + ('_warm' if warm else '')
        jobs = {node: self.request('scans', 202, {'target_id': target, 'profile': profile},
                                  key=f'hs027-scan-{phase}-{node}' + ('-retry' if retry else ''))['id']
                for node, target in targets.items()}
        print(f'{phase}: {count} files on {len(nodes)} agent(s)', flush=True)
        measured, resources = self.collect({node: (lambda node=node, target=target: self.probe(node, 'scan', target))
                                           for node, target in targets.items()}, interval=5)
        results = {entry['id']: entry for entry in self.request('jobs?limit=100')['items']}
        for node, recorded in measured.items():
            job = results[jobs[node]]
            recorded.update(status=job['status'], error_code=job.get('error_code'), files_processed=job['files_processed'],
                            target=targets[node], files_per_second=job['files_processed'] / recorded['seconds'])
            print(f'agent {node}: {job["files_processed"]}/{count} files in {recorded["seconds"]:.2f}s ({job["status"]})', flush=True)
        self.report[phase] = {'jobs': {str(k): v for k, v in measured.items()}, 'resources': resources,
                              'datasets': {str(k): v for k, v in datasets.items()}}
        self.save()
        rule_version = self.report.get('quarantine_rules_version', self.report['rules_version'])
        if any(summary['files_processed'] != count or summary['status'] not in ('completed', 'partial') or
               summary['rule_versions_seen'] != [rule_version] or (warm and summary['reused_rows_retained'] != count)
               for summary in measured.values()):
            raise RuntimeError(f'{phase} did not inspect the full input with rules {rule_version}; results retained')

    def quarantine(self):
        node = 2
        self.request('updates/import', 201, (self.fixture / 'quarantine.hsupdate').read_bytes())
        self.report['quarantine_rules_version'] = '1.0.28'
        self.send(node, Path(__file__).with_name('probe.py').read_bytes(), PROBE, '0700')
        for _ in range(20):
            backlog = self.probe(node, 'resource').get('observation_pending')
            if backlog == 0:
                break
            self.command(node, 'heemalscan-agent-admin', 'sync')
        else:
            raise RuntimeError('cannot establish an empty observation queue')
        target = self.create_target(node, 'uploads')
        self.probe(node, 'prepare-quarantine', target)
        self.approve(node, 'uploads', target)
        path = f'configuration/target?id={target}'
        version = self.request(path)['version']
        settings = self.request(path, body={'expected_version': version, 'overrides': {'quarantine.auto_enabled': True}}, method='PUT')
        if not settings['effective']['quarantine.auto_enabled']:
            raise RuntimeError('target quarantine was not enabled')
        self.command(node, 'heemalscan-agent-admin', 'sync')
        for job in self.report['cold']['jobs'].values():
            self.request(f'targets/{job["target"]}/disable', 204, method='POST')
        if 'cache' in self.report:
            previous = self.report['cache']['jobs'][str(node)]['target']
            self.request(f'targets/{previous}/disable', 204, method='POST')
        self.command(node, 'systemctl', 'start', 'heemalscan-agent.service')
        time.sleep(3)
        try:
            for name, quantity, options in [('idle', 40, ('--sequential',)), ('idle-mib', 20, ('--sequential',)), ('burst', 100, ())]:
                print(f'{name}: {quantity} project uploads', flush=True)
                measured, resources = self.collect(
                    {node: lambda: self.probe(node, 'upload', target, name, quantity, *options)}, interval=2)
                record = measured[node]
                record.update(local=summarize_latency(record['local_seconds']),
                              acknowledged=summarize_latency(record['acknowledged_seconds']), resources=resources)
                self.report[name] = record
                self.save()
                print(f'{name}: local p95 {record["local"]["p95"]:.3f}s; '
                      f'center ack p95 {record["acknowledged"]["p95"]:.3f}s', flush=True)
            self.reconnect(node, target)
        finally:
            self.command(node, 'systemctl', 'stop', 'heemalscan-agent.service')

    def dashboard_burst(self):
        count = 100
        boundary = 'hs027-dashboard-upload'
        content_type = f'multipart/form-data; boundary={boundary}'
        data = b'<?php echo "Dashboard fixture";\n'
        blob = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="fixture.php"\r\n'
                'Content-Type: application/octet-stream\r\n\r\n').encode() + data + f'\r\n--{boundary}--\r\n'.encode()

        def submit(_):
            try:
                return self.request('uploads', 202, blob, content_type=content_type)['id']
            except RuntimeError as error:
                if isinstance(error.__cause__, urllib.error.HTTPError) and error.__cause__.code == 429:
                    return None
                raise

        start = time.monotonic()
        with ThreadPoolExecutor(max_workers=20) as pool:
            accepted = [identifier for identifier in pool.map(submit, range(count)) if identifier]
        intake = time.monotonic() - start
        remaining = set(accepted)
        while remaining and time.monotonic() - start < 60:
            for identifier in list(remaining):
                status = self.request(f'uploads/{identifier}')['status']
                if status == 'completed':
                    remaining.remove(identifier)
                elif status not in ('queued', 'running', 'scanning'):
                    raise RuntimeError(f'unexpected dashboard upload state {status}')
            time.sleep(0.05)
        if remaining or not accepted or len(accepted) == count:
            raise RuntimeError('dashboard quota or completion did not match stress scenario')
        self.report['dashboard_burst'] = dict(attempted=count, accepted=len(accepted), rate_limited_429=count-len(accepted),
                                               completed=len(accepted), submission_seconds=intake,
                                               all_accepted_completed_seconds=time.monotonic()-start)
        self.save()
        print(f'dashboard burst: {len(accepted)} accepted, {count-len(accepted)} quota responses', flush=True)

    def reconnect(self, node, target):
        self.command(0, 'systemctl', 'stop', 'heemalscan-server.service')
        with ThreadPoolExecutor(max_workers=1) as pool:
            workload = pool.submit(self.probe, node, 'upload', target, 'reconnect', 4)
            proof = {}
            started = time.monotonic()
            try:
                for _ in range(20):
                    time.sleep(1)
                    proof = self.probe(node, 'offline-state', target)
                    if proof == {'present': 4, 'policy_delayed': 4} and time.monotonic() - started >= 10:
                        break
                else:
                    raise RuntimeError('offline fixtures did not retain their original files with a policy error')
            finally:
                offline_seconds = time.monotonic() - started
                self.command(0, 'systemctl', 'start', 'heemalscan-server.service')
            for _ in range(30):
                try:
                    with self.opener.open(self.dashboard + '/health/ready', timeout=2) as response:
                        if response.status == 200:
                            break
                except (OSError, urllib.error.URLError):
                    time.sleep(0.1)
            else:
                raise RuntimeError('center did not recover')
            ready = self.probe(node, 'resource')['monotonic']
            measured = workload.result()
        measured.update(offline_proof=proof, offline_seconds=offline_seconds,
                        ready_to_last_local_seconds=measured['last_local_monotonic'] - ready,
                        ready_to_last_ack_seconds=measured['last_ack_monotonic'] - ready)
        self.report['reconnect'] = measured
        self.save()
        print(f'reconnect: all four acknowledged after {measured["ready_to_last_ack_seconds"]:.3f}s', flush=True)


def summarize_resources(samples):
    output = {}
    for node in samples[0]['nodes'] if samples else ():
        rows = [sample['nodes'][node] for sample in samples]
        slices = [(b['cpu_ticks'] - a['cpu_ticks'], b['idle_ticks'] - a['idle_ticks']) for a, b in zip(rows, rows[1:])]
        active = [100 * (total - idle) / total for total, idle in slices if total > 0]
        output[str(node)] = {'samples': len(rows), 'cpu_mean_percent': sum(active) / len(active) if active else None,
                             'cpu_peak_sample_percent': max(active, default=None),
                             'ram_peak_mib': max(row['ram_used_kib'] for row in rows) / 1024,
                             'ram_total_mib': rows[0]['ram_total_kib'] / 1024,
                             'start_disk_free_bytes': rows[0]['disk_free_bytes'], 'disk_total_bytes': rows[0]['disk_total_bytes'],
                             'peak_observation_backlog': max(row.get('observation_pending', 0) for row in rows),
                             'peak_quarantine_backlog': max(row.get('quarantine_pending', 0) for row in rows),
                             'observed_worker_limits': sorted({tuple(limit) for row in rows for limit in row['worker_limits_seen']})}
    return output


def summarize_latency(values):
    ordered = sorted(values)
    return {f'p{rank}': ordered[math.ceil(len(ordered) * rank / 100) - 1] for rank in (50, 95, 99)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable', required=True, type=Path, help='private fixture directory for a disposable VM lab')
    parser.add_argument('phase', choices=['setup', 'cold', 'large', 'cache', 'uploads'])
    args = parser.parse_args()
    os.umask(0o077)
    lab = Lab(args.disposable.resolve())
    if args.phase == 'setup':
        lab.configure()
        return
    lab.login()
    if args.phase == 'cold':
        lab.scan('cold', range(1, 6), 10000)
    elif args.phase == 'large':
        if 'cache_warm' not in lab.report:
            lab.scan('cache', [2], 1000)
            lab.scan('cache', [2], 1000, warm=True)
        if 'reconnect' not in lab.report:
            lab.quarantine()
        if 'dashboard_burst' not in lab.report:
            lab.dashboard_burst()
        lab.scan('large', [1], 100000)
    elif args.phase == 'cache':
        lab.scan('cache', [2], 1000)
        lab.scan('cache', [2], 1000, warm=True)
    else:
        lab.quarantine()
        lab.dashboard_burst()


if __name__ == '__main__':
    main()
