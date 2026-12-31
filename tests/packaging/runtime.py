import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
import pwd
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error
import uuid
from pathlib import Path


origin = "https://127.0.0.1:" + os.environ["HEEMALSCAN_FIXTURE_WEB_PORT"]
agent_origin = "https://127.0.0.1:" + os.environ["HEEMALSCAN_FIXTURE_AGENT_PORT"]
agent_ca = "/etc/heemalscan-agent/ca.crt"
root = Path("/srv/heemalscan-package-fixture")
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=agent_ca)),
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
)


def request(route, status, body=None, csrf=None, content_type="application/json", key=None, method=None):
    headers = {"Origin": origin, "Content-Type": content_type}
    if csrf:
        headers["X-CSRF-Token"] = csrf
    if key:
        headers["Idempotency-Key"] = key
    if isinstance(body, dict):
        body = json.dumps(body).encode()
    request = urllib.request.Request(origin + "/api/v1/" + route, body, headers, method=method)
    with opener.open(request, timeout=10) as response:
        assert response.status == status, f"{route} returned HTTP {response.status}"
        return json.load(response)


def totp(seed):
    key = base64.b32decode(seed + "=" * (-len(seed) % 8))
    counter = (int(time.time()) // 30).to_bytes(8, "big")
    digest = hmac.digest(key, counter, "sha1")
    offset = digest[-1] & 15
    return f"{(int.from_bytes(digest[offset:offset + 4], 'big') & 0x7fffffff) % 1000000:06d}"


def quarantine_fixture(path, target_id):
    owner = pwd.getpwnam("heemalscan-quarantine")
    hold = root.parent / "heemalscan-package-fixture-hold"
    hold.mkdir(mode=0o700)
    for destination in (root, hold, path):
        os.chown(destination, owner.pw_uid, owner.pw_gid)
    root_stat = root.stat()
    manifest = Path("/etc/heemalscan-agent/quarantine/targets.json")
    manifest.write_text(json.dumps({"targets": [{
        "target_id": target_id, "root_path": str(root), "hold_path": str(hold),
        "device": root_stat.st_dev, "inode": root_stat.st_ino,
    }]}))
    subprocess.run(["systemctl", "restart", "heemalscan-quarantine.service"], check=True)
    for _ in range(30):
        if Path("/run/heemalscan-quarantine/helper.sock").exists():
            break
        time.sleep(0.2)
    info = path.stat()
    payload = path.read_bytes()
    stamp = {"device": info.st_dev, "inode": info.st_ino, "size": len(payload), "mode": info.st_mode,
             "modified_ns": info.st_mtime_ns, "changed_ns": info.st_ctime_ns}
    digest = hashlib.sha256(payload).hexdigest()
    action = {"Target": target_id, "Path": path.name, "Hash": digest, "Stamp": stamp}
    object_id = str(uuid.UUID(bytes=hashlib.sha256(json.dumps(action, separators=(",", ":")).encode()).digest()[:16], version=4))
    quarantine = {"operation": "quarantine", "target_id": target_id, "relative_path": path.name, "action_id": object_id,
                  "sha256": digest, "stamp": stamp, "rule_id": "fixture.backup", "rule_version": "1.0.0", "quota_gib": 5}
    client = """import socket, sys
with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
    conn.settimeout(5)
    conn.connect('/run/heemalscan-quarantine/helper.sock')
    conn.sendall(sys.stdin.buffer.read())
    sys.stdout.buffer.write(conn.recv(8192))
"""
    outcome = subprocess.check_output(["runuser", "-u", "heemalscan-agent", "--", "python3", "-c", client],
                                      input=json.dumps(quarantine).encode(), timeout=10)
    assert json.loads(outcome)["status"] == "contained", outcome
    assert not path.exists()
    identity = json.loads(Path("/var/lib/heemalscan-agent/identity/identity.json").read_text())
    with tempfile.TemporaryDirectory() as work:
        cert = Path(work) / "cert"
        key = Path(work) / "key"
        cert.write_text(identity["certificate"])
        key.write_text(identity["key"])
        context = ssl.create_default_context(cafile=agent_ca)
        context.load_cert_chain(cert, key)
        api = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
        body = {"object_id": object_id, "target_id": target_id, "relative_path": path.name, "sha256": digest, "size_bytes": len(payload)}
        request = urllib.request.Request(agent_origin + "/agent/v1/quarantine/inventory", json.dumps(body).encode(),
                                         {"Content-Type": "application/json"})
        with api.open(request, timeout=10) as response:
            assert response.status == 204
    return object_id, digest


def check_protocol(target_id):
    identity = json.loads(Path("/var/lib/heemalscan-agent/identity/identity.json").read_text())
    with tempfile.TemporaryDirectory() as work:
        cert, key = Path(work) / "cert", Path(work) / "key"
        cert.write_text(identity["certificate"])
        key.write_text(identity["key"])
        context = ssl.create_default_context(cafile=agent_ca)
        context.load_cert_chain(cert, key)
        api = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
        legacy = urllib.request.Request(agent_origin + "/agent/v1/protocol")
        with api.open(legacy, timeout=10) as response:
            assert response.headers["X-HeemalScan-Protocol"] == "1"
            assert json.load(response)["protocol_version"] == "1"
        headers = {"Content-Type": "application/json", "X-HeemalScan-Protocol": "99"}
        claim = urllib.request.Request(agent_origin + "/agent/v1/jobs/claim", b'{"available_slots":1}', headers=headers)
        try:
            api.open(claim, timeout=10)
            raise AssertionError("protokol tidak kompatibel memperoleh akses antrean")
        except urllib.error.HTTPError as response:
            assert response.code == 426 and json.load(response)["code"] == "agent_protocol_incompatible"
        policy = urllib.request.Request(agent_origin + f"/agent/v1/targets/{target_id}", headers=headers)
        with api.open(policy, timeout=10) as response:
            assert json.load(response)["status"] == "active"
    print("PASS: protokol job yang tidak cocok ditolak dan pembacaan kebijakan target tetap tersedia.", flush=True)


token = json.load(sys.stdin)["token"]
account = {"login": "package.fixture", "password": secrets.token_urlsafe(24)}
seed = request("auth/setup/start", 200, {"token": token})["totp_secret"]
setup = request("auth/setup/finish", 201, {**account, "token": token, "code": totp(seed)})
challenge = request("auth/login", 202, account)["challenge_token"]
session = request("auth/mfa/verify", 200, {
    "challenge_token": challenge, "method": "recovery_code", "code": setup["recovery_codes"][0],
})
csrf = session["csrf_token"]

data = b"<?php echo 'HeemalScan package fixture';\n"
boundary = "heemalscan-package-fixture"
form = (
    f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="fixture.php"\r\n'
    'Content-Type: application/octet-stream\r\n\r\n'
).encode() + data + f"\r\n--{boundary}--\r\n".encode()
upload = request("uploads", 202, form, csrf, f"multipart/form-data; boundary={boundary}")
for _ in range(480):
    result = request(f"uploads/{upload['id']}", 200)
    if result["status"] not in ("queued", "running", "scanning"):
        break
    time.sleep(0.25)
assert result["status"] == "completed", f"upload worker reported {result['status']}: {result.get('error_code')}"
assert result["result"]["sha256"] == hashlib.sha256(data).hexdigest()
print("PASS: dashboard autentikasi dan worker upload dalam unit systemd.", flush=True)

license_status = request("licenses/import", 201, Path(sys.argv[1]).read_bytes(), csrf, "application/octet-stream")
assert license_status["status"] == "active"
enrollment = request("agent-enrollment-tokens", 201, {}, csrf)["token"]
enroll_command = [
    "heemalscan-agent-admin", "enroll", "--server", agent_origin, "--server-ca", agent_ca,
    "--license-trust", "fixture=/etc/heemalscan-agent/fixture.pem",
    "--update-trust", "fixture=/etc/heemalscan-agent/update.pem", "--name", "package-fixture",
]
agent = subprocess.check_output(enroll_command, input=enrollment + "\n", text=True).strip()
assert agent

fixture_file = root / "fixture.php"
fixture_file.write_bytes(data)
fixture_file.chmod(0o644)
target = request("targets", 201, {
    "name": "Package fixture", "kind": "project", "root_path": str(root), "agent_id": agent,
}, csrf, key="package-fixture-target")
command = ["heemalscan-agent-admin", "approve-target", "--target", target["id"], "--root", str(root)]
subprocess.run(command, check=True, timeout=45)
assert request(f"targets/{target['id']}", 200)["status"] == "active"
inspect = subprocess.check_output([
    "heemalscan-agent-admin", "inspect-file", "--target", target["id"], "--path", fixture_file.name,
], timeout=45)
assert json.loads(inspect)["sha256"] == hashlib.sha256(data).hexdigest()
if os.environ.get("HEEMALSCAN_TEST_UPGRADE"):
    check_protocol(target["id"])
if os.environ.get("HEEMALSCAN_TEST_CATALOG"):
    catalog = Path(os.environ["HEEMALSCAN_TEST_CATALOG"])
    manifest = request("updates/import", 201, catalog.read_bytes(), csrf, "application/octet-stream")
    assert manifest["kind"] == "signatures" and manifest["channel"] == "malware-hashes", manifest
    subprocess.run(["heemalscan-agent-admin", "sync"], check=True, timeout=60)
    local_catalog = Path("/var/lib/heemalscan-agent/identity/signatures.hsupdate")
    assert local_catalog.is_file() and local_catalog.stat().st_mode & 0o077 == 0, "katalog lokal agent tidak terpasang privat"
    inspected = json.loads(subprocess.check_output([
        "heemalscan-agent-admin", "inspect-file", "--target", target["id"], "--path", fixture_file.name,
    ], timeout=45))
    findings = (inspected.get("analysis") or {}).get("findings") or []
    assert any(
        finding.get("rule_id") == "signature.exact-hash" and
        finding.get("rule_version") == manifest["version"] and
        finding.get("action") == "quarantine_candidate" and
        (finding.get("evidence") or {}).get("code") == "aprensec.fixture"
        for finding in findings
    ), f"temuan katalog tidak cocok: {inspected}"
    print("PASS: katalog signature bertanda tangan diimpor, disinkronkan ke agent, dan cocok saat inspeksi file.", flush=True)
if len(sys.argv) == 3:
    object_id, digest = quarantine_fixture(fixture_file, target["id"])
    Path(sys.argv[2]).write_text(json.dumps({"object_id": object_id, "digest": digest, "agent_id": agent, "account": account,
                                           "recovery_code": setup["recovery_codes"][1]}))
subprocess.run(["systemctl", "enable", "--now", "heemalscan-agent.service"], check=True, timeout=30)
for _ in range(80):
    agents = request("agents", 200)
    if any(record["id"] == agent and record.get("last_heartbeat_at") for record in agents["items"]):
        break
    time.sleep(0.25)
else:
    raise AssertionError("agent belum mengirim heartbeat melalui mTLS")
print("PASS: enrollment, sandbox agent dan heartbeat mTLS dalam unit systemd.", flush=True)
if len(sys.argv) == 2 and not os.environ.get("HEEMALSCAN_TEST_UPGRADE"):
    config_path = f"configuration/agent?id={agent}"
    current_config = request(config_path, 200)
    request(config_path, 200, {
        "expected_version": current_config["version"],
        "overrides": {"scan.full_scan_concurrency_per_agent": 2, "scan.file_worker_concurrency_per_agent": 2},
    }, csrf, method="PUT")
    for index in range(120):
        extra = root / f"parallel-{index:03d}.txt"
        extra.write_text("clean parallel fixture\n")
        extra.chmod(0o644)
    subprocess.run(["systemctl", "restart", "heemalscan-agent.service"], check=True, timeout=30)
    for _ in range(100):
        state = json.loads(Path("/var/lib/heemalscan-agent/identity/identity.json").read_text())
        if state.get("full_scan_concurrency") == 2 and state.get("file_worker_concurrency") == 2:
            break
        time.sleep(0.2)
    else:
        raise AssertionError("agent tidak menerapkan concurrency dari heartbeat")
    first = request("scans", 202, {"target_id": target["id"], "profile": "quick"}, csrf, key="parallel-scan-fixture-0001")
    second = request("scans", 202, {"target_id": target["id"], "profile": "full"}, csrf, key="parallel-scan-fixture-0002")
    both = {first["id"], second["id"]}
    overlapping = False
    for _ in range(600):
        page = request("jobs?limit=100", 200)
        statuses = {item["id"]: item["status"] for item in page["items"] if item["id"] in both}
        if statuses.get(first["id"]) == "running" and statuses.get(second["id"]) == "running":
            overlapping = True
            break
        if all(statuses.get(job_id) in ("completed", "partial", "failed", "canceled") for job_id in both):
            break
        time.sleep(0.05)
    assert overlapping, f"dua scan tidak pernah berjalan bersamaan: {statuses}"
    for _ in range(1200):
        page = request("jobs?limit=100", 200)
        statuses = {item["id"]: item["status"] for item in page["items"] if item["id"] in both}
        if all(statuses.get(job_id) in ("completed", "partial", "failed", "canceled") for job_id in both):
            break
        time.sleep(0.1)
    assert all(statuses.get(job_id) == "completed" for job_id in both), f"scan paralel selesai tidak lengkap: {statuses}"
    print("PASS: dua scan paralel berjalan bersamaan dengan worker nyata.", flush=True)


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_port(port, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise AssertionError(f"port {port} did not open")


def run_checked(command, timeout=60, **kwargs):
    return subprocess.run(command, check=True, timeout=timeout, capture_output=True, text=True, **kwargs)


def exercise_git(agent, csrf):
    git_root = Path("/srv/heemalscan-git-fixture")
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    if git_root.exists():
        subprocess.run(["rm", "-rf", "--", str(git_root)], check=True)
    git_root.mkdir(mode=0o755)
    source = git_root / "src"
    source.mkdir()
    logs = []

    def git(*args, cwd=git_root):
        return run_checked(["git", *args], env=git_env, cwd=str(cwd)).stdout.strip()

    def write(name, content, executable=False):
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        path.chmod(0o755 if executable else 0o644)

    git("init", "-q", "-b", "main", str(source))
    write("removed.php", "<?php $c = $_POST['c'];\neval($c);\n")
    write("clean.txt", "benign fixture\n")
    write("package-lock.json", '{"lockfileVersion":3,"packages":{"":{"name":"fixture","version":"1.0.0"},'
                               '"node_modules/@fixture/demo":{"version":"1.0.0"}}}')
    write("Pipfile.lock", '{"default":{"Demo_Pip":{"version":"==1.2.4"}}}')
    write("Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n\nPLATFORMS\n  ruby\n")
    write("Package.resolved", '{"pins":[{"identity":"swift-nio","location":"https://github.com/apple/swift-nio.git","state":{"version":"2.65.0"}}],"version":2}')
    write("pubspec.lock", "packages:\n  http:\n    dependency: \"direct main\"\n    source: hosted\n    version: \"1.2.2\"\nsdks:\n  dart: \">=3.0.0 <4.0.0\"\n")
    write("mix.lock", "%{\n  \"castore\": {:hex, :castore, \"1.0.5\", \"sha256\", [:mix], [], \"hexpm\", \"hash\"}\n}\n")
    write("berry/package.json", '{"dependencies":{"@demo/berry":"^2.0.0"}}')
    write("berry/yarn.lock", "# yarn berry fixture\n__metadata:\n  version: 8\n\n\"@demo/berry@npm:^2.0.0\":\n  version: 2.1.0\n  resolution: \"@demo/berry@npm:2.1.0\"\n")
    write("gradle/libs.versions.toml", "[versions]\nguava = \"33.0.0-jre\"\n\n[libraries]\nguava = { module = \"com.google.guava:guava\", version.ref = \"guava\" }\n")
    write("hook.sh", f"#!/bin/sh\ntouch {git_root}/hook-executed\n", executable=True)
    git("-C", str(source), "add", ".")
    git("-C", str(source), "commit", "-q", "-m", "one")
    first = git("-C", str(source), "rev-parse", "HEAD")
    write("second.php", "<?php $c = $_POST['c'];\neval($c);\n")
    write(".github/workflows/test.yml", "name: fixture\n")
    os.symlink("/etc/passwd", source / "escape")
    write(".gitmodules", "[submodule \"evil\"]\n\tpath = evil\n\turl = file:///tmp/does-not-exist\n")
    git("-C", str(source), "add", "second.php", ".github/workflows/test.yml", "escape", ".gitmodules")
    git("-C", str(source), "update-index", "--add", "--cacheinfo", f"160000,{first},evil")
    git("-C", str(source), "commit", "-q", "-m", "two")
    second = git("-C", str(source), "rev-parse", "HEAD")
    git("-C", str(source), "rm", "-q", "removed.php")
    git("-C", str(source), "commit", "-q", "-m", "three")
    head = git("-C", str(source), "rev-parse", "HEAD")
    git("-C", str(source), "checkout", "-q", "-b", "feature/pr")
    write("feature.php", "<?php $c = $_POST['c'];\neval($c);\n")
    git("-C", str(source), "rm", "-q", "second.php")
    git("-C", str(source), "add", "feature.php")
    git("-C", str(source), "commit", "-q", "-m", "feature")
    feature_head = git("-C", str(source), "rev-parse", "HEAD")
    git("-C", str(source), "checkout", "-q", "main")
    git("clone", "-q", "--bare", str(source), str(git_root / "repo.git"))
    git("--git-dir", str(git_root / "repo.git"), "config", "uploadpack.allowAnySHA1InWant", "true")
    subprocess.run(["chmod", "-R", "a+rX", str(git_root)], check=True)

    # HTTPS smart-HTTP fixture with a self-signed certificate trusted by the agent.
    http_port = free_port()
    cert = git_root / "git-http.crt"
    key = git_root / "git-http.key"
    run_checked([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", "/CN=127.0.0.1",
        "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=digitalSignature,keyEncipherment,keyCertSign",
    ])
    cert.chmod(0o644)
    http_log = open(git_root / "git-http.log", "wb")
    logs.append(git_root / "git-http.log")
    http_token = "fixture-http-token-123456"
    subprocess.Popen([sys.executable, str(Path(__file__).with_name("git_http.py")),
                      str(git_root), str(cert), str(key), str(http_port), "git", http_token],
                     stdout=http_log, stderr=subprocess.STDOUT)
    wait_port(http_port)

    # Local SSH server with a pinned host key delivered through the Git known_hosts UI.
    sshd = Path("/usr/sbin/sshd")
    assert sshd.exists(), "openssh-server is required for the Git VM fixture"
    if subprocess.run(["id", "git"], capture_output=True).returncode != 0:
        run_checked(["useradd", "-m", "-s", "/bin/bash", "git"])
    subprocess.run(["chpasswd"], input=f"git:{secrets.token_urlsafe(24)}\n",
                   text=True, check=True, timeout=30)
    run_checked(["chown", "-R", "git:git", str(git_root / "repo.git")])
    keys = git_root / "keys"
    keys.mkdir(mode=0o700)
    for name in ("host_key", "client_key"):
        run_checked(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(keys / name)])
    ssh_dir = Path("/home/git/.ssh")
    ssh_dir.mkdir(mode=0o700, exist_ok=True)
    authorized = ssh_dir / "authorized_keys"
    authorized.write_text((keys / "client_key.pub").read_text())
    authorized.chmod(0o600)
    run_checked(["chown", "-R", "git:git", str(ssh_dir)])
    ssh_port = free_port()
    sshd_config = git_root / "sshd_config"
    sshd_config.write_text(
        f"Port {ssh_port}\nListenAddress 127.0.0.1\nHostKey {keys / 'host_key'}\n"
        f"PidFile /run/heemalscan-git-sshd.pid\nAuthorizedKeysFile {authorized}\n"
        "PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
        "PubkeyAuthentication yes\nUsePAM no\nStrictModes no\nAllowUsers git\n"
    )
    sshd_config.chmod(0o600)
    Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
    sshd_log = open(git_root / "sshd.log", "wb")
    logs.append(git_root / "sshd.log")
    subprocess.run([str(sshd), "-f", str(sshd_config), "-E", str(git_root / "sshd.log")], check=True)
    wait_port(ssh_port)
    host_key_pub = (keys / "host_key.pub").read_text().strip()
    known_hosts = f"[127.0.0.1]:{ssh_port} {host_key_pub}\n"
    probe_key = Path("/tmp/hs-git-probe-key")
    probe_known = Path("/tmp/hs-git-probe-known-hosts")
    probe_key.write_text((keys / "client_key").read_text())
    probe_key.chmod(0o600)
    probe_known.write_text(known_hosts)
    probe_known.chmod(0o644)
    run_checked(["chown", "heemalscan-agent:heemalscan-agent", str(probe_key)])
    probe = subprocess.run(
        ["runuser", "-u", "heemalscan-agent", "--", "git", "ls-remote",
         f"ssh://git@127.0.0.1:{ssh_port}{git_root}/repo.git"],
        env={**git_env, "HOME": "/tmp", "GIT_SSH_COMMAND": (
            f"ssh -i {probe_key} -o IdentitiesOnly=yes -o BatchMode=yes "
            f"-o StrictHostKeyChecking=yes -o UserKnownHostsFile={probe_known}")},
        cwd="/", capture_output=True, text=True, timeout=30)
    assert probe.returncode == 0, f"SSH Git fixture probe failed: {probe.stderr}"

    # Configure the agent's Git CA, allowlist, and known_hosts through the dashboard API.
    ca_path = "/etc/heemalscan-agent/git-ca.crt"
    Path(ca_path).write_text(cert.read_text())
    Path(ca_path).chmod(0o644)
    service_env = Path("/etc/heemalscan-agent/service.env")
    env_text = service_env.read_text()
    if "HEEMALSCAN_GIT_CAINFO=" not in env_text:
        service_env.write_text(env_text + f"HEEMALSCAN_GIT_CAINFO={ca_path}\n")
    request(f"git/agents/{agent}/allowlist", 200, {"hosts": ["127.0.0.1"]}, csrf, method="PUT")
    request(f"git/agents/{agent}/known-hosts", 200, {"known_hosts": known_hosts}, csrf, method="PUT")
    subprocess.run(["systemctl", "restart", "heemalscan-agent.service"], check=True, timeout=30)
    time.sleep(0.5)

    http_credential = request("git/credentials", 201, {
        "name": "VM Git HTTPS token", "kind": "token", "username": "git", "secret": http_token,
    }, csrf)
    credential = request("git/credentials", 201, {
        "name": "VM Git SSH", "kind": "ssh_key", "username": "git",
        "secret": (keys / "client_key").read_text(),
    }, csrf)
    https_repo = request("git/repositories", 201, {
        "agent_id": agent, "name": "VM HTTPS repo", "credential_id": http_credential["id"],
        "url": f"https://127.0.0.1:{http_port}/repo.git", "default_branch": "main",
    }, csrf)
    ssh_repo = request("git/repositories", 201, {
        "agent_id": agent, "name": "VM SSH repo",
        "url": f"ssh://git@127.0.0.1:{ssh_port}{git_root}/repo.git",
        "credential_id": credential["id"], "default_branch": "main",
    }, csrf)

    def wait_scan(repository_id, scan_id, timeout=180):
        deadline = time.time() + timeout
        while time.time() < deadline:
            detail = request(f"git/repositories/{repository_id}/scans/{scan_id}", 200)
            if detail["status"] not in ("queued", "running"):
                return detail
            time.sleep(0.5)
        raise AssertionError(f"Git scan {scan_id} did not finish")

    history_scan = request(f"git/repositories/{https_repo['id']}/scans", 202, {
        "ref": "main", "include_history": True,
    }, csrf)
    history = wait_scan(https_repo["id"], history_scan["id"])
    assert history["status"] in ("completed", "partial"), f"HTTPS history scan failed: {history}"
    assert history["resolved_commit"] == head, history
    findings = [f for f in history["findings"] if f["rule_id"] == "php.dynamic-request"]
    assert any(f["commit_sha"] == first and f["path"] == "removed.php" for f in findings), findings
    assert any(f["commit_sha"] == second and f["path"] == "removed.php" for f in findings), findings
    assert any(f["commit_sha"] == second and f["path"] == "second.php" for f in findings), findings
    assert any(f["commit_sha"] == head and f["path"] == "second.php" for f in findings), findings
    assert not any(f["commit_sha"] == head and f["path"] == "removed.php" for f in findings), findings
    assert not Path(f"{git_root}/hook-executed").exists(), "repository hook script executed"
    print("PASS: clone HTTPS lokal, scan riwayat multi-commit, dan repositori jahat tanpa eksekusi.", flush=True)

    commit_scan = request(f"git/repositories/{ssh_repo['id']}/scans", 202, {
        "ref": first, "include_history": False,
    }, csrf)
    commit_detail = wait_scan(ssh_repo["id"], commit_scan["id"])
    assert commit_detail["status"] in ("completed", "partial"), f"SSH commit scan failed: {commit_detail}"
    assert commit_detail["resolved_commit"] == first, commit_detail
    assert any(f["path"] == "removed.php" and f["rule_id"] == "php.dynamic-request"
               for f in commit_detail["findings"]), commit_detail
    print("PASS: clone SSH lokal dengan known_hosts dari UI dan scan commit SHA terpilih.", flush=True)

    webhook = request(f"git/repositories/{https_repo['id']}/webhook", 200, {}, csrf)
    hook_body = json.dumps({"ref": "refs/heads/main", "after": head}).encode()
    signature = "sha256=" + hmac.new(webhook["secret"].encode(), hook_body, hashlib.sha256).hexdigest()
    delivery = "vm-git-delivery-1"

    def send_hook():
        req = urllib.request.Request(
            origin + "/api/v1/git/webhooks/" + https_repo["id"], hook_body,
            {"Content-Type": "application/json", "X-GitHub-Event": "push",
             "X-Hub-Signature-256": signature, "X-GitHub-Delivery": delivery}, method="POST")
        with opener.open(req, timeout=10) as response:
            assert response.status == 202
            return json.load(response)

    hooked = send_hook()
    assert hooked["queued"] and not hooked["replay"], hooked
    replayed = send_hook()
    assert replayed["replay"] and not replayed["queued"], replayed
    hook_detail = wait_scan(https_repo["id"], hooked["scan_id"])
    assert hook_detail["status"] in ("completed", "partial"), hook_detail
    assert any(f["path"] == "second.php" for f in hook_detail["findings"]), hook_detail
    print("PASS: webhook GitHub bertanda tangan mengantrekan scan dan replay ditolak.", flush=True)

    gitlab_body = json.dumps({"object_kind": "push", "ref": "refs/heads/main", "after": head}).encode()
    req = urllib.request.Request(
        origin + "/api/v1/git/webhooks/" + https_repo["id"], gitlab_body,
        {"Content-Type": "application/json", "X-Gitlab-Token": webhook["secret"],
         "X-Gitlab-Event": "Push Hook", "X-Gitlab-Event-UUID": "vm-gitlab-delivery-1"}, method="POST")
    with opener.open(req, timeout=10) as response:
        gitlab_result = json.load(response)
        assert response.status == 202 and gitlab_result["queued"], gitlab_result
    wait_scan(https_repo["id"], gitlab_result["scan_id"])

    bitbucket_body = json.dumps({"push": {"changes": [{"new": {"name": "main", "type": "branch"}}]}}).encode()
    bitbucket_sig = "sha256=" + hmac.new(webhook["secret"].encode(), bitbucket_body, hashlib.sha256).hexdigest()
    req = urllib.request.Request(
        origin + "/api/v1/git/webhooks/" + https_repo["id"], bitbucket_body,
        {"Content-Type": "application/json", "X-Hub-Signature": bitbucket_sig,
         "X-Event-Key": "repo:push", "X-Request-UUID": "vm-bitbucket-delivery-1"}, method="POST")
    with opener.open(req, timeout=10) as response:
        bitbucket_result = json.load(response)
        assert response.status == 202 and bitbucket_result["queued"], bitbucket_result
    wait_scan(https_repo["id"], bitbucket_result["scan_id"])
    print("PASS: clone HTTPS token (GIT_ASKPASS), webhook GitLab token, dan Bitbucket HMAC lulus.", flush=True)

    pr_body = json.dumps({"action": "opened", "number": 7, "pull_request": {
        "head": {"ref": "feature/pr", "sha": feature_head},
        "base": {"ref": "main", "sha": head},
    }}).encode()
    pr_sig = "sha256=" + hmac.new(webhook["secret"].encode(), pr_body, hashlib.sha256).hexdigest()
    req = urllib.request.Request(
        origin + "/api/v1/git/webhooks/" + https_repo["id"], pr_body,
        {"Content-Type": "application/json", "X-GitHub-Event": "pull_request",
         "X-Hub-Signature-256": pr_sig, "X-GitHub-Delivery": "vm-git-pr-1"}, method="POST")
    with opener.open(req, timeout=10) as response:
        pr_result = json.load(response)
        assert response.status == 202 and pr_result["queued"] and pr_result["ref"] == "feature/pr", pr_result
    pr_detail = wait_scan(https_repo["id"], pr_result["scan_id"])
    assert pr_detail["status"] in ("completed", "partial"), pr_detail
    assert pr_detail["resolved_commit"] == feature_head and pr_detail["pull_request_number"] == 7, pr_detail
    assert any(f["path"] == "feature.php" and f["rule_id"] == "php.dynamic-request"
               and f["commit_sha"] == feature_head for f in pr_detail["findings"]), pr_detail
    assert any(f["path"] == "second.php" and f["rule_id"] == "php.dynamic-request"
               and f["commit_sha"] == head for f in pr_detail["findings"]), pr_detail
    assert any(c["package_name"] == "@fixture/demo" and c["version"] == "1.0.0"
               and c["location"] == "package-lock.json" for c in pr_detail["components"]), pr_detail
    assert any(c["ecosystem"] == "PyPI" and c["package_name"] == "demo-pip"
               and c["version"] == "1.2.4" and c["location"] == "Pipfile.lock"
               for c in pr_detail["components"]), pr_detail
    assert any(c["ecosystem"] == "RubyGems" and c["package_name"] == "rack"
               and c["version"] == "3.0.0" and c["location"] == "Gemfile.lock"
               for c in pr_detail["components"]), pr_detail
    assert any(c["ecosystem"] == "SwiftURL" and c["package_name"] == "github.com/apple/swift-nio"
               and c["version"] == "2.65.0" and c["location"] == "Package.resolved"
               for c in pr_detail["components"]), pr_detail
    assert any(c["ecosystem"] == "Pub" and c["package_name"] == "http"
               and c["version"] == "1.2.2" and c["location"] == "pubspec.lock"
               for c in pr_detail["components"]), pr_detail
    assert any(c["ecosystem"] == "Hex" and c["package_name"] == "castore"
               and c["version"] == "1.0.5" and c["location"] == "mix.lock"
               for c in pr_detail["components"]), pr_detail
    assert any(c["ecosystem"] == "npm" and c["package_name"] == "@demo/berry"
               and c["version"] == "2.1.0" and c["location"] == "berry/yarn.lock"
               for c in pr_detail["components"]), pr_detail
    assert any(c["ecosystem"] == "Maven" and c["package_name"] == "com.google.guava:guava"
               and c["version"] == "33.0.0-jre" and c["location"] == "gradle/libs.versions.toml"
               for c in pr_detail["components"]), pr_detail
    print("PASS: webhook PR menganalisis diff base-head dan inventaris lockfile Git.", flush=True)

    updated_repo = request(f"git/repositories/{https_repo['id']}", 200, {
        "name": "VM HTTPS repo", "url": https_repo["url"], "credential_id": http_credential["id"],
        "default_branch": "main", "scan_interval_minutes": 0, "history_commit_limit": 7,
        "scan_retention_days": 14,
    }, csrf, method="PUT")
    assert updated_repo["history_commit_limit"] == 7 and updated_repo["scan_retention_days"] == 14, updated_repo
    test_scan = request(f"git/repositories/{https_repo['id']}/test", 202, {}, csrf)
    tested = wait_scan(https_repo["id"], test_scan["id"])
    assert tested["status"] in ("completed", "partial"), tested
    print("PASS: edit repositori dan uji koneksi mengantrekan scan nyata.", flush=True)

    deliveries = request(f"git/repositories/{https_repo['id']}/webhooks?limit=20", 200)["items"]
    assert any(d["delivery_id"] == "vm-git-delivery-1" and d["ref"] == "main" for d in deliveries), deliveries
    retried_webhook = request(
        f"git/repositories/{https_repo['id']}/webhooks/vm-git-delivery-1/retry", 202, {}, csrf)
    assert retried_webhook["queued"], retried_webhook
    wait_scan(https_repo["id"], retried_webhook["scan_id"])
    deliveries = request(f"git/repositories/{https_repo['id']}/webhooks?limit=20", 200)["items"]
    assert any(d["delivery_id"].startswith("retry-") and d["outcome"] == "retried" for d in deliveries), deliveries
    print("PASS: log pengiriman webhook dan retry tercatat.", flush=True)

    finding_page = request("git/findings?limit=100", 200)
    target_finding = next(f for f in finding_page["items"]
                          if f["repository_id"] == https_repo["id"]
                          and f["path"] == "second.php" and f["rule_id"] == "php.dynamic-request")
    reviewed = request(f"git/findings/{target_finding['id']}/status", 200, {
        "status": "reviewed", "version": target_finding["version"],
    }, csrf)
    assert reviewed["status"] == "reviewed", reviewed
    plan = request(f"git/findings/{target_finding['id']}/plan", 200, {
        "status": "planned", "reason": "VM backup restore check", "version": 0,
    }, csrf, method="PUT")
    assert plan["status"] == "planned" and plan["version"] == 1, plan
    print("PASS: triase temuan Git stabil dan rencana perbaikan tersimpan.", flush=True)

if (not os.environ.get("HEEMALSCAN_TEST_UPGRADE")
        and os.environ.get("HEEMALSCAN_TEST_GIT") == "1"):
    try:
        exercise_git(agent, csrf)
    except Exception:
        for log_name in ("sshd.log", "git-http.log"):
            log_path = Path("/srv/heemalscan-git-fixture") / log_name
            if log_path.exists():
                print(f"--- {log_name} ---\n{log_path.read_text(errors='replace')[-4000:]}", flush=True)
        journal = subprocess.run(
            ["journalctl", "-u", "heemalscan-agent", "--no-pager", "-n", "80"],
            capture_output=True, text=True)
        print("--- agent journal ---\n" + journal.stdout[-6000:], flush=True)
        raise
