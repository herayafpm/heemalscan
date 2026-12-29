import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
import pwd
import secrets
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
