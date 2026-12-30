import base64
import hashlib
import hmac
import http.cookiejar
import json
import subprocess
import sys
import time
import urllib.request

bootstrap, license_path, base_url, agent_url, server_ca, agent_ca = sys.argv[1:7]
origin = base_url
context = __import__("ssl").create_default_context(cafile=server_ca)
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=context),
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
)


def request(route, status, body=None, csrf=None, content_type="application/json"):
    headers = {"Origin": origin, "Content-Type": content_type}
    if csrf:
        headers["X-CSRF-Token"] = csrf
    if isinstance(body, dict):
        body = json.dumps(body).encode()
    req = urllib.request.Request(origin + "/api/v1/" + route, body, headers)
    with opener.open(req, timeout=15) as response:
        assert response.status == status, f"{route} returned {response.status}"
        data = response.read()
        return json.loads(data) if data else None


def totp(seed, counter):
    key = base64.b32decode(seed + "=" * (-len(seed) % 8))
    message = counter.to_bytes(8, "big")
    digest = hmac.digest(key, message, "sha1")
    offset = digest[-1] & 15
    return f"{(int.from_bytes(digest[offset:offset + 4], 'big') & 0x7fffffff) % 1000000:06d}"


counter = int(time.time()) // 30
secret = request("auth/setup/start", 200, {"token": bootstrap})["totp_secret"]
account = {"login": "release.upgrade", "password": "Release-Upgrade-Fix!2026"}
request("auth/setup/finish", 201, {**account, "token": bootstrap, "code": totp(secret, counter)})
challenge = request("auth/login", 202, account)["challenge_token"]
session = request("auth/mfa/verify", 200, {
    "challenge_token": challenge, "method": "totp", "code": totp(secret, counter + 1),
})
csrf = session["csrf_token"]
status = request("licenses/import", 201, open(license_path, "rb").read(), csrf, "application/octet-stream")
assert status["status"] == "active", status
enrollment = request("agent-enrollment-tokens", 201, {}, csrf)["token"]
subprocess.run([
    "heemalscan-agent-admin", "enroll", "--server", agent_url, "--server-ca", agent_ca,
    "--license-trust", f"fixture={agent_ca.replace('ca.crt', 'fixture.pem')}",
    "--update-trust", "fixture=/etc/heemalscan-agent/update.pem", "--name", "release-upgrade-agent",
], input=enrollment + "\n", text=True, check=True, stdout=subprocess.DEVNULL, timeout=60)
print("PASS: admin dibuat, lisensi paid_software aktif, dan agent terdaftar pada rilis lama.", flush=True)
