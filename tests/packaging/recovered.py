import http.cookiejar
import json
import os
import ssl
import sys
import urllib.request
from pathlib import Path

fixture = json.loads(Path(sys.argv[1]).read_text())
origin = "https://127.0.0.1:" + os.environ["HEEMALSCAN_FIXTURE_WEB_PORT"]
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=sys.argv[2])),
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
)


def request(route, body=None):
    encoded = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(origin + "/api/v1/" + route, encoded, {"Origin": origin, "Content-Type": "application/json"})
    with opener.open(req, timeout=10) as response:
        return json.load(response)


challenge = request("auth/login", fixture["account"])["challenge_token"]
request("auth/mfa/verify", {"challenge_token": challenge, "method": "recovery_code", "code": fixture["recovery_code"]})
assert request("licenses")["status"] == "active"
assert any(x["id"] == fixture["agent_id"] for x in request("agents")["items"])
if os.environ.get("HEEMALSCAN_TEST_GIT") == "1":
    repositories = request("git/repositories")["items"]
    https_repo = next(item for item in repositories if item["name"] == "VM HTTPS repo")
    assert https_repo["history_commit_limit"] == 7 and https_repo["scan_retention_days"] == 14, https_repo
    credentials = request("git/credentials")["items"]
    assert len(credentials) == 2 and all("secret" not in item for item in credentials), credentials
    known = request(f"git/agents/{fixture['agent_id']}/known-hosts")
    assert known["known_hosts"], known
    scans = request(f"git/repositories/{https_repo['id']}/scans?limit=50")
    assert scans["total"] >= 5, scans
    deliveries = request(f"git/repositories/{https_repo['id']}/webhooks?limit=50")["items"]
    assert any(item["delivery_id"] == "vm-git-delivery-1" for item in deliveries), deliveries
    assert any(item["delivery_id"].startswith("retry-") and item["outcome"] == "retried"
               for item in deliveries), deliveries
    findings = request("git/findings?limit=100")["items"]
    finding = next(item for item in findings
                   if item["repository_id"] == https_repo["id"]
                   and item["path"] == "second.php" and item["rule_id"] == "php.dynamic-request")
    assert finding["status"] == "reviewed", finding
    assert finding["plan"]["status"] == "planned", finding
    print("PASS: baris tabel Git (repositori, scan, kredensial, known_hosts, webhook, temuan, rencana) pulih dari backup.", flush=True)
