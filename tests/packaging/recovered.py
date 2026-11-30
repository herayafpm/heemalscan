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
