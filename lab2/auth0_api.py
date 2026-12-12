import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_env():
    env = {}
    for line in (HERE / ".env").read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip()
    return env


ENV = load_env()
DOMAIN = ENV["AUTH0_DOMAIN"]


def post_form(path, fields, domain=DOMAIN):
    data = urllib.parse.urlencode(fields).encode()
    request = urllib.request.Request(f"https://{domain}{path}", data=data,
                                     headers={"content-type": "application/x-www-form-urlencoded"}, method="POST")
    return send(request)


def send(request):
    try:
        with urllib.request.urlopen(request) as response:
            body = response.read().decode()
            return response.status, json.loads(body) if body else None
    except urllib.error.HTTPError as error:
        body = error.read().decode()
        try:
            return error.code, json.loads(body)
        except ValueError:
            return error.code, body


def management_token():
    status, data = post_form("/oauth/token", {
        "audience": f"https://{DOMAIN}/api/v2/",
        "grant_type": "client_credentials",
        "client_id": ENV["M2M_CLIENT_ID"],
        "client_secret": ENV["M2M_CLIENT_SECRET"],
    })
    assert status == 200, data
    return data["access_token"]


def api(method, path, body=None, token=None):
    token = token or management_token()
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(f"https://{DOMAIN}/api/v2{path}", data=data, method=method,
                                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    return send(request)
