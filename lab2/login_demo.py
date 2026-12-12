import base64
import json
import sys
import time
import urllib.parse
from datetime import datetime

sys.path.insert(0, ".")
from auth0_api import DOMAIN, api, management_token, post_form

EMAIL = "kommnata4@gmail.com"
PASSWORD = open(sys.argv[1]).read().strip()
PAUSE = 40
SEQUENCE = [
    ["admin"], ["editor"], ["viewer"],
    ["admin", "editor"], ["editor", "viewer"], ["admin", "viewer"],
    ["admin", "editor", "viewer"], ["viewer"], ["editor"], ["admin"],
]


def decode(token):
    part = token.split(".")[1]
    part += "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part))


ids = json.load(open("own_tenant_ids.json"))
manage = management_token()
user_path = f"/users/{urllib.parse.quote(ids['user_id'])}/roles"
results = []
for number, wanted in enumerate(SEQUENCE, 1):
    status, current = api("GET", user_path, token=manage)
    current_ids = [role["id"] for role in current]
    if current_ids:
        api("DELETE", user_path, {"roles": current_ids}, token=manage)
    api("POST", user_path, {"roles": [ids["roles"][name] for name in wanted]}, token=manage)
    time.sleep(2)
    status, tokens = post_form("/oauth/token", {
        "grant_type": "password", "username": EMAIL, "password": PASSWORD,
        "client_id": ids["login_client_id"], "client_secret": ids["login_client_secret"],
        "scope": "openid profile email offline_access"})
    claims = decode(tokens["id_token"]) if status == 200 else {}
    row = {"n": number, "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "status": status,
           "assigned_roles": wanted, "roles_in_token": claims.get("https://lab.example/roles"),
           "iat": claims.get("iat")}
    results.append(row)
    print(row, flush=True)
    json.dump(results, open("logins.json", "w"), ensure_ascii=False, indent=2)
    if number < len(SEQUENCE):
        time.sleep(PAUSE)
print("done", flush=True)
