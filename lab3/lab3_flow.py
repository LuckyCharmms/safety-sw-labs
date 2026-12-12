import json
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "lab2"))
from auth0_api import ENV, api, post_form, send  # noqa: E402

KPI = "kpi.eu.auth0.com"
KPI_CLIENT_ID = "JIvCO5c2IBHlAe2patn6l6q5H35qxti0"
KPI_SECRET = (HERE.parent / "lab2" / ".kpi_secret").read_text().strip()
REALM = "Username-Password-Authentication"
EMAIL = ENV["TEST_USER_EMAIL"]
PASSWORD = ENV["TEST_USER_PASSWORD"]


def password_login(domain, client_id, client_secret, username, password, use_realm):
    fields = {"username": username, "password": password, "client_id": client_id,
              "client_secret": client_secret, "scope": "openid profile email offline_access"}
    if use_realm:
        fields.update(grant_type="http://auth0.com/oauth/grant-type/password-realm", realm=REALM)
    else:
        fields["grant_type"] = "password"
    return post_form("/oauth/token", fields, domain=domain)


def refresh(domain, client_id, client_secret, refresh_token):
    return post_form("/oauth/token", {"grant_type": "refresh_token", "client_id": client_id,
                                      "client_secret": client_secret, "refresh_token": refresh_token}, domain=domain)


def userinfo(domain, access_token):
    request = urllib.request.Request(f"https://{domain}/userinfo", headers={"Authorization": f"Bearer {access_token}"})
    return send(request)


def revoke(domain, client_id, client_secret, refresh_token):
    return post_form("/oauth/revoke", {"client_id": client_id, "client_secret": client_secret, "token": refresh_token},
                     domain=domain)
