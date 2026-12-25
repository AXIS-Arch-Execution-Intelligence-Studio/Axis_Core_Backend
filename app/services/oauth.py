"""Slack / GitHub sign-in done by Core (replaces the dev-oauth Node helper).

Flow:  GET .../authorize  -> we store `state` + the browser origin, return the provider URL
       provider -> GET /oauth/callback/{provider}?code&state -> we swap the code for a token, ENCRYPT it, store it,
                   and return a tiny HTML page that postMessage()s {type:'axis:oauth', provider, ok} to the app
       app polls  GET .../status?state=  until completed
"""
import html
import json
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import requests

from ..config import get_settings
from ..crypto import decrypt, encrypt

STATE_TTL = timedelta(minutes=10)
LEASE_TTL = timedelta(minutes=10)


class ProviderError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def is_configured(provider: str) -> bool:
    s = get_settings()
    return bool(getattr(s, f"{provider}_client_id") and getattr(s, f"{provider}_client_secret"))


def redirect_uri(provider: str) -> str:
    s = get_settings()
    return s.slack_redirect if provider == "slack" else s.github_redirect


def authorize_url(provider: str, state: str) -> str:
    s = get_settings()
    if provider == "slack":
        q = {"client_id": s.slack_client_id, "user_scope": s.slack_scopes, "redirect_uri": redirect_uri("slack"), "state": state}
        return f"{s.slack_authorize_url}?{urlencode(q)}"
    q = {"client_id": s.github_client_id, "scope": s.github_scopes.replace(",", " "), "redirect_uri": redirect_uri("github"),
         "state": state, "allow_signup": "false"}
    return f"{s.github_authorize_url}?{urlencode(q)}"


def new_state() -> str:
    return secrets.token_urlsafe(24)


def exchange(provider: str, code: str) -> dict:
    """one-time code -> {token, scope, account}. The client secret is used here and nowhere else."""
    s = get_settings()
    try:
        if provider == "slack":
            r = requests.post(s.slack_token_url, data={"client_id": s.slack_client_id, "client_secret": s.slack_client_secret,
                                                        "code": code, "redirect_uri": redirect_uri("slack")}, timeout=15)
            j = r.json()
            if not j.get("ok"):
                raise ProviderError(str(j.get("error", "oauth_failed")))
            token = (j.get("authed_user") or {}).get("access_token") or j.get("access_token")
            if not token:
                raise ProviderError("no_token")
            return {"token": token, "scope": (j.get("authed_user") or {}).get("scope", ""), "account": (j.get("team") or {}).get("name")}
        r = requests.post(s.github_token_url, headers={"Accept": "application/json"}, timeout=15,
                          json={"client_id": s.github_client_id, "client_secret": s.github_client_secret, "code": code,
                                "redirect_uri": redirect_uri("github")})
        j = r.json()
        if j.get("error") or not j.get("access_token"):
            raise ProviderError(str(j.get("error", "no_token")))
        return {"token": j["access_token"], "scope": j.get("scope", ""), "account": None}
    except (requests.RequestException, ValueError) as e:
        raise ProviderError("network_error") from e


def revoke(provider: str, token: str) -> None:
    s = get_settings()
    try:
        if provider == "slack":
            requests.post(s.slack_revoke_url, headers={"Authorization": f"Bearer {token}"}, timeout=10)
        else:
            requests.delete(f"{s.github_api_url}/applications/{s.github_client_id}/grant", auth=(s.github_client_id, s.github_client_secret),
                            json={"access_token": token}, headers={"Accept": "application/vnd.github+json"}, timeout=10)
    except requests.RequestException:
        pass  # best effort: we delete our copy either way


def store_secret(c, project_id, provider: str, token_payload: dict):
    """Encrypts {token, scope, account} with AES-256-GCM. AAD = the row id."""
    import uuid

    sid = uuid.uuid4()
    nonce, ct = encrypt(json.dumps(token_payload), str(sid))
    c.execute("insert into integration_secret (id, project_id, provider, nonce, ciphertext) values (%s,%s,%s,%s,%s)",
              (sid, project_id, provider, nonce, ct))
    return sid


def load_secret(c, secret_id) -> dict | None:
    row = c.execute("select id, nonce, ciphertext from integration_secret where id=%s", (secret_id,)).fetchone()
    if not row:
        return None
    return json.loads(decrypt(row["nonce"], row["ciphertext"], str(row["id"])))


def disconnect(c, project_id, provider: str) -> None:
    """Revokes the stored token at the provider (best effort), deletes it, and switches the integration and its sources off.
    The rows and the evidence that hangs off them stay."""
    for s in c.execute("select id from integration_secret where project_id=%s and provider=%s", (project_id, provider)).fetchall():
        sec = load_secret(c, s["id"])
        if sec:
            revoke(provider, sec["token"])
    c.execute("delete from integration_secret where project_id=%s and provider=%s", (project_id, provider))
    c.execute("update integration set status='disconnected', token_reference=null where project_id=%s and platform=%s", (project_id, provider))
    c.execute("update source s set is_active=false from integration i where s.integration_id=i.id and i.project_id=%s and i.platform=%s",
              (project_id, provider))


def result_page(ok: bool, provider: str, message: str | None, target_origin: str | None) -> tuple[str, str]:
    """-> (html, nonce). The nonce goes into the CSP header so only OUR inline script can run."""
    nonce = secrets.token_urlsafe(16)
    msg = {"type": "axis:oauth", "provider": provider, "ok": ok}
    if not ok:
        msg["error"] = message
    script_json = lambda v: json.dumps(v).replace("<", "\\u003c")  # noqa: E731
    text = "Connected. You can close this window." if ok else (message or "Something went wrong.")
    page = f"""<!doctype html><meta charset="utf-8"><title>A.X.I.S.</title>
<style nonce="{nonce}">body{{margin:0;display:grid;place-items:center;min-height:100vh;background:#0a0f0d;color:#dfe4e0;font:14px system-ui,sans-serif}}p{{max-width:320px;text-align:center}}</style>
<p>{html.escape(text)}</p>
<script nonce="{nonce}">
  var target = {script_json(target_origin)};
  if (target && window.opener) window.opener.postMessage({script_json(msg)}, target);
  if ({'true' if ok else 'false'}) setTimeout(function () {{ window.close(); }}, 300);
</script>"""
    return page, nonce


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
