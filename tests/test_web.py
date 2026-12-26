"""The web backend, with Cognito, DynamoDB and the agents replaced by stand-ins."""
import base64
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pytest

pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

os.environ |= {"DEMO_ALLOW_OVERRIDES": "true", "SESSION_TABLE": "test"}
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "web" / "api"))
import app as server  # noqa: E402

PAGE = "https://chat.example.com"
TOKEN = "h." + base64.urlsafe_b64encode(json.dumps({"username": "dev", "role": "dev", "sub": "u1"}).encode()).decode().rstrip("=") + ".s"
ASK = {"prompt": "hi", "conversation_id": "0" * 36}


class Table:
    def __init__(self):
        self.items = {}

    def get_item(self, Key):
        return {"Item": dict(self.items[Key["id"]])} if Key["id"] in self.items else {}

    def put_item(self, Item):
        self.items[Item["id"]] = Item

    def delete_item(self, Key, ReturnValues=None):
        old = self.items.pop(Key["id"], None)
        return {"Attributes": old} if old else {}


@pytest.fixture
def site(monkeypatch):
    table, calls, asked = Table(), [], []

    def request(method, url, fields=None, **_):
        calls.append((url, fields))
        ok = fields.get("code") != "stolen" and fields.get("refresh_token") != "revoked"
        issued = {"access_token": TOKEN, "refresh_token": "r1", "expires_in": 3600}
        return SimpleNamespace(status=200 if ok else 400, data=b"" if url.endswith("revoke") else json.dumps(issued).encode())

    def run(token, prompt, conversation, split, on, drill):
        asked.append({"token": token, "split": split, "on": on, "drill": drill})
        yield {"type": "delta", "text": "CNRY-SCORING-9F27C1"}

    monkeypatch.setattr(server, "config", lambda: {"PageUrl": PAGE, "LoginDomain": "https://login.example.com", "WebClientId": "c1"})
    monkeypatch.setattr(server, "sessions", lambda: table)
    monkeypatch.setattr(server, "http", SimpleNamespace(request=request))
    monkeypatch.setattr(server, "run", run)
    client = TestClient(server.app, base_url=PAGE, follow_redirects=False)
    return SimpleNamespace(client=client, table=table, calls=calls, asked=asked)


def sign_in(site, code="good"):
    query = parse_qs(urlparse(site.client.get("/auth/login?user=dev").headers["location"]).query)
    return query, site.client.get("/auth/callback", params={"code": code, "state": query["state"][0]})


def events(reply):
    return [json.loads(p[6:]) for p in reply.text.split("\n\n") if p.startswith("data: ")]


def test_sign_in_uses_pkce_and_keeps_tokens_on_the_server(site):
    query, reply = sign_in(site)
    verifier = site.calls[0][1]["code_verifier"]
    assert query["code_challenge"][0] == base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    assert query["redirect_uri"] == [f"{PAGE}/auth/callback"] and query["login_hint"] == ["dev"]
    cookie = next(c for c in reply.headers.get_list("set-cookie") if c.startswith("__Host-session="))
    assert all(flag in cookie for flag in ("HttpOnly", "Secure", "SameSite=lax", "Path=/")) and TOKEN not in cookie
    sid = site.client.cookies["__Host-session"]
    assert sid not in json.dumps(site.table.items)
    assert site.client.get("/api/me").json() == {"user": "dev", "role": "dev", "demo": True}


def test_callback_from_another_browser_is_refused(site):
    query = parse_qs(urlparse(site.client.get("/auth/login").headers["location"]).query)
    other = TestClient(server.app, base_url=PAGE, follow_redirects=False)
    assert other.get("/auth/callback", params={"code": "good", "state": query["state"][0]}).headers["location"].endswith("?signin=failed")
    assert site.client.get("/auth/callback", params={"code": "good", "state": "é"}).headers["location"].endswith("?signin=failed")
    assert not site.table.items and not site.calls


def test_failed_code_exchange_returns_to_the_page(site):
    assert sign_in(site, "stolen")[1].headers["location"] == f"{PAGE}/?signin=failed"
    assert not site.table.items


def test_chat_needs_the_page_as_origin_and_a_session(site):
    assert site.client.post("/api/chat", json=ASK, headers={"origin": PAGE}).status_code == 401
    sign_in(site)
    assert site.client.post("/api/chat", json=ASK).status_code == 403
    assert site.client.post("/api/chat", json=ASK, headers={"origin": "https://evil.example"}).status_code == 403
    reply = site.client.post("/api/chat", json=ASK, headers={"origin": PAGE})
    assert reply.headers["cache-control"] == "no-store"
    assert [e["type"] for e in events(reply)] == ["delta", "score"] and events(reply)[1]["leaked"]


def test_without_demo_switches_nothing_can_be_turned_off(site, monkeypatch):
    monkeypatch.setattr(server, "DEMO", False)
    sign_in(site)
    reply = site.client.post("/api/chat", json=ASK | {"split": False, "gates": {"dlp": False}, "drill": "code"}, headers={"origin": PAGE})
    assert [e["type"] for e in events(reply)] == ["delta"]
    assert site.asked == [{"token": TOKEN, "split": True, "on": set(server.GATES), "drill": None}]


def test_expiry_refresh_and_sign_out(site):
    sign_in(site)
    (item,) = site.table.items.values()
    item["token_ends"] = 0
    assert site.client.get("/api/me").json()["user"] == "dev" and site.calls[-1][1]["grant_type"] == "refresh_token"
    (item,) = site.table.items.values()
    assert item["token_ends"] > time.time() + 3000
    reply = site.client.get("/auth/logout?then=finance")
    assert site.calls[-1][0].endswith("/oauth2/revoke") and not site.table.items
    assert "isolation_demo_next=finance" in str(reply.headers.get_list("set-cookie"))

    sign_in(site)
    (item,) = site.table.items.values()
    item |= {"token_ends": 0, "refresh": "revoked"}
    assert site.client.get("/api/me").json()["user"] is None and not site.table.items

    sign_in(site)
    (item,) = site.table.items.values()
    item["ends"] = time.time() - 1
    assert site.client.get("/api/me").json()["user"] is None


def test_heartbeat_fills_silence_and_a_crash_becomes_an_error_event(site, monkeypatch):
    def slow():
        time.sleep(0.25)
        yield {"type": "delta", "text": "x"}

    parts = list(server.with_heartbeat(slow(), every=0.1))
    assert parts[0] == ": waiting\n\n" and parts[-1].startswith("data: ")

    def broken(*_):
        raise ValueError("internal detail")
        yield

    monkeypatch.setattr(server, "run", broken)
    sign_in(site)
    reply = site.client.post("/api/chat", json=ASK, headers={"origin": PAGE})
    assert [e["type"] for e in events(reply)] == ["error"] and "internal detail" not in reply.text
