"""Loopback authentication, anti-framing headers and local secret-file hardening."""
import os
import sqlite3
import stat

from companion.filesec import private_file
from companion.local_auth import LocalAuth
from companion.schwab import tokens_need_encryption


def test_local_auth_bootstrap_cookie_and_security_headers(tmp_path, monkeypatch):
    monkeypatch.delenv("EDGE_TRADER_DISABLE_LOCAL_AUTH", raising=False)
    import companion.app as appmod
    auth = LocalAuth(tmp_path / "local_api_key")
    monkeypatch.setattr(appmod, "AUTH", auth)

    from fastapi.testclient import TestClient
    c = TestClient(appmod.app, base_url="http://127.0.0.1:8770")
    assert c.get("/api/ui/prefs").status_code == 401

    root = c.get("/")
    assert root.status_code == 200 and "Unlock Edge Trader" in root.text
    assert root.headers["x-frame-options"] == "DENY"
    csp = root.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "connect-src 'self'" in csp and "'nonce-" in csp
    assert '<script nonce="' in root.text
    assert root.headers["x-content-type-options"] == "nosniff"

    assert c.post("/api/auth/bootstrap", json={"key": "wrong"}).status_code == 401
    r = c.post("/api/auth/bootstrap", json={"key": auth.key()})
    assert r.status_code == 200 and r.json()["ok"]
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert auth.key().lower() not in cookie
    assert c.get("/api/ui/prefs").status_code == 200
    app_page = c.get("/")
    assert app_page.status_code == 200 and "Edge Trader for Schwab" in app_page.text
    assert "'nonce-" in app_page.headers["content-security-policy"]
    assert '<script nonce="' in app_page.text


def test_private_file_is_owner_only_on_posix(tmp_path):
    p = tmp_path / "secret.db"
    private_file(p)
    if os.name == "posix":
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
        assert stat.S_IMODE(tmp_path.stat().st_mode) & 0o077 == 0


def test_tokens_need_encryption_detects_plaintext_without_reading_tokens(tmp_path):
    db = tmp_path / "tokens.db"
    con = sqlite3.connect(db)
    con.execute("create table schwabdev (access_token_issued text, refresh_token_issued text, access_token text, "
                "refresh_token text, id_token text)")
    con.execute("insert into schwabdev values ('', '', 'plain-access', 'plain-refresh', 'plain-id')")
    con.commit()
    con.close()
    assert tokens_need_encryption(db)

    con = sqlite3.connect(db)
    con.execute("update schwabdev set access_token='enc:a', refresh_token='enc:r', id_token='enc:i'")
    con.commit()
    con.close()
    assert not tokens_need_encryption(db)


def test_token_encryption_key_can_be_supplied_explicitly(monkeypatch):
    from companion.schwab import token_encryption_key
    monkeypatch.setenv("SCHWAB_TOKEN_ENCRYPTION_KEY", "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=")
    assert token_encryption_key() == "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="


def test_token_encryption_key_is_generated_once_in_the_os_keyring(monkeypatch):
    import sys
    import types
    from companion.schwab import token_encryption_key

    saved = {}

    def get_password(service, name):
        return saved.get((service, name))

    def set_password(service, name, key):
        saved[(service, name)] = key

    monkeypatch.delenv("SCHWAB_TOKEN_ENCRYPTION_KEY", raising=False)
    monkeypatch.setitem(sys.modules, "keyring", types.SimpleNamespace(get_password=get_password, set_password=set_password))
    first = token_encryption_key()
    assert len(first) == 44 and token_encryption_key() == first


def test_make_client_encrypts_tokens_and_migrates_a_plaintext_row(tmp_path, monkeypatch):
    import sys
    import types
    from companion import schwab

    db = tmp_path / "tokens.db"
    con = sqlite3.connect(db)
    con.execute("create table schwabdev (access_token_issued text, refresh_token_issued text, access_token text, "
                "refresh_token text, id_token text)")
    con.execute("insert into schwabdev values ('', '', 'plain-access', 'plain-refresh', 'plain-id')")
    con.commit()
    con.close()

    made = {}

    class Tokens:
        def update_tokens(self, force_access_token=False, force_refresh_token=False):
            made["force_access_token"] = force_access_token
            return True

    class Session:
        def mount(self, *_args):
            pass

    class Client:
        def __init__(self, **kwargs):
            made.update(kwargs)
            self.tokens = Tokens()
            self._session = Session()

    monkeypatch.setitem(sys.modules, "schwabdev", types.SimpleNamespace(Client=Client))
    monkeypatch.setattr(schwab, "TOKENS_DB", db)
    monkeypatch.setattr(schwab, "auth_hours_left", lambda: 99.0)
    monkeypatch.setenv("SCHWAB_APP_KEY", "k" * 32)
    monkeypatch.setenv("SCHWAB_APP_SECRET", "s" * 32)
    monkeypatch.setenv("SCHWAB_TOKEN_ENCRYPTION_KEY", "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=")

    client = schwab.make_client()
    assert made["encryption"] == "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
    assert made["tokens_db"] == str(db)
    assert made["force_access_token"] is True
    try:
        client.place_order
    except PermissionError:
        pass
    else:
        raise AssertionError("the read-only client exposed place_order")
