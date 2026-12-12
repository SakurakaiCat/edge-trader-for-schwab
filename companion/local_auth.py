"""Local API key bootstrap for the loopback dashboard.

The key is the one secret a browser must know before the server answers the application or its
API. It is never embedded in the application HTML: the launcher carries it in the URL fragment
(which browsers do not send over HTTP), the bootstrap page exchanges it once for a HttpOnly
SameSite=Strict cookie, and the fragment is removed. This is not a boundary against malware
running as the same OS user; it is a boundary against other users and unprivileged local clients.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path

from .filesec import private_dir

KEY_FILE = Path(__file__).resolve().parent.parent / "data" / "local_api_key"
DISABLE_ENV = "EDGE_TRADER_DISABLE_LOCAL_AUTH"
MIN_KEY_CHARS = 32


def enabled() -> bool:
    return os.environ.get(DISABLE_ENV) != "1"


class LocalAuth:
    def __init__(self, path: Path = KEY_FILE):
        self.path = path
        self._key: str | None = None

    def key(self) -> str:
        if self._key:
            return self._key
        try:
            have = self.path.read_text(encoding="utf-8").strip()
        except OSError:
            have = ""
        if len(have) >= MIN_KEY_CHARS:
            self._key = have
            return have
        private_dir(self.path.parent)
        key = secrets.token_urlsafe(32)
        tmp = self.path.with_name(f"{self.path.name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(key + "\n")
            if os.name == "posix":
                os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)              # readers never see a half-written key
        finally:
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass
        # A concurrent first start may have replaced the file after this process did. Use what
        # survived, so every process bootstraps browsers with the same key.
        self._key = self.path.read_text(encoding="utf-8").strip()
        return self._key

    def ensure(self) -> None:
        if enabled():
            self.key()

    def valid(self, presented: str | None) -> bool:
        return bool(presented) and secrets.compare_digest(presented, self.key())

    def cookie_value(self) -> str:
        """The cookie is a keyed digest, not the bootstrap key itself."""
        return hmac.new(self.key().encode(), b"edge-trader-local-cookie", hashlib.sha256).hexdigest()

    def valid_cookie(self, presented: str | None) -> bool:
        return bool(presented) and secrets.compare_digest(presented, self.cookie_value())

    def fragment(self) -> str:
        return f"#key={self.key()}" if enabled() else ""


AUTH = LocalAuth()
