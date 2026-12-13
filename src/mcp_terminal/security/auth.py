"""In-memory authentication shared by the MCP transport and loopback login server.

A client_id used without a bearer must be assigned by a trusted transport (e.g.,
local stdio). The HTTP transport must require a nonempty bearer, never substitute
an HTTP-supplied client_id or fall back to the default local grant.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import RLock
from urllib.parse import urlsplit

from ..config import Settings
from ..exceptions import AuthLockoutError, AuthRequiredError, SecurityError
from ..models import AuthChallengeResult, AuthStatusResult
from .audit import AuditLogger

_CHALLENGE_TTL = 120
_MAX_PENDING = 1024
_MAX_GRANTS = 1024


@dataclass(frozen=True, slots=True)
class _Challenge:
    owner: str
    nonce: str
    deadline: float


@dataclass(frozen=True, slots=True)
class _Grant:
    token_digest: bytes
    deadline: float
    expires_at: str


def _expires_in(seconds: int) -> str:
    return (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat()


def _token_digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("ascii")).digest()


class AuthManager:
    """One shared master credential, hence one lockout across all client IDs."""

    def __init__(self, settings: Settings, audit: AuditLogger | None = None, *, login_base_url: str | None = None) -> None:
        if settings.auth_required and not settings.auth_key.strip():
            raise ValueError("Authentication requires a nonempty master key")
        if type(settings.auth_lockout_sec) is not int or not 1 <= settings.auth_lockout_sec <= 3600:
            raise ValueError("Invalid authentication lockout duration")
        if type(settings.auth_max_failures) is not int or not 1 <= settings.auth_max_failures <= 20:
            raise ValueError("Invalid authentication failure threshold")
        if type(settings.auth_ttl_sec) is not int or not 1 <= settings.auth_ttl_sec <= 86_400:
            raise ValueError("Invalid authentication grant TTL")
        self._required = settings.auth_required
        self._key = settings.auth_key.encode("utf-8")
        self._ttl = settings.auth_ttl_sec
        self._audit = audit if audit is not None else AuditLogger(settings)
        self._lock = RLock()
        self._lockout_sec = settings.auth_lockout_sec
        self._max_failures = settings.auth_max_failures
        self._failures = 0
        self._locked_until = 0.0
        self._challenges: dict[str, _Challenge] = {}
        self._grants: dict[str, _Grant] = {}
        self._login_origin: str | None = None
        if login_base_url is None and settings.auth_http_port:
            login_base_url = f"http://127.0.0.1:{settings.auth_http_port}"
        if login_base_url is not None:
            self.set_login_base_url(login_base_url)

    def set_login_base_url(self, origin: str) -> None:
        """Register the actual loopback HTTP origin after binding an ephemeral port."""
        parts = urlsplit(origin)
        if (parts.scheme != "http" or parts.hostname not in {"127.0.0.1", "localhost", "::1"}
                or parts.username is not None or parts.password is not None or parts.path not in {"", "/"}
                or parts.query or parts.fragment or parts.port == 0):
            raise ValueError("Login origin must be a loopback HTTP origin")
        host = "[::1]" if parts.hostname == "::1" else parts.hostname
        with self._lock:
            self._login_origin = f"http://{host}" + (f":{parts.port}" if parts.port else "")

    def _url(self, challenge_id: str | None = None) -> str | None:
        if self._login_origin is None:
            return None
        return self._login_origin + "/auth/login" + (f"?challenge_id={challenge_id}" if challenge_id else "")

    @staticmethod
    def _check_client(client_id: str) -> None:
        if not isinstance(client_id, str) or not 1 <= len(client_id) <= 256:
            raise SecurityError("Invalid client identity", code="AUTH_INVALID_CLIENT")

    def _prune(self, now: float) -> None:
        for cid in [k for k, c in self._challenges.items() if c.deadline <= now]:
            del self._challenges[cid]
        for owner in [k for k, g in self._grants.items() if g.deadline <= now]:
            del self._grants[owner]
            self._audit.log("auth.expired", "expired")

    def _retry_after(self, now: float) -> int:
        return max(0, math.ceil(self._locked_until - now))

    def create_challenge(self, client_id: str = "default") -> AuthChallengeResult:
        with self._lock:
            now = time.monotonic()
            if retry := self._retry_after(now):
                self._audit.log("auth.lockout", "denied", retry_after_sec=retry)
                raise AuthLockoutError(retry)
            self._check_client(client_id)
            self._prune(now)
            if len(self._challenges) >= _MAX_PENDING:
                raise SecurityError("Too many pending challenges; retry later", code="AUTH_BUSY")
            cid, nonce = secrets.token_urlsafe(32), secrets.token_hex(32)
            self._audit.log("auth.challenge", "issued")
            self._challenges[cid] = _Challenge(client_id, nonce, now + _CHALLENGE_TTL)
            return AuthChallengeResult(
                challenge_id=cid, nonce=nonce, expires_at=_expires_in(_CHALLENGE_TTL), login_url=self._url(cid),
                instructions="Use the local login page or send the hex HMAC-SHA256 of the UTF-8 nonce using the master key. Do not send the key to the MCP tool.",
            )

    def _verify(self, challenge_id: str, proof: str, client_id: str, *, keyed_digest: bool) -> tuple[bool, str | None, str]:
        with self._lock:
            now = time.monotonic()
            if retry := self._retry_after(now):
                self._audit.log("auth.lockout", "denied", retry_after_sec=retry)
                return False, None, f"Locked out. Retry after {retry}s"
            self._check_client(client_id)
            self._prune(now)
            # Even a failed proof consumes the challenge, atomically across both verification methods.
            challenge = self._challenges.pop(challenge_id, None) if isinstance(challenge_id, str) and len(challenge_id) <= 64 else None
            valid = False
            if challenge is not None and challenge.owner == client_id and self._key and isinstance(proof, str):
                try:
                    if keyed_digest and len(proof) == 64:
                        expected = hmac.new(self._key, challenge.nonce.encode("ascii"), hashlib.sha256).hexdigest()
                        valid = hmac.compare_digest(proof.lower().encode("ascii"), expected.encode("ascii"))
                    elif not keyed_digest:
                        valid = hmac.compare_digest(proof.encode("utf-8"), self._key)
                except UnicodeError:
                    valid = False
            if not valid:
                self._failures += 1
                locked = self._failures >= self._max_failures
                # Commit failure/lockout state before audit calls, which may raise.
                if locked:
                    self._locked_until = time.monotonic() + self._lockout_sec
                    self._failures = 0
                self._audit.log("auth.failed", "denied")
                if locked:
                    self._audit.log("auth.lockout", "locked", retry_after_sec=self._lockout_sec)
                    return False, None, f"Locked out. Retry after {self._lockout_sec}s"
                return False, None, "Invalid credentials"
            if client_id not in self._grants and len(self._grants) >= _MAX_GRANTS:
                raise SecurityError("Too many active grants; retry later", code="AUTH_BUSY")
            token = secrets.token_urlsafe(32)
            grant = _Grant(_token_digest(token), time.monotonic() + self._ttl, _expires_in(self._ttl))
            # If the required audit sink fails, do not silently establish a grant.
            self._audit.log("auth.success", "authenticated", method="hmac" if keyed_digest else "browser")
            self._failures = 0
            self._grants[client_id] = grant
            return True, token, "Authenticated"

    def verify_key(self, challenge_id: str, supplied_key: str, client_id: str = "default") -> tuple[bool, str | None, str]:
        return self._verify(challenge_id, supplied_key, client_id, keyed_digest=False)

    def verify_hmac(self, challenge_id: str, hmac_hex: str, client_id: str = "default") -> tuple[bool, str | None, str]:
        return self._verify(challenge_id, hmac_hex, client_id, keyed_digest=True)

    def _owner(self, client_id: str, token: str | None) -> str | None:
        if token is None:
            self._check_client(client_id)
            return client_id if client_id in self._grants else None
        # Explicit bearer authentication never falls back to a client-ID grant.
        if not isinstance(token, str) or len(token) != 43 or not token.isascii():
            return None
        candidate = _token_digest(token)
        owner = None
        for identity, grant in self._grants.items():
            if hmac.compare_digest(grant.token_digest, candidate):
                owner = identity
        return owner

    def status(self, client_id: str = "default", token: str | None = None) -> AuthStatusResult:
        with self._lock:
            now = time.monotonic()
            self._prune(now)
            owner = self._owner(client_id, token)
            grant = self._grants.get(owner) if owner is not None else None
            retry = self._retry_after(now)
            return AuthStatusResult(
                auth_required=self._required, authenticated=not self._required or grant is not None,
                expires_at=grant.expires_at if grant else None, remaining_sec=math.ceil(grant.deadline - now) if grant else 0,
                locked=retry > 0, retry_after_sec=retry, login_url=self._url(),
            )

    def is_authenticated(self, client_id: str = "default", bearer_token: str | None = None) -> bool:
        return self.status(client_id, bearer_token).authenticated

    def require_authenticated(self, client_id: str = "default", bearer_token: str | None = None) -> None:
        with self._lock:
            status = self.status(client_id, bearer_token)
            if status.authenticated:
                return
            if status.locked:
                raise AuthRequiredError("Authentication locked", login_url=status.login_url, locked=True,
                                        retry_after_sec=status.retry_after_sec)
            challenge = self.create_challenge(client_id)
            raise AuthRequiredError("Authentication required", login_url=challenge.login_url,
                                    challenge_id=challenge.challenge_id, nonce=challenge.nonce)

    def revoke(self, client_id: str = "default", bearer_token: str | None = None) -> None:
        with self._lock:
            self._prune(time.monotonic())
            owner = self._owner(client_id, bearer_token)
            if owner is None and bearer_token is None:
                owner = client_id  # Also cancel pending logins before the first grant.
            if owner is not None:
                self._grants.pop(owner, None)
                for cid in [k for k, c in self._challenges.items() if c.owner == owner]:
                    del self._challenges[cid]
            # Logout never resets failures or shortens a lockout.
            self._audit.log("auth.logout", "revoked" if owner is not None else "no_grant")
