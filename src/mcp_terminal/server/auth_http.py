"""Loopback browser authentication and the outermost HTTP security boundary.

Wrap the *entire* Starlette/SDK application, not just its MCP mount, so framework
errors also receive security headers. Binding and lifespan belong to the caller.
"""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
from html import escape
from urllib.parse import parse_qsl, urlsplit

from mcp.server.transport_security import TransportSecuritySettings
from starlette.exceptions import HTTPException
from starlette.requests import ClientDisconnect, Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ..config import Settings
from ..exceptions import AuthLockoutError, SecurityError
from ..security.auth import AuthManager

_BODY_LIMIT = 8192
_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "[::1]")
_BEARER = re.compile(r"Bearer ([A-Za-z0-9\-._~+/]+=*)", re.IGNORECASE)
_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_PUBLIC = frozenset({"/", "/health", "/auth/login", "/auth/challenge", "/auth/verify", "/auth/logout"})
_HEADERS = {
    "cache-control": "no-store",
    "pragma": "no-cache",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cross-origin-resource-policy": "same-origin",
    "cross-origin-opener-policy": "same-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "content-security-policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
}


def sdk_security(settings: Settings, port: int) -> TransportSecuritySettings:
    """Exact SDK allowlists; never use prefix or wildcard-port matching."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("A bound listener port is required")
    hosts = [f"{host}:{port}" for host in _LOOPBACK_HOSTS]
    if port == 80:
        hosts.extend(_LOOPBACK_HOSTS)
    origins: list[str] = []
    for origin in settings.allowed_origins:
        try:
            parts = urlsplit(origin)
            host = "[::1]" if parts.hostname == "::1" else parts.hostname
            if (parts.scheme not in {"http", "https"} or host not in _LOOPBACK_HOSTS
                    or parts.username is not None or parts.password is not None
                    or parts.path or parts.query or parts.fragment
                    or any(ord(c) <= 32 or ord(c) >= 127 for c in origin)):
                raise ValueError("Invalid origin")
            configured_port = parts.port
            canonical = f"{parts.scheme}://{host}"
            if origin != canonical + (f":{configured_port}" if configured_port is not None else ""):
                raise ValueError("Noncanonical origin")
            effective_port = configured_port if configured_port is not None else port
            if not 1 <= effective_port <= 65535:
                raise ValueError("Invalid origin port")
            expanded = f"{canonical}:{effective_port}"
            origins.append(expanded)
            if effective_port == (80 if parts.scheme == "http" else 443):
                origins.append(canonical)
        except (ValueError, TypeError) as exc:
            raise ValueError("Allowed origins must be exact loopback HTTP(S) origins") from exc
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True, allowed_hosts=hosts,
        allowed_origins=list(dict.fromkeys(origins)),
    )


def _one(scope: Scope, name: str) -> str | None:
    values = [v for k, v in scope.get("headers", []) if k.lower() == name.encode("ascii")]
    if len(values) > 1:
        raise HTTPException(400, f"Duplicate {name} header")
    if not values:
        return None
    value = values[0].decode("latin-1")
    if name != "authorization" and (not value or len(value) > 4096 or not all(32 < ord(c) < 127 for c in value)):
        raise HTTPException(400, f"Invalid {name} header")
    return value


def _bearer(scope: Scope) -> str:
    value = _one(scope, "authorization")
    if value is None:
        return ""
    match = _BEARER.fullmatch(value) if len(value) <= 4096 else None
    if match is None:
        raise HTTPException(401, "Invalid bearer credential", headers={"WWW-Authenticate": "Bearer"})
    return match[1]


def _origin(value: str, *, referer: bool = False) -> str:
    try:
        parts = urlsplit(value)
        host = "[::1]" if parts.hostname == "::1" else parts.hostname
        if (parts.scheme not in {"http", "https"} or host not in _LOOPBACK_HOSTS
                or parts.username is not None or parts.password is not None or parts.fragment
                or "\\" in value or (not referer and (parts.path or parts.query))):
            raise ValueError
        authority = host + (f":{parts.port}" if parts.port is not None else "")
        if parts.netloc != authority:
            raise ValueError
        return f"{parts.scheme}://{authority}"
    except (ValueError, TypeError) as exc:
        raise HTTPException(403, "Forbidden origin or referer") from exc


def _equivalent_origin(origin: str) -> tuple[str, str | None, int]:
    parts = urlsplit(origin)
    return parts.scheme, parts.hostname, parts.port or (80 if parts.scheme == "http" else 443)


def _same_origin(request: Request) -> bool:
    expected = _equivalent_origin(f"{request.scope.get('scheme', 'http')}://{request.headers['host']}")
    supplied = []
    for name in ("origin", "referer"):
        value = _one(request.scope, name)
        if value is not None:
            supplied.append(_equivalent_origin(_origin(value, referer=name == "referer")))
    return bool(supplied) and all(item == expected for item in supplied)


def _media_type(request: Request) -> str:
    values = request.headers.getlist("content-type")
    if len(values) > 1:
        raise HTTPException(400, "Duplicate content-type header")
    return (values[0].split(";", 1)[0].strip().lower() if values else "")


def _protect_write(request: Request, *, json_only: bool = False, bearer_ok: bool = False) -> None:
    media = _media_type(request)
    if json_only and media != "application/json":
        raise HTTPException(415, "Content-Type must be application/json")
    if request.headers.get("sec-fetch-site") == "cross-site":
        raise HTTPException(403, "Cross-site authentication request denied")
    has_provenance = "origin" in request.headers or "referer" in request.headers
    if has_provenance:
        if not _same_origin(request):
            raise HTTPException(403, "Same-origin authentication request required")
    elif media != "application/json":
        if not (bearer_ok and not media and _bearer(request.scope)):
            raise HTTPException(403, "Origin or Referer required for browser forms")


async def _body(request: Request) -> bytes:
    lengths = request.headers.getlist("content-length")
    if len(lengths) > 1:
        raise HTTPException(400, "Duplicate content-length header")
    if lengths:
        if len(lengths[0]) > 20 or not re.fullmatch(r"[0-9]+", lengths[0]):
            raise HTTPException(400, "Invalid content-length")
        if int(lengths[0]) > _BODY_LIMIT:
            raise HTTPException(413, "Authentication body too large")
    if request.headers.get("content-encoding", "identity").lower() != "identity":
        raise HTTPException(415, "Encoded authentication bodies are unsupported")
    data = bytearray()
    try:
        async for chunk in request.stream():
            if len(data) + len(chunk) > _BODY_LIMIT:
                raise HTTPException(413, "Authentication body too large")
            data.extend(chunk)
    except ClientDisconnect as exc:
        raise HTTPException(400, "Incomplete request body") from exc
    return bytes(data)


def _pairs(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate field")
        result[key] = value
    return result


async def _fields(request: Request, *, json_only: bool = False) -> dict[str, object]:
    _protect_write(request, json_only=json_only)
    data = await _body(request)
    try:
        text = data.decode("utf-8", errors="strict")
        if _media_type(request) == "application/json":
            fields = json.loads(text, object_pairs_hook=_pairs)
            if not isinstance(fields, dict):
                raise ValueError
            return fields
        if _media_type(request) != "application/x-www-form-urlencoded":
            raise HTTPException(415, "Unsupported authentication content type")
        return _pairs(parse_qsl(text, keep_blank_values=True, max_num_fields=8, errors="strict"))
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise HTTPException(400, "Invalid authentication body") from exc


def _field(fields: dict[str, object], name: str, *, maximum: int = 4096) -> str:
    value = fields.get(name)
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise HTTPException(400, f"Invalid {name}")
    return value


def _status(auth: AuthManager, request: Request, transport: str):
    token = _bearer(request.scope)
    # Only the local stdio UI can inspect its implicit local grant.
    return auth.status(token=token or (None if transport == "stdio" else ""))


def _page(*, challenge_id: str = "", status=None, token: str = "", message: str = "", code: int = 200) -> HTMLResponse:
    nonce = secrets.token_urlsafe(24)
    remaining = status.remaining_sec if status else 0
    retry = status.retry_after_sec if status else 0
    content = f"<p>{escape(message)}</p>" if message else ""
    content += f'<p>Session remaining: <span data-countdown="{int(remaining)}">{int(remaining)}</span> seconds</p>'
    if retry:
        content += f'<p role="alert">Locked out. Retry in <span data-countdown="{int(retry)}">{int(retry)}</span> seconds.</p>'
    if token:
        content += (f'<label>Bearer token <input id="token" readonly value="{escape(token, quote=True)}"></label>'
                    '<button id="copy" type="button">Copy token</button>'
                    '<p>You may return to your MCP client. Keep this token private.</p>')
    elif challenge_id:
        content += (f'<p>Challenge: <code>{escape(challenge_id)}</code></p>'
                    '<form method="post" action="/auth/login">'
                    f'<input type="hidden" name="challenge_id" value="{escape(challenge_id, quote=True)}">'
                    '<label>Master key <input name="master_key" type="password" autocomplete="current-password" required></label>'
                    '<button type="submit">Unlock terminal</button></form>')
    content += '<p><a href="/auth/login">Refresh login / request a new challenge</a></p>'
    html = f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Terminal login</title>
<style nonce="{nonce}">body{{font:16px system-ui;max-width:42rem;margin:3rem auto;padding:1rem;background:#f5f7fb;color:#182033}}main{{background:white;padding:2rem;border-radius:12px}}label,input{{display:block;margin:.7rem 0}}input{{box-sizing:border-box;width:100%;padding:.7rem}}button{{padding:.7rem 1rem}}code{{overflow-wrap:anywhere}}</style></head>
<body><main><h1>Local terminal authentication</h1>{content}</main>
<script nonce="{nonce}">const start=Date.now(); const timers=[...document.querySelectorAll('[data-countdown]')].map(e=>[e,Number(e.dataset.countdown)]);
setInterval(()=>{{const elapsed=Math.floor((Date.now()-start)/1000);for(const [e,n] of timers)e.textContent=String(Math.max(0,n-elapsed));}},250);
const copy=document.getElementById('copy');if(copy)copy.addEventListener('click',async()=>{{const t=document.getElementById('token');t.select();try{{await navigator.clipboard.writeText(t.value);copy.textContent='Copied';}}catch{{copy.textContent='Select and copy the token';}}}});</script></body></html>'''
    headers = dict(_HEADERS)
    headers["content-security-policy"] += f"; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'"
    if retry:
        headers["retry-after"] = str(retry)
    return HTMLResponse(html, status_code=code, headers=headers)


def auth_routes(auth: AuthManager, transport: str) -> list[Route]:
    """Routes shared by the main HTTP app and the stdio loopback sidecar."""
    async def root(request: Request) -> Response:
        return RedirectResponse("/auth/login", status_code=302)

    async def health(request: Request) -> Response:
        return JSONResponse({"status": "ok", "transport": transport})

    async def login(request: Request) -> Response:
        if request.method == "HEAD":
            return HTMLResponse("")  # Starlette adds HEAD to GET routes. Never issue or consume a challenge.
        if request.method == "GET":
            current = _status(auth, request, transport)
            ids = request.query_params.getlist("challenge_id")
            if len(ids) > 1 or (ids and not _CHALLENGE.fullmatch(ids[0])):
                raise HTTPException(400, "Invalid challenge_id")
            cid = ids[0] if ids else ""
            if not cid and not current.locked:
                # Cross-site navigations must not fill the pending challenge pool.
                if request.headers.get("sec-fetch-site") == "cross-site":
                    return _page(status=current, message="Open the login link below to continue.")
                cid = auth.create_challenge().challenge_id
            return _page(challenge_id=cid, status=current)
        if _media_type(request) != "application/x-www-form-urlencoded":
            raise HTTPException(415, "Use the browser login form; JSON clients should use /auth/verify")
        fields = await _fields(request)
        cid = _field(fields, "challenge_id", maximum=64)
        if "master_key" in fields and "key" in fields:
            raise HTTPException(400, "Supply only one master key field")
        key = _field(fields, "master_key" if "master_key" in fields else "key")
        ok, token, _ = auth.verify_key(cid, key)
        current = auth.status(token=token or "")
        page = _page(status=current, token=token or "", message="Authenticated" if ok else "Authentication failed. Request a new challenge once the retry period ends.",
                     code=200 if ok else 429)
        if not ok:
            page.headers["Retry-After"] = str(current.retry_after_sec)
        return page

    async def challenge(request: Request) -> Response:
        _protect_write(request, json_only=True)
        await _body(request)
        return JSONResponse(auth.create_challenge().model_dump(mode="json"))

    async def verify(request: Request) -> Response:
        fields = await _fields(request, json_only=True)
        cid = _field(fields, "challenge_id", maximum=64)
        proof = _field(fields, "hmac_response", maximum=64)
        ok, token, message = auth.verify_hmac(cid, proof)
        current = auth.status(token=token or "")
        payload = {"authenticated": ok, "token": token, "expires_at": current.expires_at, "message": message,
                   "remaining_sec": current.remaining_sec, "retry_after_sec": current.retry_after_sec}
        if not ok:
            payload["error"] = "AUTH_LOCKED" if current.locked else "AUTH_FAILED"
        return JSONResponse(payload, status_code=200 if ok else 429,
                            headers={"Retry-After": str(current.retry_after_sec)} if not ok else {})

    async def logout(request: Request) -> Response:
        _protect_write(request, bearer_ok=True)
        await _body(request)
        token = _bearer(request.scope)
        if token:
            # A nonempty invalid bearer must not revoke the local default grant.
            if not auth.status(token=token).expires_at:
                return JSONResponse({"error": "AUTH_REQUIRED", "login_url": "/auth/login"}, status_code=401,
                                    headers={"WWW-Authenticate": "Bearer"})
            auth.revoke(bearer_token=token)
        elif transport == "stdio" and _same_origin(request):
            auth.revoke()
        else:
            return JSONResponse({"error": "AUTH_REQUIRED", "login_url": "/auth/login"}, status_code=401,
                                headers={"WWW-Authenticate": "Bearer"})
        return JSONResponse({"authenticated": False})

    def guarded(endpoint):
        # Handle domain exceptions inside ServerErrorMiddleware, before its
        # generic 500 response starts. HTTPException retains normal routing.
        async def handle(request: Request) -> Response:
            try:
                return await endpoint(request)
            except AuthLockoutError as exc:
                return JSONResponse({"error": "AUTH_LOCKED", "retry_after_sec": exc.retry_after_sec},
                                    status_code=429, headers={"Retry-After": str(exc.retry_after_sec)})
            except SecurityError:
                return JSONResponse({"error": "Authentication temporarily unavailable"}, status_code=503)
        return handle

    return [Route("/", guarded(root)), Route("/health", guarded(health)),
            Route("/auth/login", guarded(login), methods=["GET", "POST"]),
            Route("/auth/challenge", guarded(challenge), methods=["POST"]),
            Route("/auth/verify", guarded(verify), methods=["POST"]),
            Route("/auth/logout", guarded(logout), methods=["POST"])]


class SecurityBoundary:
    """Pure ASGI, outermost validation and request-local bearer isolation."""

    def __init__(self, app: ASGIApp, *, settings: Settings, auth: AuthManager, port: int, transport: str) -> None:
        self.app = app
        self.settings = settings
        self.auth = auth
        self.transport = transport
        self.security = sdk_security(settings, port)

    def _validate(self, scope: Scope) -> str:
        host = _one(scope, "host")
        if host not in self.security.allowed_hosts:
            raise HTTPException(421, "Invalid Host header")
        client = scope.get("client")
        if client:
            try:
                if not ipaddress.ip_address(client[0]).is_loopback:
                    raise ValueError
            except ValueError as exc:
                raise HTTPException(403, "Loopback clients only") from exc
        for name in ("origin", "referer"):
            value = _one(scope, name)
            if value is not None:
                origin = _origin(value, referer=name == "referer")
                if origin not in self.security.allowed_origins:
                    raise HTTPException(403, "Forbidden origin or referer")
        return _bearer(scope)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        # Import lazily to let server.__init__ own the single shared ContextVar.
        from . import request_bearer

        context_token = request_bearer.set("")
        started = False

        async def secured_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                headers = list(message.get("headers", []))
                existing_csp = next((v for k, v in headers if k.lower() == b"content-security-policy"), None)
                protected = {name.encode("ascii") for name in _HEADERS}
                headers = [(k, v) for k, v in headers if k.lower() not in protected]
                for name, value in _HEADERS.items():
                    if name == "content-security-policy" and existing_csp is not None:
                        headers.append((name.encode("ascii"), existing_csp))
                    else:
                        headers.append((name.encode("ascii"), value.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        async def respond(response: Response) -> None:
            await response(scope, receive, secured_send)

        try:
            bearer = self._validate(scope)
            request_bearer.set(bearer)  # Explicit even on HTTP requests to a stdio sidecar.
            if self.settings.auth_required and scope.get("path", "/") not in _PUBLIC:
                if not bearer or not self.auth.is_authenticated(bearer_token=bearer):
                    current = self.auth.status(token="")
                    headers = {"WWW-Authenticate": "Bearer"}
                    if current.locked:
                        headers["Retry-After"] = str(current.retry_after_sec)
                    await respond(JSONResponse({"error": "AUTH_REQUIRED", "login_url": current.login_url or "/auth/login"},
                                               status_code=401, headers=headers))
                    return
            await self.app(scope, receive, secured_send)
        except AuthLockoutError as exc:
            if started:
                raise
            await respond(JSONResponse({"error": "AUTH_LOCKED", "retry_after_sec": exc.retry_after_sec},
                                       status_code=429, headers={"Retry-After": str(exc.retry_after_sec)}))
        except HTTPException as exc:
            if started:
                raise
            detail = ({"error": "AUTH_REQUIRED", "login_url": self.auth.status(token="").login_url}
                      if exc.status_code == 401 else {"error": str(exc.detail)})
            await respond(JSONResponse(detail, status_code=exc.status_code, headers=exc.headers))
        except SecurityError:
            if started:
                raise
            await respond(JSONResponse({"error": "Authentication temporarily unavailable"}, status_code=503))
        except Exception:
            if started:
                raise
            # Do not leak keys, parsed bodies, traceback paths, or SDK details.
            await respond(JSONResponse({"error": "Internal server error"}, status_code=500))
        finally:
            request_bearer.reset(context_token)
