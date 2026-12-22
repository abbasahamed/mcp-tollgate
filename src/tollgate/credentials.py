"""Per-request upstream credentials.

The agent's own token is never forwarded. For each HTTP request the gateway signs a short-lived JWT
naming one upstream and carrying the hash of that request's body. A stolen credential can therefore
only repeat the same request, and the single-use `jti` stops even that.

`UpstreamGuard` is the other half: ASGI middleware that MCP servers install so that the gateway
cannot be bypassed.
"""

import hashlib
import json
import secrets
import time
from collections.abc import Generator
from typing import Any

import httpx2
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_private_key
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .identity import Caller

ISSUER = "mcp-tollgate"
MAX_BODY = 4 * 1024 * 1024


class CredentialMinter:
    def __init__(self, private_key_pem: str, ttl: int = 30) -> None:
        key = load_pem_private_key(private_key_pem.encode(), None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("the signing key must be an Ed25519 private key")
        self._key = key
        self._ttl = ttl

    @property
    def public_key_pem(self) -> str:
        return self._key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()

    def mint(self, upstream: str, caller: Caller, body: bytes) -> str:
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": upstream,
            "sub": caller.subject,
            "act": {"sub": caller.agent},
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "jti": secrets.token_urlsafe(16),
            "iat": now,
            "exp": now + self._ttl,
        }
        return jwt.encode(claims, self._key, algorithm="EdDSA")


class UpstreamAuth(httpx2.Auth):
    """Signs every outgoing request on behalf of one caller."""

    requires_request_body = True

    def __init__(self, minter: CredentialMinter, upstream: str, caller: Caller) -> None:
        self._minter, self._upstream, self._caller = minter, upstream, caller

    def auth_flow(self, request: httpx2.Request) -> Generator[httpx2.Request, httpx2.Response]:
        token = self._minter.mint(self._upstream, self._caller, request.content)
        request.headers["Authorization"] = f"Bearer {token}"
        yield request


class UpstreamGuard:
    """Rejects any request that the gateway did not sign for this exact server and body."""

    def __init__(self, app: ASGIApp, *, name: str, public_key_pem: str) -> None:
        self._app, self._name, self._key = app, name, public_key_pem
        self._seen: dict[str, float] = {}

    def _verify(self, token: str, body: bytes) -> dict[str, Any]:
        claims: dict[str, Any] = jwt.decode(
            token,
            self._key,
            algorithms=["EdDSA"],
            audience=self._name,
            issuer=ISSUER,
            options={"require": ["exp", "iat", "aud", "iss", "jti", "body_sha256"], "strict_aud": True},
        )
        if not secrets.compare_digest(str(claims["body_sha256"]), hashlib.sha256(body).hexdigest()):
            raise jwt.InvalidTokenError("credential was issued for a different request")
        now = time.time()
        self._seen = {jti: exp for jti, exp in self._seen.items() if exp > now}
        if claims["jti"] in self._seen:
            raise jwt.InvalidTokenError("credential was already used")
        self._seen[claims["jti"]] = claims["exp"] + 1
        return claims

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self._app(scope, receive, send)
            return
        if scope["type"] != "http":
            return
        body = b""
        more = True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            more = message.get("more_body", False)
            if len(body) > MAX_BODY:
                await _reject(send, 413, "request too large")
                return
        header = dict(scope["headers"]).get(b"authorization", b"").decode("latin-1")
        try:
            claims = self._verify(header.removeprefix("Bearer "), body)
        except jwt.PyJWTError as exc:
            await _reject(send, 401, str(exc))
            return
        scope["tollgate"] = claims
        delivered = False

        async def replay() -> Message:
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self._app(scope, replay, send)


async def _reject(send: Send, status: int, detail: str) -> None:
    body = json.dumps({"error": detail}).encode()
    headers = [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer")]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})
