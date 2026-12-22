"""Who is calling. Verifies OAuth access tokens issued by the organisation's identity provider."""

from dataclasses import dataclass
from typing import Any

import anyio.to_thread
import jwt
from jwt import PyJWK, PyJWKClient, PyJWKSet
from mcp.server.auth.provider import AccessToken

from .canonical import digest
from .config import IdentityConfig

AGENT_SCOPE = "mcp:tools"
APPROVER_SCOPE = "approvals:write"


@dataclass(frozen=True)
class Caller:
    agent: str  # OAuth client: the software
    subject: str  # the person or service it acts for
    session: str


def caller_from(token: AccessToken) -> Caller:
    # The session comes from the signed token, never from an MCP header. Otherwise an agent could
    # reconnect to shed its labels. Without a `sid`, all of an agent's work for a subject is one session.
    subject = token.subject or ""
    sid = str((token.claims or {}).get("sid", ""))
    return Caller(token.client_id, subject, digest([token.client_id, subject, sid])[:32])


class TokenVerifier:
    """Implements the MCP SDK's TokenVerifier protocol for one audience."""

    def __init__(self, config: IdentityConfig, audience: str) -> None:
        self._config = config
        self._audience = audience
        self._remote = PyJWKClient(config.jwks_url, timeout=5) if config.jwks_url else None
        self._local = PyJWKSet.from_json(config.jwks_file.read_text()) if config.jwks_file else None

    def _key(self, token: str) -> PyJWK:
        if self._remote:
            return self._remote.get_signing_key_from_jwt(token)
        assert self._local  # noqa: S101 - config validation guarantees one source
        return self._local[jwt.get_unverified_header(token).get("kid", "")]

    def _verify(self, token: str) -> dict[str, Any]:
        claims: dict[str, Any] = jwt.decode(
            token,
            self._key(token),
            algorithms=list(self._config.algorithms),
            audience=self._audience,
            issuer=self._config.issuer,
            options={"require": ["exp", "iat", "iss", "aud", "sub"], "strict_aud": True},
        )
        return claims

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            if self._remote:
                claims = await anyio.to_thread.run_sync(self._verify, token)
            else:
                claims = self._verify(token)
        except (jwt.PyJWTError, KeyError, ValueError):
            return None
        client = claims.get("client_id") or claims.get("azp")
        scope = claims.get("scope", "")
        if not isinstance(client, str) or not isinstance(scope, str):
            return None
        return AccessToken(
            token=token,
            client_id=client,
            scopes=scope.split(),
            expires_at=int(claims["exp"]),
            subject=claims["sub"],
            claims=claims,
        )
