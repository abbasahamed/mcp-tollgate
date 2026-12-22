"""A throwaway identity provider for local use. Production points `identity.jwks_url` at a real one."""

import json
import os
import secrets
import time
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from jwt.algorithms import OKPAlgorithm

DEV_ISSUER = "http://127.0.0.1/dev-idp"


def _write_private(path: Path, content: str) -> None:
    with os.fdopen(os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), "w") as file:
        file.write(content)


def _pem(key: Ed25519PrivateKey) -> str:
    return key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()


def generate(directory: Path) -> None:
    """Create the dev IdP key, its JWKS, the gateway signing key pair and the audit key."""
    directory.mkdir(parents=True, exist_ok=True)
    idp, signing = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    _write_private(directory / "idp.pem", _pem(idp))
    _write_private(directory / "signing.pem", _pem(signing))
    _write_private(directory / "audit.key", secrets.token_hex(32))
    public = signing.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    (directory / "signing.pub.pem").write_bytes(public)
    jwk = json.loads(OKPAlgorithm.to_jwk(idp.public_key())) | {"kid": "dev", "alg": "EdDSA", "use": "sig"}
    (directory / "jwks.json").write_text(json.dumps({"keys": [jwk]}))


def issue(
    directory: Path,
    client: str,
    subject: str,
    *,
    audience: str,
    scope: str,
    session: str | None = None,
    ttl: int = 3600,
    issuer: str = DEV_ISSUER,
) -> str:
    now = int(time.time())
    claims = {"iss": issuer, "aud": audience, "sub": subject, "client_id": client, "scope": scope,
              "iat": now, "exp": now + ttl}  # fmt: skip
    if session is not None:
        claims["sid"] = session
    return jwt.encode(claims, (directory / "idp.pem").read_text(), algorithm="EdDSA", headers={"kid": "dev"})
