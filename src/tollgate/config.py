"""Gateway configuration. Unknown keys are errors, so a typo cannot silently disable a control."""

import os
from pathlib import Path
from typing import Literal, Self
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def require_secure_url(url: str, what: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in LOOPBACK):
        raise ValueError(f"{what} must use https unless it is on loopback: {url}")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ServerConfig(Strict):
    host: str = "127.0.0.1"
    port: int = 8080
    public_url: str = "http://127.0.0.1:8080/mcp"


class IdentityConfig(Strict):
    issuer: str
    audience: str
    admin_audience: str = "tollgate-admin"
    jwks_file: Path | None = None
    jwks_url: str | None = None
    algorithms: list[Literal["RS256", "ES256", "EdDSA"]] = ["RS256", "ES256", "EdDSA"]

    @model_validator(mode="after")
    def _one_key_source(self) -> Self:
        if (self.jwks_file is None) == (self.jwks_url is None):
            raise ValueError("set exactly one of identity.jwks_file and identity.jwks_url")
        if self.jwks_url:
            require_secure_url(self.jwks_url, "identity.jwks_url")
        return self


class StoreConfig(Strict):
    backend: Literal["sqlite", "dynamodb"] = "sqlite"
    path: Path = Path("data/tollgate.db")
    table: str = "tollgate"
    region: str | None = None


class AuditConfig(Strict):
    path: Path = Path("data/audit.jsonl")
    stdout: bool = False


class UpstreamConfig(Strict):
    name: str = Field(pattern=r"^[a-z][a-z0-9-]{0,31}$")
    url: str
    protocol: str = "auto"
    timeout_seconds: float = Field(default=30, gt=0)
    # Plain http is refused off loopback unless the operator accepts it, e.g. inside a service mesh.
    allow_plaintext: bool = False

    @model_validator(mode="after")
    def _secure(self) -> Self:
        if not self.allow_plaintext:
            require_secure_url(self.url, f"upstream {self.name} url")
        return self


class Limits(Strict):
    calls_per_minute: int = Field(default=120, gt=0)
    burst: int = Field(default=30, gt=0)
    max_result_bytes: int = Field(default=1_000_000, gt=0)
    approval_ttl_seconds: int = Field(default=900, gt=0)
    # Must be at least as long as the longest agent run, or a session forgets what it has read.
    session_ttl_seconds: int = Field(default=86_400, gt=0)
    catalog_ttl_seconds: float = Field(default=60, gt=0)
    credential_ttl_seconds: int = Field(default=30, gt=0, le=300)


class Controls(Strict):
    pinning: Literal["enforce", "off"] = "enforce"
    dlp: Literal["enforce", "off"] = "enforce"


class Config(Strict):
    server: ServerConfig = ServerConfig()
    identity: IdentityConfig
    store: StoreConfig = StoreConfig()
    audit: AuditConfig = AuditConfig()
    limits: Limits = Limits()
    controls: Controls = Controls()
    policy_file: Path = Path("policy.yaml")
    lock_file: Path = Path("tools.lock.json")
    upstreams: list[UpstreamConfig] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique_names(self) -> Self:
        names = [u.name for u in self.upstreams]
        if len(names) != len(set(names)):
            raise ValueError("upstream names must be unique")
        return self


def load_config(path: Path) -> Config:
    """Load a config file. Relative paths inside it are relative to the file itself."""
    config = Config.model_validate(yaml.safe_load(path.read_text()))
    base = path.resolve().parent
    config.policy_file = base / config.policy_file
    config.lock_file = base / config.lock_file
    config.store.path = base / config.store.path
    config.audit.path = base / config.audit.path
    if config.identity.jwks_file:
        config.identity.jwks_file = base / config.identity.jwks_file
    return config


def secret(name: str) -> str:
    """Read a secret from NAME, or from the file named by NAME_FILE."""
    if value := os.environ.get(name):
        return value
    if file := os.environ.get(f"{name}_FILE"):
        return Path(file).read_text().strip()
    raise SystemExit(f"{name} (or {name}_FILE) is not set")
