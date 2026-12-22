"""Talking to upstream MCP servers, and deciding which of their tools can be trusted.

A tool's description is input to the model, so a server that changes one after review can inject
instructions. Every descriptor is therefore pinned in `tools.lock.json`; anything that no longer
matches is quarantined until a person reviews it and re-locks.
"""

import json
import logging
import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio
import httpx2
import jsonschema
import mcp_types as types
from jsonschema.validators import validator_for
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client
from referencing import Registry

from .canonical import digest
from .config import UpstreamConfig
from .credentials import CredentialMinter, UpstreamAuth
from .identity import Caller

log = logging.getLogger("tollgate")
SEPARATOR = "__"
GATEWAY = Caller(agent="tollgate", subject="tollgate", session="")


class _SharedTransport(httpx2.AsyncBaseTransport):
    """Lets short-lived clients share one connection pool: closing a client leaves the pool open."""

    def __init__(self) -> None:
        self._pool = httpx2.AsyncHTTPTransport(limits=httpx2.Limits(max_connections=200))

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        return await self._pool.handle_async_request(request)

    async def aclose(self) -> None:
        return None


class Upstream:
    def __init__(self, config: UpstreamConfig, minter: CredentialMinter) -> None:
        self.config = config
        self._minter = minter
        self._transport = _SharedTransport()

    @asynccontextmanager
    async def connect(self, caller: Caller) -> AsyncGenerator[Client]:
        """A client scoped to one caller. Nothing but the connection pool outlives the call, so one
        agent's identity cannot leak into another's request."""
        timeout = self.config.timeout_seconds
        auth = UpstreamAuth(self._minter, self.config.name, caller)
        http = httpx2.AsyncClient(transport=self._transport, auth=auth, timeout=timeout)
        async with (
            http,
            Client(
                streamable_http_client(self.config.url, http_client=http),
                mode=self.config.protocol,
                read_timeout_seconds=timeout,
                validate_tool_results=False,
                cache=None,
            ) as client,
        ):
            yield client

    async def list_tools(self) -> list[types.Tool]:
        tools: list[types.Tool] = []
        cursor: str | None = None
        async with self.connect(GATEWAY) as client:
            for _ in range(50):
                page = await client.list_tools(cursor=cursor)
                tools += page.tools
                cursor = page.next_cursor
                if not cursor:
                    return tools
        raise RuntimeError("the server keeps returning more pages of tools")


def descriptor(tool: types.Tool) -> dict[str, Any]:
    """Every field a model or client sees. Fields not listed here are dropped, never passed through."""
    return {
        "name": tool.name,
        "title": tool.title,
        "description": tool.description,
        "input_schema": tool.input_schema,
        "output_schema": tool.output_schema,
        "annotations": tool.annotations.model_dump(mode="json", exclude_none=True) if tool.annotations else None,
    }


@dataclass(frozen=True)
class Entry:
    upstream: Upstream
    remote_name: str
    tool: types.Tool
    sha256: str

    def argument_error(self, args: dict[str, Any]) -> str | None:
        schema = self.tool.input_schema
        if schema.get("additionalProperties") is not True:
            unknown = sorted(set(args) - set(schema.get("properties", {})))
            if unknown:
                return f"unknown arguments: {', '.join(unknown)[:200]}"
        # An empty registry: a schema must not be able to make the gateway fetch a remote $ref.
        validator = validator_for(schema, default=jsonschema.Draft202012Validator)(schema, registry=Registry())
        error = next(iter(validator.iter_errors(args)), None)
        return error.message[:300] if error else None


def load_lock(path: Path) -> dict[str, dict[str, Any]]:
    if not path.exists():
        return {}
    tools: dict[str, dict[str, Any]] = json.loads(path.read_text())["tools"]
    return tools


class Catalog:
    def __init__(self, upstreams: list[Upstream], lock_file: Path, *, enforce: bool, ttl: float) -> None:
        self._upstreams, self._lock_file, self._enforce, self._ttl = upstreams, lock_file, enforce, ttl
        self._mutex = anyio.Lock()
        self._loaded_at = float("-inf")
        self.entries: dict[str, Entry] = {}
        self.quarantined: dict[str, str] = {}

    async def get(self) -> dict[str, Entry]:
        if time.monotonic() - self._loaded_at > self._ttl:
            async with self._mutex:
                if time.monotonic() - self._loaded_at > self._ttl:
                    await self._refresh()
        return self.entries

    async def discover(self) -> dict[str, Entry]:
        """List every tool on every reachable server, without checking pins."""
        found: dict[str, Entry] = {}

        async def visit(upstream: Upstream) -> None:
            name = upstream.config.name
            try:
                tools = await upstream.list_tools()
            except Exception as exc:  # One broken server must not take down the others.
                log.warning("upstream %s is unavailable: %s", name, type(exc).__name__)
                return
            for tool in tools:
                described = descriptor(tool)
                public = f"{name}{SEPARATOR}{tool.name}"
                rebuilt = types.Tool.model_validate({**described, "name": public}, by_name=True)
                found[public] = Entry(upstream, tool.name, rebuilt, digest(described))

        async with anyio.create_task_group() as group:
            for upstream in self._upstreams:
                group.start_soon(visit, upstream)
        return dict(sorted(found.items()))

    async def _refresh(self) -> None:
        found = await self.discover()
        quarantined: dict[str, str] = {}
        if self._enforce:
            lock = load_lock(self._lock_file)
            for name, entry in found.items():
                if name not in lock:
                    quarantined[name] = "not_in_lock_file"
                elif lock[name]["sha256"] != entry.sha256:
                    quarantined[name] = "changed_since_review"
        for name in quarantined.keys() - self.quarantined.keys():
            log.warning("tool %s is quarantined: %s", name, quarantined[name])
        self.quarantined = quarantined
        self.entries = {n: e for n, e in found.items() if n not in quarantined}
        self._loaded_at = time.monotonic()
