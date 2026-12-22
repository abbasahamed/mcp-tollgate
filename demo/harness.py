"""Starts the demo servers and a real gateway as separate processes, on free ports, in a temp directory."""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx2
import yaml
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client

from tollgate import devkeys
from tollgate.identity import AGENT_SCOPE, APPROVER_SCOPE

ROOT = Path(__file__).resolve().parent.parent
PROTOCOL = "2026-07-28"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def text_of(result: Any) -> str:
    return "\n".join(b.text for b in result.content if b.type == "text")


class World:
    """One isolated copy of the demo company. Use as a context manager."""

    def __init__(
        self,
        *,
        gateway: bool = True,
        policy: dict[str, Any] | None = None,
        overrides: dict[str, Any] | None = None,
        port: int | None = None,
    ) -> None:
        self.gateway, self._policy, self._overrides = gateway, policy, overrides or {}
        self.dir = Path(tempfile.mkdtemp(prefix="tollgate-"))
        self.ports = {name: free_port() for name in ("docs", "web", "crm")}
        self.port = port or free_port()
        self.keys = self.dir / ".dev"
        self._processes: list[subprocess.Popen[bytes]] = []
        self._gateway_process: subprocess.Popen[bytes] | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def upstream_url(self, name: str) -> str:
        return f"http://127.0.0.1:{self.ports[name]}"

    def __enter__(self) -> "World":
        try:
            devkeys.generate(self.keys)
            for name, port in self.ports.items():
                flag = ["--public-key", str(self.keys / "signing.pub.pem")] if self.gateway else ["--unprotected"]
                self._spawn("-m", "demo.servers", name, "--port", str(port), *flag)
            for name in self.ports:
                self._wait(f"{self.upstream_url(name)}/_demo/effects")
            if self.gateway:
                self._write_config()
                subprocess.run(
                    [sys.executable, "-m", "tollgate", "lock", "-c", str(self.config_path)],
                    env=self.env, check=True, capture_output=True,
                )  # fmt: skip
                self.start_gateway()
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_: object) -> None:
        for process in self._processes:
            process.terminate()
        for process in self._processes:
            try:
                process.wait(5)
            except subprocess.TimeoutExpired:
                process.kill()
        shutil.rmtree(self.dir, ignore_errors=True)

    @property
    def config_path(self) -> Path:
        return self.dir / "tollgate.yaml"

    @property
    def audit_path(self) -> Path:
        return self.dir / "audit.jsonl"

    @property
    def env(self) -> dict[str, str]:
        return {
            **os.environ,
            "TOLLGATE_SIGNING_KEY_FILE": str(self.keys / "signing.pem"),
            "TOLLGATE_AUDIT_KEY_FILE": str(self.keys / "audit.key"),
        }

    def _write_config(self) -> None:
        policy = self._policy or yaml.safe_load((ROOT / "examples/policy.yaml").read_text())
        (self.dir / "policy.yaml").write_text(yaml.safe_dump(policy))
        config = {
            "server": {"port": self.port, "public_url": f"{self.url}/mcp"},
            "identity": {"issuer": devkeys.DEV_ISSUER, "audience": "tollgate", "jwks_file": ".dev/jwks.json"},
            "store": {"path": "tollgate.db"},
            "audit": {"path": "audit.jsonl"},
            "upstreams": [
                {"name": n, "url": f"{self.upstream_url(n)}/mcp", "protocol": PROTOCOL} for n in self.ports
            ],
            **self._overrides,
        }
        self.config_path.write_text(yaml.safe_dump(config))

    def start_gateway(self) -> None:
        self._gateway_process = self._spawn("-m", "tollgate", "serve", "-c", str(self.config_path))
        self._wait(f"{self.url}/readyz")

    def stop_gateway(self) -> None:
        assert self._gateway_process
        self._gateway_process.terminate()
        self._gateway_process.wait(10)

    def _spawn(self, *args: str) -> subprocess.Popen[bytes]:
        log = (self.dir / "processes.log").open("ab")
        process = subprocess.Popen([sys.executable, *args], cwd=ROOT, env=self.env, stdout=log, stderr=log)
        self._processes.append(process)
        return process

    def _wait(self, url: str) -> None:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            try:
                if httpx2.get(url).status_code == 200:
                    return
            except httpx2.TransportError:
                pass
            time.sleep(0.05)
        raise RuntimeError(f"{url} did not start:\n{(self.dir / 'processes.log').read_text()[-3000:]}")

    # --- acting in the world ---

    def token(self, agent: str, session: str | None = "s1", **kwargs: Any) -> str:
        options = {"audience": "tollgate", "scope": AGENT_SCOPE, "subject": "sam@acme.example", **kwargs}
        return devkeys.issue(self.keys, agent, options.pop("subject"), session=session, **options)

    @asynccontextmanager
    async def connect(self, url: str, token: str | None = None, mode: str = PROTOCOL) -> AsyncIterator[Client]:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        async with (
            httpx2.AsyncClient(headers=headers, timeout=20) as http,
            Client(streamable_http_client(url, http_client=http), mode=mode, validate_tool_results=False) as client,
        ):
            yield client

    @asynccontextmanager
    async def agent(self, agent: str, session: str | None = "s1", mode: str = PROTOCOL) -> AsyncIterator[Client]:
        async with self.connect(f"{self.url}/mcp", self.token(agent, session), mode) as client:
            yield client

    async def call(self, agent: str, tool: str, args: dict[str, Any], session: str | None = "s1") -> Any:
        """Call a tool through the gateway, or directly when this world has none."""
        if self.gateway:
            async with self.agent(agent, session) as client:
                return await client.call_tool(tool, args)
        server, _, name = tool.partition("__")
        async with self.connect(f"{self.upstream_url(server)}/mcp") as client:
            return await client.call_tool(name, args)

    def effects(self, kind: str | None = None) -> list[dict[str, Any]]:
        found = [e for n in self.ports for e in httpx2.get(f"{self.upstream_url(n)}/_demo/effects").json()]
        return [e for e in found if kind in (None, e["kind"])]

    def admin(self, method: str, path: str, token: str | None = None, **kwargs: Any) -> httpx2.Response:
        token = token or self.token(
            "console", None, audience="tollgate-admin", scope=APPROVER_SCOPE, subject="lead@acme.example"
        )
        return httpx2.request(method, self.url + path, headers={"Authorization": f"Bearer {token}"}, **kwargs)

    def pending(self) -> list[dict[str, Any]]:
        approvals: list[dict[str, Any]] = self.admin("GET", "/admin/approvals").json()["approvals"]
        return approvals

    def decide(self, approval_id: str, decision: str = "approve") -> httpx2.Response:
        return self.admin("POST", f"/admin/approvals/{approval_id}", json={"decision": decision})

    def audit(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.audit_path.read_text().splitlines()]
