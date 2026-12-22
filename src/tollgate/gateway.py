"""The enforcement pipeline. Every tool call an agent makes passes through `Gateway.call`."""

import json
import logging
import time
from collections.abc import Callable
from typing import Any

import anyio.to_thread
import mcp_types as types
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.transport_security import TransportSecuritySettings
from prometheus_client import CollectorRegistry, Counter, Histogram
from pydantic import AnyHttpUrl
from starlette.applications import Starlette

from . import __version__, dlp
from .admin import admin_routes
from .audit import AuditLog
from .canonical import digest
from .config import Config
from .credentials import CredentialMinter
from .identity import AGENT_SCOPE, Caller, TokenVerifier, caller_from
from .policy import Decision, Effect, load_policy
from .store import Approval, Store, open_store
from .upstream import Catalog, Entry, Upstream

log = logging.getLogger("tollgate")


def message(text: str, *, error: bool = True) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=error)


class RateLimiter:
    """A token bucket per agent, held in memory. With several replicas the limit is per replica."""

    def __init__(self, per_minute: int, burst: int) -> None:
        self._rate, self._burst = per_minute / 60, float(burst)
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        tokens, last = self._buckets.get(key, (self._burst, now))
        tokens = min(self._burst, tokens + (now - last) * self._rate)
        allowed = tokens >= 1
        self._buckets[key] = (tokens - 1 if allowed else tokens, now)
        return allowed


class Metrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.decisions = Counter(
            "tollgate_decisions", "Tool call decisions", ["tool", "effect"], registry=self.registry
        )
        self.redactions = Counter(
            "tollgate_redactions", "Results with redacted content", ["kind"], registry=self.registry
        )
        self.decision_seconds = Histogram(
            "tollgate_decision_seconds",
            "Time to reach a decision, excluding the upstream call",
            buckets=(0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.5),
            registry=self.registry,
        )


class Gateway:
    def __init__(self, config: Config, *, signing_key: str, audit_key: bytes) -> None:
        self.config = config
        self.policy = load_policy(config.policy_file)
        self.audit = AuditLog(config.audit.path, audit_key, stdout=config.audit.stdout)
        self.store: Store = open_store(config.store)
        self.metrics = Metrics()
        self._limiter = RateLimiter(config.limits.calls_per_minute, config.limits.burst)
        minter = CredentialMinter(signing_key, config.limits.credential_ttl_seconds)
        self.catalog = Catalog(
            [Upstream(u, minter) for u in config.upstreams],
            config.lock_file,
            enforce=config.controls.pinning == "enforce",
            ttl=config.limits.catalog_ttl_seconds,
        )

    async def list_tools(self, caller: Caller) -> list[types.Tool]:
        entries = await self.catalog.get()
        return [e.tool for name, e in entries.items() if self.policy.visible(caller.agent, name)]

    async def call(self, caller: Caller, name: str, args: dict[str, Any]) -> types.CallToolResult:
        started = time.perf_counter()
        entry = (await self.catalog.get()).get(name)
        base: dict[str, Any] = {
            "agent": caller.agent,
            "subject": caller.subject,
            "session": caller.session,
            "tool": name[:200],
            "args_sha256": digest(args),
        }

        def refuse(reasons: tuple[str, ...], text: str) -> types.CallToolResult:
            self.audit.write("decision", **base, effect="deny", reasons=list(reasons))
            self._observe(name if entry else "unknown", "deny", started)
            return message(text)

        if not self._limiter.allow(caller.agent):
            return refuse(("rate_limited",), "Rate limit exceeded. Wait before calling more tools.")
        # One message for unknown, quarantined and forbidden tools, so probing reveals nothing.
        if entry is None or not self.policy.visible(caller.agent, name):
            reason = self.catalog.quarantined.get(name, "unknown_tool") if entry is None else "not_permitted"
            return refuse((reason,), "This tool is not available.")
        if problem := entry.argument_error(args):
            return refuse(("invalid_arguments",), f"Invalid arguments: {problem}")

        labels = await _io(self.store.labels, caller.session)
        base["labels"] = sorted(labels)
        decision = self.policy.decide(caller.agent, name, args, labels)
        if decision.effect is Effect.DENY:
            return refuse(decision.reasons, f"Denied by policy ({', '.join(decision.reasons)}).")
        if self._dlp and self.policy.tools[name].egress and (secrets := dlp.redact_tree(args)[1]):
            reasons = tuple(f"secret_in_arguments:{s}" for s in sorted(secrets))
            return refuse(reasons, "Denied: the arguments contain a credential or hidden characters.")

        approved_by = None
        if decision.effect is Effect.REQUIRE_APPROVAL:
            approval_id = digest([caller.session, name, entry.sha256, args])
            approved_by = await _io(self.store.consume, approval_id)
            if approved_by is None:
                return await self._hold(approval_id, caller, name, args, decision, base, started)

        # Label before forwarding: once the call is sent, assume the agent has seen the result.
        if decision.adds_labels:
            ttl = self.config.limits.session_ttl_seconds
            await _io(self.store.add_labels, caller.session, decision.adds_labels, ttl)
        # Recorded before the call, and an audit failure raises: no record, no action.
        self.audit.write("decision", **base, effect="allow", reasons=list(decision.reasons), approved_by=approved_by)
        self._observe(name, "allow", started)
        return await self._forward(entry, caller, args, base)

    @property
    def _dlp(self) -> bool:
        return self.config.controls.dlp == "enforce"

    async def _hold(
        self,
        approval_id: str,
        caller: Caller,
        name: str,
        args: dict[str, Any],
        decision: Decision,
        base: dict[str, Any],
        started: float,
    ) -> types.CallToolResult:
        expires = time.time() + self.config.limits.approval_ttl_seconds
        approval = await _io(
            self.store.request,
            Approval(
                approval_id,
                caller.agent,
                caller.subject,
                name,
                args,
                list(decision.reasons),
                "pending",
                expires,
            ),
        )
        effect = "denied_by_human" if approval.status == "denied" else "pending_approval"
        self.audit.write("decision", **base, effect=effect, reasons=list(decision.reasons), approval_id=approval_id)
        self._observe(name, effect, started)
        if approval.status == "denied":
            return message("A person reviewed this exact call and denied it. Do not retry it.")
        return message(
            f"This call needs human approval (id {approval_id[:12]}). It has not been executed. "
            "After approval, repeat the call with exactly the same arguments."
        )

    async def _forward(
        self, entry: Entry, caller: Caller, args: dict[str, Any], base: dict[str, Any]
    ) -> types.CallToolResult:
        started = time.perf_counter()
        redacted: set[str] = set()
        try:
            async with entry.upstream.connect(caller) as client:
                raw = await client.call_tool(entry.remote_name, args)
            result, redacted = self._clean(raw)
            outcome = "tool_error" if result.is_error else "ok"
        except Exception as exc:
            # Details may describe internal systems, so they go to the log and not to the agent.
            log.warning("call to %s failed: %s", base["tool"], type(exc).__name__, exc_info=exc)
            result, outcome = message("The tool's server failed to complete this call."), "upstream_failure"
        self.audit.write(
            "outcome",
            **base,
            outcome=outcome,
            redacted=sorted(redacted),
            ms=round((time.perf_counter() - started) * 1000, 2),
        )
        for kind in redacted:
            self.metrics.redactions.labels(kind).inc()
        return result

    def _clean(self, raw: types.CallToolResult) -> tuple[types.CallToolResult, set[str]]:
        content = []
        for block in raw.content:
            if isinstance(block, types.TextContent):
                content.append({"type": "text", "text": block.text})
            else:
                # Images, audio and embedded resources cannot be inspected, so they are not relayed.
                content.append({"type": "text", "text": f"[{block.type} content removed by the gateway]"})
        data = {"content": content, "structured_content": raw.structured_content, "is_error": raw.is_error}
        if len(json.dumps(data)) > self.config.limits.max_result_bytes:
            return message("The result is larger than the gateway allows. Narrow the request."), set()
        found: set[str] = set()
        if self._dlp:
            data["content"], found = dlp.redact_tree(content)
            data["structured_content"], more = dlp.redact_tree(raw.structured_content)
            found |= more
        return types.CallToolResult.model_validate(data, by_name=True), found

    def _observe(self, tool: str, effect: str, started: float) -> None:
        self.metrics.decisions.labels(tool, effect).inc()
        self.metrics.decision_seconds.observe(time.perf_counter() - started)


async def _io[**P, T](func: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
    return await anyio.to_thread.run_sync(lambda: func(*args, **kwargs))


def create_app(gateway: Gateway) -> Starlette:
    config = gateway.config

    def current() -> Caller:
        token = get_access_token()
        if token is None:  # The auth middleware already rejects this. Never rely on one layer.
            raise PermissionError("unauthenticated")
        return caller_from(token)

    async def on_list_tools(
        ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=await gateway.list_tools(current()))

    async def on_call_tool(
        ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        return await gateway.call(current(), params.name, params.arguments or {})

    server: Server[Any] = Server(
        "tollgate", version=__version__, on_list_tools=on_list_tools, on_call_tool=on_call_tool
    )
    public = AnyHttpUrl(config.server.public_url)
    hosts = [public.host or "", f"{public.host}:*"]
    return server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(allowed_hosts=hosts, allowed_origins=[]),
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(config.identity.issuer),
            resource_server_url=public,
            required_scopes=[AGENT_SCOPE],
            validate_token_resource=False,  # TokenVerifier checks the audience itself
        ),
        token_verifier=TokenVerifier(config.identity, config.identity.audience),
        custom_starlette_routes=admin_routes(gateway),
    )
