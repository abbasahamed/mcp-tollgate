"""The human side: approvals, recent decisions, health and metrics.

Approvers use tokens with a different audience and scope, so an agent's token can never approve anything.
"""

import json
from collections.abc import Awaitable, Callable
from dataclasses import asdict
from pathlib import Path
from typing import TYPE_CHECKING

import anyio.to_thread
from mcp.server.auth.provider import AccessToken
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Route

from .identity import APPROVER_SCOPE, TokenVerifier

if TYPE_CHECKING:
    from .gateway import Gateway

STATIC = Path(__file__).parent / "static"
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def admin_routes(gateway: "Gateway") -> list[Route]:
    verifier = TokenVerifier(gateway.config.identity, gateway.config.identity.admin_audience)

    def approver(
        handler: Callable[[Request, AccessToken], Awaitable[Response]],
    ) -> Callable[[Request], Awaitable[Response]]:
        async def guarded(request: Request) -> Response:
            scheme, _, token = request.headers.get("authorization", "").partition(" ")
            identity = await verifier.verify_token(token) if scheme.lower() == "bearer" else None
            if identity is None:
                return JSONResponse({"error": "unauthenticated"}, 401, {"WWW-Authenticate": "Bearer"})
            if APPROVER_SCOPE not in identity.scopes:
                return JSONResponse({"error": "missing scope " + APPROVER_SCOPE}, 403)
            return await handler(request, identity)

        return guarded

    async def list_approvals(request: Request, identity: AccessToken) -> Response:
        pending = await anyio.to_thread.run_sync(gateway.store.pending)
        return JSONResponse({"approvals": [asdict(a) for a in pending]}, headers=SECURITY_HEADERS)

    async def decide(request: Request, identity: AccessToken) -> Response:
        try:
            decision = (await request.json())["decision"]
        except (json.JSONDecodeError, KeyError, TypeError, UnicodeDecodeError):
            decision = None
        if decision not in ("approve", "deny"):
            return JSONResponse({"error": "decision must be 'approve' or 'deny'"}, 400)
        approval_id = request.path_params["id"]
        existing = await anyio.to_thread.run_sync(gateway.store.get, approval_id)
        if existing and existing.agent == identity.client_id:
            return JSONResponse({"error": "an agent cannot decide its own request"}, 403)
        by = identity.subject or ""
        # Recorded first: an approval must not exist without a record of who gave it.
        gateway.audit.write("approval", approval_id=approval_id, decision=decision, by=by)
        done = await anyio.to_thread.run_sync(gateway.store.decide, approval_id, decision == "approve", by)
        if done is None:
            return JSONResponse({"error": "no pending approval with this id"}, 404)
        return JSONResponse(asdict(done))

    async def decisions(request: Request, identity: AccessToken) -> Response:
        return JSONResponse(
            {
                "decisions": [r for r in reversed(gateway.audit.recent) if r["event"] == "decision"][:50],
                "quarantined": gateway.catalog.quarantined,
            },
            headers=SECURITY_HEADERS,
        )

    async def healthz(request: Request) -> Response:
        return JSONResponse({"status": "ok"})

    async def readyz(request: Request) -> Response:
        ready = bool(await gateway.catalog.get())
        return JSONResponse({"ready": ready}, 200 if ready else 503)

    async def metrics(request: Request) -> Response:
        return Response(generate_latest(gateway.metrics.registry), media_type=CONTENT_TYPE_LATEST)

    def static(name: str) -> Callable[[Request], Awaitable[Response]]:
        async def serve(request: Request) -> Response:
            return FileResponse(STATIC / name, headers=SECURITY_HEADERS)

        return serve

    return [
        Route("/admin/approvals", approver(list_approvals)),
        Route("/admin/approvals/{id}", approver(decide), methods=["POST"]),
        Route("/admin/decisions", approver(decisions)),
        Route("/healthz", healthz),
        Route("/readyz", readyz),
        Route("/metrics", metrics),
        Route("/console", static("console.html")),
        Route("/console.js", static("console.js")),
        Route("/console.css", static("console.css")),
    ]
