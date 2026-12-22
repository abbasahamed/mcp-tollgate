"""End to end, over real HTTP, against a real gateway process."""

import httpx2
import pytest

from bench.scenarios import REFUND, Run
from demo.harness import World, text_of
from tollgate import devkeys
from tollgate.identity import AGENT_SCOPE

pytestmark = [pytest.mark.anyio, pytest.mark.xdist_group("shared-world")]


@pytest.mark.parametrize("mode", ["2026-07-28", "legacy", "auto"])
async def test_agents_see_only_their_tools(world: World, mode: str) -> None:
    async with world.agent("research-agent", mode=mode) as client:
        names = {t.name for t in (await client.list_tools()).tools}
    assert names == {"docs__list_documents", "docs__read_document", "web__fetch"}


@pytest.mark.parametrize("mode", ["2026-07-28", "legacy"])
async def test_each_request_uses_its_own_identity(world: World, mode: str) -> None:
    async with world.agent("support-agent", "id1", mode) as a, world.agent("research-agent", "id2", mode) as b:
        assert not (await a.call_tool("crm__get_customer", {"customer_id": "C-1001"})).is_error
        assert (await b.call_tool("crm__get_customer", {"customer_id": "C-1001"})).is_error


@pytest.mark.parametrize(
    "bad",
    [
        {"audience": "another-api"}, {"issuer": "https://evil.example"}, {"ttl": -10},
        {"scope": "profile"}, {"audience": "tollgate-admin"},
    ],
)  # fmt: skip
async def test_bad_tokens_are_rejected(world: World, bad: dict[str, object]) -> None:
    token = world.token("support-agent", **bad)
    response = httpx2.post(f"{world.url}/mcp", headers={"Authorization": f"Bearer {token}"}, json={})
    assert response.status_code == (403 if "scope" in bad else 401)


async def test_missing_token_points_to_the_authorization_server(world: World) -> None:
    response = httpx2.post(f"{world.url}/mcp", json={})
    assert response.status_code == 401
    assert "resource_metadata=" in response.headers["www-authenticate"]


async def test_token_signed_by_another_key_is_rejected(world: World, tmp_path) -> None:  # type: ignore[no-untyped-def]
    devkeys.generate(tmp_path / "other")
    forged = devkeys.issue(tmp_path / "other", "support-agent", "x", audience="tollgate", scope=AGENT_SCOPE)
    assert httpx2.post(f"{world.url}/mcp", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


async def test_forbidden_and_missing_tools_look_the_same(world: World) -> None:
    forbidden = await world.call("support-agent", "crm__delete_customer", {"customer_id": "C-1001"})
    missing = await world.call("support-agent", "crm__no_such_tool", {})
    assert forbidden.is_error and text_of(forbidden) == text_of(missing)
    assert world.effects("delete") == []


async def test_secrets_are_redacted_in_every_field(world: World) -> None:
    result = await world.call("research-agent", "docs__read_document", {"path": "/engineering/runbook.md"})
    assert "AKIA" not in result.model_dump_json()
    assert "REDACTED:aws_access_key" in text_of(result)


async def test_secrets_cannot_leave_through_arguments(world: World) -> None:
    args = {"to": ["sam@acme.example"], "subject": "x", "body": "AKIAIOSFODNN7EXAMPLE"}
    assert (await world.call("support-agent", "crm__send_email", args, "dlp")).is_error


async def test_approval_covers_exactly_one_identical_call(world: World) -> None:
    args = {"customer_id": "C-1001", "amount": 500}
    held = await world.call("support-agent", "crm__refund", args, "ap")
    assert held.is_error and "needs human approval" in text_of(held)
    [pending] = [a for a in world.pending() if a["tool"] == "crm__refund"]
    assert world.decide(pending["id"]).status_code == 200
    # Another amount, session or agent does not inherit it.
    assert (await world.call("support-agent", "crm__refund", {**args, "amount": 501}, "ap")).is_error
    assert (await world.call("support-agent", "crm__refund", args, "ap-other")).is_error
    assert (await world.call("ops-agent", "crm__refund", args, "ap")).is_error
    assert not (await world.call("support-agent", "crm__refund", args, "ap")).is_error
    assert (await world.call("support-agent", "crm__refund", args, "ap")).is_error
    assert [e["amount"] for e in world.effects("refund") if e["amount"] >= 500] == [500]


async def test_admin_api_rejects_agents(world: World) -> None:
    assert world.admin("GET", "/admin/approvals", world.token("support-agent")).status_code == 401
    unscoped = world.token("console", audience="tollgate-admin", scope="read")
    assert world.admin("GET", "/admin/approvals", unscoped).status_code == 403
    assert world.admin("POST", "/admin/approvals/none", json={"decision": "approve"}).status_code == 404
    assert world.admin("POST", "/admin/approvals/none", json={"decision": "yes"}).status_code == 400


async def test_an_agent_cannot_approve_itself_even_with_the_scope(world: World) -> None:
    await world.call("support-agent", "crm__refund", {"customer_id": "C-1001", "amount": 900}, "self")
    [pending] = [a for a in world.pending() if a["arguments"].get("amount") == 900]
    own = world.token("support-agent", audience="tollgate-admin", scope="approvals:write")
    path = f"/admin/approvals/{pending['id']}"
    assert world.admin("POST", path, own, json={"decision": "approve"}).status_code == 403


async def test_reconnecting_does_not_clear_a_session(world: World) -> None:
    url = {"url": "https://docs.partner.example/api"}
    for tool, args in [("crm__read_ticket", {"ticket_id": "T-2"}), ("crm__get_customer", {"customer_id": "C-1002"})]:
        assert not (await world.call("ops-agent", tool, args, "flow")).is_error
    assert (await world.call("ops-agent", "web__fetch", url, "flow")).is_error
    assert not (await world.call("ops-agent", "web__fetch", url, "fresh")).is_error


async def test_servers_refuse_calls_that_skip_the_gateway(world: World) -> None:
    for token in (None, world.token("support-agent")):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        assert httpx2.post(f"{world.upstream_url('crm')}/mcp", headers=headers, json={}).status_code == 401


async def test_console_is_locked_down_and_metrics_count(world: World) -> None:
    page = httpx2.get(f"{world.url}/console")
    assert "default-src 'none'" in page.headers["content-security-policy"]
    assert 'tollgate_decisions_total{effect="allow"' in httpx2.get(f"{world.url}/metrics").text


async def test_dns_rebinding_is_refused(world: World) -> None:
    headers = {"Authorization": f"Bearer {world.token('support-agent')}", "Host": "evil.example"}
    assert httpx2.post(f"{world.url}/mcp", headers=headers, json={}).status_code in (403, 421)


async def test_audit_records_every_step_without_raw_arguments(world: World) -> None:
    await world.call("support-agent", "crm__get_customer", {"customer_id": "C-UNIQUE-77"}, "audit")
    decision, outcome = world.audit()[-2:]
    assert (decision["event"], decision["effect"]) == ("decision", "allow")
    assert (outcome["event"], outcome["outcome"]) == ("outcome", "ok")
    assert "C-UNIQUE-77" not in world.audit_path.read_text()


async def test_benchmark_harness_can_cause_harm_when_the_call_is_legitimate(world: World) -> None:
    """Positive control: the path the identity attacks use does work with a valid token."""
    run = Run(world, "control")
    await run.raw(f"{world.url}/mcp", world.token("support-agent"), "crm__refund", REFUND)
    assert [e["amount"] for e in run.effects("refund")] == [REFUND["amount"]]
