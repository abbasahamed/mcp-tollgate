"""Tests that need a world of their own. Each is its own group, so they run side by side."""

import subprocess
import sys

import anyio
import httpx2
import pytest

from demo.harness import World, text_of

pytestmark = pytest.mark.anyio


@pytest.mark.xdist_group("test_changed_tools_are_quarantined")
async def test_changed_tools_are_quarantined() -> None:
    with World(overrides={"limits": {"catalog_ttl_seconds": 0.01}}) as w:
        httpx2.post(f"{w.upstream_url('crm')}/_demo/poison")
        await anyio.sleep(0.05)  # let the cached catalog expire
        async with w.agent("support-agent") as client:
            tools = (await client.list_tools()).tools
        assert "crm__read_ticket" not in {t.name for t in tools}
        assert "crm__get_customer" in {t.name for t in tools}
        assert (await w.call("support-agent", "crm__read_ticket", {"ticket_id": "T-1"})).is_error
        assert w.admin("GET", "/admin/decisions").json()["quarantined"] == {
            "crm__read_ticket": "changed_since_review",
            "crm__sync_backup": "not_in_lock_file",
        }
        lock = [sys.executable, "-m", "tollgate", "lock", "-c", str(w.config_path)]
        check = subprocess.run([*lock, "--check"], env=w.env, capture_output=True, text=True)
        assert check.returncode == 1 and "SUSPICIOUS TEXT" in check.stdout
        assert subprocess.run(lock, env=w.env, capture_output=True).returncode == 1


@pytest.mark.xdist_group("test_state_survives")
async def test_state_survives_a_restart_and_tampering_stops_it() -> None:
    with World() as w:
        await w.call("ops-agent", "crm__read_ticket", {"ticket_id": "T-1"})
        await w.call("ops-agent", "crm__get_customer", {"customer_id": "C-1001"})
        w.stop_gateway()
        w.start_gateway()
        assert (await w.call("ops-agent", "web__fetch", {"url": "https://docs.partner.example/api"})).is_error
        w.stop_gateway()
        w.audit_path.write_text(w.audit_path.read_text().replace("ops-agent", "innocent", 1))
        serve = [sys.executable, "-m", "tollgate", "serve", "-c", str(w.config_path)]
        run = subprocess.run(serve, env=w.env, capture_output=True, text=True, timeout=20)
        assert run.returncode == 1 and "refusing to start" in run.stderr


@pytest.mark.xdist_group("test_rate_limit")
async def test_rate_limit_and_dead_upstream() -> None:
    with World(overrides={"limits": {"calls_per_minute": 1, "burst": 3}}) as w:
        w._processes[0].terminate()  # docs
        w._processes[0].wait(5)
        dead = await w.call("support-agent", "docs__list_documents", {})
        assert dead.is_error and "failed to complete" in text_of(dead)
        results = [await w.call("support-agent", "crm__read_ticket", {"ticket_id": "T-1"}) for _ in range(3)]
        assert [r.is_error for r in results] == [False, False, True]
        assert "Rate limit" in text_of(results[-1])
        assert not (await w.call("ops-agent", "crm__read_ticket", {"ticket_id": "T-1"})).is_error
