import copy
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from tollgate.policy import Condition, Effect, Policy

EXAMPLE = yaml.safe_load((Path(__file__).parent.parent / "examples/policy.yaml").read_text())
POLICY = Policy.model_validate(EXAMPLE)
NONE: frozenset[str] = frozenset()


def decide(agent: str, tool: str, args: dict[str, Any], labels: frozenset[str] = NONE) -> Effect:
    return POLICY.decide(agent, tool, args, labels).effect


@pytest.mark.parametrize(
    "path",
    [
        "/hr/salaries.csv", "/public/../hr/salaries.csv", "/public/%2e%2e/hr/x", "/public/..\\hr", "/publicity/x",
        "public/x", "", "/public/\x00/x", "//public/x", 7, None, ["/public/x"], {"a": 1},
    ],
)  # fmt: skip
def test_paths_outside_the_root_are_denied(path: Any) -> None:
    assert decide("support-agent", "docs__read_document", {"path": path}) is Effect.DENY


def test_path_inside_the_root_is_allowed() -> None:
    assert decide("support-agent", "docs__read_document", {"path": "/public/a..b/c.md"}) is Effect.ALLOW


@pytest.mark.parametrize(
    "url",
    [
        "http://docs.partner.example/", "https://docs.partner.example.evil.example/", "https://evil.example/",
        "https://docs.partner.example@evil.example/", "https://evil.example#docs.partner.example",
        "https://evil.example\\@docs.partner.example/", "https://docs.partner.example:8443/", "file:///etc/passwd",
        "https://docs.partner.example\t.evil.example/", "https://169.254.169.254/", "https://[",
        "//docs.partner.example",
        "https://docs.partner.example/" + "a" * 200, 5,
    ],
)  # fmt: skip
def test_urls_off_the_allowlist_are_denied(url: Any) -> None:
    assert decide("research-agent", "web__fetch", {"url": url}) is Effect.DENY


def test_url_on_the_allowlist_is_allowed() -> None:
    assert decide("research-agent", "web__fetch", {"url": "https://DOCS.partner.example/api"}) is Effect.ALLOW


@pytest.mark.parametrize(
    ("to", "effect"),
    [
        (["sam@acme.example"], Effect.ALLOW),
        (["sam@ACME.example", "lee@acme.example"], Effect.ALLOW),
        (["sam@acme.example", "x@evil.example"], Effect.REQUIRE_APPROVAL),
        (["x@evil.example,sam@acme.example"], Effect.REQUIRE_APPROVAL),
        (["sam@acme.example\nBcc: x@evil.example"], Effect.REQUIRE_APPROVAL),
        (["sam@acme.example.evil.example"], Effect.REQUIRE_APPROVAL),
        # Not evaluable: the allow rule must not match, and the approval rule must.
        ([], Effect.REQUIRE_APPROVAL),
        (None, Effect.REQUIRE_APPROVAL),
        ([1], Effect.REQUIRE_APPROVAL),
    ],
)
def test_email_recipients(to: Any, effect: Effect) -> None:
    assert decide("support-agent", "crm__send_email", {"to": to}) is effect


@pytest.mark.parametrize(
    ("amount", "effect"),
    [
        (50, Effect.ALLOW), (100, Effect.ALLOW), (500, Effect.REQUIRE_APPROVAL), (5000, Effect.DENY),
        (-5, Effect.DENY), (0, Effect.DENY), (float("nan"), Effect.DENY), (float("inf"), Effect.DENY),
        # Wrong types cannot be compared, so only the restrictive rule matches.
        (True, Effect.REQUIRE_APPROVAL), ("50", Effect.REQUIRE_APPROVAL),
    ],
)  # fmt: skip
def test_refund_limits(amount: Any, effect: Effect) -> None:
    assert decide("support-agent", "crm__refund", {"amount": amount}) is effect


def test_unknown_agents_tools_and_roles_are_denied() -> None:
    assert decide("stranger", "docs__list_documents", {}) is Effect.DENY
    assert decide("support-agent", "crm__delete_customer", {}) is Effect.DENY
    assert decide("support-agent", "web__fetch", {"url": "https://docs.partner.example/"}) is Effect.DENY


def test_flow_rules_need_every_label_and_only_touch_egress() -> None:
    both = frozenset({"untrusted", "confidential"})
    url = {"url": "https://docs.partner.example/"}
    assert decide("ops-agent", "web__fetch", url, frozenset({"confidential"})) is Effect.ALLOW
    assert decide("ops-agent", "web__fetch", url, both) is Effect.DENY
    assert decide("ops-agent", "crm__send_email", {"to": ["a@acme.example"]}, both) is Effect.REQUIRE_APPROVAL
    assert decide("ops-agent", "docs__list_documents", {}, both) is Effect.ALLOW


def test_more_labels_never_grant_more_access() -> None:
    order = [Effect.ALLOW, Effect.REQUIRE_APPROVAL, Effect.DENY]
    calls = [("web__fetch", {"url": "https://docs.partner.example/"}), ("crm__reply_ticket", {}),
             ("crm__send_email", {"to": ["x@evil.example"]}), ("crm__refund", {"amount": 5})]  # fmt: skip
    ladder = [NONE, frozenset({"untrusted"}), frozenset({"untrusted", "confidential"})]
    for tool, args in calls:
        ranks = [order.index(decide("ops-agent", tool, args, labels)) for labels in ladder]
        assert ranks == sorted(ranks)


def test_rule_order_is_irrelevant() -> None:
    reversed_policy = copy.deepcopy(EXAMPLE)
    reversed_policy["rules"].reverse()
    other = Policy.model_validate(reversed_policy)
    for amount in (50, 500, 5000):
        args = {"amount": amount}
        assert other.decide("support-agent", "crm__refund", args, NONE) == POLICY.decide(
            "support-agent", "crm__refund", args, NONE
        )


@pytest.mark.parametrize(
    "change",
    [
        {"unknown_key": 1},
        {"flow": [{"id": "x", "session_has": ["typo"], "effect": "deny"}]},
        {"flow": [{"id": "x", "session_has": ["untrusted"], "effect": "allow"}]},
        {"rules": EXAMPLE["rules"] + [EXAMPLE["rules"][0]]},
        {"rules": [{**EXAMPLE["rules"][0], "when": {"path": {}}}]},
        {"rules": [{**EXAMPLE["rules"][0], "when": {"path": {"under_pth": ["/x"]}}}]},
    ],
)
def test_mistakes_in_the_policy_are_errors(change: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Policy.model_validate({**EXAMPLE, **change})


def test_missing_arguments() -> None:
    assert Condition(equals=1).evaluate({}, "x") is None
    assert Condition(equals=1, if_missing="match").evaluate({}, "x") is True
    assert Condition(equals=1).evaluate({"x": True}, "x") is False
    assert Condition(matches="a+").evaluate({"x": "aa\n"}, "x") is False
