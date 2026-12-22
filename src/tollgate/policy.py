"""The policy engine: a pure function from (agent, tool, arguments, session labels) to a decision.

Three properties matter more than features here:

* Default deny. No matching allow means no.
* Most restrictive wins: deny > require_approval > allow. Rule order never matters.
* Conditions are three-valued. If a condition cannot be evaluated (missing argument, wrong type),
  an allow rule does not match but a deny or approval rule does. Malformed input can only lose access.
"""

import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Literal, Self
from urllib.parse import urlsplit

import yaml
from pydantic import Field, model_validator

from .config import Strict


class Effect(StrEnum):
    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


SEVERITY = {Effect.ALLOW: 0, Effect.REQUIRE_APPROVAL: 1, Effect.DENY: 2}


def _is_number(v: Any) -> bool:
    return isinstance(v, int | float) and not isinstance(v, bool)


def _under_path(value: Any, roots: list[str]) -> bool | None:
    if not isinstance(value, str):
        return None
    # Refuse anything a downstream decoder could read differently from us.
    if not value.startswith("/") or any(c in value for c in "\\%\x00") or ".." in value.split("/"):
        return False
    path = posixpath.normpath(value)
    return any(path == r or path.startswith(r.rstrip("/") + "/") for r in map(posixpath.normpath, roots))


def _host_in(value: Any, hosts: list[str]) -> bool | None:
    if not isinstance(value, str):
        return None
    if any(c.isspace() or c == "\\" or ord(c) < 32 for c in value):
        return False
    try:
        url = urlsplit(value)
        port = url.port
    except ValueError:
        return False
    return (
        url.scheme == "https"
        and url.username is None
        and url.password is None
        and port in (None, 443)
        and url.hostname in {h.lower() for h in hosts}
    )


def _email_domain_in(value: Any, domains: list[str]) -> bool | None:
    addresses = [value] if isinstance(value, str) else value
    if not isinstance(addresses, list) or not addresses or not all(isinstance(a, str) for a in addresses):
        return None
    allowed = {d.lower() for d in domains}
    for address in addresses:
        match = re.fullmatch(r"[A-Za-z0-9._+-]+@([A-Za-z0-9.-]+)", address)
        if not match or match[1].lower() not in allowed:
            return False
    return True


class Condition(Strict):
    """A test on one argument. Every operator that is set must hold."""

    equals: Any = None
    one_of: list[Any] | None = None
    matches: str | None = None
    min: float | None = None
    max: float | None = None
    max_length: int | None = None
    under_path: list[str] | None = None
    host_in: list[str] | None = None
    email_domain_in: list[str] | None = None
    negate: bool = False
    if_missing: Literal["match", "no_match"] | None = None

    @model_validator(mode="after")
    def _has_operator(self) -> Self:
        if not self.model_fields_set - {"negate", "if_missing"}:
            raise ValueError("a condition needs at least one operator")
        if self.matches is not None:
            re.compile(self.matches)
        return self

    def evaluate(self, args: dict[str, Any], name: str) -> bool | None:
        if name not in args:
            return None if self.if_missing is None else self.if_missing == "match"
        value = args[name]
        results: list[bool | None] = []
        if "equals" in self.model_fields_set:
            results.append(type(value) is type(self.equals) and value == self.equals)
        if self.one_of is not None:
            results.append(any(type(value) is type(o) and value == o for o in self.one_of))
        if self.matches is not None:
            ok = re.fullmatch(self.matches, value, re.ASCII) is not None if isinstance(value, str) else None
            results.append(ok)
        if self.min is not None:
            results.append(value >= self.min if _is_number(value) else None)
        if self.max is not None:
            results.append(value <= self.max if _is_number(value) else None)
        if self.max_length is not None:
            results.append(len(value) <= self.max_length if isinstance(value, str | list) else None)
        checks: list[tuple[list[str] | None, Callable[[Any, list[str]], bool | None]]] = [
            (self.under_path, _under_path),
            (self.host_in, _host_in),
            (self.email_domain_in, _email_domain_in),
        ]
        results.extend(check(value, operand) for operand, check in checks if operand is not None)
        if None in results:
            return None
        return all(results) != self.negate


class Rule(Strict):
    id: str
    effect: Effect
    roles: list[str] = Field(min_length=1)
    tools: list[str] = Field(min_length=1)
    when: dict[str, Condition] = {}

    def covers(self, roles: list[str], tool: str) -> bool:
        return bool(set(roles) & set(self.roles)) and any(fnmatchcase(tool, t) for t in self.tools)

    def matches(self, args: dict[str, Any]) -> bool:
        results = [c.evaluate(args, name) for name, c in self.when.items()]
        if self.effect is Effect.ALLOW:
            return all(r is True for r in results)
        return all(r is not False for r in results)


class ToolTraits(Strict):
    adds: list[str] = []
    egress: bool = False


class FlowRule(Strict):
    """Restricts egress tools once a session carries every label in `session_has`."""

    id: str
    session_has: list[str] = Field(min_length=1)
    tools: list[str] = ["*"]
    effect: Literal[Effect.DENY, Effect.REQUIRE_APPROVAL]


class Agent(Strict):
    roles: list[str]


@dataclass(frozen=True)
class Decision:
    effect: Effect
    reasons: tuple[str, ...]
    adds_labels: frozenset[str] = frozenset()


class Policy(Strict):
    version: Literal[1]
    agents: dict[str, Agent]
    tools: dict[str, ToolTraits]
    rules: list[Rule]
    flow: list[FlowRule] = []

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        ids = [r.id for r in self.rules] + [f.id for f in self.flow]
        if len(ids) != len(set(ids)):
            raise ValueError("rule ids must be unique")
        known = {label for t in self.tools.values() for label in t.adds}
        for flow in self.flow:
            if missing := set(flow.session_has) - known:
                raise ValueError(f"flow rule {flow.id} uses labels no tool adds: {sorted(missing)}")
        return self

    def visible(self, agent: str, tool: str) -> bool:
        """Whether the agent could ever call this tool. Decides what tools/list shows."""
        roles = self.agents[agent].roles if agent in self.agents else []
        if tool not in self.tools:
            return False
        covering = [r for r in self.rules if r.covers(roles, tool)]
        if any(r.effect is Effect.DENY and not r.when for r in covering):
            return False
        return any(r.effect is not Effect.DENY for r in covering)

    def decide(self, agent: str, tool: str, args: dict[str, Any], labels: frozenset[str]) -> Decision:
        if agent not in self.agents:
            return Decision(Effect.DENY, ("unknown_agent",))
        traits = self.tools.get(tool)
        if traits is None:
            return Decision(Effect.DENY, ("undeclared_tool",))
        roles = self.agents[agent].roles
        hits: list[tuple[Effect, str]] = [
            (r.effect, r.id) for r in self.rules if r.covers(roles, tool) and r.matches(args)
        ]
        if not hits:
            return Decision(Effect.DENY, ("no_matching_rule",))
        if traits.egress:
            hits += [
                (f.effect, f.id)
                for f in self.flow
                if set(f.session_has) <= labels and any(fnmatchcase(tool, t) for t in f.tools)
            ]
        effect = max((e for e, _ in hits), key=SEVERITY.__getitem__)
        return Decision(effect, tuple(i for e, i in hits if e is effect), frozenset(traits.adds))


def load_policy(path: Path) -> Policy:
    return Policy.model_validate(yaml.safe_load(path.read_text()))
