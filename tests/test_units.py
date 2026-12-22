import json
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import boto3
import jwt
import mcp_types as types
import pytest
from moto import mock_aws

from tollgate import devkeys, dlp
from tollgate.audit import AuditError, AuditLog, verify
from tollgate.canonical import digest
from tollgate.config import Config, UpstreamConfig
from tollgate.credentials import CredentialMinter, UpstreamGuard
from tollgate.identity import Caller
from tollgate.store import Approval, DynamoStore, SQLiteStore, Store
from tollgate.upstream import Entry

KEY = b"k" * 32
CALLER = Caller("agent", "sam", "session")


# --- audit ---


def make_log(path: Path) -> list[str]:
    log = AuditLog(path, KEY)
    for i in range(5):
        log.write("decision", n=i)
    log.close()
    return path.read_text().splitlines(keepends=True)


def test_audit_chain_survives_a_restart(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    make_log(path)
    make_log(path)
    assert verify(path, KEY)[0] == 10
    assert path.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("attack", ["edit", "delete", "reorder", "insert", "garbage", "wrong_key"])
def test_audit_tampering_is_detected(tmp_path: Path, attack: str) -> None:
    path = tmp_path / "a.jsonl"
    lines = make_log(path)
    key = KEY
    if attack == "edit":
        lines[2] = lines[2].replace('"n":2', '"n":9')
    elif attack == "delete":
        del lines[2]
    elif attack == "reorder":
        lines[1], lines[2] = lines[2], lines[1]
    elif attack == "insert":
        lines.insert(2, lines[1])
    elif attack == "garbage":
        lines[-1] = lines[-1][:20]
    else:
        key = b"x" * 32
    path.write_text("".join(lines))
    with pytest.raises(AuditError):
        verify(path, key)
    with pytest.raises(AuditError):
        AuditLog(path, key)


def test_two_gateways_cannot_share_an_audit_file(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.jsonl", KEY)
    with pytest.raises(AuditError):
        AuditLog(tmp_path / "a.jsonl", KEY)
    log.close()


# --- stores ---


@pytest.fixture(params=["sqlite", "dynamodb"])
def store(request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Store]:
    if request.param == "sqlite":
        yield SQLiteStore(tmp_path / "s.db")
        return
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    with mock_aws():
        boto3.client("dynamodb", region_name="eu-west-1").create_table(
            TableName="t",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        yield DynamoStore("t", "eu-west-1")


def approval(ttl: float = 60, id: str = "id") -> Approval:
    return Approval(id, "agent", "sam", "tool", {"amount": 1.5}, ["rule"], "pending", time.time() + ttl)


def test_approval_lifecycle(store: Store) -> None:
    assert store.consume("id") is None
    first = store.request(approval())
    assert first.status == "pending" and first.arguments == {"amount": 1.5} and first.reasons == ["rule"]
    assert store.consume("id") is None, "pending must not be spendable"
    assert [a.id for a in store.pending()] == ["id"]
    decided = store.decide("id", True, "lead")
    assert decided and decided.status == "approved"
    assert store.decide("id", False, "lead") is None, "a decision is final"
    assert store.request(approval()).status == "approved", "asking again must not reset it"
    assert store.consume("id") == "lead"
    assert store.consume("id") is None, "an approval works once"
    assert store.request(approval()).status == "pending"


def test_denied_and_expired_approvals(store: Store) -> None:
    store.request(approval())
    store.decide("id", False, "lead")
    assert store.consume("id") is None
    assert store.request(approval()).status == "denied", "an agent cannot nag past a denial"
    store.request(approval(ttl=-5, id="old"))
    assert store.decide("old", True, "lead") is None
    assert store.pending() == []


def test_labels(store: Store) -> None:
    store.add_labels("s", frozenset({"a"}), 60)
    store.add_labels("s", frozenset({"b"}), 60)
    store.add_labels("s", frozenset(), 60)
    assert store.labels("s") == {"a", "b"}
    assert store.labels("other") == frozenset()
    store.add_labels("gone", frozenset({"a"}), -5)
    assert store.labels("gone") == frozenset()


def test_concurrent_consumers_get_one_approval(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "s.db")
    store.request(approval())
    store.decide("id", True, "lead")
    wins: list[str] = []
    peers = [SQLiteStore(tmp_path / "s.db") for _ in range(8)]
    threads = [threading.Thread(target=lambda s=s: wins.extend(filter(None, [s.consume("id")]))) for s in peers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert wins == ["lead"]


# --- DLP ---


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("key AKIAIOSFODNN7EXAMPLE.", "aws_access_key"),
        ("ghp_" + "a" * 36, "github_token"),
        ("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----", "private_key"),
        ("-----BEGIN RSA PRIVATE KEY-----\ntruncated", "private_key"),
        ("card 4111 1111 1111 1111 ok", "payment_card"),
        ("hi\U000e0041\U000e0042", "invisible_unicode"),
        ("a\u202eb", "invisible_unicode"),
    ],
)
def test_secrets_are_redacted(text: str, kind: str) -> None:
    clean, found = dlp.redact_tree({"deep": [{text: text}]})
    assert found == {kind}
    assert text not in json.dumps(clean, ensure_ascii=False)


@pytest.mark.parametrize("text", ["order 4111 1111 1111 1112", "AKIA", "sk-learn", "0000000000000000", "zażółć 👩‍💻"])
def test_ordinary_text_is_untouched(text: str) -> None:
    assert dlp.redact(text) == (text, set())


# --- upstream credentials ---


@pytest.fixture(scope="module")
def minter(tmp_path_factory: pytest.TempPathFactory) -> CredentialMinter:
    keys = tmp_path_factory.mktemp("keys")
    devkeys.generate(keys)
    return CredentialMinter((keys / "signing.pem").read_text())


def test_credential_is_bound_to_server_body_and_single_use(minter: CredentialMinter) -> None:
    async def app(*_: Any) -> None: ...

    guard = UpstreamGuard(app, name="docs", public_key_pem=minter.public_key_pem)
    token = minter.mint("docs", CALLER, b"body")
    with pytest.raises(jwt.InvalidTokenError):
        guard._verify(token, b"another body")
    claims = guard._verify(token, b"body")
    assert (claims["sub"], claims["act"]["sub"]) == ("sam", "agent")
    with pytest.raises(jwt.InvalidTokenError, match="already used"):
        guard._verify(token, b"body")
    with pytest.raises(jwt.InvalidAudienceError):
        guard._verify(minter.mint("crm", CALLER, b"body"), b"body")
    with pytest.raises(jwt.InvalidTokenError):
        guard._verify(jwt.encode({"aud": "docs"}, "", algorithm="none"), b"body")


# --- schemas and config ---


def entry(schema: dict[str, Any]) -> Entry:
    return Entry(None, "t", types.Tool(name="t", input_schema=schema), "")  # type: ignore[arg-type]


def test_arguments_must_match_the_pinned_schema() -> None:
    e = entry({"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"]})
    assert e.argument_error({"n": 1}) is None
    assert "unknown arguments: x" in (e.argument_error({"n": 1, "x": 2}) or "")
    assert e.argument_error({"n": "1"}) and e.argument_error({})


def test_a_schema_cannot_make_the_gateway_fetch_a_url() -> None:
    e = entry({"type": "object", "properties": {"n": {"$ref": "http://127.0.0.1:1/x"}}})
    with pytest.raises(Exception, match="Unresolvable"):
        e.argument_error({"n": 1})


def test_insecure_config_is_refused() -> None:
    with pytest.raises(ValueError, match="https"):
        UpstreamConfig(name="x", url="http://tools.internal/mcp")
    with pytest.raises(ValueError, match="exactly one"):
        Config.model_validate({"identity": {"issuer": "x", "audience": "y"}, "upstreams": []})


def test_digest_ignores_key_order() -> None:
    assert digest({"a": 1, "b": 2}) == digest({"b": 2, "a": 1}) != digest({"a": 1, "b": 3})
