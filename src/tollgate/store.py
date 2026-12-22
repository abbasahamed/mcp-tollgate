"""Shared state: what each session has touched, and human approvals.

SQLite suits one gateway. DynamoDB lets several share state. Both must make `consume` atomic,
because that is what makes an approval single-use.
"""

import json
import sqlite3
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol

from .config import StoreConfig


@dataclass(frozen=True)
class Approval:
    id: str  # digest of the exact request, so a changed argument is a different approval
    agent: str
    subject: str
    tool: str
    arguments: dict[str, Any]
    reasons: list[str]
    status: str  # pending | approved | denied | consumed
    expires: float
    decided_by: str = ""


class Store(Protocol):
    def labels(self, session: str) -> frozenset[str]: ...
    def add_labels(self, session: str, labels: frozenset[str], ttl: float) -> None: ...
    def consume(self, approval_id: str) -> str | None:
        """Atomically spend an approval. Returns who approved it, or None if there was none to spend."""
        ...

    def request(self, approval: Approval) -> Approval:
        """Record a pending approval, or return the live pending or denied one for the same request."""
        ...

    def decide(self, approval_id: str, approve: bool, by: str) -> Approval | None: ...
    def pending(self) -> list[Approval]: ...
    def get(self, approval_id: str) -> Approval | None: ...


class SQLiteStore:
    def __init__(self, path: Path | str) -> None:
        if isinstance(path, Path):
            path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(
            """
            PRAGMA journal_mode=WAL;
            PRAGMA busy_timeout=5000;
            CREATE TABLE IF NOT EXISTS labels (
                session TEXT, label TEXT, expires REAL, PRIMARY KEY (session, label));
            CREATE TABLE IF NOT EXISTS approvals (
                id TEXT PRIMARY KEY, agent TEXT, subject TEXT, tool TEXT, arguments TEXT, reasons TEXT,
                status TEXT, expires REAL, decided_by TEXT);
            """
        )

    def _run(self, sql: str, *params: Any) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, params).fetchall()

    def labels(self, session: str) -> frozenset[str]:
        rows = self._run("SELECT label FROM labels WHERE session=? AND expires>?", session, time.time())
        return frozenset(r["label"] for r in rows)

    def add_labels(self, session: str, labels: frozenset[str], ttl: float) -> None:
        for label in labels:
            self._run(
                "INSERT INTO labels VALUES (?,?,?) ON CONFLICT DO UPDATE SET expires=excluded.expires",
                session, label, time.time() + ttl,
            )  # fmt: skip

    def consume(self, approval_id: str) -> str | None:
        rows = self._run(
            "UPDATE approvals SET status='consumed' WHERE id=? AND status='approved' AND expires>?"
            " RETURNING decided_by",
            approval_id, time.time(),
        )  # fmt: skip
        return rows[0]["decided_by"] if rows else None

    def request(self, approval: Approval) -> Approval:
        row = {**asdict(approval), "arguments": json.dumps(approval.arguments),
               "reasons": json.dumps(approval.reasons)}  # fmt: skip
        self._run(
            "INSERT INTO approvals VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET"
            " status=excluded.status, expires=excluded.expires, reasons=excluded.reasons, decided_by=''"
            " WHERE approvals.status='consumed' OR approvals.expires<=?",
            *row.values(), time.time(),
        )  # fmt: skip
        return self.get(approval.id) or approval

    def decide(self, approval_id: str, approve: bool, by: str) -> Approval | None:
        rows = self._run(
            "UPDATE approvals SET status=?, decided_by=? WHERE id=? AND status='pending' AND expires>?"
            " RETURNING *",
            "approved" if approve else "denied", by, approval_id, time.time(),
        )  # fmt: skip
        return self._load(rows[0]) if rows else None

    def pending(self) -> list[Approval]:
        sql = "SELECT * FROM approvals WHERE status='pending' AND expires>? ORDER BY expires"
        return [self._load(r) for r in self._run(sql, time.time())]

    def get(self, approval_id: str) -> Approval | None:
        rows = self._run("SELECT * FROM approvals WHERE id=?", approval_id)
        return self._load(rows[0]) if rows else None

    @staticmethod
    def _load(row: sqlite3.Row) -> Approval:
        data = dict(row)
        return Approval(**{**data, "arguments": json.loads(data["arguments"]),
                           "reasons": json.loads(data["reasons"])})  # fmt: skip


class DynamoStore:
    """One table, string key `pk`, TTL on `ttl`. Reads are strongly consistent: a stale read of a
    session's labels would open the very race that labels exist to close."""

    def __init__(self, table: str, region: str | None = None) -> None:
        import boto3
        from botocore.exceptions import ClientError

        self._table = boto3.resource("dynamodb", region_name=region).Table(table)
        self._error = ClientError

    def _update(self, **kwargs: Any) -> dict[str, Any] | None:
        """Conditional update. None means the condition did not hold; other errors propagate."""
        try:
            result: dict[str, Any] = self._table.update_item(ReturnValues="ALL_NEW", **kwargs)["Attributes"]
            return result
        except self._error as exc:
            if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                return None
            raise

    def _item(self, pk: str) -> dict[str, Any] | None:
        item: dict[str, Any] | None = self._table.get_item(Key={"pk": pk}, ConsistentRead=True).get("Item")
        return item

    def labels(self, session: str) -> frozenset[str]:
        item = self._item(f"session#{session}")
        return frozenset(item["labels"]) if item and item["ttl"] > time.time() else frozenset()

    def add_labels(self, session: str, labels: frozenset[str], ttl: float) -> None:
        if labels:
            self._update(
                Key={"pk": f"session#{session}"},
                UpdateExpression="ADD labels :l SET #t = :t",
                ExpressionAttributeNames={"#t": "ttl"},
                ExpressionAttributeValues={":l": set(labels), ":t": int(time.time() + ttl) + 1},
            )

    def consume(self, approval_id: str) -> str | None:
        item = self._update(
            Key={"pk": f"approval#{approval_id}"},
            UpdateExpression="SET #s = :new",
            ConditionExpression="#s = :old AND #t > :now",
            ExpressionAttributeNames={"#s": "status", "#t": "ttl"},
            ExpressionAttributeValues={":new": "consumed", ":old": "approved", ":now": int(time.time())},
        )
        return item["decided_by"] if item else None

    def request(self, approval: Approval) -> Approval:
        try:
            self._table.put_item(
                Item={
                    **asdict(approval),
                    "pk": f"approval#{approval.id}",
                    "arguments": json.dumps(approval.arguments),
                    "expires": str(approval.expires),
                    "ttl": int(approval.expires),
                },
                ConditionExpression="attribute_not_exists(pk) OR #s = :c OR #t <= :now",
                ExpressionAttributeNames={"#s": "status", "#t": "ttl"},
                ExpressionAttributeValues={":c": "consumed", ":now": int(time.time())},
            )
        except self._error as exc:
            if exc.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
        return self.get(approval.id) or approval

    def decide(self, approval_id: str, approve: bool, by: str) -> Approval | None:
        item = self._update(
            Key={"pk": f"approval#{approval_id}"},
            UpdateExpression="SET #s = :new, decided_by = :by",
            ConditionExpression="#s = :old AND #t > :now",
            ExpressionAttributeNames={"#s": "status", "#t": "ttl"},
            ExpressionAttributeValues={
                ":new": "approved" if approve else "denied",
                ":old": "pending",
                ":by": by,
                ":now": int(time.time()),
            },
        )
        return self._load(item) if item else None

    def pending(self) -> list[Approval]:
        kwargs: dict[str, Any] = {
            "FilterExpression": "begins_with(pk, :p) AND #s = :s AND #t > :now",
            "ExpressionAttributeNames": {"#s": "status", "#t": "ttl"},
            "ExpressionAttributeValues": {":p": "approval#", ":s": "pending", ":now": int(time.time())},
            "ConsistentRead": True,
        }
        items: list[dict[str, Any]] = []
        while True:
            page = self._table.scan(**kwargs)
            items += page["Items"]
            if "LastEvaluatedKey" not in page:
                return sorted(map(self._load, items), key=lambda a: a.expires)
            kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]

    def get(self, approval_id: str) -> Approval | None:
        item = self._item(f"approval#{approval_id}")
        return self._load(item) if item else None

    @staticmethod
    def _load(item: dict[str, Any]) -> Approval:
        data = {k: v for k, v in item.items() if k not in ("pk", "ttl")}
        return Approval(**{**data, "arguments": json.loads(data["arguments"]),
                           "expires": float(data["expires"])})  # fmt: skip


def open_store(config: StoreConfig) -> Store:
    if config.backend == "dynamodb":
        return DynamoStore(config.table, config.region)
    return SQLiteStore(config.path)
