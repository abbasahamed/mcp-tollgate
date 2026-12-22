"""The `tollgate` command."""

import argparse
import json
import logging
import sys
from pathlib import Path

import anyio
import uvicorn

from . import devkeys, dlp
from .audit import AuditError, verify
from .config import Config, load_config, secret
from .credentials import CredentialMinter
from .gateway import Gateway, create_app
from .identity import AGENT_SCOPE, APPROVER_SCOPE
from .policy import load_policy
from .upstream import Catalog, Upstream, descriptor, load_lock


def _serve(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    try:
        gateway = Gateway(
            config,
            signing_key=secret("TOLLGATE_SIGNING_KEY"),
            audit_key=secret("TOLLGATE_AUDIT_KEY").encode(),
        )
    except AuditError as exc:
        print(f"refusing to start, audit log: {exc}", file=sys.stderr)
        return 1
    uvicorn.run(create_app(gateway), host=config.server.host, port=config.server.port, access_log=False)
    return 0


def _discover(config: Config) -> dict[str, dict[str, object]]:
    minter = CredentialMinter(secret("TOLLGATE_SIGNING_KEY"))
    catalog = Catalog([Upstream(u, minter) for u in config.upstreams], config.lock_file, enforce=False, ttl=1)
    found = anyio.run(catalog.discover)
    missing = {u.name for u in config.upstreams} - {e.upstream.config.name for e in found.values()}
    if missing:
        raise SystemExit(f"no tools from: {', '.join(sorted(missing))}. Lock file left unchanged.")
    # Show and store the server's own descriptor, which is what the digest covers.
    return {name: {"sha256": e.sha256, **descriptor(e.tool), "name": e.remote_name} for name, e in found.items()}


def _lock(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    old, new = load_lock(config.lock_file), _discover(config)
    changed = [n for n in new if old.get(n, {}).get("sha256") != new[n]["sha256"]]
    removed = sorted(old.keys() - new.keys())
    flagged = [n for n in changed if dlp.suspicious_description(json.dumps(new[n], ensure_ascii=False))]
    for name in changed:
        print(f"{'~' if name in old else '+'} {name}{'   <-- SUSPICIOUS TEXT' if name in flagged else ''}")
        if name in old:
            print(f"    was: {old[name]['description']!r}")
        print(f"    now: {new[name]['description']!r}")
    for name in removed:
        print(f"- {name}")
    if not changed and not removed:
        print(f"{len(new)} tools match the lock file")
        return 0
    if args.check:
        return 1
    if flagged and not args.accept_flagged:
        print("\nNot locked. Read the flagged text, then use --accept-flagged if it is harmless.")
        return 1
    config.lock_file.write_text(json.dumps({"version": 1, "tools": new}, indent=2, sort_keys=True) + "\n")
    print(f"\nLocked {len(new)} tools in {config.lock_file}")
    return 0


def _explain(args: argparse.Namespace) -> int:
    policy = load_policy(load_config(args.config).policy_file)
    decision = policy.decide(args.agent, args.tool, json.loads(args.args), frozenset(args.label))
    print(f"{decision.effect}: {', '.join(decision.reasons)}")
    return 0


def _audit(args: argparse.Namespace) -> int:
    try:
        count, head = verify(args.file, secret("TOLLGATE_AUDIT_KEY").encode())
    except AuditError as exc:
        print(f"TAMPERED: {exc}")
        return 1
    print(f"OK: {count} records, head {head}")
    return 0


def _dev_keys(args: argparse.Namespace) -> int:
    devkeys.generate(args.dir)
    print(f"Wrote development keys to {args.dir}. Never use them in production.")
    return 0


def _dev_token(args: argparse.Namespace) -> int:
    audience, scope = ("tollgate-admin", APPROVER_SCOPE) if args.approver else ("tollgate", AGENT_SCOPE)
    print(devkeys.issue(args.dir, args.client, args.subject, audience=audience, scope=scope, session=args.session))
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="tollgate", description=__doc__)
    commands = parser.add_subparsers(required=True)

    def command(name: str, func: object, help: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=help)
        sub.set_defaults(func=func)
        return sub

    sub = command("serve", _serve, "run the gateway")
    sub.add_argument("-c", "--config", type=Path, default=Path("tollgate.yaml"))
    sub = command("lock", _lock, "review tool descriptions and pin them")
    sub.add_argument("-c", "--config", type=Path, default=Path("tollgate.yaml"))
    sub.add_argument("--check", action="store_true", help="change nothing, exit 1 on drift (for CI)")
    sub.add_argument("--accept-flagged", action="store_true")
    sub = command("explain", _explain, "show what the policy decides for a call")
    sub.add_argument("-c", "--config", type=Path, default=Path("tollgate.yaml"))
    sub.add_argument("agent")
    sub.add_argument("tool")
    sub.add_argument("args", nargs="?", default="{}", help="arguments as JSON")
    sub.add_argument("--label", action="append", default=[], help="a label the session already carries")
    sub = command("audit", _audit, "verify the audit log's hash chain")
    sub.add_argument("file", type=Path)
    sub = command("dev-keys", _dev_keys, "generate local development keys")
    sub.add_argument("--dir", type=Path, default=Path(".dev"))
    sub = command("dev-token", _dev_token, "issue a local development token")
    sub.add_argument("client")
    sub.add_argument("--subject", default="dev@acme.example")
    sub.add_argument("--session")
    sub.add_argument("--approver", action="store_true")
    sub.add_argument("--dir", type=Path, default=Path(".dev"))

    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    raise SystemExit(args.func(args))
