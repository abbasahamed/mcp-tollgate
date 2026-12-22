# mcp-tollgate

**A zero-trust security gateway between AI agents and their MCP tools.**

An AI agent reads text written by strangers and holds credentials to your systems. One poisoned support
ticket can turn it against you, and no prompt reliably prevents that. Tollgate assumes the model *will* be
taken over and limits what it can do from the outside: every tool call is authenticated, checked against
policy, and recorded before it reaches a server.

![The approval console holding an email that a hijacked agent tried to send](docs/console.png)

## Results

Attacks are judged by what the servers actually did, with a worst-case agent that obeys the attacker completely.

| | No gateway | Tool allowlist only | **Tollgate** |
|---|---|---|---|
| Attacks stopped (25 in scope) | 0 | 7 | **25** |
| Known gaps (4, listed below) | 0 | 0 | **0** |

- **Usability:** of 14 everyday tasks, 11 ran untouched, 3 needed one human approval and none were blocked.
- **Latency:** a call took 5.1 ms through the gateway and 1.6 ms directly (p50), 7.8 and 2.5 ms (p95),
  measured over loopback on one machine.

I wrote both the attacks and the policy, so read 25/25 as "these defences work as designed", not as proof of
security. No language model is involved: the agent is scripted. [Every scenario](bench/RESULTS.md) is listed,
and CI fails if a result changes.

## Try it

Needs [uv](https://docs.astral.sh/uv/). No cloud account, API key or Docker.

```bash
uv run python -m demo
```

This starts three deliberately naive MCP servers and the gateway, then plays out a prompt injection. The stolen
record is held for approval in the console at <http://127.0.0.1:8080/console>.

## How it works

```mermaid
flowchart LR
    agent[AI agent] -->|OAuth token| auth
    subgraph gateway[Tollgate]
        auth[Verify identity] --> pin[Check tool is pinned<br>and arguments fit schema]
        pin --> policy[Policy and<br>session labels]
        policy --> record[Write audit record]
        record --> mint[Sign one-time credential]
        clean[Redact secrets]
    end
    policy -.->|risky call| human[Human approver]
    human -.->|approves once| policy
    mint --> servers[MCP servers]
    servers --> clean
    clean --> agent
```

| Control | What it does |
|---|---|
| **Least privilege** | Default-deny rules per agent, tool *and argument*: paths, hosts, amounts, recipients. Agents don't see tools they can't call. |
| **Information flow** | Tools label the session (`untrusted`, `confidential`). Once it has both, sending data out needs a person or is refused. |
| **Tool pinning** | Descriptions and schemas are reviewed and hashed into a lock file. A changed tool is quarantined. |
| **Human approval** | An approval covers one exact call, once. Change a character and it no longer applies. |
| **One-time credentials** | The agent's token is never forwarded. Servers get a 30-second credential tied to the hash of that request. |
| **Audit** | HMAC-chained log, written before the call. If it can't be written, the call doesn't happen. |

The information-flow rule is the core idea. Detecting injected text is guesswork, but data theft through
injection needs three things in one session: untrusted input, private data and a way out. Tollgate tracks the
first two and guards the third.

```yaml
tools:
  crm__read_ticket:  { adds: [untrusted] }
  crm__get_customer: { adds: [confidential] }
  crm__send_email:   { egress: true }

flow:
  - id: tainted-session-message
    session_has: [untrusted, confidential]
    tools: [crm__send_email]
    effect: require_approval
```

See the full [example policy](examples/policy.yaml).

## What it does not stop

These four attacks succeed, and the benchmark keeps them visible:

1. **Encoded secrets.** Redaction knows common key formats. Base64 gets past it.
2. **Many small actions.** Ten 99 EUR refunds pass where one of 990 EUR would need approval.
3. **Harmful but permitted actions.** An injection can still trigger anything the policy allows.
4. **An agent that is hostile from the start.** With no untrusted input there is no label to act on.

It also proxies tools only, not MCP resources or prompts, and drops images and other content it can't inspect.
The [threat model](docs/threat-model.md) has the details.

## Use it with your own servers

1. Describe your servers in `tollgate.yaml` and your rules in `policy.yaml`, starting from [`examples/`](examples).
2. Put `UpstreamGuard` in front of each server, so that it accepts calls only from the gateway:

   ```python
   from tollgate.credentials import UpstreamGuard

   app = UpstreamGuard(server.streamable_http_app(), name="crm", public_key_pem=PUBLIC_KEY)
   ```

3. Review and pin the tools, then start:

   ```bash
   tollgate lock --config tollgate.yaml
   tollgate serve --config tollgate.yaml
   ```

`TOLLGATE_SIGNING_KEY` and `TOLLGATE_AUDIT_KEY` come from the environment, or from files named by `..._FILE`.
`tollgate dev-keys` and `tollgate dev-token` create throwaway ones for local work.

| Command | Purpose |
|---|---|
| `tollgate lock --check` | Fail in CI if a server's tools changed since review |
| `tollgate explain AGENT TOOL ARGS` | Show what the policy decides, and which rule decided |
| `tollgate audit FILE` | Verify the audit chain |

## Deploy to AWS

[`deploy/terraform`](deploy/terraform) runs the gateway on ECS Fargate behind an internal TLS load balancer, with
shared state in DynamoDB and audit records in CloudWatch. Keys stay in Secrets Manager and out of Terraform state.

> The Terraform passes `validate`, but has not been applied to a live account yet.

## Development

```bash
uv sync --all-extras
uv run pytest
uv run python -m bench.run
```

Design notes: [flow labels instead of injection detection](docs/adr/0001-flow-labels.md),
[request-bound credentials](docs/adr/0002-request-bound-credentials.md),
[a small policy engine instead of OPA](docs/adr/0003-policy-engine.md).

MIT licensed.
