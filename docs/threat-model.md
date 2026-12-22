# Threat model

## Assumptions

The attacker controls the model completely: any text it reads may be hostile, and it may call any tool with any
arguments, in any order, in parallel. The attacker may also control one MCP server's tool descriptions, or hold a
stolen agent token.

Trusted: the gateway host and its keys, the identity provider, the policy author and the human approver.

## Threats and controls

| Threat | Control | Code |
|---|---|---|
| Agent uses tools it shouldn't | Default-deny policy, filtered tool list, same error for forbidden and missing tools | `policy.py`, `gateway.py` |
| Path traversal, SSRF, lookalike hosts, extra recipients | Argument conditions that reject ambiguous input instead of normalising it | `policy.py` |
| Malformed input confuses a rule | Three-valued conditions: what can't be evaluated never satisfies an allow rule, always satisfies a restriction | `policy.py` |
| Injection steals private data | Session labels restrict egress tools | `policy.py`, `store.py` |
| Agent reconnects to drop its labels | Session identity comes from the signed token (`sid`), not from an MCP header | `identity.py` |
| Server changes a tool after review | Descriptor hash in the lock file; mismatches are quarantined; unhashed fields are dropped | `upstream.py` |
| Hostile JSON Schema makes the gateway fetch a URL | Remote `$ref` resolution is disabled | `upstream.py` |
| Agent approves itself | Separate audience and scope; the requesting client may not decide | `admin.py` |
| Approval is reused or altered | Bound to session, tool version and arguments; spent atomically | `store.py` |
| Gateway is bypassed | `UpstreamGuard` accepts only gateway-signed requests | `credentials.py` |
| Credential is stolen in transit | Tied to one server and one body hash, single use, 30 seconds | `credentials.py` |
| Log is edited | HMAC chain; the gateway won't start on a broken one | `audit.py` |
| Approver is tricked by hidden text or markup | Text-only rendering, strict CSP, invisible characters shown as escapes | `static/console.js` |

## Remaining risks

- **Permitted actions stay permitted.** There are no cumulative limits, so many small actions add up.
- **Labels depend on the policy.** A tool that returns private data but isn't marked `confidential` defeats the flow
  rule. Tools missing from the policy are blocked, but a wrong label is not detected.
- **Labels are per session.** Data parked in one session and collected in another isn't tracked. If your identity
  provider sends no `sid`, all of an agent's work for one user counts as one session, which is stricter.
- **Labels expire** after `session_ttl_seconds`. Keep that longer than your longest agent run.
- **Pinning covers descriptions, not behaviour.** A server can misbehave behind an unchanged description.
- **Audit truncation.** Removing the newest lines leaves a valid chain. Ship records off the host with `audit.stdout`.
- **Rate limits and replay checks are per process.** Behind several replicas of a server, a stolen credential could be
  repeated once per replica within its 30 seconds.
- **Approvers get tired.** Too many prompts and people click yes. Watch the `pending_approval` metric.
- **`/metrics`, `/healthz` and `/readyz` are unauthenticated.** The Terraform hides `/metrics` and `/readyz` from the
  load balancer.
