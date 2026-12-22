# 3. A small policy engine instead of OPA

**Status:** accepted

**Problem.** Open Policy Agent is the usual choice, but the risky part here is comparing paths, URLs and addresses
safely. In Rego every policy author would have to get that right alone.

**Decision.** A declarative YAML policy with a few purpose-built operators (`under_path`, `host_in`, `email_domain_in`),
evaluated in-process by a pure function.

**Consequences.**
- The dangerous parsing lives in one place and is tested against known bypasses.
- No sidecar, and no failure mode where the policy server is down.
- Less expressive than Rego. If that becomes a limit, `Policy.decide` is the only function to replace.
