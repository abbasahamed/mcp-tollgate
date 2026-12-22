# 2. Request-bound credentials for upstream servers

**Status:** accepted

**Problem.** Forwarding the agent's token lets each server impersonate the agent elsewhere, and lets anyone holding the
token skip the gateway. A static gateway key would be worth stealing and says nothing about who is calling.

**Decision.** Sign a new Ed25519 JWT for every HTTP request, naming the server, user and agent, and including the
SHA-256 of the body. Servers check it with a small ASGI middleware that holds only the public key.

**Consequences.**
- A leaked credential is useful for one identical request, for 30 seconds, and the server refuses it the second time.
- Servers learn the real user and agent without trusting a header.
- Servers must install the middleware. For servers you can't change, restrict the network path to the gateway instead.
