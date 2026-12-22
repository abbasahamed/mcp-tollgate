# 1. Flow labels instead of injection detection

**Status:** accepted

**Problem.** Prompt injection can arrive in any text an agent reads. Classifiers catch known phrasings, but an attacker
can keep rephrasing until one gets through.

**Decision.** Don't try to recognise injections. Label the session by what it has touched, and restrict tools that send
data out once it holds both untrusted input and private data. Labels are set before a call is forwarded, so parallel
calls can't outrun them.

**Consequences.**
- The outcome doesn't depend on how the attack is worded.
- Some honest work is held up: replying to a ticket after looking up its author now needs approval. In the benchmark
  this is 1 of 14 tasks.
- It only works if tools are labelled correctly.
- Injections that stay within policy, without moving data out, are not stopped.
