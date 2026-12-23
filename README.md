# Sandboxed Code Executor

[![CI](https://github.com/Gaikarak/quarantine-code-sandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/Gaikarak/quarantine-code-sandbox/actions/workflows/ci.yml)

> **Part of [concord-agent-platform](https://github.com/Gaikarak/concord-agent-platform)**: this component is composed with eight others into one durable, approval-gated agent platform ([live demo](https://concord-agent-platform.onrender.com)).

Agent-written code is untrusted input. Two independent layers: an **AST validator** (fast, readable denials) in front of a **container** with no network egress and hard resource limits (the actual boundary).

## Architecture

```mermaid
flowchart LR
  A[agent code] --> V{"AST guard<br/>imports allowlist · dunder attrs · banned names<br/>size/depth/node caps"}
  V -- violations --> R["rejected + reasons (agent can fix)"]
  V -- clean --> D["Docker: --network none · --read-only · --cap-drop ALL<br/>no-new-privileges · mem/cpu/pids caps · tmpfs noexec<br/>uid 65534 · optional --runtime runsc (gVisor)"]
  D --> O["stdout/stderr (capped) + exit + timeout flag"]
```

## What is verified (29 tests, plus 1 live-container test that runs wherever Docker is available)
* 20 classic escape/abuse snippets all rejected: `import os`, `__import__`, `open`, `eval/exec/compile`, `().__class__.__bases__[0].__subclasses__()`, string-built `getattr(__builtins__, 'ev'+'al')`, `__globals__`, `__code__`, `type(...)`, `global`, relative imports…
* 4 benign programs pass. Source-size, AST-node-count, and nesting-depth bombs rejected; syntax errors handled.
* The Docker argv is asserted flag-by-flag (`--network none`, read-only, caps dropped, memory = memory-swap, pids, non-root, runsc, no `-v`, no `--privileged`).
* Local dev backend: refuses to start without an explicit acknowledgement; timeout kill (~1 s), 500 KB output truncated to 64 KB, env secrets not inherited.

## Teardown

**What broke**: my first "AST bomb" test passed vacuously: `((((…1…))))` has *no* depth in the AST because parentheses vanish at parse time. Nested lists were the real test. A reminder to check that a security test can actually fail.

**Scope**: the Docker backend (optional gVisor via `--runtime runsc`) is asserted flag-by-flag; the live-container test runs automatically on any host with a Docker daemon. The AST guard is a tripwire and readable-denial layer; the container is the boundary.

**Costs**: no LLM spend. Container cold start adds latency per execution; reuse a warm pool if that matters. E2B is a drop-in alternative backend (implement `run(code, timeout_s) -> Result`).

## Run
```
pip install -r requirements.txt && python -m pytest -q -rs
```

## Evidence

- CI runs on every push and pull request on Python 3.11 and 3.12 (lint, format check, tests); the full test log is attached to each run. Status: the badge at the top of this page.
- [Recorded local run](docs/proof/test-run.txt) with the environment header: 29 passed, 1 skipped in 2.08s.
- [Log of the CI run](docs/proof/ci-run.txt), where `test_live_container_has_no_network_and_readonly_fs` runs against a real Docker container on the GitHub runner: a socket connection is blocked and the filesystem is read-only, even with the AST check bypassed. It skips on a machine without a Docker daemon.

<a href="https://github.com/Gaikarak"><img src="https://raw.githubusercontent.com/Gaikarak/relapse/main/docs/images/signature.svg" alt="Designed and developed by Ak" width="260"></a>
