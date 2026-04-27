# Secure MCP Tool Execution Platform

Secure MCP Tool Execution Platform is a Python service that exposes MCP-compatible tools through FastMCP and executes each tool invocation in a fresh Docker sandbox with policy enforcement, lifecycle hooks, and audit logging.

## Why it exists

This project is designed to show:

- MCP-compatible protocol design
- A pluggable tool abstraction layer
- Hardened container sandboxing with default-deny execution
- Extensible lifecycle hooks with fail-closed security behavior

## Architecture

`Client/LLM -> MCP Gateway -> Tool Orchestrator -> Policy Engine -> Sandbox Executor -> Tool Runtime`

```mermaid
flowchart TD
    A["Client / LLM / CLI"] --> B["FastMCP Gateway"]
    A --> C["FastAPI Admin Adapter"]
    B --> D["Tool Orchestrator"]
    C --> D
    D --> E["Execution Controls<br/>rate limit + concurrency"]
    D --> F["Capability Token Manager<br/>SQLite-backed token store"]
    D --> G["Policy Engine"]
    D --> H["Hook Manager"]
    G --> I["Sandbox Config"]
    H --> I
    I --> J["Docker Sandbox Executor"]
    J --> K["Ephemeral Tool Runtime"]
    D --> L["Audit Logger"]
    J --> L
```

## Current scope

- FastMCP as the primary protocol surface
- FastAPI for health and admin endpoints
- Docker-backed ephemeral execution
- Internal-network sandboxing with proxy-mediated egress for networked tools
- Declarative local tool registry
- Three built-in demo tools:
  - `run_python`
  - `run_shell`
  - `http_fetch`
- Structured audit logging
- Indexed audit logging with request-id lookup
- SQLite-backed capability token persistence
- SQLite-backed execution controls for multi-worker-safe local rate limiting and concurrency
- Lease heartbeats with short-TTL recovery for crashed workers
- Graceful shutdown with active-execution draining and targeted sandbox termination
- Pluggable storage boundaries for future distributed backends such as Redis

## Security signals

- Hardened container sandbox with capability drop and network isolation
- Default-deny execution model for untrusted tool invocations
- Policy enforcement layer preventing unsafe executions before sandbox launch
- Fail-closed execution model with per-hook failure policies
- Hooks that actively enforce execution guarantees and enrich audit evidence
- Optional bearer-token protection for the `/admin/*` surface
- Tamper-evident audit chaining with full-line hash pointers
- `http_fetch` resolves once, rejects private/reserved IPs, and pins that resolution for the request
- Networked tools run on an internal-only Docker network and reach the outside world only through a short-lived allowlist proxy
- Ephemeral per-request sandbox execution preventing cross-task state leakage
- Persistent capability token store for multi-process-safe local deployments
- Startup reaping for orphaned Docker sandboxes and networks after worker crashes
- Shutdown drains active executions before forcing request-scoped Docker cleanup

## Hooks in practice

The hook layer is active in the request path rather than being a placeholder abstraction.

- `policy_enforcement` is a fail-closed hook that verifies tool-declared capabilities and network-domain guarantees still hold in the final execution context before the sandbox starts.
- `audit_enrichment` is a continue-on-failure hook that attaches token presence, permitted network domains, and execution result metadata to the audit trail.

That means hooks both enforce guarantees and improve explainability.

## Persistence and backends

The MVP intentionally uses local persistence:

- SQLite for capability tokens
- SQLite for execution control state
- JSONL files for audit logs plus a SQLite sidecar index

That keeps the system simple and reviewable while still being correct for single-node operation. The service boundaries are designed so distributed backends can be added later without changing the protocol or orchestration model, including Redis for rate limiting, token storage, or audit buffering.

## Egress control model

Networked tools do not get direct internet access.

- the sandbox container joins an internal-only Docker network
- a short-lived proxy container joins both that internal network and a normal egress-capable Docker network
- the proxy enforces a single allowed host and validates resolved addresses before connecting upstream
- the sandboxed tool is configured to use that proxy for HTTP and HTTPS requests

This is intentionally stronger than a plain on/off Docker network flag while still staying lightweight enough for an interview-grade MVP.

## Execution surface authentication

Execution-capable routes are protected by one shared policy across both `/admin/*` and `/mcp/*`.

For local development, the default mode is `local-only`, which only accepts loopback clients.

For authenticated remote access, set:

```bash
export SECURE_MCP_EXECUTION_AUTH_MODE=bearer
export SECURE_MCP_EXECUTION_BEARER_TOKEN=your-admin-token
export SECURE_MCP_DEMO_NETWORK_TOKEN=replace-me
export SECURE_MCP_DEMO_PYTHON_TOKEN=replace-me
export SECURE_MCP_CUSTOM_ACCESS_TOKEN=replace-me
```

Capability tokens in `config/policy.example.yaml` now support secret references:

```text
token: env:SECURE_MCP_DEMO_NETWORK_TOKEN
token: file:/run/secrets/secure_mcp_demo_network_token
```

Runtime shutdown behavior is configurable with:

```bash
export SECURE_MCP_SHUTDOWN_GRACE_PERIOD_SECONDS=15
```

During shutdown, the service stops admitting new executions, waits for in-flight work to finish, and then terminates only the remaining request-scoped Docker resources if the grace period expires.

When bearer mode is enabled, both `/admin/*` and `/mcp/*` require:

```text
Authorization: Bearer your-admin-token
```

## Project layout

```text
src/secure_mcp/
  gateway/       FastMCP and FastAPI adapters
  orchestrator/  Request lifecycle coordination
  policy/        Capability parsing and default-deny evaluation
  registry/      Declarative tool registration
  sandbox/       Docker-backed execution
  hooks/         Lifecycle hooks
  audit/         Structured audit logging
  schemas/       Shared contracts
  tools/         Built-in demo tools
```

## Built-in tools

- `run_python`: isolated Python snippet execution
- `run_shell`: allowlisted shell commands only
- `http_fetch`: outbound fetch gated by explicit network capability

## Local development

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
uvicorn secure_mcp.app:create_app --factory --reload
```

Or, if you want the shortest path:

```bash
make install
make run
```

To pre-pull the sandbox runtime images before a live demo:

```bash
make pull-images
```

Or use the CLI wrapper directly:

```bash
secure-mcp-demo pull-images
```

Audit lookup from the CLI:

```bash
secure-mcp-demo audit-search <request-id-or-audit-ref>
```

Admin endpoints:

- `GET /admin/healthz`
- `GET /admin/tools`
- `GET /admin/tokens`
- `GET /admin/audit/{request_id}`
- `GET /admin/sandbox/ping`
- `POST /admin/execute`
- `POST /admin/tokens/{token_id}/rotate`
- `POST /admin/tokens/{token_id}/revoke`

Primary MCP surface:

- mounted at `/mcp/` via FastMCP streamable HTTP

## Walkthrough

1. Start the service:

```bash
make install
make run
```

2. Confirm the platform is healthy:

```bash
curl http://127.0.0.1:8000/admin/healthz
curl http://127.0.0.1:8000/admin/tools
```

3. Prove a normal sandboxed execution works:

```bash
make demo-admin
```

4. Prove the MCP transport works:

```bash
make demo-mcp
```

5. Prove network access is gated by a capability token:

```bash
curl -X POST http://127.0.0.1:8000/admin/execute \
  -H 'content-type: application/json' \
  -d '{"tool_name":"http_fetch","arguments":{"url":"https://www.google.com","headers":{}}}'
```

Expected outcome: structured rejection with `token.denied`.

6. Retry with the demo token from `config/policy.example.yaml`:

```bash
secure-mcp-demo admin-http
```

Expected outcome: structured success through the Docker sandbox, assuming `SECURE_MCP_DEMO_NETWORK_TOKEN` is set.

7. Inspect the token inventory:

```bash
make token-list
```

8. Rotate the demo token:

```bash
secure-mcp-demo token-rotate demo-network
```

9. Revoke the demo token:

```bash
secure-mcp-demo token-revoke demo-network
```

10. Inspect audit output:

```bash
tail -n 20 .secure-mcp/audit.log
secure-mcp-demo audit-search <request-id-or-audit-ref>
```

You should see both allowed and rejected executions, including token IDs, policy decisions, sandbox outcome details, and hash-chain fields that make local audit tampering more obvious.

## Acceptance-driven demo

The current repo satisfies the planned MVP acceptance story this way:

1. Start the service with one documented command:
   `make run`
2. Discover at least three tools:
   `curl http://127.0.0.1:8000/admin/tools`
3. Submit a valid execution request:
   `secure-mcp-demo admin-python`
4. Observe denied execution when capability requirements are not met:
   `secure-mcp-demo admin-http --capability-token invalid-token`
   or omit the token entirely
5. Verify MCP compatibility:
   `secure-mcp-demo mcp-python`
6. Verify token inventory and lifecycle operations:
   `secure-mcp-demo token-list`
   `secure-mcp-demo token-rotate demo-network`
   `secure-mcp-demo token-revoke demo-network`
7. Inspect audit records:
   `tail -n 20 .secure-mcp/audit.log`
   `secure-mcp-demo audit-search <request-id-or-audit-ref>`
8. Verify concurrency and rate signals:
   run repeated calls under the same `session_id` and observe structured `concurrency.exceeded` or `rate_limit.exceeded` rejections
9. Verify graceful shutdown behavior:
   stop the service during a long-running execution and confirm the request-scoped Docker resources are drained or terminated before exit

## Testing

```bash
.venv/bin/pytest -q
```

Or:

```bash
make test
```

The Docker-backed integration tests are intentionally skipped unless the daemon and required runtime images are already present locally. That keeps the suite deterministic while still exercising the real executor and the real admin API path when the environment is ready.

## Demo clients

With the server running locally:

```bash
make demo-admin
make demo-mcp
make demo-http
make token-list
secure-mcp-demo audit-search <request-id-or-audit-ref>
```

These examples live in:

- [examples/demo_admin_client.py](/Users/ekambitt/Projects/MCP-test/examples/demo_admin_client.py)
- [examples/demo_mcp_client.py](/Users/ekambitt/Projects/MCP-test/examples/demo_mcp_client.py)

The small CLI wrapper lives at:

- [src/secure_mcp/cli.py](/Users/ekambitt/Projects/MCP-test/src/secure_mcp/cli.py)

## Planning doc

See [docs/plan.md](/Users/ekambitt/Projects/MCP-test/docs/plan.md) for the implementation plan and source of truth.

For operations guidance, see [docs/operations.md](/Users/ekambitt/Projects/MCP-test/docs/operations.md).
