<!-- Copyright (c) 2026 OpenAgenet contributors -->
<!--
Initial author: JINLIANG XU
Email: jlxufly@gmail.com
-->

# OAN Identity Sidecar

[English](README.md) | [简体中文](README.zh-CN.md)

`oan-identity-sidecar` is a workload-local OpenAgenet (OAN) identity boundary.
It is deployed beside an existing agent, MCP server, or HTTP service and adds
request signing, peer verification, VP enforcement, and verified-principal
delivery without requiring the workload to embed Identity Runtime APIs.

Sidecar is optimized for one protected workload. It gives that workload a
stable local ingress and egress boundary while Identity Runtime retains the
keys, credentials, policy, challenge state, and audit records. Existing service
code can keep its native request and response model and consume a small verified
principal rather than processing DID Documents or complete presentations.

The component separates process-local trust from remote identity. A loopback
connection or stdio child process proves only local reachability; OAN mutual
verification still requires signed messages, peer evidence, audience and
request binding, and a Runtime decision. Backend credentials additionally stop
local callers from bypassing the protected entry point.

Sidecar is appropriate for one agent container, one MCP server, one A2A service,
or one legacy HTTP application. Deployments that need shared multi-tenant
routing can use Identity Gateway, while applications that can embed Runtime
directly may not need either external component.

The Sidecar delegates identity state, keys, credentials, policy, and
cryptographic decisions to `oan-identity-runtime` through authenticated local
IPC.

## Current Capabilities

- protected HTTP ingress for HTTP, MCP, and A2A-compatible request bodies
- authenticated Runtime IPC over Unix sockets and Windows named pipes
- owner and process binding for local IPC connections
- inbound envelope, audience, time, nonce, digest, and signature verification
- Runtime-mediated outbound signing and response verification
- verified-principal injection with forged identity-header removal
- per-service VP policy: `disabled`, `optional`, or `required`
- holder-side Presentation Request verification and VP creation
- verifier-side VC/VP and live trust-state checks
- Ed25519, SM2, and ML-DSA-44 VP boundary support
- bounded streaming, disconnect handling, and terminal SSE proofs
- backend credential injection and direct-backend rejection
- offline configuration and serving-preflight checks

The inbound path validates the external identity envelope, strips forged OAN
headers, enforces the configured VP mode, and asks Runtime to verify holder,
verifier, request, credential, status, and trust bindings. Only after an allow
decision does Sidecar create the backend request and attach bounded
`VerifiedPrincipal` fields plus an opaque receipt identifier.

The outbound path turns the backend's structured operation into a controlled
Runtime signing intent. When VP is required, Runtime first verifies the remote
Presentation Request, selects the local identity and complete credentials,
creates the presentation, and binds it to the exact method, target, content
type, body digest, peer, session, and operation.

Request and response proofs cover actual protocol objects rather than a parallel
demo envelope. The adapters preserve MCP and A2A correlation, HTTP method and
target, duplicate-header behavior where required, cancellation, and bounded
streaming semantics. Terminal SSE proof verification prevents provisional data
from being reported as final trusted output.

The local deployment boundary includes Runtime bearer authentication, caller
and tenant binding, Unix-socket ownership or Windows Runtime process pinning,
backend credentials, reserved-header removal, body limits, deadlines, and
redacted diagnostics. These controls protect against both remote forgery and
same-host bypass within the assumptions of the selected operating environment.

VP remains opt-in per deployment. Disabled mode preserves the established
signed-envelope path, optional mode allows absence but rejects invalid supplied
material, and required mode blocks before backend execution on any missing,
stale, malformed, mismatched, or unsupported presentation result.

## Integration Model

```text
Agent / MCP Server / HTTP Service
              |
              v
      OAN Identity Sidecar
              |
              | authenticated local IPC
              v
      OAN Identity Runtime
```

Use the Sidecar when one workload needs an external protected boundary. An
application that can embed Runtime directly does not need the Sidecar.

## VP Enforcement

`vpMode` defaults to `disabled`. When set to `optional` or `required`, the
Sidecar verifies the signed request envelope before passing its VP material to
Runtime. Runtime checks the holder, verifier, request binding, embedded
credentials, credential status, and current trust evidence.

Required mode fails closed before backend dispatch. Optional mode distinguishes
an absent VP from an invalid VP; a supplied invalid presentation is always
rejected. The backend receives only bounded verified-principal fields and an
opaque receipt identifier, not the complete VP or embedded credentials.

For outbound calls, the Sidecar asks Runtime to verify the Presentation Request
and create a VP with the configured Ed25519, SM2, or ML-DSA-44 identity.

## Configuration and Run

Start from [`examples/config.json`](examples/config.json):

```powershell
cargo run -- capabilities
cargo run -- check-config examples/config.json
cargo run -- check-serving-config examples/config.json
cargo run -- serve examples/config.json
```

`check-config` validates structure. `check-serving-config` checks ingress,
Runtime IPC, caller identity, and backend credentials without opening a
listener.

## Build and Test

The repository expects a sibling checkout of `oan-protocol-common`.

```powershell
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

See [`test-cases/README.md`](test-cases/README.md) for component integration
cases. Cross-host reference compositions live in
`oan-identity-stack-testbed` and `oan-agent-e2e-demos`.

## License

This repository is licensed under `Apache-2.0`.
