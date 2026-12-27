# LocallyCloud agent guide

## Required rules

Every agent, including subagents, must read and follow both sources before
starting work.

- [RULES.md](RULES.md) governs delivery, staging, builds and cleanup.
- [.agents/rules/](.agents/rules/) governs implementation and verification.
  For code changes, read [code](.agents/rules/code.md),
  [configuration](.agents/rules/configuration.md) and
  [AWS fidelity](.agents/rules/aws-fidelity.md). For CI and release work, also
  read [CI and release evidence](.agents/rules/ci-and-release.md).

Stage only the task's changes and propose a commit message. The human creates
and amends commits, tags releases, and pushes refs. Keep ignored agent files
untracked.

LocallyCloud is a single Rust binary for testing AWS workloads on a Linux
workstation. Run it as a regular user, use XDG paths, and keep idle CPU and memory
low. Prioritize faithful serverless workflows on one endpoint.

## Workspace

- [Cargo.toml](Cargo.toml) defines the workspace version, edition and MSRV.
- [crates/server](crates/server/) builds the `locallycloud` binary and wires services and runtimes.
- [crates/core](crates/core/) owns routing, the service registry, configuration and shared protocols.
- [crates/state](crates/state/) owns shared SQLite state and encryption.
- [crates/compute](crates/compute/) owns the runtime abstraction and rootless OCI.
- AWS service crates use `crates/<service>` and package names `locallycloud-<service>`.
- Local specs under `.kiro/specs/` describe intended behavior. Use the server's
  registration and tests to verify implementation.

## Architecture

Preserve AWS request routing, response shapes and protocol errors. Service-to-service
calls re-enter the same router and registry through internal dispatch. Reuse
existing wiring and protocols.

Keep I/O async on Tokio. Synchronize shared state and release locks before
`.await`, including DashMap references.

## Security baseline

Treat every request as untrusted, including traffic from local processes,
containers and browser pages.

- Validate client-controlled data before use. Return AWS errors in place of
  panics or unchecked indexing.
- Validate resource names and object keys before turning them into filesystem paths
  (reject `..`, absolute paths, encoded separators, NUL bytes).
- When extracting Lambda code or layer archives, reject entries with `..` or absolute paths,
  do not follow symlinks, and cap total uncompressed size and entry count.
- Bound request bodies, field sizes, page sizes (to AWS maximums), and nesting depth of JSON/XML.
  Do not recurse without a depth limit over client-supplied structures.
- Pass arguments individually to `Command` and avoid shell interpolation.
- Keep SigV4 signatures, secret keys and security tokens out of logs.
- Default to `127.0.0.1`. Bind to another interface only when explicitly configured.

## Routing and compute

Use the SigV4 credential scope for service selection when available. The registry
also defines protocol routing for Query, JSON-RPC, REST JSON and REST XML.
[Service registry](crates/core/src/registry.rs)

Use the [ComputeRuntime trait](crates/compute/src/runtime.rs) for workload
execution. The backend is rootless, daemonless OCI through `crun` or `youki`.
Keep Docker, `bollard` and privileged device access out of the runtime.

Resolve optional host tools from `PATH` at first use. Keep the server available
when an optional runtime is missing and return an actionable AWS error at the
affected operation. OCI needs a systemd user session, user D-Bus and delegated
cgroup v2. Release the guest reservation if setup fails.

Use maintained upstream runtimes when available. Fetch runtime packs exclusively
through explicit `locallycloud runtime install` or `update` commands and verify
their digests. Keep shared pack files immutable when creating guest overlays.
[Runtime setup](docs/SETUP.md#optional-runtime-dependencies) ·
[Lambda packs](docs/LAMBDA.md)

## Configuration

### Service registration and availability

Known services start as `Proxied` and become `Native` when their handler registers.
Proxying requires a configured, reachable fallback. Check `/_locallycloud/status`
or [startup wiring](crates/server/src/main.rs).

Implemented native handlers are cheap at idle, so the binary registers the available native
services by default. Per-service background work (SQS visibility timers, EventBridge scheduler,
retries) must start lazily on first relevant use, never at registration, so idle services consume
no background CPU.

### Persistence

Persist resource changes in the shared SQLite state store. Restore them during
startup and document any intentionally process-local state. Write per entity and
restore without staging full copies of the dataset in memory. Fail early with
an actionable error if the database uses a different master key.

### Environment variables

Document each setting, its default and any compatibility aliases in
[Setup](docs/SETUP.md#configuration). Use disk-backed scratch space when testing
compute. Keep test state and caches separate from the user's XDG directories.

## Platforms and packaging

Develop on Arch and maintain compatibility with the oldest supported LTS on
`x86_64` and `aarch64`. Build the Debian package on Debian, verify its computed
glibc requirement, and link newer system libraries statically if the LTS lacks
them. Keep host runtime tools optional and verify both architectures when changing
platform-specific code. [Supported platforms](docs/PLATFORMS.md)

Take versions from `Cargo.toml` via `scripts/package-version.sh`. Follow the
release workflow for packaging, installation and rootless OCI checks in a VM or
WSL. Run the `security-audit` skill on the candidate before handing it off for
tagging. [Release workflow](packaging/VERSIONING.md#publish-a-release)

## Definition of done

Keep unit tests beside the code and integration tests under each crate's `tests/`.
Run the affected crate's tests while iterating and the full checks before delivery.

```sh
cargo fmt --all --check
cargo clippy -j 4 --workspace --all-targets --locked -- -D warnings
cargo test -j 4 --workspace --locked
```

Use port `0` for tests that bind listeners and isolate paths per test. Prefer AWS
CLI or SDK checks for wire contracts. Follow the process and artifact cleanup in
[RULES.md](RULES.md). For a manual start and stop, use the
[quick start](README.md#quick-start).

## Adding a native service

1. Identify the AWS protocol and routing key.
2. Implement a `NativeHandler` in its crate, mirroring an existing native service.
3. Register it in the `ServiceRegistry`. Persist and restore resources through the
   service's state-aware registration.
4. Reuse `locallycloud_core::error_mapping` for protocol errors and internal dispatch
   for cross-service calls.
5. Test routing, wire responses and resource behavior through the public API.

## Scope

Prioritize depth in the serverless, networking, container, data and recovery
services already in the [service catalog](docs/SERVICES.md).

## Code style

- Review the diff against the code rules before delivery. Use the
  `code-rules` slice of `whitebox-review`.
- Write all repository documentation in English. Exception: agent skills under
  `.agents/skills/` may be written in Spanish.
- Constructor injection / explicit wiring; avoid hidden globals.
- Prefer self-explanatory code over comments; always use braces in conditionals.
- Parse client strings into enums at the boundary; match on enums internally.
- Follow existing locallycloud patterns; copy before inventing.
- Conventional commits (`feat:`, `fix:`, `perf:`, `docs:`, `chore:`). Keep changes focused.

## Agent skills

When the local harness is available, start each session with
`node .agents/skills/findbrief/scripts/findbrief.mjs brief`. Use `find`, `why` and
`when` to locate files and relevant history before searching by hand.

Project skills live in `.agents/skills/`.

- `taskbrief` — working memory shared by sessions and agents: where each task stopped, live
  findings and who holds what. Use it when the user asks where we were or what another session is
  doing, and to record next steps, detours and handoffs.
- `conditional-dispatch` — when writing or reviewing dispatch, mappings, validations, state
  transitions, or growing `if`/`else` chains.
- `security-audit` — SAST, DAST and dependency auditing when requested, for sensitive security
  changes, and before release tags; connects evidence to the threat modeling MCP when applicable.
- `whitebox-review` — for code reviews, security audits, and before closing relevant changes
  in `crates/`.
- `testing` — to choose tests from contracts, reproduce failures, and verify observable
  behavior through isolated CLI/SDK/HTTP checks when the change requires them.
- `docs-writing` — to write or simplify concise, practical repository documentation.
- `dashboard-ui` — to change or review the embedded dashboard (`/_locallycloud/ui`).
- `subagent-orchestration` — give each worker the required rules, applicable
  skills and a bounded task. The lead agent reviews the diff and verifies the result.
- `local-agent` — to delegate a bounded task to a local OpenCode worker and audit its result.
