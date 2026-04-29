# Render MCP Server — Scope & Capability Lockdown

## Context

This fork of `render-mcp-server` will be used by AI agents that should be tightly constrained:

- **Read-only agents** that can only call list/get/query tools, never create/update.
- **Environment-scoped agents** pinned to one workspace + (optionally) one environment, with no ability to escape that scope. Two such agents (e.g., one for staging, one for prod) must run as separate processes that cannot read into each other's resources.
- **Env-var-blocked agents** that cannot read or modify environment variables on any service.

The current server has none of these knobs — it exposes its full tool surface and lets the agent freely call `select_workspace`, `update_environment_variables`, and any resource by ID. Render's API keys are *account-scoped* (verified in `# Render MCP Server` docs at line 16608: "Render API keys are broadly scoped. They grant access to all workspaces and services your account can access"), so the lockdown must live in this server — there is no per-key Render-side restriction available.

Token isolation from the agent process is a separate concern that lives in Moat (the harness), not in this server. No code change is needed for it; once Moat is configured to inject `RENDER_API_KEY` into this server's env without exposing it to the agent's env, the existing auth path at `pkg/client/client.go:99-106` works unchanged.

Intended outcome: a single server binary that defaults to today's behavior, plus three composable startup flags that let an operator launch a process with exactly the surface the agent is allowed to use. Filtering happens at *tool registration time*, so disallowed tools are simply absent from `tools/list` — the agent never sees them.

## Design

### New package: `pkg/policy`

A small typed config struct + capability enum, parsed once at startup, threaded into every domain's `Tools(c, policy)` constructor.

```go
// pkg/policy/policy.go
type Capability string

const (
    CapRead          Capability = "read"
    CapWrite         Capability = "write"
    CapDestructive   Capability = "destructive"
    CapEnvVars       Capability = "env_vars"
    CapWorkspaceMgmt Capability = "workspace_mgmt"
)

type Policy struct {
    ReadOnly         bool
    NoEnvVars        bool
    ScopeWorkspace   string // owner ID, e.g. "tea-xxx" or "usr-xxx"
    ScopeEnvironment string // env ID, e.g. "evm-xxx" — optional even when workspace is scoped
}

// Allows returns true iff every capability of the tool is permitted by the policy.
func (p Policy) Allows(caps ...Capability) bool { ... }

// LoadFromFlagsAndEnv parses flags + RENDER_MCP_* env vars. Flags win.
func LoadFromFlagsAndEnv(fs *pflag.FlagSet) Policy { ... }
```

A `Policy{}` zero value behaves exactly like today (no restrictions). Backwards-compatible.

### Tool registration filtering

Replace each domain's `Tools(c) []server.ServerTool` with `Tools(c, p Policy) []server.ServerTool`. Each tool gets explicit capability tags at the registration site; tools whose tags aren't all allowed by the policy are dropped before they're returned. Tools that today have `WorkspaceMgmt` capability (`list_workspaces`, `select_workspace`) are dropped whenever `ScopeWorkspace` is set.

The capability matrix to apply (verified via `pkg/*/tools.go` inventory):

| Tool | Caps |
|---|---|
| `list_workspaces`, `select_workspace`, `get_selected_workspace` | `WorkspaceMgmt`, `Read` |
| `list_services`, `get_service`, `list_deploys`, `get_deploy`, `list_postgres_instances`, `get_postgres`, `query_render_postgres`, `list_key_value`, `get_key_value`, `list_logs`, `list_log_label_values`, `get_metrics` | `Read` |
| `update_web_service`, `update_static_site`, `update_cron_job` (all are dashboard-redirect stubs that don't mutate) | `Read` |
| `create_web_service`, `create_static_site`, `create_cron_job` | `Write`, `EnvVars` (their request body accepts `envVars[]`) |
| `create_postgres`, `create_key_value` | `Write` |
| `update_environment_variables` | `Write`, `Destructive`, `EnvVars` |

### Workspace pinning

When `Policy.ScopeWorkspace` is set:

1. `cmd/server.go` constructs a new `session.PinnedSession{workspaceID: scope}` and uses it as the only session implementation, regardless of transport. `SetWorkspace` returns an error; `GetWorkspace` returns the pinned value.
2. `list_workspaces`, `select_workspace`, `get_selected_workspace` are filtered out via the `WorkspaceMgmt` capability tag.

This makes the workspace literally invisible and unchangeable for the agent. Add `pkg/session/pinned.go` with a 30-line implementation following the shape of `pkg/session/inmemory.go:28-44`.

### Environment scoping

`pkg/validate/workspace.go` already has `WorkspaceMatches`. Add `EnvironmentMatches(ctx, environmentID, p Policy) error` next to it that:

- Returns `nil` if `p.ScopeEnvironment == ""` (no scope set).
- Returns an error otherwise if `environmentID != p.ScopeEnvironment`.

Then enforce at **two points** in each domain repo:

**1. List endpoints — stamp `EnvironmentId` filter param** (Render API supports it, confirmed at `pkg/client/types_gen.go:2185`):

- `pkg/service/repo.go:32-42` (`ListServices`)
- `pkg/postgres/repo.go:31-40` (`ListPostgres`)
- `pkg/keyvalue/repo.go:29-36` (`ListKeyValue`)

**2. Get/use endpoints — fetch `EnvironmentId` and validate**:

- `pkg/service/repo.go:156-167` (`GetService`) — already returns `*client.Service` which has `EnvironmentId`. Add a check before returning.
- `pkg/postgres/repo.go:64-75` (`GetPostgres`) — `*client.PostgresDetail.EnvironmentId`. Same.
- `pkg/keyvalue/repo.go:54-65` (`GetKeyValue`) — `*client.KeyValueDetail.EnvironmentId`. Same.
- `pkg/deploy/repo.go:19-51` (`ListDeploys`, `GetDeploy`) — these take `serviceId` directly. Resolve via `GetService` first; if scope check fails, return error before hitting deploy endpoint.
- `pkg/postgres/tools.go:240-244` (`query_render_postgres`) — already calls `GetPostgresConnectionInfo`; pre-pend a `GetPostgres` call to scope-check before opening the SQL connection.

**3. Logs and metrics** — these accept arbitrary resource IDs (`resource[]` for logs at `pkg/logs/tools.go:41-47`, `resourceId` for metrics at `pkg/metrics/tools.go:40-43`) that can refer to services, postgres, or keyvalue instances. Validate via a small helper:

```go
// in pkg/validate/workspace.go (or a new pkg/validate/scope.go)
func ScopeAllowsResources(ctx context.Context, resolver ResourceResolver, ids []string, p Policy) error
```

`ResourceResolver` is a tiny interface that calls the appropriate `Get*` method based on ID prefix (`srv-`, `dpg-`/`pg-`, `red-`/`kv-`). Each `Get*` already does the scope check via point #2 above, so this helper just calls them and returns the first failure. Implemented once, called from `pkg/logs/repo.go` and `pkg/metrics/repo.go` at the top of every list/get call.

### Wiring

`main.go` adds three flags:

```
--read-only            (env: RENDER_MCP_READ_ONLY)
--no-env-vars          (env: RENDER_MCP_NO_ENV_VARS)
--scope-workspace=ID   (env: RENDER_MCP_SCOPE_WORKSPACE)
--scope-environment=ID (env: RENDER_MCP_SCOPE_ENVIRONMENT)
```

`cmd/server.go:25-44` is updated to:
1. Build `policy.Policy` from flags.
2. If `policy.ScopeWorkspace != ""`, override session construction to use `PinnedSession`.
3. Pass `policy` into every `Tools(c, policy)` call.
4. Optionally (operator UX) log the active policy at startup so it's auditable in service logs.

## Files to add
- `pkg/policy/policy.go` — config struct, capability enum, `Allows`, `LoadFromFlagsAndEnv`
- `pkg/policy/policy_test.go` — table tests for `Allows` across all (policy × cap-set) combinations
- `pkg/session/pinned.go` — `PinnedSession` impl + `ContextWithPinnedSession`
- `pkg/session/pinned_test.go`
- `pkg/validate/scope.go` — `EnvironmentMatches`, `ScopeAllowsResources`
- `pkg/validate/scope_test.go`

## Files to modify
- `main.go` — register the new flags via `pflag` (matching the existing `--transport` style at lines 14-21)
- `cmd/server.go` — load policy, choose session impl, pass policy through tool registration
- `pkg/owner/tools.go`, `pkg/service/tools.go`, `pkg/deploy/tools.go`, `pkg/postgres/tools.go`, `pkg/keyvalue/tools.go`, `pkg/logs/tools.go`, `pkg/metrics/tools.go` — accept `policy.Policy` parameter, attach capability tags, filter on registration
- `pkg/service/repo.go`, `pkg/postgres/repo.go`, `pkg/keyvalue/repo.go`, `pkg/deploy/repo.go` — env-scope checks via `validate.EnvironmentMatches`
- `pkg/logs/repo.go`, `pkg/metrics/repo.go` — env-scope checks via `validate.ScopeAllowsResources`
- `README.md` — document the new flags + intended deployment shape (one server per scope)

## Things to reuse (don't reinvent)
- `pkg/validate/workspace.go:10-23` — `WorkspaceMatches` is the model for `EnvironmentMatches`
- `pkg/client/client.go:113-135` — `ListAll` pagination helper; no change needed, just stamp `EnvironmentId` into the params before calling
- `pkg/session/inmemory.go:28-44` — shape to mimic for `PinnedSession`
- `pkg/fakes/*` — counterfeiter fakes for service/postgres/keyvalue clients already exist and are sufficient for the new repo tests
- `pkg/multicontext/multicontext.go` — already composes context-stamping funcs; if we need to stamp policy into ctx, this is the seam. (Probably not needed — policy can be a struct-field on each Repo.)

## Verification

End-to-end manual checks (each one in a fresh shell):

1. **Default behavior unchanged**: `RENDER_API_KEY=... go run . --transport stdio` → all tools present, full functionality.

2. **Read-only mode**: `RENDER_API_KEY=... go run . --read-only --transport http` → start server, send `tools/list` via curl/MCP Inspector. Assert: `create_*`, `update_environment_variables` are absent. Assert: `list_*`, `get_*`, `query_render_postgres` are present.

3. **No env vars**: `RENDER_API_KEY=... go run . --no-env-vars` → assert `update_environment_variables` and the three `create_*_service` tools are absent (because they accept `envVars[]`). Assert: `create_postgres`, `create_key_value` are still present.

4. **Workspace pinning**: `RENDER_API_KEY=... go run . --scope-workspace=tea-XXX` → assert `list_workspaces`, `select_workspace`, `get_selected_workspace` absent. Call `list_services`; assert the resulting services all belong to the pinned workspace.

5. **Environment scoping**: `RENDER_API_KEY=... go run . --scope-workspace=tea-XXX --scope-environment=evm-YYY` → call `list_services`; assert results only include services in `evm-YYY`. Call `get_service` with a service ID from a different environment in the same workspace; assert it returns an error. Call `list_logs` mixing one in-scope and one out-of-scope resource ID; assert error.

6. **Compose flags**: `--read-only --no-env-vars --scope-workspace=... --scope-environment=...` is the expected production shape for a staging-readonly agent. Assert the full composition behaves correctly.

Automated tests:
- `pkg/policy/policy_test.go` — table-driven tests covering every (policy × tool-capability-set) combination
- `pkg/session/pinned_test.go` — `SetWorkspace` returns error; `GetWorkspace` returns pinned value
- `pkg/validate/scope_test.go` — `EnvironmentMatches` returns nil when scope unset, errors on mismatch
- New test in each `pkg/*/tools_test.go` (or `pkg/*/repo_test.go`) asserting that an out-of-scope resource ID is rejected at the repo layer
- `cmd/server.go` integration-style test: build the server with each policy permutation, call its `s.GetTools()` (or equivalent) and assert the tool name set matches expectations

CI: existing `workflows/go-test.yaml` already runs `go test ./...`. New tests will run automatically.

## Out of scope (intentionally)

- A new `list_environments` tool for operator UX (would help discover env IDs to scope to, but is tangential to the lockdown work). Note: `pkg/environment/repo.go` is already implemented but unused — we could expose it cheaply later.
- Token-injection / credential isolation. Belongs in Moat config, not in this server.
- Per-session policy in HTTP mode (would let one server host multiple scopes for different agents). The "one process per scope" deployment shape is simpler and matches the user's "agents can't talk to each other" requirement directly.
- Refresh-on-the-fly of allowed-resource caches. Per-call API lookup is simple and adequate; revisit only if metrics show pain.
