# dsh-access-grants

Fine-grained, verifiable tool access grants for DeepSeek Harness (DSH) sessions.

[Русская версия](README.md)

The plugin adds two owner-managed layers:

1. **Tenant policy** — a strict JSON file with `allow` / `ask` / `deny` rules, selectors (tool, effect, normalized paths, agent role), grant bounds and session profiles. Edited only by the owner in Settings → Access grants.
2. **Session grants** — temporary or use-count-bounded grants that the owner issues in the approval card (`once`, a TTL allowed by the rule, or until the end of the session) and reviews/revokes in the session header access panel.

The effective permission is the intersection of tenant policy and session rights: the user can narrow the policy but cannot bypass `deny`. The plugin has zero third-party runtime dependencies, uses no network or telemetry, never executes code from policies, and does not replace DSH's built-in Workspace Write permission control (`conversation.input.permission`).

## Features

- **Header chip**: “Access: N” / “Права: N” in `conversation.session.header.actions` with empty/active/expiring-soon/error states; the panel portals into `document.body` so it is not clipped by the composer.
- **Session panel**: active grants (rule, capability, paths, scope, TTL, expiry, remaining uses, source, issued by/at), revoke one, revoke all, session profile and rule tightenings (only stricter than policy), and a link to Settings.
- **Approval card**: “Deny / Allow once / TTL options from the rule / Until end of session”; safe default is “Allow once”; EN/RU; foreign or unmarked questions fall back to DSH's generic card.
- **Settings → Access grants**: JSON policy editor with server-side validation and field-path errors, saving only to the configured policy path, reload preserving the last valid policy on errors, profiles table, session grants table with revocation, and audit viewer.
- **Host runtime**: `tools/pre-execute` returns `allow` / `deny` / a blocking `userQuestions.ask` for `ask`; `ctx.tools.guard` synchronously re-checks policy, identity and grant and atomically consumes a use. `deny` is hard, and a grant replaces only `ask` and is re-evaluated against the current policy.
- **Path resolution (symlink/realpath)**: path-bearing calls evaluate both lexical and real (`lstat`/`realpath`) forms; a symlink/junction outside the workspace or to a denied path cannot bypass rules (`deny` on either form wins), and broken links/loops, a relative path without `cwd` or an invalid `cwd` fail closed with `PATH_RESOLUTION_FAILED`.
- **Subagents and resume**: `origin === 'subagent'` plus the `parentSession` chain; inheritance only with `grant.subagents: true` and never wider than the parent; forks/`side`/`rewind` start clean; grants survive restart and `resume`.
- **Fail closed**: unknown identity, missing/invalid policy, corrupt storage, audit failure, missing answerer, cancelled/timed-out approval, and expired/revoked/exhausted grants all resolve to `deny`.
- **Owner-only Remote**: the `accessGrants` namespace (11 methods) is owner-only via the gateway plus `principalOf` defense in depth; the model and tools cannot create grants, change policy or read audit.
- **EN/RU**: the UI follows DSH's active locale and switches without restarting; machine codes and JSON keys remain English.

## Installing into a personal DSH

Requirements: DSH `0.2.2-rc.1`–`0.3.x` (verified on local `0.3.0-rc.4`), Node.js 24+ for building. DSH packages are not installed into this project; they are peer dependencies provided by the DSH shell.

1. Build the plugin from the checkout:

   ```sh
   npm ci
   npm run build
   ```

   There are no runtime dependencies; `devDependencies` (`typescript`, `esbuild`, `@types/*`) are build/test-only. The build produces `lib/index.js` (host) and `lib/client.js` (browser bundle).

2. Attach the package to your DSH profile (`$DSH_HOME/profiles/<name>`, default `$DSH_HOME` = `~/.dsh`, on Windows `C:\Users\<user>\.dsh`). For example, via the DSH plugin manager:

   ```sh
   dsh plugin --profile personal add C:/path/to/dsh-access-grants
   ```

   The package does not declare `dsh.bundle`, so this adds it as a profile dependency but does not activate a configuration row automatically. The profile must have a link/copy of the package in `node_modules/dsh-access-grants` and a matching entry in `package.json` (`"dsh-access-grants": "file:..."` or `link:...`), as `dsh plugin` does. For a manual setup, copy or symlink the directory into `profiles/<name>/node_modules/dsh-access-grants`.

3. Add the plugin row to `$DSH_HOME/profiles/<name>/cordis.patch.yml` and create a policy file outside workspaces (for example `~/.dsh/policies/acme.json`):

   ```yaml
   - insert:
       - id: access-grants
         name: dsh-access-grants
         config:
           tenantId: acme
           policyPath: C:/Users/me/.dsh/policies/acme.json
           dataDir: C:/Users/me/.dsh/permission-grants/acme
           locale: en
           autoReloadPolicy: true
           policyReloadIntervalMs: 2000
           allowPolicyEdit: true
           workspaceRoots:
             - C:/Users/me/projects
           askGraceMs: 500
           expirySweepIntervalMs: 60000
   ```

   `policyPath` must be absolute and outside workspace roots; `dataDir` defaults to `<DSH_HOME>/permission-grants/<tenantId>`. If the policy file is missing or invalid, the plugin still loads but fails closed: all tool calls are denied and the error is shown in Settings/audit — paste a valid policy and save it (or reload the file).

4. Verify the composition and start DSH:

   ```sh
   dsh --profile personal --dump-config
   dsh --profile personal
   ```

   Settings → Access grants shows the policy editor, and the session header shows “Access: 0”. DSH's built-in Workspace Write switch remains a separate control.

## Plugin configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `tenantId` | string, required | — | Tenant id; must match `tenantId` in the policy |
| `policyPath` | absolute string, required | — | JSON policy path outside workspaces; saves only to this path |
| `dataDir` | absolute string | `<DSH_HOME>/permission-grants/<tenantId>` | State and audit directory; must not be inside a workspace |
| `locale` | `"en"` \| `"ru"` | `"en"` | Language of host approval labels, metadata and host errors |
| `autoReloadPolicy` | boolean | `true` | Poll the policy file and reload changes |
| `policyReloadIntervalMs` | integer 100…3,600,000 | `2000` | Policy polling interval |
| `allowPolicyEdit` | boolean | `true` | Allow the owner to save the policy through Remote/UI |
| `workspaceRoots` | absolute string[] | `[]` | Extra workspace roots where policy/state are forbidden |
| `askGraceMs` | integer 0…60,000 | `500` | Wait for an answerer without a live owner client; `0` denies `ask` immediately |
| `expirySweepIntervalMs` | integer 100…3,600,000 | `60000` | Expired/exhausted grant cleanup interval |

Unknown fields and wrong types fail plugin loading.

## Policy example

```json
{
  "version": 1,
  "tenantId": "acme",
  "defaultAction": "deny",
  "rules": [
    {
      "id": "read-src",
      "match": { "tools": ["read", "glob", "grep"], "paths": ["src/**", "tests/**"] },
      "action": "allow"
    },
    {
      "id": "secrets-deny",
      "match": { "paths": ["**/.env", "**/.ssh/**", "**/*.key"] },
      "action": "deny"
    },
    {
      "id": "edit-ask",
      "match": { "tools": ["edit", "write"], "paths": ["src/**"] },
      "action": "ask",
      "grant": {
        "ttl": ["15m", "1h", "session"],
        "maxTtl": "8h",
        "maxUses": 50,
        "subagents": true,
        "agents": ["main"],
        "scopes": ["call", "rule"]
      }
    },
    {
      "id": "shell-ask",
      "match": { "tools": ["bash"], "effects": ["execute"] },
      "action": "ask",
      "grant": { "ttl": ["15m"], "maxTtl": "1h", "maxUses": 10, "subagents": false, "agents": ["main"] }
    },
    {
      "id": "mcp-explicit",
      "match": { "tools": ["mcp.echo"] },
      "action": "allow"
    }
  ],
  "sessionProfiles": [
    {
      "id": "strict",
      "title": { "en": "Strict", "ru": "Строгий" },
      "defaultAction": "deny",
      "rules": [{ "ruleId": "read-src", "action": "ask" }]
    }
  ]
}
```

Key semantics (details in `docs/adr/0002`–`0004`):

- Precedence: `deny` > `ask` > `allow` > `defaultAction` (`deny` by default). Rule order in the file does not affect the result.
- Rules with `paths` are matched per path of the call; any uncovered path yields `defaultAction`.
- Unknown tools have effect `unknown` and require an explicit tool-name rule; `defaultAction` does not apply to them (fail closed).
- A grant replaces only an `ask` rule with a `grant` block; `deny` cannot be overridden by grants or session settings. Grant `ttl`, `maxTtl`, `maxUses`, `scopes`, `subagents`, `agents` cannot exceed the current rule bounds.
- Session profiles and `tightenings` can only strengthen actions (`allow → ask → deny`); weakening rejects the whole document/settings.
- Policies are strict JSON parsed only via `JSON.parse`, with no YAML, comments or executable expressions; size/item limits are documented in `docs/adr/0003`.

## Scenarios

1. **Basic read**: `read src/app.ts` under an `allow` rule runs without prompts; the panel shows no grants.
2. **Ask + grant**: `edit src/app.ts` shows the card; choosing “15 minutes” creates a grant, the call runs, the header shows “Access: 1”; a second call within TTL/use bounds needs no card; after expiry/exhaustion the card/deny returns; revoking in the panel applies to the next call.
3. **Hard deny**: `read .env` under a `deny` rule is rejected; no grant or session setting can weaken it.
4. **Subagents**: a parent grant with `subagents: true` is inherited by a subagent within the capability snapshot and use limit; the subagent cannot ask itself (`DELEGATED_CALLER`); revocation applies on the next call without restart.
5. **Resume/restart and forks**: after restarting DSH and opening the same session, the active grant persists with remaining TTL/uses; ordinary forks, `side` and `rewind` sessions inherit no grants.
6. **Policy validation**: a JSON error shows the field path and reason (EN/RU), the old valid policy stays active; a corrupt file at startup fails closed and reports the error in UI/audit.
7. **Headless**: without Web UI, `allow` rules and pre-issued admin grants work; interactive `ask` without a grant is denied (bounded by `askGraceMs`).
8. **Security**: non-owners cannot call management Remote methods; the agent cannot change policy/grants; writes outside the configured policy path are rejected.
9. **EN/RU**: switching DSH language updates chip, panel, Settings, editor and approval card; machine codes remain English.
10. **Compatibility**: the smoke scenario passes on `0.3.0-rc.4`; `0.2.2-rc.1` status is in [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md).

## Storage, audit and security

- State: `<dataDir>/state.json` — strict versioned JSON with grants and session settings; atomic temp file + `fsync` + `rename`, mode `0600` (file) and `0700` (directory) where POSIX modes are supported; corrupt/foreign/oversized files put the store into fail-closed state.
- Audit: `<dataDir>/audit.jsonl` — append-only JSONL of decisions, approvals, grant issue/use/revoke/expiry, policy load/errors, settings and storage errors; secret-looking keys are recursively redacted (`[REDACTED]`) and long strings are bounded. An audit write failure turns `allow` into `deny`; see [`docs/AUDIT.md`](docs/AUDIT.md).
- Policy/state files are forbidden inside workspaces (lexical and realpath checks, symlink protection); host file reads do not follow symlinks (`O_NOFOLLOW` where supported).
- Tool-call paths: path-bearing capabilities are evaluated both lexically and by real path, and `guard` resolves them again; opaque pathless tools (`bash`, web tools), the residual TOCTOU window between `guard` and execution, and lexical `..` normalization before link resolution are documented in [`docs/SECURITY.md`](docs/SECURITY.md).
- Policies are never executed: only `JSON.parse` and a strict schema. `src/` forbids network, `fetch`, WebSocket, telemetry, `child_process`, `eval`, `new Function`, dynamic `import()`/`require()` and native modules; enforced by `check:banned-apis`, `check:zero-deps`, `check:client-bundle`.
- Boundaries and known limitations are documented honestly in [`docs/SECURITY.md`](docs/SECURITY.md): `tools/pre-execute`/`guard` checking has a TOCTOU window, `shell`/`run_code` are opaque, the plugin is not an OS sandbox and does not restrict network, `session` grants live until revoked/exhausted/cleaned up (DSH has no distinct session-end event), and the DOM Settings transition bridge depends on DSH markup and degrades silently.

## Version compatibility

- **DSH `0.3.0-rc.4`**: local e2e (`npm run verify:dsh`, real composition; `npm run ui:harness` + browser scenarios, including the Stage 4 rerun after the compat adapters) — verified.
- **DSH `0.2.2-rc.1`**: packages were not downloaded or installed; compatibility verified by reading tag `dsh-v0.2.2-rc.1` sources and by contract tests for `src/compat/` covering both versions; real e2e on `0.2.2-rc.1` was not run. Matrix and limitations: [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md).

## Development and checks

```sh
npm run check              # typecheck + test + build + zero-deps + banned-apis + core + locale + client-bundle
npm run verify:dsh         # real DSH 0.3.0-rc.4 composition check: main+resume, bad-policy, workspace-policy, path-resolution (build first; DSH_CLI overrides path)
npm run ui:harness         # isolated DSH 0.3.0-rc.4 Web UI profile with ui-driver for manual/browser e2e
npm run typecheck          # TypeScript only
npm test                   # node --test test/*.test.mjs
npm run build              # tsc declarations + esbuild host/client
npm run clean              # remove lib/
```

`npm run ui:harness` writes `current.json` with the Web UI URL (`?token=...`), policy/data/workspace paths and driver paths (`controller-create`, `append-turn`, `call`, `remote`).

Security review materials:

- [`docs/SECURITY.md`](docs/SECURITY.md) — threat model, boundaries, what the plugin does not protect;
- [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) — DSH version matrix and limitations;
- [`docs/AUDIT.md`](docs/AUDIT.md) — audit log format and codes;
- [`docs/SBOM.md`](docs/SBOM.md) and [`docs/sbom.cdx.json`](docs/sbom.cdx.json) — file/dependency inventory and SBOM with no third-party runtime packages;
- [`AGENTS.md`](AGENTS.md) — agent rules and commands; [`docs/adr/`](docs/adr/) — architecture decisions; [`docs/GLOSSARY.md`](docs/GLOSSARY.md) — domain glossary; [`docs/SPIKE.md`](docs/SPIKE.md) — verified DSH contracts.

License: MIT (see `package.json`).
