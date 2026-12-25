# dsh-access-grants

Fine-grained, verifiable tool access grants for DeepSeek Harness (DSH) sessions.

[Русская версия](README.md)

The plugin adds two owner-managed layers:

1. **Tenant policy** — a strict JSON file with `allow` / `ask` / `deny` rules, selectors (tool, effect, normalized paths, agent role), grant bounds and session profiles. Edited only by the owner in Settings → Access grants.
2. **Session grants** — temporary or use-count-bounded grants that the owner issues in the approval card (`once`, a TTL allowed by the rule, or until the end of the session) or explicitly as an administrative grant from the session panel / Settings → Access grants, and reviews/revokes in the session header access panel or grants table.

The effective permission is the intersection of tenant policy and session rights: the user can narrow the policy but cannot bypass `deny`. The plugin has zero third-party runtime dependencies, uses no network or telemetry, never executes code from policies, and does not replace DSH's built-in Workspace Write permission control (`conversation.input.permission`).

## Features

- **Header chip**: “Access: N” / “Права: N” in `conversation.session.header.actions` with empty/active/expiring-soon/error states; the panel portals into `document.body` so it is not clipped by the composer.
- **Session panel**: active grants (rule, capability, paths, scope, TTL, expiry, remaining uses, source, issued by/at), revoke one, revoke all, an explicit administrative grant form for the current session (only `ask` rules with grant bounds; TTL/scope/maxUses within bounds; tool/effect/paths capability snapshot), session profile and rule tightenings (only stricter than policy), and a link to Settings.
- **Approval card**: “Deny / Allow once / TTL options from the rule / Until end of session”; safe default is “Allow once”; EN/RU; foreign or unmarked questions fall back to DSH's generic card.
- **Settings → Access grants**: the primary mode is a visual policy editor: general settings (read-only `tenantId`, `defaultAction` with an `allow` warning), a rules list with Edit/Duplicate/Delete and a rule editor (`id`, action, `match`: tools with known DSH tool hints, effects, path patterns, agents `main`/`subagent`/`preset:*`), grant bounds only for `ask` rules (TTL presets plus manual input, `maxTtl`, `maxUses` 1…1,000,000, `subagents`, `scopes` `call`/`rule`, optional agents) and a session profiles editor (`id`, EN/RU titles, allowed tightenings of `defaultAction` and rules). The **JSON** tab remains a full fallback with Validate / Save / Reload. Form and JSON share one draft: switching tabs never discards edits or saves anything, form→JSON serializes canonically via `policyJsonFromForm`, and JSON→form is allowed only after a successful `validatePolicy`; host errors are localized via `IssueList` and highlight the matching rule/field; there is no auto-save, saving goes only to the configured policy path through owner-only `savePolicy`, and reload preserves the last valid policy on errors. Also includes the session grants table with revocation, the same explicit administrative grant form for the selected session (success refreshes the grant table and audit log), and the audit viewer.
- **Host runtime**: `tools/pre-execute` returns `allow` / `deny` / a blocking `userQuestions.ask` for `ask`; `ctx.tools.guard` synchronously re-checks policy, identity and grant and atomically consumes a use. `deny` is hard, and a grant replaces only `ask` and is re-evaluated against the current policy.
- **Path resolution (symlink/realpath)**: path-bearing calls evaluate both lexical and real (`lstat`/`realpath`) forms; a symlink/junction outside the workspace or to a denied path cannot bypass rules (`deny` on either form wins), and broken links/loops, a relative path without `cwd` or an invalid `cwd` fail closed with `PATH_RESOLUTION_FAILED`.
- **Subagents and resume**: `origin === 'subagent'` plus the `parentSession` chain; inheritance only with `grant.subagents: true` and never wider than the parent; forks/`side`/`rewind` start clean; grants survive restart and `resume`.
- **Fail closed**: unknown identity, missing/invalid policy, corrupt storage, audit failure, missing answerer, cancelled/timed-out approval, and expired/revoked/exhausted grants all resolve to `deny`.
- **Owner-only Remote**: the `accessGrants` namespace (11 methods) is owner-only via the gateway plus `principalOf` defense in depth; the model and tools cannot create grants, change policy or read audit.
- **EN/RU**: the UI follows DSH's active locale and switches without restarting; machine codes and JSON keys remain English.

## Installing into a personal DSH

Requirements: DSH `0.2.2-rc.1`-`0.3.x` (verified locally on `0.3.0-rc.5`), Node.js 24+ for building. DSH packages are not installed into this project; they are peer dependencies provided by the DSH shell.

The package is a **bundle** (`dsh.bundle.patch: "./cordis.patch.yml"`), so DSH activates it automatically on install - no manual `cordis.patch.yml` edit is required.

### Primary path: Plugins UI → Custom address

1. Open DSH Web UI: **Plugins → Add plugin → Install third-party plugin → Custom address**.
2. Enter one of:
   - `dsh-access-grants` or `dsh-access-grants@0.1.1` - after publishing the package to the npm registry (recommended channel; see [`docs/PUBLISHING.md`](docs/PUBLISHING.md));
   - a GitHub Release `.tgz` URL or local path (alternative; create the file with `npm pack`).
3. DSH installs the package, adds `dsh-access-grants` to `dsh.profile.bundles`, and inserts the `access-grants` row from `cordis.patch.yml` automatically (the dialog may offer **Enable now** after installation). No manual profile edit is required; the field also accepts a local `.tgz` path.

### Manual fallback (CLI / checkout)

```sh
# after publication or from a ready tarball:
dsh plugin --profile personal add dsh-access-grants@0.1.1
dsh plugin --profile personal add ./dsh-access-grants-0.1.1.tgz

# or from a checkout (build first; it is a bundle, so activation is automatic):
npm ci
npm run build
dsh plugin --profile personal add C:/path/to/dsh-access-grants
```

Verify the composition and start DSH:

```sh
dsh --profile personal --dump-config   # should show the access-grants / dsh-access-grants row
dsh --profile personal
```

### First launch and defaults

Configuration is optional: `tenantId` defaults to `personal`, `policyPath` to `<DSH_HOME>/access-grants/policy.json`, `dataDir` to `<DSH_HOME>/permission-grants/<tenantId>` (`$DSH_HOME` defaults to `~/.dsh`, on Windows `C:\Users\<user>\.dsh`).

At startup, when policy editing is enabled (`allowPolicyEdit: true`, the default), the plugin safely creates the policy parent directory outside workspaces (with symlink/permission checks), but **does not create a policy file and enables no hidden `allow` rules**. Until the first policy is saved, the plugin fails closed: every tool call is denied with `POLICY_UNAVAILABLE`, and the error is visible in Settings and audit. If `DSH_HOME` lies strictly inside `process.cwd()` (for example DSH Desktop launched from the user home directory), that `cwd` is not added to the static workspace roots for default paths under `DSH_HOME`; explicit `workspaceRoots` and live session working directories are still checked fail closed. If `DSH_HOME` equals or is nested inside a workspace root, plugin activation is rejected fail closed. When no policy file exists, the Settings editor is prefilled with a safe `defaultAction: "deny"` draft (never saved automatically). To get started:

1. Open **Settings → Access grants**.
2. The `defaultAction: "deny"` draft opens in the visual editor (Rules tab); add rules/profiles, or paste a ready JSON policy on the JSON tab if needed, and click Save policy. The file is atomically written to `<DSH_HOME>/access-grants/policy.json`. Nothing is saved automatically.
3. The session header shows "Access: 0". DSH's built-in Workspace Write switch remains a separate control.

To override paths/tenant or other parameters, override the `access-grants` row in `$DSH_HOME/profiles/<name>/cordis.patch.yml` (a later layer replaces the row `config` entirely, so restate every key you need):

```yaml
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

`policyPath` and `dataDir` must be absolute paths outside workspaces; default paths are checked against workspaces as well (fail closed).

## Plugin configuration

| Field | Type | Default | Description |
|---|---|---|---|
| `tenantId` | string | `"personal"` | Tenant id; must match `tenantId` in the policy |
| `policyPath` | absolute string | `<DSH_HOME>/access-grants/policy.json` | JSON policy path outside workspaces; saves only to this path |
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

### Issuing an administrative grant in the UI

The owner can explicitly issue an administrative grant for the current session from the session panel or for any listed session from Settings → Access grants → Session grants:

1. Choose an `ask` rule that has a `grant` block (only such rules are offered; other rules are never listed).
2. Choose TTL from the rule's `grant.ttl`, scope from `grant.scopes` (default `call`), `maxUses` within `1…rule.grant.maxUses` (default `rule.grant.maxUses`), and fill in the capability snapshot: exact tool name, effect and concrete paths one per line (normalized, deduplicated and sorted before sending; leave paths empty for opaque tools).
3. Click **Issue grant**. The browser sends exactly `{ sessionId, ruleId, ttl, scope, maxUses, capability }` to the owner-only `issueGrant` Remote; the host re-validates the current policy, rule bounds, capability and audit before storing the grant, then the panel, grant table and audit log refresh.

Nothing is created automatically, and a rejected or failed request (invalid bounds, tool or paths outside the rule match, unavailable Remote, audit write failure) never adds a grant or changes the policy. Grants are revoked from the panel or the grants table as usual; `policy v1` is unchanged.

## Scenarios

1. **Basic read**: `read src/app.ts` under an `allow` rule runs without prompts; the panel shows no grants.
2. **Ask + grant**: `edit src/app.ts` shows the card; choosing “15 minutes” creates a grant, the call runs, the header shows “Access: 1”; a second call within TTL/use bounds needs no card; after expiry/exhaustion the card/deny returns; revoking in the panel applies to the next call.
3. **Hard deny**: `read .env` under a `deny` rule is rejected; no grant or session setting can weaken it.
4. **Subagents**: a parent grant with `subagents: true` is inherited by a subagent within the capability snapshot and use limit; the subagent cannot ask itself (`DELEGATED_CALLER`); revocation applies on the next call without restart.
5. **Resume/restart and forks**: after restarting DSH and opening the same session, the active grant persists with remaining TTL/uses; ordinary forks, `side` and `rewind` sessions inherit no grants.
6. **Policy validation**: a JSON or host validation error shows the field path and reason (EN/RU) and highlights the matching rule/field in the visual editor; invalid JSON never switches to the form tab, and the old valid policy stays active; a corrupt file at startup fails closed and reports the error in UI/audit.
7. **Headless**: without Web UI, `allow` rules and pre-issued admin grants work; interactive `ask` without a grant is denied (bounded by `askGraceMs`).
8. **Security**: non-owners cannot call management Remote methods; the agent cannot change policy/grants; writes outside the configured policy path are rejected.
9. **EN/RU**: switching DSH language updates chip, panel, Settings, editor and approval card; machine codes remain English.
10. **Compatibility**: the smoke scenario and bundle install pass on `0.3.0-rc.5`; `0.2.2-rc.1` status is in [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md).

## Storage, audit and security

- State: `<dataDir>/state.json` — strict versioned JSON with grants and session settings; atomic temp file + `fsync` + `rename`, mode `0600` (file) and `0700` (directory) where POSIX modes are supported; corrupt/foreign/oversized files put the store into fail-closed state.
- Audit: `<dataDir>/audit.jsonl` — append-only JSONL of decisions, approvals, grant issue/use/revoke/expiry, policy load/errors, settings and storage errors; secret-looking keys are recursively redacted (`[REDACTED]`) and long strings are bounded. An audit write failure turns `allow` into `deny`; see [`docs/AUDIT.md`](docs/AUDIT.md).
- Policy/state files are forbidden inside workspaces (lexical and realpath checks, symlink protection); host file reads do not follow symlinks (`O_NOFOLLOW` where supported). Default paths (`<DSH_HOME>/access-grants/policy.json`, `<DSH_HOME>/permission-grants/<tenantId>`) are checked the same way; the policy parent directory is created at startup (when `allowPolicyEdit` is enabled, the default) with symlink/permission checks, but no policy file is created automatically.
- Tool-call paths: path-bearing capabilities are evaluated both lexically and by real path, and `guard` resolves them again; opaque pathless tools (`bash`, web tools), the residual TOCTOU window between `guard` and execution, and lexical `..` normalization before link resolution are documented in [`docs/SECURITY.md`](docs/SECURITY.md).
- Policies are never executed: only `JSON.parse` and a strict schema. `src/` forbids network, `fetch`, WebSocket, telemetry, `child_process`, `eval`, `new Function`, dynamic `import()`/`require()` and native modules; enforced by `check:banned-apis`, `check:zero-deps`, `check:client-bundle`.
- Boundaries and known limitations are documented honestly in [`docs/SECURITY.md`](docs/SECURITY.md): `tools/pre-execute`/`guard` checking has a TOCTOU window, `shell`/`run_code` are opaque, the plugin is not an OS sandbox and does not restrict network, `session` grants live until revoked/exhausted/cleaned up (DSH has no distinct session-end event), and the DOM Settings transition bridge depends on DSH markup and degrades silently.

## Version compatibility

- **DSH `0.3.0-rc.5`**: local e2e (`npm run verify:dsh`, real composition, 23/23; `npm run verify:install`, tarball bundle install into an isolated profile with default config, 10/10; Web UI header chip/Settings on the installed bundle; browser scenario for the visual policy editor: creating/editing rules and profiles, `ask` grant fields, saving through owner-only Remote, JSON fallback, invalid JSON→form gating, Reload confirmation, first-run deny draft, EN/RU, light theme, clean console; feature 11 stage 3 browser scenario: creating an `ask` rule with grant bounds in the visual editor and saving, explicit administrative grant issuance from the session panel and Settings → Session grants with rule-bound TTL/scope/maxUses and pathless/path-scoped capabilities, host rejection and localized client bounds error with no grant created, panel/table/audit refresh, revocation, policy v1 preserved, EN/RU, light/dark theme, clean console, no automatic grants) - verified.
- **DSH `0.3.0-rc.4`**: verified previously (Stages 3/4, including `npm run ui:harness` and browser scenarios).
- **DSH `0.2.2-rc.1`**: packages were not downloaded or installed; compatibility verified by reading tag `dsh-v0.2.2-rc.1` sources and by contract tests for `src/compat/` covering both versions; real e2e on `0.2.2-rc.1` was not run. Matrix and limitations: [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md).

## Development and checks

```sh
npm run check              # typecheck + build + test + zero-deps + banned-apis + core + locale + client-bundle + check:pack
npm run verify:dsh         # real DSH 0.3.0-rc.5 composition check: main+resume, bad-policy, workspace-policy, path-resolution (build first; DSH_CLI overrides path)
npm run verify:install     # npm pack -> dsh plugin add tgz into an isolated DSH 0.3.0-rc.5 profile with default config
npm run ui:harness         # isolated DSH 0.3.0-rc.5 Web UI profile with ui-driver for manual/browser e2e
npm run typecheck          # TypeScript only
npm test                   # node --test test/*.test.mjs
npm run build              # tsc declarations + esbuild host/client
npm run check:pack         # verify tarball (cordis.patch.yml, lib, locale, docs; no src/test/scripts)
npm run clean              # remove lib/
```

Publishing to npm / GitHub Release and installing via Custom address are described in [`docs/PUBLISHING.md`](docs/PUBLISHING.md).

`npm run ui:harness` writes `current.json` with the Web UI URL (`?token=...`), policy/data/workspace paths and driver paths (`controller-create`, `append-turn`, `call`, `remote`).

Security review materials:

- [`docs/SECURITY.md`](docs/SECURITY.md) — threat model, boundaries, what the plugin does not protect;
- [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) — DSH version matrix and limitations;
- [`docs/AUDIT.md`](docs/AUDIT.md) — audit log format and codes;
- [`docs/SBOM.md`](docs/SBOM.md) and [`docs/sbom.cdx.json`](docs/sbom.cdx.json) - file/dependency inventory and SBOM with no third-party runtime packages;
- [`docs/PUBLISHING.md`](docs/PUBLISHING.md) - npm publishing, GitHub Release `.tgz`, and one-click Plugins UI install;
- [`AGENTS.md`](AGENTS.md) — agent rules and commands; [`docs/adr/`](docs/adr/) — architecture decisions; [`docs/GLOSSARY.md`](docs/GLOSSARY.md) — domain glossary; [`docs/SPIKE.md`](docs/SPIKE.md) — verified DSH contracts.

License: MIT (see `package.json`).
