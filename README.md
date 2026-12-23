# dsh-access-grants

Fine-grained, verifiable tool access grants for DeepSeek Harness (DSH) sessions.
Тонкогранулярные проверяемые права доступа к вызовам инструментов в сессиях DeepSeek Harness.

**Stage 0 scaffold:** function-plugin host entry, Web UI header chip and Settings shell, owner-only Remote check, and a real-composition verifier against local DSH `0.3.0-rc.4`.

**Stage 1 pure core (`src/core/`):** domain glossary, ADRs, strict JSON policy v1 validator, safe path/glob matcher, grant model/lifecycle (TTL, uses, revocation, subagent lineage/forks), policy evaluator with session profiles/tightenings and fail-closed `Decision` results. No Node/DSH imports in `core/` (enforced by `npm run check:core`).

**Stage 2 host runtime (`src/host/`, `src/compat/`):** Schemastery plugin config (`tenantId`, external policy path, data dir, limits/flags); policy file manager with strict validation, workspace/symlink checks, atomic save, manual and polling reload, fail-closed initial load and last-valid preservation on reload errors; per-tenant atomic JSON state store with grants/settings, corruption fail-closed, expiry cleanup; tool capability extraction; `tools/pre-execute`, blocking `userQuestions` approval with EN/RU grant options and headless fail-closed grace, synchronous monotonic `tools.guard` with atomic `consumeGrantUse`; owner-only `accessGrants` Remote (`snapshot`, policy validate/save/reload, grant issue/revoke/revoke-all, session settings, audit); redacting append-only JSONL audit.

**Stage 3 Web UI (`src/client/`, `src/shared/`):** EN/RU browser surfaces in real DSH `0.3.0-rc.4`: session header chip «Права: N» / «Access: N» with body-portalled panel (active grants, revoke one/all, session profile/tightenings, link to Settings, states empty/active/expiring-soon); Settings → Access grants page with strict JSON policy editor (server-side validate/save/reload, localized field issues, dirty banner and `beforeunload`, last-valid preservation), session profiles, grants table and audit log; dedicated approval card shadowing only plugin-marked `userQuestions` questions (`accessGrantsApproval` metadata) with safe default “Allow once”, grant TTL choices, deny and cancel (`APPROVAL_ABORTED`), falling back to DSH's generic card for every other question; owner-only Remote contribution covering all 11 host methods; switching DSH UI language EN/RU updates every plugin surface. The built-in `conversation.input.permission` («Запись в рабочей области» / “Workspace Write”) is not replaced or modified. Compatibility hardening and `0.2.2-rc.1` e2e remain for Stage 4.

## Development

Requirements: Node 24+ and npm. Runtime dependencies are empty; the only devDependencies are `typescript`, `esbuild`, `@types/node`, `@types/react`, and `@types/react-dom`.

```sh
npm install
npm run check          # typecheck + tests + build + zero-deps, banned-apis and core-autonomy checks
npm run verify:dsh     # real DSH 0.3.0-rc.4 host composition check (run build first; set DSH_CLI if needed)
npm run ui:harness     # real DSH 0.3.0-rc.4 Web UI harness for manual browser e2e (run build first)
```

`npm run ui:harness` writes an isolated profile under the temp directory and prints/writes `current.json` with the authenticated Web UI URL (`?token=...`), policy/data/workspace paths, and the driver command/report files (`test/fixtures/ui-driver.mjs`). UI e2e scenarios are covered in `docs/PROGRESS.md`; see `docs/adr/0006-web-ui-and-approval-card.md` for the approval card, Remote contribution and Settings transition design.

Plugin configuration example (in the profile's `cordis.patch.yml`, row `access-grants`):

```yaml
config:
  tenantId: acme
  policyPath: C:/Users/me/.dsh/policies/acme.json   # absolute, outside workspaces
  dataDir: C:/Users/me/.dsh/permission-grants/acme  # optional, defaults under DSH_HOME
  locale: en                                        # en | ru
  autoReloadPolicy: true
  policyReloadIntervalMs: 2000
  allowPolicyEdit: true
  workspaceRoots: []                                # additional workspace roots
  askGraceMs: 500                                   # headless no-owner-client fail-closed bound
  expirySweepIntervalMs: 60000
```

Project rules and commands for agents: [`AGENTS.md`](AGENTS.md). Specification (local working document): `docs/SPEC.md`; domain glossary: `docs/GLOSSARY.md`; DSH contracts and spike results: `docs/SPIKE.md`; decisions: `docs/adr/` (`0001` build/plugin shape, `0002` decision semantics, `0003` policy schema v1, `0004` grant model, `0005` host runtime/storage/approval/audit, `0006` Web UI/approval card/Remote contribution/Settings transition).
