# dsh-access-grants

Fine-grained, verifiable tool access grants for DeepSeek Harness (DSH) sessions.
Тонкогранулярные проверяемые права доступа к вызовам инструментов в сессиях DeepSeek Harness.

**Stage 0 scaffold:** function-plugin host entry, Web UI header chip and Settings shell, owner-only Remote check, and a real-composition verifier against local DSH `0.3.0-rc.4`.

**Stage 1 pure core (`src/core/`):** domain glossary, ADRs, strict JSON policy v1 validator, safe path/glob matcher, grant model/lifecycle (TTL, uses, revocation, subagent lineage/forks), policy evaluator with session profiles/tightenings and fail-closed `Decision` results. No Node/DSH imports in `core/` (enforced by `npm run check:core`). Host storage/integration, full UI, and compatibility work arrive in Stages 2–4.

## Development

Requirements: Node 24+ and npm. Runtime dependencies are empty; the only devDependencies are `typescript`, `esbuild`, `@types/node`, `@types/react`, and `@types/react-dom`.

```sh
npm install
npm run check          # typecheck + tests + build + zero-deps, banned-apis and core-autonomy checks
npm run verify:dsh     # real DSH 0.3.0-rc.4 composition check (run build first; set DSH_CLI if needed)
```

Project rules and commands for agents: [`AGENTS.md`](AGENTS.md). Specification (local working document): `docs/SPEC.md`; domain glossary: `docs/GLOSSARY.md`; DSH contracts and spike results: `docs/SPIKE.md`; decisions: `docs/adr/` (`0001` build/plugin shape, `0002` decision semantics, `0003` policy schema v1, `0004` grant model).
