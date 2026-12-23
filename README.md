# dsh-access-grants

Fine-grained, verifiable tool access grants for DeepSeek Harness (DSH) sessions.
Тонкогранулярные проверяемые права доступа к вызовам инструментов в сессиях DeepSeek Harness.

**Stage 0 scaffold:** function-plugin host entry, Web UI header chip and Settings shell, owner-only Remote check, and a real-composition verifier against local DSH `0.3.0-rc.4`. Policy evaluation, grant storage, and the full UI arrive in Stages 1–4.

## Development

Requirements: Node 24+ and npm. Runtime dependencies are empty; the only devDependencies are `typescript`, `esbuild`, `@types/node`, `@types/react`, and `@types/react-dom`.

```sh
npm install
npm run check          # typecheck + tests + build + zero-deps and banned-apis checks
npm run verify:dsh     # real DSH 0.3.0-rc.4 composition check (run build first; set DSH_CLI if needed)
```

Project rules and commands for agents: [`AGENTS.md`](AGENTS.md). Specification (local working document): `docs/SPEC.md`; DSH contracts and spike results: `docs/SPIKE.md`; decisions: `docs/adr/0001-build-and-plugin-shape.md`.
