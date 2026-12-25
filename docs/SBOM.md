# dsh-access-grants — SBOM and Security-Review Materials

## English

### 1. Summary

- Package: `dsh-access-grants@0.1.1` (MIT), ESM host plugin + lazy-CJS browser bundle + DSH bundle patch (`cordis.patch.yml`).
- **Runtime dependencies: NONE** (`dependencies` is absent; `optionalDependencies`/bundled deps absent).
- **Network / telemetry: NONE** in plugin source (`src/`): no `fetch`/`http`/`https`/WebSocket/XMLHttpRequest/EventSource/sendBeacon, no `child_process`, `eval`, `new Function`, dynamic `import()`/`require()`, native modules. Enforced by gates.
- **No third-party bundled code**: the client allowlist is the DSH baseline set `react`, `react/jsx-runtime`, `react-dom`, `react-dom/client`; the current `lib/client.js` requires only `react`, `react-dom`, `react/jsx-runtime`. Server entry keeps Node built-ins and peer `@deepseek-ai/*` external.
- Machine-readable SBOM: [`sbom.cdx.json`](sbom.cdx.json) (CycloneDX 1.5 minimal; root component only, runtime dependency list empty; peer and dev dependencies are marked optional/excluded).

### 2. Dependency inventory

#### Runtime (`dependencies`): none

#### Peer dependencies (provided by the DSH host/shell, not bundled)

| Package | Range | Why |
|---|---|---|
| `@deepseek-ai/cordis` | `>=4.2.1 <5.0.0` | DSH plugin framework (host/client context types and structural lifecycle) |
| `@deepseek-ai/dsh-typert-protocol` | `>=0.2.2-rc.1 <0.4.0` | `TypertRemoteService`, `@Remote`, `principalOf` for owner-only Remote |
| `@deepseek-ai/schemastery` | `>=3.20.0 <4.0.0` | `Config` schema for host plugin |
| `react` | `>=18.2.0 <20.0.0` | Client UI components from DSH shell baseline (React 18 in 0.2.2, React 19 in 0.3) |
| `react-dom` | `>=18.2.0 <20.0.0` | `createPortal` from DSH shell baseline |

#### Build/test devDependencies (build-time only, not shipped in `lib/`)

| Package | Range | Why |
|---|---|---|
| `typescript` | `^6.0.3` | Typecheck (`tsc --noEmit`) and declaration emit (`lib/types/**`) |
| `esbuild` | `^0.28.2` | Bundle host ESM entry and client lazy-CJS entry |
| `@types/node` | `^26.6.12` | Node built-in types for host/scripts/tests |
| `@types/react` | `^19.3.4` | JSX/React types for client TSX |
| `@types/react-dom` | `^19.3.0` | `react-dom` types for `createPortal` |

No other packages are allowed; `npm run check:zero-deps` rejects unexpected devDependencies, non-approved peer packages, non-empty `dependencies`/`optionalDependencies` and bundled dependencies.

### 3. Build and packaging note

- `npm ci` installs only the agreed devDependencies from `package-lock.json`; they are used by `npm run build` (`tsc -p tsconfig.build.json` emits declarations and validates types; esbuild bundles own source).
- Host artifact `lib/index.js` is ESM; Node built-ins and peer packages remain external. Client artifact `lib/client.js` is a single lazy-CJS `window.__ModuleLoader__.load({ id: "dsh-access-grants", factory })` bundle; `npm run check:client-bundle` verifies the wrapper, that only DSH baseline React modules (`react`, `react/jsx-runtime`, `react-dom`, `react-dom/client`) are allowed to be required, and that no banned browser APIs appear.
- `lib/` is a build artifact and is not committed to git (`.gitignore`); `prepack` runs `npm run build`, so `npm pack`/`npm publish` include the built `lib/` and the bundle patch.
- `files` in `package.json` ships only `lib`, `locale`, `cordis.patch.yml`, selected docs (including `docs/PUBLISHING.md`) and READMEs; `src/`, `test/`, `scripts/` and devDependencies are not needed at runtime. `npm run check:pack` verifies the tarball composition.
- No install/postinstall scripts are declared; package installation does not execute package code.

### 4. Source and file inventory

Tracked repository files (`git ls-files`):

- **Root**: `package.json`, `package-lock.json`, `cordis.patch.yml`, `tsconfig.json`, `tsconfig.build.json`, `README.md`, `README.en.md`, `AGENTS.md`, `.gitignore`.
- **Host source (`src/`)**: `index.ts`, `identity.ts`, `dsh-types.ts`, `ambient.d.ts`; `compat/dsh.ts`, `compat/client.ts`; `host/{atomic-file,audit-log,capability,config,file-safety,path-resolution,policy-manager,remote,runtime,schema,tenant-store,validation}.ts`; `shared/approval.ts`.
- **Core (`src/core/`)**: `types.ts`, `limits.ts`, `guards.ts`, `duration.ts`, `path.ts`, `policy.ts`, `agents.ts`, `rules.ts`, `grants.ts`, `settings.ts`, `evaluate.ts`, `index.ts` (pure, no Node/DSH/I/O/clock; `check:core`).
- **Client (`src/client/`)**: `index.ts`, `remote.ts`, `store.ts`, `model.ts`, `policy-form.ts`, `grant-form.ts`, `locales.ts`, `approval-select.ts`, `actions.ts`, `ui/{ApprovalCard,HeaderChip,SessionPanel,SettingsPage,SettingsIcon,GrantIssueForm,PolicyBuilder,RuleEditor,ProfilesEditor,common}.tsx`, `ui/styles.ts`.
- **Locale metadata**: `locale/en.json`, `locale/ru.json`.
- **Scripts**: `build.mjs`, `clean.mjs`, `check-zero-deps.mjs`, `check-banned-apis.mjs`, `check-core-autonomy.mjs`, `check-locale.mjs`, `check-client-bundle.mjs`, `check-pack.mjs`, `npm-cli.mjs`, `verify-dsh.mjs`, `verify-install.mjs`, `ui-harness.mjs`.
- **Tests**: `test/*.test.mjs` (unit, contract, hardening, fuzzing, gate tests) and `test/fixtures/{stage2-driver,ui-driver,install-driver}.mjs` (test-only DSH drivers, not part of `src/`).
- **Docs**: `docs/{SECURITY,COMPATIBILITY,AUDIT,SBOM,PUBLISHING,GLOSSARY,SPIKE}.md`, `docs/sbom.cdx.json`, `docs/adr/0001`–`0009`. Local working documents `docs/SPEC.md` and `docs/PROGRESS.md` are intentionally not committed.

### 5. Verification commands

```sh
npm run check              # typecheck + build + tests + zero-deps + banned-apis + core + locale + client-bundle + check:pack
npm run verify:dsh         # real DSH 0.3.0-rc.5 composition (after build, 23 checks)
npm run verify:install     # tarball bundle install into isolated DSH 0.3.0-rc.5 profile (after build)
npm run check:zero-deps    # no runtime deps, allowed imports/peers/devDeps only
npm run check:banned-apis  # no network/child_process/eval/Function/dynamic import/require/native modules in src/
npm run check:core         # core autonomy (no Node/DSH/clock/randomness)
npm run check:locale       # EN/RU dictionary parity, placeholders, used keys, locale metadata
npm run check:client-bundle# lazy-CJS loader, baseline-only requires, no banned browser APIs
npm run check:pack         # npm pack tarball contains bundle patch, lib, locale, docs; no src/test/scripts
npm run ui:harness         # optional manual browser e2e harness (DSH 0.3.0-rc.5)
```

Static file scan scope: `src/**/*.{ts,tsx,js,mjs,cjs}`. No source file imports network/process/dynamic-code APIs; see `docs/SECURITY.md` for the threat model and limitations.

## Русский

### 1. Кратко

- Пакет: `dsh-access-grants@0.1.1` (MIT), ESM host-плагин + lazy-CJS browser bundle + bundle-патч DSH (`cordis.patch.yml`).
- **Runtime-зависимостей НЕТ** (`dependencies` отсутствует; `optionalDependencies`/bundled отсутствуют).
- **Сеть/телеметрия: НЕТ** в исходниках плагина (`src/`): нет `fetch`/`http`/`https`/WebSocket/XMLHttpRequest/EventSource/sendBeacon, `child_process`, `eval`, `new Function`, динамических `import()`/`require()`, нативных модулей; проверяется гейтами.
- **Сторонний код не бандлится**: разрешённый список клиента — baseline-модули DSH `react`, `react/jsx-runtime`, `react-dom`, `react-dom/client`; текущий `lib/client.js` требует только `react`, `react-dom`, `react/jsx-runtime`. Серверный бандл оставляет Node built-ins и peer `@deepseek-ai/*` внешними.
- Машиночитаемый SBOM: [`sbom.cdx.json`](sbom.cdx.json) (минимальный CycloneDX 1.5; только корневой компонент, runtime-зависимостей нет; peer и dev помечены optional/excluded).

### 2. Перечень зависимостей

#### Runtime (`dependencies`): нет

#### Peer-зависимости (предоставляет установка/оболочка DSH, не бандлятся)

| Пакет | Диапазон | Назначение |
|---|---|---|
| `@deepseek-ai/cordis` | `>=4.2.1 <5.0.0` | Фреймворк плагинов DSH (структурные типы host/client context и жизненный цикл) |
| `@deepseek-ai/dsh-typert-protocol` | `>=0.2.2-rc.1 <0.4.0` | `TypertRemoteService`, `@Remote`, `principalOf` для owner-only Remote |
| `@deepseek-ai/schemastery` | `>=3.20.0 <4.0.0` | Схема `Config` host-плагина |
| `react` | `>=18.2.0 <20.0.0` | Клиентские компоненты из baseline оболочки DSH (React 18 в 0.2.2, React 19 в 0.3) |
| `react-dom` | `>=18.2.0 <20.0.0` | `createPortal` из baseline оболочки DSH |

#### DevDependencies (только сборка/тесты, не попадают в `lib/`)

| Пакет | Диапазон | Назначение |
|---|---|---|
| `typescript` | `^6.0.3` | Typecheck (`tsc --noEmit`) и декларации (`lib/types/**`) |
| `esbuild` | `^0.28.2` | Сборка host ESM и client lazy-CJS |
| `@types/node` | `^26.6.12` | Типы Node built-ins для host/scripts/tests |
| `@types/react` | `^19.3.4` | Типы JSX/React для client TSX |
| `@types/react-dom` | `^19.3.0` | Типы `react-dom` для `createPortal` |

Другие пакеты запрещены; `npm run check:zero-deps` отклоняет лишние devDependencies, неразрешённые peer-пакеты, непустые `dependencies`/`optionalDependencies` и bundled-зависимости.

### 3. Сборка и упаковка

- `npm ci` ставит только согласованные devDependencies из `package-lock.json`; `npm run build` запускает `tsc` (декларации и typecheck) и esbuild (сборка собственного кода).
- `lib/index.js` — ESM; Node built-ins и peer-пакеты остаются внешними. `lib/client.js` — один lazy-CJS бандл `window.__ModuleLoader__.load({ id: "dsh-access-grants", factory })`; `npm run check:client-bundle` проверяет обёртку, разрешённый baseline-список React (`react`, `react/jsx-runtime`, `react-dom`, `react-dom/client`), отсутствие сторонних `require` и запрещённых браузерных API.
- `lib/` — артефакт сборки, в git не коммитится; `prepack` запускает `npm run build`, поэтому `npm pack`/`npm publish` включают собранный `lib/` и bundle-патч.
- `files` в `package.json` включает только `lib`, `locale`, `cordis.patch.yml`, выбранные docs (включая `docs/PUBLISHING.md`) и README; `src/`, `test/`, `scripts/` и devDependencies в runtime не нужны. `npm run check:pack` проверяет состав tarball.
- Install/postinstall-скриптов нет; установка пакета не выполняет код пакета.

### 4. Перечень файлов

Отслеживаемые файлы репозитория (`git ls-files`):

- **Корень**: `package.json`, `package-lock.json`, `cordis.patch.yml`, `tsconfig.json`, `tsconfig.build.json`, `README.md`, `README.en.md`, `AGENTS.md`, `.gitignore`.
- **Host (`src/`)**: `index.ts`, `identity.ts`, `dsh-types.ts`, `ambient.d.ts`; `compat/dsh.ts`, `compat/client.ts`; `host/{atomic-file,audit-log,capability,config,file-safety,path-resolution,policy-manager,remote,runtime,schema,tenant-store,validation}.ts`; `shared/approval.ts`.
- **Ядро (`src/core/`)**: `types.ts`, `limits.ts`, `guards.ts`, `duration.ts`, `path.ts`, `policy.ts`, `agents.ts`, `rules.ts`, `grants.ts`, `settings.ts`, `evaluate.ts`, `index.ts` (чистое, без Node/DSH/I/O/часов; `check:core`).
- **Клиент (`src/client/`)**: `index.ts`, `remote.ts`, `store.ts`, `model.ts`, `policy-form.ts`, `grant-form.ts`, `locales.ts`, `approval-select.ts`, `actions.ts`, `ui/{ApprovalCard,HeaderChip,SessionPanel,SettingsPage,SettingsIcon,GrantIssueForm,PolicyBuilder,RuleEditor,ProfilesEditor,common}.tsx`, `ui/styles.ts`.
- **Locale-метаданные**: `locale/en.json`, `locale/ru.json`.
- **Скрипты**: `build.mjs`, `clean.mjs`, `check-zero-deps.mjs`, `check-banned-apis.mjs`, `check-core-autonomy.mjs`, `check-locale.mjs`, `check-client-bundle.mjs`, `check-pack.mjs`, `npm-cli.mjs`, `verify-dsh.mjs`, `verify-install.mjs`, `ui-harness.mjs`.
- **Тесты**: `test/*.test.mjs` (юнит, контрактные, hardening, фаззинг, тесты гейтов) и `test/fixtures/{stage2-driver,ui-driver,install-driver}.mjs` (тестовые драйверы DSH, не часть `src/`).
- **Документация**: `docs/{SECURITY,COMPATIBILITY,AUDIT,SBOM,PUBLISHING,GLOSSARY,SPIKE}.md`, `docs/sbom.cdx.json`, `docs/adr/0001`–`0009`. Локальные рабочие документы `docs/SPEC.md` и `docs/PROGRESS.md` намеренно не коммитятся.

### 5. Команды проверки

```sh
npm run check
npm run verify:dsh
npm run verify:install
npm run check:zero-deps
npm run check:banned-apis
npm run check:core
npm run check:locale
npm run check:client-bundle
npm run check:pack
npm run ui:harness
```

Область статического сканирования: `src/**/*.{ts,tsx,js,mjs,cjs}`. Модель угроз и ограничения — в `docs/SECURITY.md`.
