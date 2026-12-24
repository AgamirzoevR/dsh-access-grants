# dsh-access-grants — DSH Compatibility

## English

### 1. Supported versions

`package.json` declares `engines.dsh: ">=0.2.2-rc.1 <0.4.0"`. The plugin never checks a version string at runtime; differences are isolated in `src/compat/` and detected structurally.

| DSH version | Status | Evidence |
|---|---|---|
| `0.3.0-rc.5` | **Verified end-to-end locally (current target)** | `npm run build` + `npm run verify:dsh` (real host composition, 23/23 PASS: allow/deny/ask, approval options, grants/revoke/TTL/uses, session settings, subagent inheritance, fork, resume after restart, owner-only Remote, headless no-answerer, audit, corrupt policy recovery, workspace policy rejection, `path-resolution` with a deterministic directory junction escaping the workspace and targeting an explicitly denied real path, while an ordinary workspace call is allowed); `npm run verify:install` (10/10 PASS: `npm pack` tarball includes `cordis.patch.yml` + `lib/`, `dsh plugin add <tgz>` into an isolated web profile activates `dsh-access-grants` via `dsh.profile.bundles` without editing the profile's `cordis.patch.yml`, default config resolves `tenantId: personal` and `<DSH_HOME>/access-grants/policy.json`, missing policy fails closed with no auto-created policy, owner saves the first policy through Remote, audit records save/decision events); real Web UI check on the installed bundle: Plugins UI tarball install/enable, Settings → Access grants (`personal`, fail-closed error), header chip «Права: 0» (see section 7) |
| `0.3.0-rc.4` | **Previously verified end-to-end locally (historical)** | Stage 3/4 evidence on `0.3.0-rc.4`: `npm run build` + `npm run verify:dsh` (23 checks with the same scenarios); `npm run ui:harness` + browser scenarios for header chip/panel, Settings editor, approval card, EN/RU switch and built-in permission control. Stage 4 rerun after the compat adapters: header chip/panel on a real `controller-create` session, `ag_read` allow, `ag_edit` approval card (safe default “once”, 15-minute choice, grant chip `1`, Settings grants table, revoke → chip `0`), Settings DOM bridge, policy editor/profiles/audit, built-in Workspace Write control, zero console errors |
| `0.2.2-rc.1` | **Source + contract verified; real e2e NOT run** | DSH `0.2.2-rc.1` packages were not downloaded or installed (project restriction). Verified against tag `dsh-v0.2.2-rc.1` sources (local partial clone, commit `66491b0`) and contract tests `test/compat-host.test.mjs`, `test/compat-client.test.mjs`. Real e2e on `0.2.2-rc.1` was NOT run; bundle installation there is derived from the tag's `dsh.bundle.patch` support, not executed |

### 2. What was verified for 0.2.2-rc.1 (by source reading and contract tests)

- Host plugin shape (`name`, `inject`, `Config`, `apply`, ESM entry; function-plugin without default export).
- `tools/pre-execute`, `PreToolDecision` variants, `ctx.tools.guard()` returning `string | undefined` (no `ToolGuardDenial`).
- `ctx.userQuestions.ask` blocking request without `wait`/`timeoutMs`; `intent.approval` uses `always` while 0.3 uses `remember` — the plugin never uses `intent.approval` and sends a generic question; both versions may reject caller with `NO_PROVIDER`, `CALLER_NOT_LIVE`, `DELEGATED_CALLER`, `ASK_ABORTED`, `ASK_CANCELLED`.
- `ctx.userQuestions` question list forwards plugin-owned item fields to the browser waterfall (`accessGrantsApproval`); if a build strips unknown fields, the host still validates the answer and DSH's generic card is the fallback.
- `SessionHeader` fields (`version`, `id`, `createdAt`, `cwd`, `parentSession`, `isSeeded`, `origin`, `delegationDepth`, `agentPreset`); `origin` only `'subagent'` in 0.2.2 (`side`/`rewind` appear in 0.3 and are treated as non-subagent main sessions).
- Cold-session metadata: `ctx.sessionData.open(id, { mode: 'read' })` in 0.3; `ctx.sessionPersistence.stat(id)` returning `SessionPersistenceSnapshot` with `header` in 0.2.2. The host adapter feature-detects `sessionData.open` first and falls back to `sessionPersistence.stat`; failures return `undefined` (fail closed). Service names are resolved inside `src/compat/dsh.ts`.
- Client manifest/loader: `dsh.client` (`platform: 'web'`, `inject`), lazy-CJS `window.__ModuleLoader__.load({ id, factory })` shared format; `exports["./client"]`; no `meta`/`deps`/`provides` in the wrapper (compatible with 0.2.2 loader; 0.3 accepts the same shape).
- Client services: `ctx.locale.register(ns, { en, ru })` (with per-locale 3-arg fallback), `getLocale().active`, `bind`; `ctx.slots.inject` + `ctx.slots.register`; `conversation.session.header.actions`, `settings.section`, `conversation.composer` chain; `useSessions` standard root-slot hook and `sessions.list` fallback; structural `PendingQuestion` carrier (`kind`, `questions`, `snapshot`, `subscribe`, `answer`, `dismiss`); `ctx.remote.$mount`.
- Owner-only Remote/Typert/SRC gateway behavior and `principalOf` (same contract in both tags).
- Baseline modules: React 18 in 0.2.2 shell vs React 19 provided by `ui-react` in 0.3; plugin declares `react`/`react-dom` peers `>=18.2.0 <20.0.0`. The allowlist is the DSH baseline set (`react`, `react/jsx-runtime`, `react-dom`, `react-dom/client`); the current bundle requires `react`, `react-dom`, `react/jsx-runtime`.
- `settings.configure({ auto: false })`, `settings.section` slot, `engines.dsh` compatibility check with `includePrerelease: true` (same rules in both tags).
- Bundle manifest support (`dsh.bundle.patch` + ordered bundle layers) is present in the tag sources (`packages/boot/app-boot`, `packages/util/package-manifest`), but installing/packing this bundle was **not** executed on `0.2.2-rc.1` (no packages/environment available).

### 3. What was NOT verified for 0.2.2-rc.1

- No real DSH `0.2.2-rc.1` process launch, profile boot, plugin loading or bundle execution in its client shell.
- No Web UI/DOM e2e on 0.2.2: the Settings transition bridge (`[data-shortcut-modal="settings"]`, account menu markers, localized Settings label) is verified only on `0.3.0-rc.4`/`0.3.0-rc.5`; if markup differs it degrades to manual Settings navigation.
- No real bundle install (`Plugins → Custom address` / `dsh plugin add <tgz>` / `npm pack` of this package) on 0.2.2; verified on `0.3.0-rc.5` only.
- No real approval-card e2e on 0.2.2; source-reading only confirmed question forwarding and `PendingQuestion` shape.
- No real Typert/SRC invocation of the 11 `accessGrants` methods through the 0.2.2 gateway.
- No verification of published npm tarballs for 0.2.2-rc.1 against the tag (tag manifests use workspace: ranges).
- React 18 runtime behavior of the client bundle (JSX automatic runtime, portals) was not executed in a 0.2.2 shell.

To complete 0.2.2 e2e later (requires explicit permission to install its packages into an isolated environment): prepare a separate profile/environment with `0.2.2-rc.1`, run a smoke scenario equivalent to `verify:dsh`/`ui:harness` (header chip, Settings, allow/deny/ask, approval card, locale switch), then update this document.

### 4. Compatibility adapters (`src/compat/`)

- `src/compat/dsh.ts` (host): string-only guard normalization; blocking `userQuestions` without `wait`/`timeoutMs`; structural owner-stream detection (`hasLiveClient`); user-question failure-code classification (shared codes + 0.3-only `PROVIDER_ERROR`/`ASK_TIMED_OUT`); cold-session header lookup (`sessionData.open` → `sessionPersistence.stat`).
- `src/compat/client.ts` (browser): structural types for locale/slots/remote APIs; active locale resolution; locale dictionary registration with 2-arg map and 3-arg fallback; slot registration with `inject` or direct `register`; strict Remote mount with disposer validation; no DSH value imports.
- `src/dsh-types.ts`, `src/ambient.d.ts`: local structural contracts so the repo type-checks without installing DSH packages.
- Contract tests: `test/compat.test.mjs`, `test/compat-host.test.mjs`, `test/compat-client.test.mjs` cover both version shapes.

### 5. Path resolution behavior (feature 02)

- Path-bearing tool calls (`read`, `read_image`, `write`, `edit`, `apply_patch`, `glob`/`grep`, unknown tools with explicit path arguments) are resolved to lexical and canonical (`realpath`) forms. Symlinks/junctions inside a workspace pointing outside it or to a denied path cannot bypass rules: the strictest result of lexical and real evaluation wins, and `guard` re-resolves paths to catch swaps; broken links/loops fail closed with `PATH_RESOLUTION_FAILED`.
- Behavior change: a relative path with no session `cwd` fails closed with `PATH_RESOLUTION_FAILED`; absolute paths still resolve without `cwd`. A non-empty `cwd` that is invalid, missing or unresolvable fails closed for every path-bearing call, even with absolute targets. `SessionHeader.cwd` validation continues to reject empty strings; the resolver treats empty `cwd` as absent.
- Opaque tools with no extracted paths (`bash`, `web_search`, `web_fetch`, `apply_patch` with no path headers, etc.) are not covered by path resolution and behave as before.
- When lexical and real paths differ, approval shows the resolved path and does not offer TTL grant options; suppressed TTL option labels are rejected as `APPROVAL_INVALID_OPTION` (other unoffered labels as `APPROVAL_INVALID_ANSWER`). One-time approval remains available. Lexical grants do not cover changed real paths.
- Residual TOCTOU: `guard` performs fresh `lstat`/`realpath` checks immediately before execution, but a path/link replacement between `guard` and actual tool execution remains outside plugin control.
- Residual lexical normalization: `..` segments in raw arguments are collapsed before link resolution (same as capability extraction); a raw symlink/junction + `..` combination on POSIX can reach a different OS target than the normalized capability (documented in `docs/SECURITY.md`).
- Real composition verification on `0.3.0-rc.4` (historical) and `0.3.0-rc.5` (current): `npm run verify:dsh` includes the `path-resolution` scenario (deterministic directory junction inside the workspace, created as a Windows junction or POSIX directory symlink; if the environment cannot create it the scenario fails explicitly instead of skipping). It confirms deny for workspace escape and for a junction to an explicitly denied real path, and a successful ordinary workspace call (23/23 PASS on `0.3.0-rc.5`). On `0.2.2-rc.1` the behavior is host-side and version-independent, derived from the shared host code, tag sources and contract tests; path-resolution e2e on `0.2.2-rc.1` was NOT run (packages were not downloaded and no 0.2.2 environment is available).
- Both supported DSH versions expose `SessionHeader.cwd`; the behavior is host-side and DSH-version independent. Real e2e on `0.2.2-rc.1` remains unverified (see section 3).

### 6. Known limitations inherited from the Web UI (Stage 3)

- `useNow` refreshes every 5 s and also reads `Date.now()` on render so a fresh grant is not hidden by a stale tick; the host clock remains authoritative for enforcement. Clock rollback keeps the larger loaded value (fail closed display).
- DOM bridge for “Open settings” depends on DSH Settings modal/menu markup and localized section label; silent degradation to manual navigation on markup changes (never grants access).
- Client localization is by machine codes; unknown future codes fall back to the server message (possibly English) in parentheses. Host approval option labels use `config.locale`, while the client card localizes option labels by `kind`/`ttl` and submits the exact host label.
- Unsaved policy edits are protected by a dirty banner and `beforeunload`; switching Settings sections inside the SPA modal without reload is not intercepted.
- `"session"` TTL has no end-of-session event in DSH (persists across resume until revoke/exhaust/cleanup).
- Headless `ask` without owner client is bounded by `askGraceMs` and fails closed.
- `refreshSessionSoon` uses two delayed snapshot refreshes (150 ms, 700 ms); a slow host may update later while keeping the last successful snapshot.

### 7. Bundle packaging and one-click install (0.3.0-rc.5)

- `package.json` declares `dsh.bundle.patch: "./cordis.patch.yml"` with a single `insert` row (`id: access-grants`, `name: dsh-access-grants`, no manual `config`) and keeps `dsh.manifestVersion: 1` + `dsh.client`. `cordis.patch.yml` is shipped in the tarball alongside built `lib/`, `locale/` and docs (`prepack` runs build; `npm run check:pack` verifies composition).
- `dsh plugin --profile <name> add <tgz>` (and the equivalent Plugins UI “Custom address” / `installBundle` path) adds the package to `dsh.profile.bundles` and activates the bundle without editing the profile's `cordis.patch.yml`.
- Defaults work out of the box: `tenantId: "personal"`, `policyPath: <DSH_HOME>/access-grants/policy.json`, `dataDir: <DSH_HOME>/permission-grants/<personal>`. The plugin creates the policy parent directory safely (outside workspaces, rejecting symlinked/non-directory parents), does **not** create a policy file or hidden allow rules, and fails closed (`POLICY_UNAVAILABLE`) until the owner saves a policy in Settings → Access grants.
- `npm run verify:install` covers this path on `0.3.0-rc.5` (10 checks) including first launch and owner save via owner-only Remote, with the DSH process launched from a directory that is an ancestor of `DSH_HOME` (the DSH Desktop launch shape). Version `0.1.1` fixes that launch case (`staticWorkspaceRootsFor`), adds first-run deny-by-default editor draft and fixes primary-button contrast (`--dsw-alias-label-primary-foreground`).
- Real Plugins UI check on `0.3.0-rc.5` (RU locale): installing the tarball via Plugins → Add plugin → third-party plugin input (local `.tgz` path) succeeds as a bundle (`Версия 0.1.0`, then Enable now) and lists `Права доступа` as enabled; Settings → «Права доступа» shows tenant `personal`, fail-closed `policy.read_failed` error and audit entries; a live session header shows chip «Права: 0» and keeps DSH's built-in Workspace Write control.
- `0.2.2-rc.1` bundle install and Plugins UI were NOT executed (packages not downloaded); see section 3.

## Русский

### 1. Поддерживаемые версии

`package.json` объявляет `engines.dsh: ">=0.2.2-rc.1 <0.4.0"`. Плагин не проверяет строку версии в рантайме; различия изолированы в `src/compat/` и определяются структурно.

| Версия DSH | Статус | Подтверждение |
|---|---|---|
| `0.3.0-rc.5` | **Проверено e2e локально (текущая цель)** | `npm run build` + `npm run verify:dsh` (реальная хост-композиция, 23/23 PASS: allow/deny/ask, варианты подтверждения, гранты/отзыв/TTL/использования, настройки сессии, наследование субагентами, форк, resume после перезапуска, owner-only Remote, headless без answerer'а, аудит, восстановление после битой политики, отклонение политики в workspace, `path-resolution` с детерминированным directory junction из workspace наружу и на явно запрещённый реальный путь при работающем обычном вызове в workspace); `npm run verify:install` (10/10 PASS: `npm pack` tarball содержит `cordis.patch.yml` и `lib/`, `dsh plugin add <tgz>` в изолированный web-профиль активирует `dsh-access-grants` через `dsh.profile.bundles` без правки `cordis.patch.yml` профиля, дефолтный конфиг даёт `tenantId: personal` и `<DSH_HOME>/access-grants/policy.json`, отсутствие политики даёт fail closed без автосоздания файла, владелец сохраняет первую политику через Remote, аудит фиксирует сохранение и решения); реальная проверка Web UI на установленном bundle: установка/включение tarball через Plugins UI, Settings → «Права доступа» (`personal`, fail-closed ошибка), header chip «Права: 0» (см. раздел 7) |
| `0.3.0-rc.4` | **Проверено e2e локально ранее (историческая запись)** | Подтверждение Этапов 3/4 на `0.3.0-rc.4`: `npm run build` + `npm run verify:dsh` (23 проверки с теми же сценариями); `npm run ui:harness` + браузерные сценарии chip/панели, редактора Settings, карточки подтверждения, переключения EN/RU и штатного permission-переключателя. Повторный прогон Этапа 4 после compat-адаптеров: chip/панель на реальной сессии `controller-create`, `ag_read` allow, карточка `ag_edit` (default «один раз», выбор «15 мин», chip «Права: 1», таблица грантов в Settings, отзыв → chip 0), DOM-мост Settings, редактор политики/профили/аудит, штатный «Запись в рабочей области», ошибок в консоли нет |
| `0.2.2-rc.1` | **Проверено по исходникам и контрактным тестам; реальный e2e НЕ проводился** | Пакеты `0.2.2-rc.1` не скачивались и не устанавливались (ограничение проекта). Проверено по исходникам тега `dsh-v0.2.2-rc.1` (локальный partial clone, commit `66491b0`) и контрактным тестам `test/compat-host.test.mjs`, `test/compat-client.test.mjs`. Реальный e2e на `0.2.2-rc.1` НЕ выполнялся; установка bundle там выводится из поддержки `dsh.bundle.patch` в исходниках тега, но не запускалась |

### 2. Что проверено для 0.2.2-rc.1 (по исходникам и контрактным тестам)

- Форма host-плагина (`name`, `inject`, `Config`, `apply`, ESM entry; function-plugin без default export).
- `tools/pre-execute`, варианты `PreToolDecision`, `ctx.tools.guard()`, возвращающий `string | undefined` (без `ToolGuardDenial`).
- `ctx.userQuestions.ask` — blocking-запрос без `wait`/`timeoutMs`; `intent.approval` использует `always` (в 0.3 — `remember`), но плагин его не использует и отправляет generic-вопрос; оба версии могут вернуть `NO_PROVIDER`, `CALLER_NOT_LIVE`, `DELEGATED_CALLER`, `ASK_ABORTED`, `ASK_CANCELLED`.
- Список вопросов `ctx.userQuestions` передаёт plugin-owned поля вопроса в браузерный waterfall (`accessGrantsApproval`); если сборка отбросит неизвестные поля, host всё равно строго проверит ответ, а штатная карточка DSH станет fallback.
- Поля `SessionHeader` (`version`, `id`, `createdAt`, `cwd`, `parentSession`, `isSeeded`, `origin`, `delegationDepth`, `agentPreset`); в 0.2.2 `origin` только `'subagent'` (`side`/`rewind` появились в 0.3 и трактуются как не-субагентские main-сессии).
- Cold-session метаданные: `ctx.sessionData.open(id, { mode: 'read' })` в 0.3; `ctx.sessionPersistence.stat(id)` → `SessionPersistenceSnapshot` с `header` в 0.2.2. Адаптер сначала проверяет наличие `sessionData.open`, затем fallback на `sessionPersistence.stat`; ошибки → `undefined` (fail closed). Имена сервисов определяются внутри `src/compat/dsh.ts`.
- Манифест/загрузчик клиента: `dsh.client` (`platform: 'web'`, `inject`), общий lazy-CJS формат `window.__ModuleLoader__.load({ id, factory })`, `exports["./client"]`; без `meta`/`deps`/`provides` в обёртке (совместимо с загрузчиком 0.2.2; 0.3 принимает ту же форму).
- Клиентские сервисы: `ctx.locale.register(ns, { en, ru })` (с fallback на 3-аргументную форму), `getLocale().active`, `bind`; `ctx.slots.inject` + `ctx.slots.register`; слоты `conversation.session.header.actions`, `settings.section`, chain `conversation.composer`; стандартный хук `useSessions` корневого слота и fallback `sessions.list`; структурный carrier `PendingQuestion` (`kind`, `questions`, `snapshot`, `subscribe`, `answer`, `dismiss`); `ctx.remote.$mount`.
- Owner-only Remote/Typert/SRC gateway и `principalOf` (одинаковый контракт в обоих тегах).
- Baseline-модули: React 18 в оболочке 0.2.2 vs React 19 из `ui-react` в 0.3; плагин объявляет peer `react`/`react-dom` `>=18.2.0 <20.0.0`. Разрешённый список — baseline DSH (`react`, `react/jsx-runtime`, `react-dom`, `react-dom/client`); текущий бандл требует `react`, `react-dom`, `react/jsx-runtime`.
- `settings.configure({ auto: false })`, слот `settings.section`, проверка `engines.dsh` с `includePrerelease: true` (одинаковые правила в обоих тегах).
- Поддержка bundle-манифеста (`dsh.bundle.patch` и упорядоченные bundle-слои) присутствует в исходниках тега (`packages/boot/app-boot`, `packages/util/package-manifest`), но установка/упаковка этого bundle на `0.2.2-rc.1` **не выполнялась** (пакетов и окружения нет).

### 3. Что НЕ проверено для 0.2.2-rc.1

- Реальный запуск процесса DSH `0.2.2-rc.1`, загрузка профиля/плагина и выполнение бандла в его клиентской оболочке.
- Web UI/DOM e2e на 0.2.2: DOM-мост перехода в Settings (`[data-shortcut-modal="settings"]`, маркеры меню аккаунта, локализованная подпись Settings) проверен только на `0.3.0-rc.4`/`0.3.0-rc.5`; при другой разметке он деградирует до ручного открытия Settings.
- Реальная установка bundle (`Plugins → «Пользовательский адрес»` / `dsh plugin add <tgz>` / `npm pack` этого пакета) на 0.2.2 не проверялась; проверена только на `0.3.0-rc.5`.
- Реальный e2e карточки подтверждения на 0.2.2; по исходникам подтверждены только передача вопроса и форма `PendingQuestion`.
- Реальный вызов 11 методов `accessGrants` через Typert/SRC gateway 0.2.2.
- Соответствие опубликованных npm-тарболов `0.2.2-rc.1` тегу (в теге манифесты используют `workspace:`-диапазоны).
- Поведение клиентского бандла под React 18 (automatic JSX runtime, порталы) в оболочке 0.2.2.

Чтобы закрыть e2e 0.2.2 позже (нужно явное разрешение на установку её пакетов в изолированное окружение): подготовить отдельное окружение/профиль `0.2.2-rc.1`, прогнать smoke-сценарий, аналогичный `verify:dsh`/`ui:harness` (chip, Settings, allow/deny/ask, карточка, смена языка), и обновить этот документ.

### 4. Адаптеры совместимости (`src/compat/`)

- `src/compat/dsh.ts` (host): нормализация guard только к строке; blocking `userQuestions` без `wait`/`timeoutMs`; структурное определение живого owner-потока (`hasLiveClient`); классификация ошибок `userQuestions` (общие коды + `PROVIDER_ERROR`/`ASK_TIMED_OUT` только в 0.3); cold-session lookup (`sessionData.open` → `sessionPersistence.stat`).
- `src/compat/client.ts` (browser): структурные типы locale/slots/remote API; определение активной локали; регистрация словарей 2-аргументной формой с fallback на 3-аргументную; регистрация слота через `inject` или прямой `register`; монтирование strict Remote с проверкой disposer; без value-импортов DSH.
- `src/dsh-types.ts`, `src/ambient.d.ts`: локальные структурные контракты для typecheck без установки пакетов DSH.
- Контрактные тесты: `test/compat.test.mjs`, `test/compat-host.test.mjs`, `test/compat-client.test.mjs` покрывают формы обеих версий.

### 5. Поведение разрешения путей (фича 02)

- Вызовы инструментов с путями (`read`, `read_image`, `write`, `edit`, `apply_patch`, `glob`/`grep`, неизвестные инструменты с явными path-аргументами) разрешаются в лексическую и каноническую (`realpath`) формы. Symlink/junction внутри рабочей области, ведущие наружу или на запрещённый путь, не обходят правила: выбирается строжайший результат лексической и реальной оценки, а `guard` разрешает пути заново, чтобы поймать подмену; битые ссылки/loop → fail closed с `PATH_RESOLUTION_FAILED`.
- Изменение поведения: относительный путь без `cwd` сессии завершается fail closed с `PATH_RESOLUTION_FAILED`; абсолютные пути работают и без `cwd`. Непустой `cwd`, который невалиден, отсутствует или не резолвится, завершает fail closed любой вызов с путями, даже с абсолютными целями. Валидация `SessionHeader.cwd` по-прежнему отвергает пустую строку; резолвер трактует пустой `cwd` как отсутствие.
- Непрозрачные инструменты без извлечённых путей (`bash`, `web_search`, `web_fetch`, `apply_patch` без path-заголовков и т.п.) не покрываются разрешением путей и работают как прежде.
- При расхождении лексического и реального путей approval показывает реальный путь и не предлагает TTL-опции гранта; подавленные TTL-метки отклоняются как `APPROVAL_INVALID_OPTION` (прочие не предложенные метки — как `APPROVAL_INVALID_ANSWER`). Одноразовое подтверждение остаётся доступным. Гранты по лексическому пути не покрывают изменившийся реальный путь.
- Остаточное TOCTOU: `guard` выполняет свежие проверки `lstat`/`realpath` непосредственно перед выполнением, но подмена пути/ссылки между `guard` и фактическим выполнением инструмента остаётся вне контроля плагина.
- Остаточная лексическая нормализация: сегменты `..` в сырых аргументах схлопываются до разрешения ссылок (как при извлечении capability); комбинация symlink/junction + `..` в сыром аргументе на POSIX может вести на иную цель ОС, чем нормализованная capability (описано в `docs/SECURITY.md`).
- Проверка реальной композиции на `0.3.0-rc.4` (исторически) и `0.3.0-rc.5` (текущая): `npm run verify:dsh` включает сценарий `path-resolution` (детерминированный directory junction внутри workspace — junction на Windows или directory symlink на POSIX; если окружение не может его создать, сценарий завершается явной ошибкой среды, а не пропуском). Сценарий подтверждает deny для побега из workspace и для ссылки на явно запрещённый реальный путь, а также успешный обычный вызов в workspace (23/23 PASS на `0.3.0-rc.5`). На `0.2.2-rc.1` поведение находится на стороне хоста и не зависит от версии: оно выводится из общего host-кода, исходников тега и контрактных тестов; e2e разрешения путей на `0.2.2-rc.1` НЕ выполнялся (пакеты не скачивались, окружения `0.2.2` нет).
- Обе поддерживаемые версии DSH предоставляют `SessionHeader.cwd`; поведение находится на стороне хоста и не зависит от версии DSH. Реальный e2e на `0.2.2-rc.1` остаётся непроверенным (см. раздел 3).

### 6. Известные ограничения, унаследованные от Web UI (Этап 3)

- `useNow` обновляется каждые 5 с и дополнительно читает `Date.now()` на рендере, чтобы свежий грант не скрывался отставшим тиком; для принудительного исполнения авторитетны часы хоста. При откате часов удерживается большее значение (fail-closed отображение).
- DOM-мост «Открыть настройки» зависит от разметки модалки/меню Settings и локализованной подписи секции; при изменении разметки молча деградирует до ручного перехода (права не выдаёт).
- Локализация клиента по машинным кодам; неизвестные будущие коды показывают серверное сообщение (возможно, на английском) в скобках. Подписи опций approval-вопроса у хоста — на языке `config.locale`, клиентская карточка локализует их по `kind`/`ttl` и отправляет точную host-подпись.
- Несохранённые изменения политики защищены баннером и `beforeunload`; переключение секций Settings внутри SPA-модалки без перезагрузки не перехватывается.
- У `"session"` TTL нет события конца сессии в DSH (живёт через resume до отзыва/исчерпания/очистки).
- Headless `ask` без owner-клиента ограничен `askGraceMs` и завершается отказом.
- `refreshSessionSoon` делает два отложенных обновления snapshot (150 мс, 700 мс); при медленном хосте обновление может прийти позже, сохраняя последний успешный snapshot.

### 7. Bundle-упаковка и установка в 1 клик (0.3.0-rc.5)

- `package.json` объявляет `dsh.bundle.patch: "./cordis.patch.yml"` с единственной `insert`-строкой (`id: access-grants`, `name: dsh-access-grants`, без ручного `config`) и сохраняет `dsh.manifestVersion: 1` + `dsh.client`. `cordis.patch.yml` попадает в tarball вместе с собранным `lib/`, `locale/` и документацией (`prepack` запускает build; `npm run check:pack` проверяет состав).
- `dsh plugin --profile <name> add <tgz>` (и эквивалентный путь Plugins UI «Пользовательский адрес» / `installBundle`) добавляет пакет в `dsh.profile.bundles` и активирует bundle без правки `cordis.patch.yml` профиля.
- Дефолты работают «из коробки»: `tenantId: "personal"`, `policyPath: <DSH_HOME>/access-grants/policy.json`, `dataDir: <DSH_HOME>/permission-grants/<personal>`. Плагин безопасно создаёт родительский каталог политики (вне workspace, с отказом для symlink/не-каталога), **не** создаёт файл политики и скрытых allow-правил и остаётся fail closed (`POLICY_UNAVAILABLE`), пока владелец не сохранит политику в Settings → «Права доступа».
- `npm run verify:install` покрывает этот путь на `0.3.0-rc.5` (10 проверок), включая первый запуск и сохранение политики владельцем через owner-only Remote, при запуске процесса DSH из каталога-предка `DSH_HOME` (как запускается DSH Desktop). Версия `0.1.1` исправляет этот случай запуска (`staticWorkspaceRootsFor`), добавляет стартовый deny-by-default черновик в редакторе и чинит контраст основной кнопки (`--dsw-alias-label-primary-foreground`).
- Реальная проверка Plugins UI на `0.3.0-rc.5` (RU-локаль): установка tarball через Plugins → «Добавить плагин» → поле стороннего плагина (локальный путь `.tgz`) проходит как bundle («Версия 0.1.0», затем «Включить сейчас») и показывает `Права доступа` включённым; Settings → «Права доступа» показывает тенанта `personal`, fail-closed ошибку `policy.read_failed` и аудит; в шапке живой сессии виден chip «Права: 0», штатный переключатель «Запись в рабочей области» на месте.
- Установка bundle и Plugins UI на `0.2.2-rc.1` НЕ выполнялись (пакеты не скачивались); см. раздел 3.
