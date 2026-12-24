# ADR 0001 — Форма плагина, манифест и сборка (Этап 0)

- **Статус:** принято
- **Дата:** 2026-12-23
- **Этап:** 0
- **Связанные документы:** `docs/SPEC.md` (разделы 1.5–1.6, 2.9, 3, 5 «Этап 0»), `docs/SPIKE.md` (раздел «Runtime spike on 0.3.0-rc.4»)

## Контекст

Нужен плагин для DeepSeek Harness (DSH), работающий на локально установленной `0.3.0-rc.4` и совместимый с `0.2.2-rc.1` без ручной правки кода. Ограничения:

- ноль сторонних runtime-зависимостей; React, Cordis и `@deepseek-ai/*` — только peer/оболочка DSH;
- пакеты DSH `0.2.2-rc.1` не скачиваются; локально установлена только `0.3.0-rc.4` (Node `24.22.3` в runtime, рабочая Node в проекте `26.13.1`);
- host-плагин должен быть function-plugin без default export; клиентская часть должна грузиться через `window.__ModuleLoader__.load` как lazy-CJS;
- единственные согласованные devDependencies из локального npm-кэша: `typescript@6.0.3`, `esbuild@0.28.2`, `@types/node`, `@types/react`, `@types/react-dom`.

## Решение

### 1. Манифест `package.json`

- `"type": "module"`, `"main": "lib/index.js"`, `"types": "lib/types/index.d.ts"`.
- `engines.dsh`: `">=0.2.2-rc.1 <0.4.0"` — DSH проверяет этот range с `includePrerelease: true` и при его наличии игнорирует peerDependencies для совместимости (см. `docs/SPIKE.md` 1.8). `engines.node`: `">=24"`.
- `exports`:
  - `.` → `{ types: "./lib/types/index.d.ts", default: "./lib/index.js" }` (host ESM entry);
  - `./client` → `{ types: "./lib/types/client/index.d.ts", default: "./lib/client.js" }` (browser bundle);
  - `./package.json`, `./locale/*.json` → статические файлы; `locale/en.json` и `locale/ru.json` содержат только `meta.title`/`meta.description` для inventory DSH (runtime-словари UI регистрируются через `ctx.locale.register`).
- `dsh.manifestVersion: 1`, `dsh.client`: `{ platform: "web", inject: [...] }`. `inject` — **информационный** список пакетов-соседей для порядка/композиции клиентских записей (не Cordis DI); реальные зависимости объявляются в коде `export const inject` клиента. `immediately` не задаётся (обычный feature-плагин, не инфраструктурный row).
- `dsh.bundle.patch` изначально не задавался: на Этапе 0 плагин подключался в тестовый профиль через `cordis.patch.yml`/`--patch` (`insert` с `id` и bare package name `dsh-access-grants`, чтобы `client-modules` привязал browser-half). В задаче установки «в 1 клик» bundle-патч добавлен: `dsh.bundle.patch: "./cordis.patch.yml"`, см. `docs/adr/0009-bundle-packaging-and-defaults.md`.
- `peerDependencies`: `@deepseek-ai/cordis`, `@deepseek-ai/dsh-typert-protocol`, `react` (широкие диапазоны, покрывающие обе целевые версии). Секция `dependencies` отсутствует. На Этапе 2 добавлен peer `@deepseek-ai/schemastery` для Schemastery-схемы `Config` (решение зафиксировано в `docs/adr/0005-host-runtime-and-storage.md`).
- `files`: `lib`, `locale`, `cordis.patch.yml`, `docs/adr` и выбранная документация/README (актуальный состав и `prepack` — в `docs/adr/0009-bundle-packaging-and-defaults.md`). `lib/` — артефакт сборки, в git не коммитится (`.gitignore`), создаётся `npm run build` и требуется для `verify:dsh`.

### 2. Форма host- и client-плагина

- **Host** (`src/index.ts`): function-plugin с именованными экспортами `name`, `inject`, `Config`, `apply`; **без default export**. `inject = ['tools']`; опциональный `settings` читается через `ctx.inject(['settings'], ...)`/`ctx.get('settings')`, остальные сервисы (`userQuestions`, `sessions`, `typertGateway`) — через `ctx.get` без жёсткого inject. `Config` (Schemastery) добавлен на Этапе 2 (см. ADR 0005).
- **Client** (`src/client/index.ts`): именованные экспорты `name`, `inject`, `apply`; `inject = ['slots', 'locale', 'remote']`. Регистрирует словари `en`/`ru`, header-chip в `conversation.session.header.actions` и страницу в `settings.section`, монтирует Remote-contribution через `ctx.remote.$mount`.
- Штатный `conversation.input.permission` не затрагивается.

### 3. Сборка: esbuild + tsc (только декларации)

`scripts/build.mjs`:

1. `tsc -p tsconfig.build.json --emitDeclarationOnly` → `lib/types/**/*.d.ts` (строгий TypeScript: NodeNext, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`, `verbatimModuleSyntax`, `allowImportingTsExtensions`).
2. Host: esbuild `entryPoints: src/index.ts`, `bundle: true`, `platform: "node"`, `format: "esm"`, `target: "node24"`, `packages: "external"` → `lib/index.js`. Импорты `@deepseek-ai/dsh-typert-protocol` и Node built-ins остаются external; собственные модули (`identity.ts`) встраиваются в бандл.
3. Client: esbuild `entryPoints: src/client/index.ts`, `bundle: true`, `platform: "browser"`, `format: "cjs"`, `target: "es2022"`, `packages: "external"`, затем обёртка в lazy-CJS формат DSH:

```js
window.__ModuleLoader__.load({
  id: "dsh-access-grants",
  factory: require => {
    var module = { exports: {} };
    var exports = module.exports;
    // ...CJS body...
    return module.exports;
  },
});
```

`react` остаётся `require("react")` и берётся из baseline-таблицы оболочки DSH (`ui-react` provides в `0.3.0-rc.4`, platform modules в `0.2.2-rc.1`). Никакие baseline-specifier'ы не перечисляются в `dsh.client.external`; стилей и `meta` в бандле нет — сайд-эффекты только внутри `factory` (совместимо с `0.2.2-rc.1`).

`scripts/clean.mjs` удаляет `lib/`. `scripts/check-zero-deps.mjs` и `scripts/check-banned-apis.mjs` проверяют отсутствие runtime-зависимостей, разрешённый список импортов и запрещённые API в `src/`.

### 4. TypeScript без установки DSH-пакетов

DSH-пакеты не устанавливаются (ни `0.3.0-rc.4`, ни `0.2.2-rc.1`). Используются:

- `src/ambient.d.ts` — минимальные объявления модуля `@deepseek-ai/dsh-typert-protocol` (`TypertRemoteService`, `Remote`, `principalOf`);
- `src/dsh-types.ts` — структурные контракты `HostContext`, `ClientContext`, `SessionHeader`, `ToolExecution`, `PreToolDecision`, `UserQuestionsService`, `SlotsService`, `LocaleService` и др., сверенные с публичными контрактами обеих версий (`docs/SPIKE.md`).

Runtime-код не импортирует типы DSH как значения (кроме `@deepseek-ai/dsh-typert-protocol`, объявленного в `peerDependencies`); это позволяет собирать и тестировать проект без DSH-пакетов. Границы совместимости на Этапах 2–4 будут вынесены в `src/compat/`.

### 5. Remote на Этапе 0: SRC fallback и ручной strict contribution

- Host-сервис `AccessGrantsService` наследует `TypertRemoteService` и экспортирует owner-only методы `ping` и `snapshot` через декоратор `@Remote`. Артефакт `./typert` не публикуется, поэтому gateway использует SRC fallback: парсит имена параметров live-методов и строит `src-json`-дескрипторы. Методы без параметров (кроме необязательного `signal`) — простейший случай SRC.
- Owner-only обеспечивается тем, что для non-owner не регистрируется `ctx.remoteAccess`-политика: gateway отвечает `remote-access/denied`. Дополнительно метод проверяет `principalOf(this.ctx.invocation) === undefined` (defense in depth).
- Клиент не может использовать SRC-дескрипторы, поэтому в `src/client/index.ts` вручную описан `TypertRemoteContribution` с `mode: "strict"` codec'ами и смонтирован через `ctx.remote.$mount(...)`. Дескрипторы должны соответствовать host-методам (`namespace: "accessGrants"`, `method: "ping" | "snapshot"`, без параметров).
- Namespace-сервис монтируется самим плагином, поэтому обращаться к нему нужно через `ctx.get('remote.accessGrants')`, а не `ctx.remote.accessGrants`: последнее требует статического `inject: ["remote.accessGrants"]`, что создаёт циклическую зависимость (сервис появляется только после `apply`). Это выявлено в реальном Web UI (`cannot get property "remote.accessGrants" without inject`).
- Генерация Typert (`./typert`, `./remote`) и строгие схемы — задача следующих этапов; на Этапе 0 ручной вариант достаточен для проверки owner-only пути и UI.

### 6. Тесты и проверки

- `npm run check` = `typecheck` → `node --test test/*.test.mjs` → `build` → `check:zero-deps` → `check:banned-apis`.
- Юнит-тесты чистых модулей импортируют `src/*.ts` напрямую (Node 24+ type stripping), без дополнительного сборщика тестов.
- `npm run verify:dsh` (`scripts/verify-dsh.mjs` + `test/fixtures/stage2-driver.mjs`) поднимает изолированный `DSH_HOME`, временный профиль `stage2` с локальным DSH `0.3.0-rc.4`, вставляет плагин и драйвер через `cordis.patch.yml`, запускает реальные web-процессы (включая перезапуск/resume) и проверяет точки расширения и сценарии Этапа 2; результат — JSON-отчёт. Исторический драйвер Этапа 0 заменён.

## Рассмотренные альтернативы

- **Генерируемый Typert (`./typert`/`./remote`) и `tsdown` client preset DSH.** Требуют генератора/пакетов DSH и сложнее воспроизводятся без установки DSH-пакетов; отложено до этапов 2–4. Ручной strict contribution + SRC fallback проверяют контракт уже на Этапе 0.
- **Бандлить React/Cordis в клиентский бандл.** Нарушает требование peer-only и может конфликтовать с оболочкой DSH (React 18 в 0.2.2 vs React 19 в 0.3.0); отклонено.
- **Компилировать host через tsc в ESM.** Даёт несколько файлов и требует аккуратной резолюции `.ts`-импортов; esbuild даёт один предсказуемый `lib/index.js`, а tsc отвечает только за декларации. Принято.
- **Хранить `lib/` в git.** Противоречит идее сборки и раздувает диффы; отклонено, артефакты собираются перед `verify:dsh`/публикацией.

## Последствия и риски

- Ручные клиентские дескрипторы нужно синхронизировать с host-методами; при добавлении параметров/результатов в этапах 2–3 потребуется либо обновлять их, либо перейти на генерацию Typert (решить отдельным ADR).
- SRC fallback не читает TS-типы и не поддерживает destructuring/default/rest/дубли имён параметров — host-методы Remote должны иметь простые сигнатуры.
- Проверки `check-zero-deps`/`check-banned-apis` — собственные (без `dependency-cruiser`), покрывают `src/`; их нужно поддерживать при росте кода.
- `verify:dsh` зависит от локальной установки DSH `0.3.0-rc.4` (путь переопределяется `DSH_CLI`); e2e `0.2.2-rc.1` отложен (см. `docs/SPIKE.md` раздел 3).
- Headless-режим: `dsh-api-remotes` перехватывает `approval/request` и `user-questions/request` раньше локального ответчика; в тестовом драйвере ответчики регистрируются с `{ global: true, prepend: true }`. Поведение без owner-UI (fail closed для `ask`) требует отдельного решения на Этапе 2.
