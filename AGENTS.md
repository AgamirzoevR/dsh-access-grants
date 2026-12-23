# AGENTS.md — dsh-access-grants

Плагин для DeepSeek Harness (DSH): тонкогранулярные проверяемые права доступа к вызовам инструментов в сессиях. Ноль сторонних runtime-зависимостей, политики только в JSON, fail closed, управление только владельцем.

## Источники истины

- `docs/SPEC.md` — спецификация, чек-листы и критерии приёмки этапов. Перед работой прочитай раздел 0 «Точка входа для новой сессии», раздел 5 «Этапы» и отчёт по текущему этапу; там же требования безопасности и сценарии приёмки (Приложение A).
- `docs/PROGRESS.md` — статус этапов, отчёты и открытые вопросы. Обновляй его на диске в конце этапа.
- `docs/SPIKE.md` — проверенные контракты DSH `0.3.0-rc.4` и `0.2.2-rc.1`, результаты runtime-spike и известные ограничения.
- `docs/GLOSSARY.md` — единый доменный словарь (EN-термины, русские эквиваленты).
- `docs/adr/` — принятые решения. Сборка и форма плагина: `docs/adr/0001-build-and-plugin-shape.md`; семантика решений и слои политики: `0002-decision-semantics-and-policy-layers.md`; схема политики JSON v1 и матчер путей: `0003-policy-json-schema-v1.md`; модель гранта: `0004-grant-model.md`; хост-рантайм, хранилище, approval, Remote и аудит: `0005-host-runtime-and-storage.md`; Web UI, approval-карточка, Remote-contribution и переход в Settings: `0006-web-ui-and-approval-card.md`.
- `src/dsh-types.ts`, `src/ambient.d.ts` — локальные структурные декларации используемых DSH/Cordis-контрактов (без установки DSH-пакетов).

## Правила работы

- Один этап = одна сессия. Не начинать следующий этап и не вливать ветку в `main` без подтверждения пользователя. Ветка этапа — от актуального `main` (`feat/stage-N-...`); напрямую в `main` не коммитить.
- Коммиты атомарные: `<type>: <краткое описание в повелительном наклонении>` (`feat`, `fix`, `docs`, `test`, `refactor`, `chore`). Один коммит — одно логически завершённое изменение; после каждого коммита проверки не должны ухудшаться.
- `docs/SPEC.md` и `docs/PROGRESS.md` — локальные рабочие документы, **не коммитить** (исключены через `.git/info/exclude`). Обновляй их на диске, но не добавляй в индекс.
- Runtime-зависимостей нет: `dependencies` в `package.json` отсутствует или пуст. Разрешены только Node built-ins, peer-пакеты DSH/Cordis (`@deepseek-ai/*`) и React из оболочки DSH. Согласованные devDependencies: `typescript`, `esbuild`, `@types/node`, `@types/react`, `@types/react-dom` (установлены из локального кэша).
- В `src/` запрещены: сеть (`http`/`https`/`fetch`/WebSocket/XMLHttpRequest), телеметрия, `child_process`, `eval`, `new Function`, динамические `import()`/`require()`, нативные модули. Политики — только JSON через `JSON.parse`; без YAML и исполняемых выражений.
- Fail closed: любая ошибка или неопределённость (политика, конфиг, идентичность, хранилище, отсутствие answerer'а) ведёт к `deny`, а не к `allow`.
- Не использовать и не копировать `dsh-permission-rules` и сторонние плагины. Пакеты DSH `0.2.2-rc.1` не скачивать без явного разрешения; локально доступна только `0.3.0-rc.4`.
- Не заменять и не ломать штатный `conversation.input.permission` («Запись в рабочей области»).
- Язык общения с пользователем — русский; идентификаторы кода, ключи JSON, имена файлов и машинные коды — английские; пользовательские тексты и документация — EN/RU.
- Падающие проверки не обходить и не «подчищать» тесты: при блокере остановиться и спросить пользователя.

## Архитектура (кратко)

- `src/index.ts` — host entry Этапа 2: function-plugin (`name`, `inject`, `Config`, `apply`; без default export), поднимает `AuditLog`, `PolicyManager`, `TenantStore`, `Runtime`, owner-only `AccessGrantsService` (`TypertRemoteService` + `@Remote`, SRC fallback), `tools/pre-execute`, `tools.guard` (строка), `session/created`/`session/disposed` карту заголовков, watcher политики, таймер очистки истёкших, `settings.configure({ auto: false })`.
- `src/host/` — хост-слой Этапа 2: `config.ts` (строгий резолв конфига), `schema.ts` (Schemastery `Config`), `policy-manager.ts` (файл политики, hash, safe path, watch/reload/save), `tenant-store.ts` (атомарный `state.json`: гранты/настройки/метаданные, транзакции, очистка истёкших), `audit-log.ts` (JSONL + redaction), `capability.ts` (извлечение capability инструментов и нормализация путей), `runtime.ts` (pre-execute, approval через `userQuestions` + plugin-owned metadata `accessGrantsApproval`, guard, гранты, настройки, snapshot, ошибки), `remote.ts` (owner-only Remote-методы и валидация wire-аргументов).
- `src/compat/dsh.ts` — заготовки совместимости Этапа 2: blocking `userQuestions` без `wait`/`timeout`, строковый guard, feature-detect `hasLiveClient`; полный слой 0.2.2/0.3 разворачивается на Этапе 4.
- `src/shared/approval.ts` — общий host/client контракт метаданных approval-вопроса (`access-grants:approval`, `access-grants-approval`, строгая валидация), без Node/DSH/DOM.
- `src/client/` — browser-слой Этапа 3 (lazy-CJS, TSX через esbuild `jsx: automatic`, React — peer из оболочки DSH): `index.ts` (регистрация словарей, header-chip, Settings-страницы и shadow-записи approval-карточки в `conversation.composer` priority -100), `remote.ts` (ручной strict Remote-contribution на все 11 host-методов, сверяется тестом с `src/host/remote.ts`), `store.ts` (`AccessGrantsClient`: owner-only Remote, кэш snapshot по сессии, `refreshSessionSoon`, нормализация списка сессий), `model.ts` (чистые helper'ы EN/RU, сводка/expiring-soon, TTL/даты, локализация кодов, drafts настроек, approval-опции), `locales.ts` (словари `en`/`ru`), `approval-select.ts` (чистый chain-selector approval-карточки, покрыт тестом), `actions.ts` (DOM-переход в Settings через штатный trigger/меню с мягкой деградацией), `ui/` (`HeaderChip.tsx` + `SessionPanel.tsx` портал в `document.body`, `SettingsPage.tsx`, `ApprovalCard.tsx`, `common.tsx`, `styles.ts`).
- `src/identity.ts` — чистые функции идентичности агента (`origin === 'subagent'`, цепочка `parentSession`, защита от циклов и лимит предков).
- `src/core/` — чистое ядро Этапа 1 (без Node/DSH, I/O и часов): `types.ts`, `policy.ts` (JSON v1 валидатор/`parsePolicyJson`), `path.ts` (нормализация и безопасный glob-матчер), `duration.ts`, `agents.ts` (селекторы агентов и Lineage субагентов), `rules.ts`, `grants.ts` (снимок capability, форма/статус/TTL/uses/отзыв, «не шире правила», покрытие), `settings.ts` (`validateSessionSettings`), `evaluate.ts` (`evaluate(policy, request, grants, sessionSettings, now)`), `index.ts` (публичный интерфейс). Автономность проверяется `npm run check:core` (`scripts/check-core-autonomy.mjs`).

## Команды

- `npm run check` — полный гейт: `typecheck` + `test` + `build` + `check:zero-deps` + `check:banned-apis` + `check:core`.
- `npm run typecheck` / `npm test` / `npm run build` / `npm run clean`.
- `npm run check:zero-deps` / `npm run check:banned-apis` / `npm run check:core`.
- `npm run verify:dsh` — реальная композиция Этапа 2 на локальном DSH `0.3.0-rc.4` (требует `npm run build`; путь к CLI переопределяется `DSH_CLI`, по умолчанию `C:\Users\user\AppData\Local\Programs\DeepSeek Harness\resources\runtime\cli\bin\dsh.cmd`): сценарии `main+resume`, `bad-policy`, `workspace-policy` через `test/fixtures/stage2-driver.mjs`.
- `npm run ui:harness` — ручной/e2e стенд Этапа 3 для реального Web UI DSH `0.3.0-rc.4` (`scripts/ui-harness.mjs` + `test/fixtures/ui-driver.mjs`, требует `npm run build`): поднимает изолированный профиль `DSH_HOME` во временном каталоге, пишет `current.json` с URL/путями/командами драйвера (`controller-create`, `append-turn`, `call`, `remote`). Драйвер — только тестовый fixture, не часть `src/`.
- Тесты — `node --test test/*.test.mjs`; чистые TS-модули можно импортировать из `test/*.test.mjs` напрямую (Node 24+ type stripping).

## Грабли и известные ограничения

- В headless-проверке `dsh-api-remotes` перехватывает `approval/request` и `user-questions/request` раньше локального ответчика; тестовый драйвер регистрирует свои listeners с `{ global: true, prepend: true }`. Для Этапа 2 — открытый вопрос: как хост-рантайм ведёт себя без Web UI/answerer'а (fail closed, не ждать вечно). См. `docs/SPIKE.md`.
- E2E на `0.2.2-rc.1` отложен: пакеты не скачивались, совместимость подтверждена по исходникам тега; см. `docs/SPIKE.md` раздел 3.
- Клиентский код не должен обращаться к `ctx.remote.<namespace>` для namespace, который монтирует сам: нужен статический `inject` (`remote.<namespace>`), иначе Cordis падает; используйте `ctx.get('remote.<namespace>')` после `$mount`.
- Клиентские поверхности локализуются по активной локали DSH (`ctx.locale.getLocale().active`), а не по `config.locale` хоста; словари регистрируются untyped-формой `ctx.locale.register(ns, { en, ru })`. `t` — стабильная функция, читающая локаль при вызове: не мемоизируйте вычисленные из неё тексты по ссылке `t`.
- Approval-карточка перехватывает только вопросы с валидным `accessGrantsApproval` (id/kind/options совпадают); любой другой вопрос должен возвращать `null` из selector'а `conversation.composer` (fallback на штатную карточку DSH). `useNow` читает `Date.now()` на рендере, чтобы свежий грант с `issuedAt` не скрывался отставшим тиком; чистая проверка активности остаётся fail-closed.
- Переход из панели в Settings (`src/client/actions.ts`) — DOM-мост по штатной модалке/меню DSH и локализованной подписи секции; при изменении разметки DSH он деградирует молча (Settings доступны вручную), покрыт e2e на `0.3.0-rc.4`.
