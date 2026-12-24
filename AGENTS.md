# AGENTS.md — dsh-access-grants

Плагин для DeepSeek Harness (DSH): тонкогранулярные проверяемые права доступа к вызовам инструментов в сессиях. Ноль сторонних runtime-зависимостей, политики только в JSON, fail closed, управление только владельцем.

## Источники истины

- `docs/SPEC.md` — спецификация, чек-листы и критерии приёмки этапов. Перед работой прочитай раздел 0 «Точка входа для новой сессии», раздел 5 «Этапы» и отчёт по текущему этапу; там же требования безопасности и сценарии приёмки (Приложение A).
- `docs/PROGRESS.md` — статус этапов, отчёты и открытые вопросы. Обновляй его на диске в конце этапа.
- `docs/SPIKE.md` — проверенные контракты DSH `0.3.0-rc.4` и `0.2.2-rc.1`, результаты runtime-spike и известные ограничения.
- `docs/GLOSSARY.md` — единый доменный словарь (EN-термины, русские эквиваленты).
- `docs/SECURITY.md` — модель угроз, границы, что плагин не защищает. `docs/COMPATIBILITY.md` — матрица версий DSH и ограничение e2e `0.2.2-rc.1`. `docs/AUDIT.md` — формат/коды аудита. `docs/SBOM.md` + `docs/sbom.cdx.json` — перечень файлов/зависимостей и SBOM.
- `docs/adr/` — принятые решения: `0001` сборка/форма плагина, `0002` семантика решений, `0003` схема политики JSON v1 и матчер, `0004` модель гранта, `0005` хост-рантайм/хранилище/approval/аудит, `0006` Web UI/approval-карточка/Remote/Settings, `0007` совместимость/укрепление/документация, `0008` разрешение путей в рантайме.
- `src/dsh-types.ts`, `src/ambient.d.ts`, `src/compat/` — локальные структурные контракты и адаптеры версий DSH (без установки DSH-пакетов).

## Правила работы

- Один этап = одна сессия. Не начинать следующий этап и не вливать ветку в `main` без подтверждения пользователя. Ветка этапа — от актуального `main` (`feat/stage-N-...`); напрямую в `main` не коммитить.
- Коммиты атомарные: `<type>: <краткое описание в повелительном наклонении>` (`feat`, `fix`, `docs`, `test`, `refactor`, `chore`). Один коммит — одно логически завершённое изменение; после каждого коммита проверки не должны ухудшаться.
- `docs/SPEC.md` и `docs/PROGRESS.md` — локальные рабочие документы, **не коммитить** (исключены через `.git/info/exclude`). Обновляй их на диске, но не добавляй в индекс.
- Runtime-зависимостей нет: `dependencies` в `package.json` отсутствует или пуст. Разрешены только Node built-ins, peer-пакеты DSH/Cordis (`@deepseek-ai/*`) и React/ReactDOM из оболочки DSH. Согласованные devDependencies: только `typescript`, `esbuild`, `@types/node`, `@types/react`, `@types/react-dom` (установлены из локального кэша; проверяется `check:zero-deps`).
- В `src/` запрещены: сеть (`http`/`https`/`fetch`/WebSocket/XMLHttpRequest/EventSource/WebTransport и т.п.), телеметрия, `child_process`/`cluster`, `eval`, `new Function`, динамические `import()`/`require()`, нативные модули, `node:module`/`vm`/`inspector`/`worker_threads` и родственные. Политики — только JSON через `JSON.parse`; без YAML и исполняемых выражений.
- Fail closed: любая ошибка или неопределённость (политика, конфиг, идентичность, хранилище, аудит, отсутствие answerer'а, отмена/таймаут подтверждения, гонка TTL/отзыва/использований) ведёт к `deny`, а не к `allow`.
- Не использовать и не копировать `dsh-permission-rules` и сторонние плагины. Пакеты DSH `0.2.2-rc.1` не скачивать без явного разрешения; локально доступна только `0.3.0-rc.4`.
- Не заменять и не ломать штатный `conversation.input.permission` («Запись в рабочей области»).
- Язык общения с пользователем — русский; идентификаторы кода, ключи JSON, имена файлов и машинные коды — английские; пользовательская документация и тексты — EN/RU.
- Падающие проверки не обходить и не «подчищать» тесты: при блокере остановиться и спросить пользователя.

## Архитектура (кратко)

- `src/index.ts` — host entry: function-plugin (`name`, `inject`, `Config`, `apply`; без default export), поднимает `AuditLog`, `PolicyManager`, `TenantStore`, `Runtime`, owner-only `AccessGrantsService` (`TypertRemoteService` + `@Remote`, SRC fallback), `tools/pre-execute`, `tools.guard` (строка), карту заголовков сессий, cold-session lookup, watcher политики, таймер очистки истёкших, `settings.configure({ auto: false })`.
- `src/compat/dsh.ts` — host-адаптеры `0.2.2-rc.1`/`0.3.0-rc.4` без проверки версии: blocking `askBlockingQuestion` (без `wait`/`timeoutMs`), `guardDenialString` (всегда строка), `hasLiveOwnerClient`, `classifyUserQuestionError`, `createColdHeaderLookup` (`sessionData.open` 0.3 → `sessionPersistence.stat` 0.2.2).
- `src/compat/client.ts` — структурные типы и адаптеры клиентских API: `resolveUiLocale`, `registerLocaleDictionaries` (2-аргументная форма + fallback 3-аргументной), `registerSlot` (`slots.inject`/`register`), `mountClientRemote` (проверка `$mount`/disposer, код `remote_unavailable`).
- `src/host/` — хост-слой: `config.ts`, `schema.ts`, `file-safety.ts` (symlink-устойчивое чтение `lstat`/`O_NOFOLLOW`/`fstat`, лимиты), `atomic-file.ts` (temp+fsync+rename, отказ заменять symlink-цель, 0600/0700), `policy-manager.ts`, `tenant-store.ts`, `audit-log.ts`, `capability.ts`, `path-resolution.ts`, `validation.ts`, `runtime.ts` (pre-execute, approval, guard, гранты, настройки, snapshot, ошибки, cold-ancestors/abort-race проверки), `remote.ts` (11 owner-only методов и строгая валидация wire-аргументов).
- `src/shared/approval.ts` — общий host/client контракт метаданных approval-вопроса (`access-grants:approval`, `access-grants-approval`, строгая валидация).
- `src/client/` — browser-слой (lazy-CJS, TSX через esbuild `jsx: automatic`, React/ReactDOM — peer): `index.ts` (словари, header-chip, Settings, shadow-запись approval-карточки в `conversation.composer` priority -100), `remote.ts` (11 strict Remote-методов, сверяется тестом с `host/remote.ts`), `store.ts`, `model.ts`, `locales.ts`, `approval-select.ts`, `actions.ts`, `ui/` (`HeaderChip.tsx`, `SessionPanel.tsx`, `SettingsPage.tsx`, `ApprovalCard.tsx`, `common.tsx`, `styles.ts`).
- `src/core/` — чистое ядро (без Node/DSH/I/O/часов): `types.ts`, `limits.ts`, `guards.ts`, `duration.ts`, `path.ts` (нормализация и безопасный матчер без регэкспов), `policy.ts` (строгий JSON v1), `agents.ts`, `rules.ts`, `grants.ts`, `settings.ts`, `evaluate.ts`, `index.ts`. Автономность проверяется `npm run check:core`.
- `src/identity.ts` — чистые функции идентичности агента (`origin === 'subagent'`, цепочка `parentSession`, циклы, лимит).

## Команды

- `npm run check` — полный гейт: `typecheck` + `test` + `build` + `check:zero-deps` + `check:banned-apis` + `check:core` + `check:locale` + `check:client-bundle`.
- `npm run typecheck` / `npm test` / `npm run build` / `npm run clean`.
- `npm run check:zero-deps` (нет runtime/скрытых зависимостей, разрешённые импорты/peer/devDeps) / `check:banned-apis` (сеть/process/динамический код/нативные модули) / `check:core` / `check:locale` (EN/RU паритет, плейсхолдеры, литеральные ключи, meta) / `check:client-bundle` (обёртка lazy-CJS, только baseline `require`, запрещённые API).
- `npm run verify:dsh` — реальная композиция на локальном DSH `0.3.0-rc.4` (требует `npm run build`; путь к CLI переопределяется `DSH_CLI`, по умолчанию `C:\Users\user\AppData\Local\Programs\DeepSeek Harness\resources\runtime\cli\bin\dsh.cmd`): сценарии `main+resume`, `bad-policy`, `workspace-policy`, `path-resolution` через `test/fixtures/stage2-driver.mjs` (23 проверки; сценарий `path-resolution` требует возможности создать directory junction/symlink и падает явной ошибкой среды, если это невозможно).
- `npm run ui:harness` — ручной/e2e стенд для реального Web UI DSH `0.3.0-rc.4` (`scripts/ui-harness.mjs` + `test/fixtures/ui-driver.mjs`, требует `npm run build`): поднимает изолированный профиль `DSH_HOME` во временном каталоге и пишет `current.json` с URL/путями/командами драйвера (`controller-create`, `append-turn`, `call`, `remote`). Драйвер — только тестовый fixture, не часть `src/`.
- Тесты — `node --test test/*.test.mjs`; чистые TS-модули импортируются из `test/*.test.mjs` напрямую (Node 24+ type stripping). Контрактные тесты совместимости: `test/compat*.test.mjs`.

## Грабли и известные ограничения

- `0.2.2-rc.1`: пакеты не скачивались; e2e не проводился. Совместимость подтверждена исходниками тега `dsh-v0.2.2-rc.1` и контрактными тестами обеих версий; ограничения и что не проверено — в `docs/COMPATIBILITY.md`.
- Headless/без answerer'а: `typertGateway.hasLiveClient()` + `AbortSignal`-таймер `askGraceMs`; `askGraceMs: 0` — немедленный deny. Поздний ответ answerer'а после отмены/grace-таймаута отвергается (`APPROVAL_ABORTED`); в тестовом драйвере ответчики регистрируются с `{ global: true, prepend: true }`.
- Cold-предки субагента: `createColdHeaderLookup` дочитывает недостающие `SessionHeader` в `preExecute` и кэширует их для синхронного `guard`; ошибка/неполная цепочка → deny ядра.
- Клиентский код не обращается к `ctx.remote.<namespace>` для собственного namespace: используется `ctx.get('remote.accessGrants')` после `$mount`; NS монтируется через structural `mountClientRemote`.
- Локализация UI — по активной локали DSH (`ctx.locale.getLocale().active`), словари регистрируются через compat-адаптер; `t` — стабильная функция, не мемоизируйте тексты по ссылке `t`. Host-подписи approval/аудита — на `config.locale`; клиентская карточка локализует по `kind`/`ttl` и отправляет точный `hostLabel`.
- Approval-карточка перехватывает только вопросы с валидным `accessGrantsApproval` (id/kind/options совпадают); чужой/неразмеченный вопрос → `null` из selector'а и штатная карточка DSH. `useNow` читает `Date.now()` на рендере (интервал 5 с), при откате часов держит большее значение (fail-closed отображение); хост-часы авторитетны.
- Переход из панели в Settings (`src/client/actions.ts`) — DOM-мост по штатной модалке/меню DSH и локализованной подписи секции; при изменении разметки деградирует молча (Settings доступны вручную), покрыт e2e на `0.3.0-rc.4`.
- `"session"` TTL не имеет события конца сессии в DSH и переживает `resume` до отзыва/исчерпания/очистки; форки/`side`/`rewind` гранты не наследуют.
- Аудит: symlink/невалидный UTF-8/>16 MiB при чтении и symlink при записи отклоняются; ошибка записи аудита превращает allow в deny; автоматической ротации нет. Права 0600/0700 — best effort на Windows. Несохранённые правки политики защищены баннером и `beforeunload`, переключение секций SPA без перезагрузки не перехватывается.
