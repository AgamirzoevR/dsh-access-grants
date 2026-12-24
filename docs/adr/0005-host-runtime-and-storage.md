# ADR 0005 — Хост-рантайм, хранилище, approval и аудит (Этап 2)

- **Статус:** принято
- **Дата:** 2026-12-23
- **Этап:** 2
- **Связанные документы:** `docs/SPEC.md` (разделы 1.5, 2.4–2.7, 5 «Этап 2»), `docs/SPIKE.md`, `docs/adr/0002-decision-semantics-and-policy-layers.md`, `0003-policy-json-schema-v1.md`, `0004-grant-model.md`

## Контекст

Этап 1 дал чистое ядро (`validatePolicy`/`parsePolicyJson`, `evaluate`, модель грантов). На Этапе 2 нужно подключить его к реальной композиции DSH `0.3.0-rc.4` (с совместимыми заготовками), не нарушая fail-closed, ноль runtime-зависимостей, owner-only управление и требования к аудиту. Открытым оставался вопрос Этапа 0: `dsh-api-remotes` перехватывает `user-questions/request` и в headless-режиме без owner-клиента может ждать бесконечно.

## Решение

### 1. Конфиг плагина

- `Config` — Schemastery-схема (`src/host/schema.ts`), peer `@deepseek-ai/schemastery`.
- `resolveHostConfig` (`src/host/config.ts`) строго проверяет: `tenantId` (изначально обязательный; с ADR 0009 по умолчанию `"personal"`) и абсолютный `policyPath` (с ADR 0009 по умолчанию `<DSH_HOME>/access-grants/policy.json`); опциональные абсолютный `dataDir`, `locale: "en" | "ru"` (по умолчанию `en`), `autoReloadPolicy` (`true`), `policyReloadIntervalMs` (2000), `allowPolicyEdit` (`true`), `workspaceRoots` (`[]`), `askGraceMs` (500), `expirySweepIntervalMs` (60000); неизвестные поля запрещены, явные невалидные значения по-прежнему отклоняются. Ошибка конфига прерывает загрузку плагина. Актуальные дефолты и подготовка родителя политики — `docs/adr/0009-bundle-packaging-and-defaults.md`.
- `dataDir` по умолчанию — `<DSH_HOME>/permission-grants/<tenantId>`.

### 2. Политика тенанта (`src/host/policy-manager.ts`)

- Читается только фиксированный `policyPath`; `save`/`reload` не принимают произвольные пути из wire.
- Проверка безопасности: абсолютный путь, запрет символических ссылок, `realpath` файла внутри разрешённого каталога (`dirname(policyPath)`), запрет нахождения внутри любых workspace roots (конфиг + `process.cwd()` + `cwd` живых сессий), проверка и лексического, и реального пути.
- Строгое декодирование UTF-8, лимит размера, `parsePolicyJson` и совпадение `tenantId`; `policyHash = sha256:<hex>` по каноническому JSON нормализованной политики.
- Ошибка первичной загрузки → политика `null`, режим fail-closed, ошибка в `snapshot` и аудите. Ошибка перезагрузки/сохранения → сохраняется последняя валидная политика, ошибка показывается в `snapshot` и аудите.
- Автоперезагрузка — `fs.watchFile` (опрос, без сторонних пакетов), ручная — owner-only Remote `reloadPolicy`. Сохранение — валидация, затем атомарная запись temp + rename (0600) в разрешённый каталог; при `allowPolicyEdit: false` запись запрещена.

### 3. Хранилище тенанта (`src/host/tenant-store.ts`)

- Один строгий версионированный файл `<dataDir>/state.json`: `version: 1`, `tenantId`, `metadata`, `sessions` (гранты по `sessionId`, настройки сессии). Неизвестные поля/битые записи/чужой тенант → `storage_corrupt`, fail-closed для всех решений.
- Все мутации, включая `revokeAll`, синхронные и сериализованы in-process transaction guard; запись атомарная (temp + fsync + rename, файл 0600, каталог 0700), с проверкой полной записи и лимитов размера/числа сессий до коммита. В памяти состояние обновляется только после успешной записи; ошибка записи переводит хранилище в fail-closed.
- `consumeGrantUse` проверяет статус и инкрементирует `usesUsed` в одной транзакции; `revokeGrant`/`revokeAll` идемпотентны; `cleanupExpired` удаляет `expired`/`exhausted` гранты (вызывается при старте и по таймеру); `"session"` TTL хранится с `expiresAt: null` и переживает resume. При загрузке/сохранении валидной политики `metadata.policyHash` обновляется для диагностики.
- Загрузка не доверяет файлу: каждый грант проверяется `validateGrantShape`, проверяются `tenantId`/`sessionId`, дубликаты id, форма настроек.

### 4. Рантайм и capability (`src/host/runtime.ts`, `src/host/capability.ts`)

- Идентичность берётся из `exec.agent.session.header`; отсутствие агента/заголовка, невалидные поля или неизвестный `origin` → deny `IDENTITY_UNAVAILABLE`. Lineage для субагентов строится синхронно из live-заголовков (`session/created`/`session/disposed` + `ctx.sessions`/`ctx.agents`), без асинхронного `sessionData.open`; неполная цепочка даёт `error_lineage_invalid` от ядра.
- Capability: `read`/`read_image` → `read`, `write`/`edit`/`apply_patch` → `write`, `glob`/`grep` → `read`, `bash` → `execute` (без разбора команд, `paths: []`), `web_search`/`web_fetch` → `network`; неизвестные инструменты — `unknown` и только явные `match.tools`-правила; из неизвестных аргументов извлекаются только общие поля путей. `apply_patch` разбирает заголовки файлов патча. Пути нормализуются; пути внутри `cwd` сессии передаются относительно (`src/app.ts`), пути вне — абсолютными; ошибки/выход из корня → deny.
- Эффективные `SessionSettings` для субагента берутся из ближайшей сессии lineage с копией `sessionId` текущей сессии; ошибки настроек валит ядро (`error_session_settings_invalid`).
- `dataDir` проверяется на нахождение внутри `workspaceRoots`/`process.cwd()` при загрузке плагина (иначе конфиг отклоняется до создания файлов), а на каждом вызове дополнительно проверяется, что политика и `dataDir` не находятся внутри `cwd` сессии (`POLICY_IN_WORKSPACE` / `STATE_IN_WORKSPACE`); политика читается из памяти менеджера, а не из workspace.

### 5. Pre-execute, approval, guard

- `tools/pre-execute`: ошибка/deny ядра → `deny`; `allow` (правило/дефолт/грант) → аудит и `next()`; `ask` → approval-поток; при ошибке аудита allow превращается в deny (`AUDIT_WRITE_FAILED`); исключение/ошибка `next()` после allow пишется в аудит как deny `ACCESS_GRANTS_INTERNAL`. Каждый отказ approval-потока пишет и `approval`, и итоговую запись `decision` с фактическим кодом отказа.
- Approval: только корневой агент; субагент получает deny `DELEGATED_CALLER` без карточки. Используется `ctx.userQuestions.ask` с generic-вопросом (без `intent.approval`, чтобы не зависеть от `always`/`remember`) и blocking-запросом без `wait`/`timeoutMs`. Варианты: «Запретить», «Разрешить один раз» и TTL-варианты только из `rule.grant.ttl`; тексты локализованы по `config.locale` (EN/RU). Время ответа (`answeredAt`), актуальная политика и её `policyHash` перечитываются после ожидания человека; выбор «один раз» создаёт одноразовый in-memory маркер на `callId` (TTL 60 с), TTL-выбор создаёт грант `scope: "call"`, `source: "approval"`, `maxUses = rule.grant.maxUses` по текущему правилу; ошибка сохранения/аудита откатывает грант и даёт deny. Ответ не из предложенных опций/ошибка/отмена → deny.
- Headless/без owner-клиента: если `typertGateway.hasLiveClient()` не подтверждает живой owner event stream, `ask` оборачивается AbortSignal с таймером `askGraceMs` (без `timeoutMs`/`wait` в запросе); при `askGraceMs === 0` такой `ask` отклоняется сразу без ожидания. Локальный answerer успевает ответить; зависший forwarded waterfall отменяется и даёт `APPROVAL_ABORTED`, а не ожидание вечно. `allow`-правила и валидные гранты работают в headless без answerer'а.
- `ctx.tools.guard()` — синхронная монотонная перепроверка: заново вычисляет решение по текущей политике/хранилищу; deny/ask без одноразового маркера/ошибка → строка отказа; `allow` по гранту атомарно списывает использование через `consumeGrantUse` (истечение/отзыв/исчерпание → deny), пишет аудит (`grant_used`); `allow` по правилу/дефолту не списывает грант; одноразовый маркер потребляется ровно один раз. Возвращается только `string | undefined` (0.2.2-совместимость, `src/compat/dsh.ts`).

### 6. Управляющий Remote и аудит

- Owner-only сервис `accessGrants` (`src/host/remote.ts`, `@Remote`, SRC fallback): `ping`, `snapshot`, `getPolicy`, `validatePolicy`, `savePolicy`, `reloadPolicy`, `issueGrant`, `revokeGrant`, `revokeAll`, `setSessionSettings`, `audit`. Для non-owner политика `remoteAccess` не регистрируется (gateway отвечает `remote-access/denied`), плюс `principalOf` проверка в каждом методе. Аргументы строго валидируются как plain JSON с точным набором полей; пути из wire не принимаются (сохранение только в сконфигурированный `policyPath`); `capability.paths` проходят нормализацию ядра.
- `issueGrant` (source `admin`, `issuedBy: owner`) проверяет правило `ask` + `grant`-блок, `validateGrantShape` и `checkGrantAgainstRule`; `maxUses <= rule.grant.maxUses`, `ttl` — из разрешённых, `scope` — из `scopes`. Предвыданные гранты работают в headless.
- Аудит — собственный append-only JSONL `<dataDir>/audit.jsonl` (`src/host/audit-log.ts`): решения (`decision`), `approval`, `grant_issued`, `grant_used`, `grant_revoked`, `grant_expired`, `policy_loaded`, `policy_error`, `settings_updated`, `storage_error`; стабильные английские коды; рекурсивное редактирование ключей секретов (`token`, `password`, `apiKey`, `authorization`, `cookie`, `secret`, `privateKey` и т.п.) и ограничение длины строк; запись не бросает наружу, ошибка фиксируется в `lastError`/`snapshot.errors.audit`; неспособность записать аудит не превращает allow в разрешение (deny/откат гранта).

## Рассмотренные альтернативы

- **Хранить состояние в нескольких файлах (grants/settings/meta отдельно).** Отклонено: атомарность между грантами и настройками сложнее; один строгий файл с транзакцией проще проверить и откатить.
- **Использовать `ctx.approval` для `ask`.** Отклонено: он поддерживает только `allowed-once`, а нам нужны TTL/варианты гранта и локализованная карточка; оставлен `ctx.userQuestions.ask` с generic-опциями.
- **Ждать `userQuestions.ask` без ограничения в headless.** Отклонено: `dsh-api-remotes` держит forwarded waterfall, пока нет owner-клиента; проверка `hasLiveClient()` + abort по `askGraceMs` даёт fail-closed без `timeoutMs`/`wait`.
- **Кэшировать решения/гранты между pre-execute и guard.** Отклонено: guard обязан перепроверять текущую политику/грант; между фазами хранится только одноразовый маркер одобрения «один раз» на `callId`.
- **Асинхронный `ctx.sessionData.open` в guard.** Невозможно (guard синхронный) и дорого на каждый вызов; используется синхронная карта заголовков + live lookup, неполная цепочка → deny.

## Последствия

- Stage 2 серверный контур полностью покрыт юнит-тестами (`test/host-*.test.mjs`, `test/compat.test.mjs`) и реальной композицией DSH `0.3.0-rc.4` (`npm run verify:dsh`): allow/deny/ask, гранты/отзыв, TTL/лимит, resume после перезапуска, субагенты/форк, настройки, owner-only Remote, headless, битая политика и политика в workspace.
- Одноразовые одобрения «один раз» не переживают перезапуск процесса (ожидаемо: это не грант); TTL-session-гранты переживают resume.
- `"session"` TTL не имеет автоматического события конца сессии в DSH (`session/disposed` происходит и при обычном закрытии/перезапуске, поэтому удаление по нему сломало бы приёмочный сценарий resume); грант живёт до отзыва/исчерпания/очистки (см. ADR 0004). Это сознательно зафиксировано как ограничение до появления отдельного признака завершения сессии в DSH.
- `sessionSettings` и `tightenings` наследуются субагентами от ближайшего предка с настройками; форки начинают с чистого листа.
- Stage 4 завершит `src/compat/` (полные адаптеры и контрактные тесты `0.2.2-rc.1`), документацию и укрепление (симлинки/гонки/фаззинг/права).
