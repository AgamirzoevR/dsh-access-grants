# ADR 0007 — Совместимость, укрепление и документация (Этап 4)

- **Статус:** принято
- **Дата:** 2026-12-23
- **Этап:** 4
- **Связанные документы:** `docs/SPEC.md` (разделы 2.9, 5 «Этап 4»), `docs/SPIKE.md`, `docs/COMPATIBILITY.md`, `docs/SECURITY.md`, `docs/AUDIT.md`, `docs/SBOM.md`, `docs/adr/0001`, `0005`, `0006`

## Контекст

Этапы 0–3 дали чистое ядро, хост-рантайм и Web UI на DSH `0.3.0-rc.4`. Осталось:

- завершить слой совместимости с `0.2.2-rc.1` без установки её пакетов (по исходникам тега и контрактным тестам), не вводя проверок строки версии;
- закрыть гонки/краевые случаи, выявленные при ревью этапов 2–3 (отмена подтверждения, symlink/TOCTOU, повреждённые/огромные файлы, права, параллельные вызовы);
- добавить гейты полноты локалей и клиентского бандла, усилить проверки зависимостей/запрещённых API;
- подготовить пользовательскую документацию EN/RU, материалы для СБ, SBOM и актуальный `AGENTS.md`.

Ограничение SPEC 1.6/7.1 остаётся: пакеты `0.2.2-rc.1` не скачивать и не устанавливать без явного разрешения пользователя.

## Решение

### 1. Слой совместимости (`src/compat/`)

- **Host (`src/compat/dsh.ts`)**: структурная feature detection без проверки версии:
  - `askBlockingQuestion` — blocking `userQuestions.ask` только с общими полями (`agent`, `questions`, `signal`), без `wait`/`timeoutMs`/`timeout`; отсутствие answerer'а → `NO_PROVIDER`.
  - `guardDenialString` — `guard` всегда возвращает только `string | undefined`, даже если 0.3 вернул `ToolGuardDenial { reason }`.
  - `hasLiveOwnerClient` — проверка `gateway.hasLiveClient() === true` с fail-closed при ошибке/отсутствии.
  - `classifyUserQuestionError` — единая классификация кодов обеих версий (`NO_PROVIDER`, `CALLER_NOT_LIVE`, `DELEGATED_CALLER`, `ASK_ABORTED`, `ASK_CANCELLED`, плюс 0.3-only `PROVIDER_ERROR`/`ASK_TIMED_OUT`, `graceExpired`/`signalAborted`).
  - `createColdHeaderLookup` — сначала `sessionData.open(id, { mode: 'read' })` (0.3), затем `sessionPersistence.stat(id)` (0.2.2); ошибки/неожиданная форма → `undefined` (fail closed). `createColdHeaderLookupFromContext` резолвит имена сервисов внутри `src/compat/dsh.ts`, чтобы версионные имена не утекали в остальной код. Используется в `preExecute` для дочитывания недостающих предков субагента (с перечитыванием часов после async lookup) и кэшируется в отдельном ограниченном кэше cold-заголовков, чтобы синхронный `guard` видел ту же Lineage, а `workspaceRootsProvider` не разрастался; ошибки/неполная цепочка по-прежнему дают deny ядра.
- **Client (`src/compat/client.ts`)**: структурные типы `LocaleSnapshotLike`, `ClientLocaleApi`, `ClientSlotsApi`, `SlotRegistrationLike`, `ClientRemoteApi`; feature-detected helper'ы:
  - `resolveUiLocale` — `ctx.locale.getLocale()?.active` → `'ru'`/`'en'` с fallback на `'en'`;
  - `registerLocaleDictionaries` — 2-аргументная форма `register(ns, { en, ru })`, fallback на 3-аргументную per-locale форму;
  - `registerSlot` — `slots.inject` при наличии, иначе прямой `register`;
  - `mountClientRemote` — проверка `$mount` и disposer, любые ошибки (отсутствие метода, reject, невалидный disposer) → код `remote_unavailable`.
- **Бандл/манифест**: lazy-CJS обёртка остаётся `{ id, factory }` без `meta`/`deps`/`provides` (совместима с 0.2.2 и 0.3); baseline-модули React (`react`, `react/jsx-runtime`, `react-dom`, `react-dom/client`) не перечисляются в `dsh.client.external`; `check:client-bundle` проверяет это на собранном `lib/client.js`.
- **`0.2.2-rc.1`**: реальный e2e не проводится (пакеты не устанавливались); проверка по исходникам тега `dsh-v0.2.2-rc.1` и контрактные тесты обеих версий (`test/compat-host.test.mjs`, `test/compat-client.test.mjs`). Ограничение и матрица — в `docs/COMPATIBILITY.md`.

### 2. Укрепление

- **Гонка отмены подтверждения**: после `await userQuestions.ask` проверяется `controller.signal.aborted || exec.signal?.aborted`; поздний allow-ответ после grace-таймаута или отмены вызова даёт `APPROVAL_ABORTED`, маркер/грант не создаются. TTL-ответ после смены политики перепроверяется по актуальному правилу (уже было в Этапе 2; покрыто новым тестом).
- **Идентичность**: `SessionHeader` проверяет `parentSession` как валидный session id, `cwd` — абсолютный путь (`/`, диск `X:\`/`X:/` или UNC `\\server\share`, без drive-relative `\foo`) с ограничением длины, `agentPreset` — с ограничением длины/контрольных символов; иначе `IDENTITY_UNAVAILABLE`.
- **Workspace/state**: `STATE_IN_WORKSPACE` срабатывает при пересечении `dataDir` и `cwd` в любую сторону (лексически и через realpath), а не только когда state внутри cwd.
- **Файловая безопасность (`src/host/file-safety.ts`)**: чтение политики/состояния/аудита через `lstat` → отказ symlink/не-файла → размерный лимит → `openSync` с `O_NOFOLLOW` (где поддерживается) → `fstat` → чтение из дескриптора; строгий UTF-8 для состояния и аудита. `writeAtomicFile` отказывается заменять symlink-цель, проверяет её до и перед `rename`, выставляет `0700` каталогу при `ensureDir`.
- **Хранилище**: `dataDir` не может быть symlink/не-каталогом; symlink `state.json` отклоняется и при загрузке, и при последующей записи; повреждённый/огромный/враждебный/невалидный UTF-8 state → `storage_corrupt` fail closed.
- **Аудит**: каталог аудита обязан быть обычным каталогом (symlink отклоняется до записи/чтения), запись открывается с `O_NOFOLLOW` + `fstat`-проверкой; чтение использует symlink-устойчивый `readRegularFileSync`, отвергает symlink, невалидный UTF-8 и >16 MiB; каталог/файл получают `0700`/`0600` на POSIX (best effort).
- **Параллельные вызовы/гонки**: `guard` синхронно перепроверяет и атомарно списывает использование; параллельные вызовы не превышают `maxUses`; истечение TTL/отзыв между `preExecute` и `guard` дают deny без списания; одноразовый маркер потребляется ровно один раз.
- **Тесты/фаззинг**: добавлены hardening-тесты политики/состояния/аудита/рантайма, фаззинг `parsePolicyJson`, `evaluate` на враждебных входах, тесты `parseDurationMs`/формы гранта, проверки прав файлов на POSIX (на Windows — пропуск/ best effort).

### 3. Гейты и документация

- Новые гейты: `npm run check:locale` (`scripts/check-locale.mjs`: паритет EN/RU, непустые строки, одинаковые `{placeholders}`, литеральные ключи `t('...')`, `locale/*.json` meta) и `npm run check:client-bundle` (`scripts/check-client-bundle.mjs`: lazy-CJS обёртка, только baseline `require`, запрет 0.3-only опций/сторонних external, запрещённые браузерные API). Оба включены в `npm run check`.
- Усилены `check:zero-deps` (запрет `optionalDependencies`/bundled-зависимостей, peer только `@deepseek-ai/*`/`react`/`react-dom`, devDependencies только из согласованного набора) и `check:banned-apis` (дополнительные модули `cluster`/`inspector`/`module`/`repl`/`trace_events`/`wasi`, `WebTransport`/`RTCPeerConnection`, маскирование шаблонов с сохранением `${...}`-выражений, `Function(` без negative-lookbehind на точку).
- Документация: `README.md` (RU) и `README.en.md` (EN) — установка, конфиг, примеры политик, сценарии, ограничения, безопасность; `docs/SECURITY.md` (EN/RU), `docs/COMPATIBILITY.md` (EN/RU), `docs/AUDIT.md` (EN/RU), `docs/SBOM.md` + `docs/sbom.cdx.json`; актуализированы `AGENTS.md`, `package.json.files`.
- `docs/SPEC.md` и `docs/PROGRESS.md` остаются локальными (не коммитятся).

## Рассмотренные альтернативы

- **Проверять версию DSH строкой/полем `ctx.version`.** Отклонено: версии могут не совпадать с фактическим набором API, а структурная feature detection уже работает в обеих целевых версиях и переживает патчи.
- **Скачать `0.2.2-rc.1` и прогнать e2e.** Отклонено на этом этапе: запрещено ограничением SPEC/пользователя без явного разрешения; ограничение явно описано в `docs/COMPATIBILITY.md`.
- **Работать с cold-сессиями только в памяти.** Отклонено как единственный вариант: адаптер `createColdHeaderLookup` дочитывает предков в `preExecute` (асинхронно), а синхронный `guard` использует кэш; при ошибке — fail closed. Это не меняет синхронную природу guard.
- **Добавить `dsh.bundle.patch` для авто-активации строки.** Отклонено: обязательные `tenantId`/`policyPath` нельзя задать осмысленным default; установка описана через `dsh plugin add` + ручную строку `cordis.patch.yml` с конфигом владельца (как в harness).
- **Пропускать `meta`/`deps`/`provides` в клиентском бандле.** Отклонено: обёртка `{ id, factory }` общая для 0.2.2/0.3 и проверяется гейтом.

## Последствия

- `src/compat/` — единственное место с различиями версий; host/клиент используют его адаптеры.
- `0.2.2-rc.1` имеет честный статус «по исходникам + контрактные тесты, без реального e2e»; для закрытия нужно отдельное разрешение и окружение.
- Гейты `check:locale`/`check:client-bundle` защищают от расхождения словарей и появления сторонних require в клиентском бандле; `npm run check` стал строже.
- Материалы для СБ готовы: `docs/SECURITY.md`, `docs/SBOM.md`, `docs/sbom.cdx.json`, перечень файлов/зависимостей и команды проверки.
- Сохранены известные ограничения Этапа 3 (DOM-мост Settings, `useNow`, локальные подписи, `"session"` TTL, headless grace) и описаны в `docs/SECURITY.md`/`docs/COMPATIBILITY.md`.
