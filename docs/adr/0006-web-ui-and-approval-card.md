# ADR 0006 — Web UI, approval-карточка, Remote-contribution и переход в Settings (Этап 3)

- **Статус:** принято
- **Дата:** 2026-12-23
- **Этап:** 3
- **Связанные документы:** `docs/SPEC.md` (разделы 1.2–1.5, 2.4–2.8, 2.9, 5 «Этап 3», Приложение A), `docs/SPIKE.md`, `docs/adr/0001-build-and-plugin-shape.md`, `docs/adr/0005-host-runtime-and-storage.md`

## Контекст

Этап 2 дал owner-only Remote-сервис `accessGrants` и хост-рантайм approval через generic `ctx.userQuestions.ask`. На Этапе 3 нужно:

- показать в шапке сессии индикатор «Права: N» / «Access: N» с панелью активных грантов, отзывом и настройками сессии;
- дать страницу Settings → «Права доступа» с JSON-редактором политики, профилями, таблицей грантов и аудитом;
- заменить штатную generic-карточку `userQuestions` на карточку с вариантами гранта («Запретить / один раз / 15 минут / до конца сессии»), передающая выбранный вариант без изменения протокола ответа;
- работать на EN/RU, не добавлять runtime-зависимостей, не трогать штатный `conversation.input.permission` и сохранить совместимость с `0.2.2-rc.1`/`0.3.0-rc.4`.

В `0.2.2-rc.1` и `0.3.0-rc.4` есть слоты `conversation.session.header.actions`, `settings.section`, `conversation.composer` (chain), стандартный хук `useSessions`, `ctx.locale.register` и owner-only Remote. Штатный `intent.approval` поддерживает только пару approve/reject (+ remember), поэтому 4 варианта гранта в него не помещаются.

## Решение

### 1. Клиентский плагин, словари и стили

- Browser entry `src/client/index.ts` — function-plugin с именованными `name`, `inject = ['slots', 'locale', 'remote']`, `apply`. Сборка — `src/client/index.ts` → `lib/client.js` в lazy-CJS обёртке `window.__ModuleLoader__.load` (ADR 0001); TSX собирается esbuild с `jsx: automatic`, React/ReactDOM (`createPortal`) остаются external и берутся из оболочки DSH (`peerDependencies`: `react` и `react-dom`). Возвращённый `ctx.remote.$mount` disposer регистрируется через `ctx.effect`.
- Словари `en`/`ru` лежат в `src/client/locales.ts` и регистрируются через `ctx.effect(() => ctx.locale.register('access-grants', { en, ru }))`. Используется untyped-форма (без `declare module`), чтобы не зависеть от различий путей augmentation между `0.2.2` и `0.3.0`. Тест `client-locales.test.mjs` проверяет паритет ключей/плейсхолдеров и покрытие всех кодов валидации политики/настроек и host-ошибок.
- Активная локаль UI определяется через `ctx.locale.getLocale().active` (`ru*` → `ru`, иначе `en`); тексты и даты (`Intl.DateTimeFormat`) пересчитываются при смене языка. Язык интерфейса не привязан к `config.locale` хоста: host-подписи остаются в метаданных вопроса/аудита, а клиентские поверхности локализуются из кодов (`kind`/`ttl`, коды ошибок, статусы, действия). Ключи схемы, коды решений (`APPROVAL_DENIED`, `rule_deny`, …) и идентификаторы остаются английскими.
- Стили инжектируются изолированным `<style id="dsh-access-grants-client-styles">` через `document.head` с DSH CSS-переменными и нейтральными fallback'ами; сторонних stylesheet/пакетов нет.
- `src/shared/approval.ts` — единственный общий контракт между host и client для метаданных approval-вопроса (без Node/DSH/DOM).

### 2. Remote-contribution

- Host не публикует `./typert`, поэтому gateway использует SRC fallback для host-методов. Клиент не принимает SRC-дескрипторы и монтирует ручной strict `TypertRemoteContribution` (`src/client/remote.ts`) через `ctx.remote.$mount(...)`.
- `REMOTE_METHODS` перечисляет все 11 owner-only методов (`ping`, `snapshot`, `getPolicy`, `validatePolicy`, `savePolicy`, `reloadPolicy`, `issueGrant`, `revokeGrant`, `revokeAll`, `setSessionSettings`, `audit`); для методов с аргументом wire-имя — `request`. `test/client-remote.test.mjs` парсит `@Remote`-методы `src/host/remote.ts` и сверяет имена, порядок арности и wire-поля, чтобы контракт не разошёлся.
- Namespace, который плагин монтирует сам, читается через `ctx.get('remote.accessGrants')` после `$mount` (статический `inject` дал бы циклическую зависимость Cordis; см. ADR 0001/SPIKE).
- `AccessGrantsClient` (`src/client/store.ts`) — единственная точка доступа UI к Remote: проверяет форму ответа (`validSnapshot` и т.п.), превращает ошибки в `ClientRemoteError`, кэширует snapshot по `sessionId` для `useSyncExternalStore`, сохраняет последний успешный snapshot при ошибке обновления и предоставляет `refreshSessionSoon` для обновления после approval. Любая ошибка/неожиданный ответ показываются как ошибка, а не как разрешение (fail closed).

### 3. Header chip и панель

- Регистрация в `conversation.session.header.actions` (`list`, `scope: session`, `id: access-grants`, `order: 50`). Кнопка содержит `data-access-grants="header-chip"`, `data-state="empty|active|expiring"`, `aria-label`, `aria-haspopup="dialog"`, `aria-expanded`, `aria-controls`; состояния: нет грантов, есть активные, скоро истекают (`expiresAt - now <= 5 мин` или остаток использований `<= 1`). Текст/подписи — EN/RU.
- Панель рендерится порталом в `document.body` (`role="dialog"`, `aria-label`, Escape/клик-вне закрывают, позиционирование по кнопке через `getBoundingClientRect`), чтобы не обрезаться шапкой/композером. В панели: активные гранты (capability, пути, scope, TTL, срок/остаток, источник, кто/когда выдал, статус), отзыв одного, «Отозвать все», настройки сессии (профиль и ужесточения только строже действия правила; для `deny`-правил вариантов ужесточения нет), переход в Settings.
- Время для активных/истекающих состояний: `useNow` обновляется по таймеру (5 с) и дополнительно читает `Date.now()` на рендере (`Math.max(now, Date.now())`). Это нужно, чтобы свежий грант с `issuedAt` в момент ответа не считался «ещё не действующим» из-за отставшего тика; чистая проверка `grantIsActiveAt` по-прежнему fail-closed (`now < issuedAt` → неактивен).
- После ответа в approval-карточке `refreshSessionSoon` делает два отложенных обновления snapshot (150 мс и 700 мс), поэтому chip/панель показывают выданный грант без перезагрузки страницы; при ошибке refresh сохраняется предыдущий snapshot и показывается ошибка.
- Ссылка «Открыть настройки» вызывает DOM-мост `src/client/actions.ts`: ищет видимую модалку `[data-shortcut-modal="settings"]` (или открывает её штатным trigger/меню аккаунта DSH) и кликает пункт навигации по локализованной подписи секции. Публичного клиентского API «открыть секцию» в DSH нет; изменение DOM-контракта деградирует мягко — пользователь по-прежнему может открыть Settings вручную, панель закрывается. Это осознанная совместимая точка риска, покрытая e2e.

### 4. Settings-страница

- Слот `settings.section` (`list`, `scope: root`, `id: access-grants`, `order: 100`, `label: () => t('settings.nav')`). Host по-прежнему вызывает `settings.configure({ auto: false }, ctx.fiber)`, чтобы DSH не генерировал авто-форму (ADR 0005).
- `SettingsPage` загружает snapshot/policy через owner-only Remote. Редактор политики: строгий JSON-текст, кнопки Validate / Save / Reload вызывают серверные `validatePolicy` / `savePolicy` / `reloadPolicy`; ошибки показываются локализованно по кодам (`localizeIssue`/`localizePolicyError`) с путём поля в `IssueList` (без дублирования текста/путей), несохранённые изменения помечаются баннером и `beforeunload`, Reload при dirty спрашивает подтверждение. При ошибке валидации/сохранения/перезагрузки показывается предупреждение, что продолжает действовать предыдущая валидная политика; сервер сохраняет её и пишет аудит. Путь записи задан только конфигом хоста; UI не передаёт пути. Уведомления/ошибки хранятся в state как ключи/коды/сырые ошибки и локализуются на рендере, поэтому смена языка обновляет и уже показанные сообщения.
- Профили сессий отображаются таблицей из политики. Таблица грантов выбирает сессию из `useSessions` (стандартный глобальный prop слота в обеих целевых версиях, нормализуется `normalizeSessionOptions` по `byId`/`displayTitle`/`retainedBy.mainView`), с fallback на `sessions.list` (`getSnapshot/subscribe`) через `createSessionListSource`. Аудит читается через `audit` и показывает локализованные типы/действия и компактные детали; коды остаются английскими. Отзыв гранта доступен из таблицы.
- Все изменения инициируются только явными действиями владельца; модель/инструменты не имеют доступа к этим слотам и Remote-методам.

### 5. Approval-карточка и совместимость

- Host сохраняет вызов `ctx.userQuestions.ask` с blocking generic-вопросом без `intent.approval`, `wait` и `timeout` (как в ADR 0005). В элемент вопроса добавляется plugin-owned JSON-safe поле `accessGrantsApproval` (контракт `src/shared/approval.ts`): `version: 1`, `kind: 'access-grants-approval'`, `tool`, `effect`, `paths`, `ruleId`, `options: [{ kind: 'deny' | 'once' | 'ttl', ttl?, label }]`, где `label` — точная подпись опции, которую host ожидает в `answers[].selected`.
- Клиент регистрирует запись в chain-слот `conversation.composer` с `priority: -100` и чистым `select` (`src/client/approval-select.ts`, без React — покрыт юнит-тестом), который матчит только `pendingInteraction` с `kind: 'question'` (обязательно), ровно одним вопросом `id: 'access-grants:approval'`, валидными метаданными и точным совпадением предложенных option labels с метаданными. Любой другой вопрос/approval (включая чужие плагины) возвращает `null` — рендерится штатная карточка DSH. Если метаданные отсутствуют/повреждены/не совпадают с `options`, наша запись тоже возвращает `null`, и вопрос обрабатывает штатная generic-карточка (fallback; host всё равно строго проверяет ответ). В `0.2.2-rc.1` неизвестное поле вопроса должно так же доезжать до клиента (передача вопроса в waterfall без фильтрации подтверждена по исходникам; см. `docs/SPIKE.md`); если версия его отбросит, сработает тот же fallback без поломки approval-потока.
- Карточка показывает локализованные EN/RU заголовок, правило, эффект, пути и варианты (deny / once / ttl с `formatTtl`; `session` → «до конца сессии»), по умолчанию выбран безопасный `once`. Радио-выбор и основная кнопка отправляют точный `hostLabel` в `answers: [{ id: 'access-grants:approval', selected: [hostLabel] }]`; «Запретить» отправляет deny-вариант. Закрытие/`Escape` вызывают `pending.dismiss()`, что для blocking-вопроса без `callId` даёт `ASK_CANCELLED` → host fail-closed `APPROVAL_ABORTED`; выбор «Запретить» → `APPROVAL_DENIED`. Ошибка отправки показывается в карточке и не подразумевает разрешение. Ответ «один раз» не создаёт грант (одноразовый маркер в host), TTL-ответы создают грант в рамках правила; после ответа карточка инициирует `refreshSessionSoon`.
- Штатный `conversation.input.permission` («Запись в рабочей области» / «Workspace Write») не заменяется и не изменяется: плагин не регистрирует этот слот и не трогает permission-пресеты. Проверено переключением пресета в реальном UI.

### 6. Проверка

- Юнит/контрактные тесты: `test/client-locales.test.mjs` (включая host-коды), `client-model.test.mjs`, `client-remote.test.mjs`, `client-store.test.mjs` (нормализация списка сессий, fallback и негативные проверки ответов/гонок refresh), `client-approval-select.test.mjs` (fallback чужих/неразмеченных вопросов), `test/host-runtime.test.mjs` (метаданные/ASK_CANCELLED).
- Ручной/e2e harness `scripts/ui-harness.mjs` + `test/fixtures/ui-driver.mjs` поднимает изолированный профиль DSH `0.3.0-rc.4` с реальным Web UI и драйвером (`controller-create`, `append-turn`, `call`, `remote`), результат — `current.json`/`report.json`; `npm run ui:harness` (после `npm run build`).
- В браузере (`browser`) проверены: выдача гранта через карточку (RU/EN), обновление chip/панели, повторный вызов без карточки, отзыв одного/всех, отказ/отмена (`APPROVAL_DENIED`/`APPROVAL_ABORTED`), настройки сессии (сохранение/сброс), смена языка EN/RU на всех поверхностях, валидация/сохранение/перезагрузка политики при ошибках и сохранении старой политики, перезагрузка страницы с сохранением гранта, expiring-soon и истечение TTL, штатный переключатель permission, отсутствие ошибок в консоли.

## Рассмотренные альтернативы

- **Свой answerer на `user-questions/request` вместо `userQuestions.ask` из pre-execute.** Отклонено на Этапе 2/3: `ask` из pre-execute работает в обеих целевых композициях, а собственная карточка через `conversation.composer` + metadata сохраняет штатный протокол ответа и fallback DSH.
- **Использовать `intent: 'approval'` и пару approve/reject/remember.** Отклонено: не выражает TTL-варианты гранта и различается между `0.2.2` (`always`) и `0.3.0` (`remember`).
- **Генерировать Typert `./typert`/`./remote`.** Отклонено на Этапе 3: требует генератора/пакетов DSH; ручной strict contribution синхронизируется тестом и покрывает все 11 методов. Возврат к генерации — возможное укрепление Этапа 4.
- **Свой публичный API/сервис для открытия Settings.** В DSH нет публичного метода открыть секцию; добавление своего UI-роутинга дублировало бы shell. DOM-мост через штатный trigger/меню с мягкой деградацией — минимальный совместимый вариант.
- **Привязать язык UI к `config.locale` хоста.** Отклонено: DSH уже имеет переключатель языка в Settings → General; клиентские словари должны следовать активной локали DSH, а host `config.locale` остаётся языком серверных текстов/аудита/подписей по умолчанию.

## Последствия

- Client-бандл остаётся без сторонних runtime-зависимостей (React/ReactDOM — baseline оболочки DSH); `check:zero-deps`/`check:banned-apis` покрывают `src/client/**` и `src/shared/**`.
- Метаданные `accessGrantsApproval` — plugin-owned расширение generic `AskUserQuestionItem`; DSH `0.3.0-rc.4` прокидывает его без изменений. Для `0.2.2-rc.1` e2e отложен (ADR 0001/SPIKE); при отбрасывании поля сработает штатная карточка.
- `actions.ts` зависит от DOM-разметки модалки Settings (`[data-shortcut-modal="settings"]`, `nav button`, localized label) и маркеров триггера меню аккаунта (`data-signed-out`/`data-collapsed`); глобальный fallback на произвольное меню убран. При изменении DSH секция остаётся доступна вручную, это проверяется в Stage 4 при актуализации совместимости.
- Предупреждение о несохранённых изменениях политики — баннер + `beforeunload`; DSH не даёт плагину перехватить переключение секции Settings/закрытие модалки (SPA-размонтирование), поэтому при уходе без перезагрузки страницы несохранённый текст может быть потерян по решению пользователя. Для сохранения нужно нажать Save/Reload.
- `refreshSessionSoon` использует два таймера; при медленном host обновление может прийти позже, но не ломает состояние (последний успешный snapshot сохраняется, ошибка показывается).
- Язык UI переключается без перезапуска DSH; host `config.locale` по-прежнему задаёт язык серверных approval-подписей в метаданных/аудите, поэтому после смены языка UI карточка локализует option-подписи по `kind`/`ttl`, а host получает исходные `hostLabel`.
- Ручное e2e-покрытие требует локальной установки DSH `0.3.0-rc.4` и `npm run build`; CI-гейт остаётся `npm run check` + `npm run verify:dsh`.
