# AGENTS.md — dsh-access-grants

Плагин для DeepSeek Harness (DSH): тонкогранулярные проверяемые права доступа к вызовам инструментов в сессиях. Ноль сторонних runtime-зависимостей, политики только в JSON, fail closed, управление только владельцем.

## Источники истины

- `docs/SPEC.md` — спецификация, чек-листы и критерии приёмки этапов. Перед работой прочитай раздел 0 «Точка входа для новой сессии», раздел 5 «Этапы» и отчёт по текущему этапу; там же требования безопасности и сценарии приёмки (Приложение A).
- `docs/PROGRESS.md` — статус этапов, отчёты и открытые вопросы. Обновляй его на диске в конце этапа.
- `docs/SPIKE.md` — проверенные контракты DSH `0.3.0-rc.4` и `0.2.2-rc.1`, результаты runtime-spike и известные ограничения.
- `docs/adr/` — принятые решения. Сборка и форма плагина: `docs/adr/0001-build-and-plugin-shape.md`.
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

- `src/index.ts` — host entry: function-plugin (`name`, `inject`, `apply`; без default export), owner-only Remote-сервис `accessGrants` (`TypertRemoteService` + `@Remote`, на Этапе 0 через SRC fallback), `tools/pre-execute`, `tools.guard`, `ctx.userQuestions.ask`, `settings.configure({ auto: false })`.
- `src/client/index.ts` — browser entry (lazy-CJS): словари `en`/`ru`, header-chip в `conversation.session.header.actions`, страница в `settings.section`, ручной strict Remote-contribution для `ctx.remote.$mount`.
- `src/identity.ts` — чистые функции идентичности агента (`origin === 'subagent'`, цепочка `parentSession`, защита от циклов и лимит предков).
- `src/core/`, `src/host/`, `src/compat/` появятся на Этапах 1–4 (см. `docs/SPEC.md`, раздел 3).

## Команды

- `npm run check` — полный гейт: `typecheck` + `test` + `build` + `check:zero-deps` + `check:banned-apis`.
- `npm run typecheck` / `npm test` / `npm run build` / `npm run clean`.
- `npm run check:zero-deps` / `npm run check:banned-apis`.
- `npm run verify:dsh` — реальная композиция на локальном DSH `0.3.0-rc.4` (требует `npm run build`; путь к CLI переопределяется `DSH_CLI`, по умолчанию `C:\Users\user\AppData\Local\Programs\DeepSeek Harness\resources\runtime\cli\bin\dsh.cmd`).
- Тесты — `node --test test/*.test.mjs`; чистые TS-модули можно импортировать из `test/*.test.mjs` напрямую (Node 24+ type stripping).

## Грабли и известные ограничения

- В headless-проверке `dsh-api-remotes` перехватывает `approval/request` и `user-questions/request` раньше локального ответчика; тестовый драйвер регистрирует свои listeners с `{ global: true, prepend: true }`. Для Этапа 2 — открытый вопрос: как хост-рантайм ведёт себя без Web UI/answerer'а (fail closed, не ждать вечно). См. `docs/SPIKE.md`.
- E2E на `0.2.2-rc.1` отложен: пакеты не скачивались, совместимость подтверждена по исходникам тега; см. `docs/SPIKE.md` раздел 3.
- Клиентский код не должен обращаться к `ctx.remote.<namespace>` для namespace, который монтирует сам: нужен статический `inject` (`remote.<namespace>`), иначе Cordis падает; используйте `ctx.get('remote.<namespace>')` после `$mount`.
