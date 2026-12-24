# ADR 0009 — Bundle-упаковка и дефолты конфигурации для установки «в 1 клик»

- **Статус:** принято
- **Дата:** 2026-12-24
- **Задача:** установка через DSH Plugins UI → «Установить сторонний плагин» → «Пользовательский адрес» без ручной правки `cordis.patch.yml`
- **Связанные документы:** `docs/PUBLISHING.md`, `docs/SECURITY.md`, `docs/COMPATIBILITY.md`, `docs/adr/0001-build-and-plugin-shape.md`, `docs/adr/0005-host-runtime-and-storage.md`

## Контекст

DSH `installBundle` и Plugins UI принимают только bundle-пакеты: пакет без `dsh.bundle.patch` устанавливается как обычная зависимость (`not-bundle`) и не активируется. Ранее `dsh-access-grants` требовал ручной `cordis.patch.yml` и обязательных `tenantId`/`policyPath`; после установки плагин не мог сохранить первую политику, если родительский каталог `policyPath` не существовал (`policy.parent_missing`). Требовалось сохранить fail-closed поведение, owner-only управление, защиту от путей в workspace и ноль runtime-зависимостей.

## Решение

### 1. Bundle-манифест и патч

- В корне пакета добавлен `cordis.patch.yml`:
  - одна `- insert:`-строка `id: access-grants`, `name: dsh-access-grants`;
  - без `config`: все значения берутся из дефолтов `Config`/`resolveHostConfig`;
  - строка не переопределяет `conversation.input.permission` и другие встроенные строки.
- `package.json`: `dsh.manifestVersion: 1`, `dsh.bundle.patch: "./cordis.patch.yml"`, сохранён `dsh.client`; `cordis.patch.yml` добавлен в `files`. Версия поднята до `0.1.0` (первый публикуемый bundle-релиз; `0.1.1` — исправление запуска DSH Desktop из предка `DSH_HOME`), `prepack` запускает `npm run build`, чтобы `npm pack`/`npm publish` всегда включали собранный `lib/`.
- Tarball содержит `lib/`, `locale/`, `cordis.patch.yml`, README и выбранную документацию; `src/`, `test/`, `scripts/` и локальные `docs/SPEC.md`/`docs/PROGRESS.md`/`docs/plans/` в него не попадают (`scripts/check-pack.mjs`, тест `bundle-packaging.test.mjs`).
- Install/postinstall-скриптов нет: установка не выполняет код пакета на этапе pnpm.

### 2. Дефолты конфигурации

- `tenantId` по умолчанию `"personal"`; явно заданное значение валидируется по прежним правилам.
- `policyPath` по умолчанию `<DSH_HOME>/access-grants/policy.json`; явно заданный путь обязан быть абсолютным, без control-символов; невалидные типы/пути отклоняются.
- `dataDir` по-прежнему по умолчанию `<DSH_HOME>/permission-grants/<tenantId>`.
- `DSH_HOME` берётся из окружения (`DSH_HOME`, относительный путь резолвится от cwd), иначе `~/.dsh`.
- Неизвестные поля и неверные типы по-прежнему валят загрузку плагина; схема Schemastery отражает необязательность `tenantId`/`policyPath`.

### 3. Первый запуск и политика

- `PolicyManager.ensureParentDirectory()` вызывается при старте (если `allowPolicyEdit !== false`) до `loadInitial()`:
  - проверяет, что путь политики и его realpath не попадают в workspace roots;
  - создаёт отсутствующие компоненты по одному ниже канонического существующего предка (без рекурсивного `mkdir` сквозь symlink-родителя) с режимом `0700` (best effort на Windows), после каждого шага проверяет `lstat`: это каталог, не symlink;
  - существующий symlink-каталог или не-каталог отклоняет (`policy.symlink` / `policy.path_invalid`); чтение/сохранение также отклоняют symlink/не-каталог родителя; существующий обычный каталог не меняет;
  - никогда не создаёт файл политики.
- **Стартовая политика не создаётся автоматически**: нет скрытых `allow`. До сохранения владельцем корректной политики плагин остаётся в fail-closed состоянии (`policy=null`, вызовы инструментов → `POLICY_UNAVAILABLE`, ошибка в snapshot/аудите). Владелец открывает Settings → «Права доступа», редактирует политику в визуальной форме (или вставляет JSON на вкладке «JSON») с `"tenantId": "personal"` и сохраняет её; `savePolicy` пишет в дефолтный путь, родитель которого уже создан.
- Защита `POLICY_IN_WORKSPACE` / `STATE_IN_WORKSPACE` и проверки в `apply` (`dataDir` внутри workspace → отказ загрузки) не ослаблены. Если `DSH_HOME` совпадает с workspace или вложен в него, дефолтные пути попадают в workspace и отклоняются существующими проверками (fail closed). Если `DSH_HOME` находится строго внутри `process.cwd()` (типичный случай DSH Desktop, запущенного из домашнего каталога), `process.cwd()` не добавляется в статические workspace roots для дефолтных путей под `DSH_HOME`; явные `workspaceRoots` и `cwd` живых сессий по-прежнему проверяются. При отсутствии файла политики редактор Settings предзаполняется клиентским черновиком `defaultAction: "deny"` в визуальной форме (вкладка «Правила», предупреждение `firstRunDraft`, не сохраняется автоматически), чтобы владелец мог сразу сохранить безопасную стартовую политику.

## Последствия и ограничения

- Установка через Plugins UI по npm-имени или tarball-адресу активирует плагин без ручного конфига; для кастомных путей/tenant достаточно переопределить строку `access-grants` в `cordis.patch.yml` профиля (поздний слой заменяет `config` целиком).
- Публикация в npm/GitHub Release и `git push` выполняются только с явного разрешения владельца; инструкция — `docs/PUBLISHING.md`.
- e2e на `0.2.2-rc.1` по-прежнему не выполнялся (пакеты не скачивались); `dsh.bundle.patch` присутствует в обоих поколениях DSH по исходникам тега, но реальная установка проверена только на локальном `0.3.0-rc.5`.
- Первый запуск без политики намеренно блокирует все инструменты до действия владельца; это UX-компромисс в пользу fail-closed и отсутствия неявных разрешений.
