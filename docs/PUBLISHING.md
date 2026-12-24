# dsh-access-grants — Publishing and One-Click Install

## English

### 1. Recommended channel: npm registry

1. Run the full local gates from the repository root:

   ```sh
   npm ci
   npm run check          # includes build, tests, pack composition check
   npm run verify:dsh     # existing real DSH host composition (23 checks)
   npm run verify:install # tarball bundle install into isolated DSH profile
   ```

2. Confirm the package metadata before publishing: `package.json` has the intended `version` (currently `"0.1.1"`), `dsh.manifestVersion: 1`, `dsh.bundle.patch: "./cordis.patch.yml"`, `dsh.client`, and `files` includes `lib`, `locale`, `cordis.patch.yml`, docs and READMEs. `prepack` runs `npm run build`, so the published tarball contains built `lib/`; there are no `install`/`postinstall` scripts.

3. Inspect the tarball without publishing:

   ```sh
   npm pack --dry-run
   npm pack
   npm run check:pack
   ```

4. Publish **only after explicit owner permission/token approval**:

   ```sh
   npm publish --access public
   ```

   The package is unscoped (`dsh-access-grants`), has zero runtime dependencies and five peer dependencies supplied by DSH. Do not run `npm publish`, `git push`, tags or PRs from an automated session without explicit user confirmation.

5. In DSH Web UI the user installs it in one click: **Plugins → Add plugin → Install third-party plugin → Custom address** (the package name/address field), and enters either:

   - `dsh-access-grants` (latest published version), or
   - `dsh-access-grants@0.1.1` (pinned exact version).

   DSH runs `installBundle` through pnpm, sees `dsh.bundle.patch`, adds `dsh-access-grants` to `dsh.profile.bundles`, and inserts the `access-grants` row from `cordis.patch.yml` automatically (the dialog may offer **Enable now** after installation). No manual `cordis.patch.yml` edit is required. The same field accepts a local `.tgz` path or URL (verified on `0.3.0-rc.5`).

### 2. Alternative channel: GitHub Release tarball

1. Create the tarball with `npm pack` (runs `prepack` → build) and attach `dsh-access-grants-0.1.1.tgz` to a GitHub Release.
2. Users can install it with **Plugins → Add plugin → Install third-party plugin → Custom address** using the release `.tgz` URL (or the local path to the downloaded file), or from the CLI:

   ```sh
   dsh plugin --profile personal add ./dsh-access-grants-0.1.1.tgz
   ```

3. For a source checkout run `npm ci && npm run build` first, then `dsh plugin --profile personal add C:/path/to/dsh-access-grants` (the package is a bundle, so activation is automatic). The tarball channel avoids pnpm running any build scripts.

### 3. First launch after install

Defaults require no configuration: `tenantId: "personal"`, `policyPath: <DSH_HOME>/access-grants/policy.json`, `dataDir: <DSH_HOME>/permission-grants/<tenantId>`. At startup, when policy editing is enabled (`allowPolicyEdit: true`, the default), the plugin safely creates the policy parent directory (outside workspaces, refusing symlinked/non-directory parents) but does **not** create any policy file and does not enable any hidden `allow` rules. Until the owner opens **Settings → Access grants** and saves the prefilled deny-by-default draft (or own policy with `"tenantId": "personal"`), every tool call fails closed with `POLICY_UNAVAILABLE`; the policy error is visible in Settings and in the audit log. If `DSH_HOME` lies strictly inside `process.cwd()` (for example DSH Desktop launched from the user home directory), that `cwd` is excluded from static workspace roots for default paths under `DSH_HOME`; explicit `workspaceRoots` and live session working directories are still enforced fail closed.

To override defaults, override the `access-grants` row in the profile's `cordis.patch.yml` (a later layer replaces the row config entirely; restate every key you need):

```yaml
- id: access-grants
  name: dsh-access-grants
  config:
    tenantId: personal
    policyPath: C:/Users/me/.dsh/access-grants/policy.json
    workspaceRoots:
      - C:/Users/me/projects
```

## Русский

### 1. Рекомендуемый канал: npm-реестр

1. Выполните полные локальные проверки из корня репозитория:

   ```sh
   npm ci
   npm run check           # включает build, тесты, проверку состава tarball
   npm run verify:dsh      # существующая реальная композиция DSH (23 проверки)
   npm run verify:install  # установка tarball-bundle в изолированный профиль DSH
   ```

2. Проверьте метаданные пакета: `package.json` содержит нужную `version` (сейчас `"0.1.1"`), `dsh.manifestVersion: 1`, `dsh.bundle.patch: "./cordis.patch.yml"`, `dsh.client`; `files` включает `lib`, `locale`, `cordis.patch.yml`, документацию и README. `prepack` запускает `npm run build`, поэтому опубликованный tarball содержит собранный `lib/`; скриптов `install`/`postinstall` нет.

3. Осмотрите tarball без публикации:

   ```sh
   npm pack --dry-run
   npm pack
   npm run check:pack
   ```

4. Публикуйте **только после явного разрешения владельца и при наличии токена**:

   ```sh
   npm publish --access public
   ```

   Пакет нескоупный (`dsh-access-grants`), без runtime-зависимостей; пять peer-зависимостей предоставляет установка DSH. Без явного подтверждения пользователя не выполняйте `npm publish`, `git push`, теги и PR.

5. Установка «в 1 клик» в Web UI DSH: **Plugins → «Добавить плагин» → «Установить сторонний плагин» → «Пользовательский адрес»** (поле названия/адреса пакета), затем введите:

   - `dsh-access-grants` (последняя опубликованная версия) или
   - `dsh-access-grants@0.1.1` (точная версия).

   DSH вызывает `installBundle` через pnpm, видит `dsh.bundle.patch`, добавляет `dsh-access-grants` в `dsh.profile.bundles` и автоматически вставляет строку `access-grants` из `cordis.patch.yml` (после установки диалог может предложить «Включить сейчас»). Ручная правка `cordis.patch.yml` не нужна. То же поле принимает локальный путь `.tgz` или URL (проверено на `0.3.0-rc.5`).

### 2. Альтернатива: tarball в GitHub Release

1. Соберите tarball командой `npm pack` (запускает `prepack` → build) и прикрепите `dsh-access-grants-0.1.1.tgz` к GitHub Release.
2. Пользователь устанавливает его через **Plugins → «Добавить плагин» → «Установить сторонний плагин» → «Пользовательский адрес»**, указав URL `.tgz` релиза (или локальный путь к скачанному файлу), либо из CLI:

   ```sh
   dsh plugin --profile personal add ./dsh-access-grants-0.1.1.tgz
   ```

3. Для checkout из исходников сначала выполните `npm ci && npm run build`, затем `dsh plugin --profile personal add C:/path/to/dsh-access-grants` — пакет является bundle, активация автоматическая. Tarball-канал не требует запуска build-скриптов pnpm.

### 3. Первый запуск после установки

Значения по умолчанию не требуют конфигурации: `tenantId: "personal"`, `policyPath: <DSH_HOME>/access-grants/policy.json`, `dataDir: <DSH_HOME>/permission-grants/<tenantId>`. При старте плагин безопасно создаёт родительский каталог политики, если включено редактирование политики (`allowPolicyEdit: true`, значение по умолчанию): вне workspace, с отказом для symlink/не-каталога; файл политики и скрытые `allow`-правила **не** создаются. Пока владелец не откроет **Settings → «Права доступа»** и не сохранит предзаполненный черновик с запретом по умолчанию (или собственную политику с `"tenantId": "personal"`), все вызовы инструментов отклоняются fail closed с `POLICY_UNAVAILABLE`; ошибка политики видна в Settings и аудите. Если `DSH_HOME` находится строго внутри `process.cwd()` (например, DSH Desktop запущен из домашнего каталога), этот `cwd` исключается из статических workspace roots для дефолтных путей под `DSH_HOME`; явные `workspaceRoots` и рабочие каталоги живых сессий по-прежнему проверяются fail closed.

Чтобы переопределить значения по умолчанию, переопределите строку `access-grants` в `cordis.patch.yml` профиля (поздний слой заменяет конфиг строки целиком; перечислите все нужные ключи):

```yaml
- id: access-grants
  name: dsh-access-grants
  config:
    tenantId: personal
    policyPath: C:/Users/me/.dsh/access-grants/policy.json
    workspaceRoots:
      - C:/Users/me/projects
```
