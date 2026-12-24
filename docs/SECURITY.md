# dsh-access-grants — Security Model, Boundaries and Limitations

## English

### 1. Scope and security goals

`dsh-access-grants` is a call-level access-control layer for DeepSeek Harness (DSH) tool executions. It complements, but does not replace, DSH's sandbox/approval presets and the operating-system boundary.

Security goals:

- **Zero third-party runtime dependencies** and **no network or telemetry** from plugin code; enforced by `npm run check:zero-deps`, `check:banned-apis`, `check:client-bundle`.
- **Policies are data, not code**: strict JSON parsed with `JSON.parse` and a strict schema; no YAML, eval, regular expressions for matching or executable expressions.
- **Fail closed** on every error or uncertainty: missing/invalid policy, storage error, corrupt state, unknown identity/effect, missing answerer, cancelled approval, audit failure, expired/revoked/exhausted grant → `deny`.
- **Owner-only management**: the `/api/accessGrants/*` Remote namespace is owner-only at the DSH gateway (no `remoteAccess` policy is registered) and every Remote method also checks `principalOf`. The model and tools cannot create grants, edit policy or read audit.
- **Policy and state outside workspaces**: configured policy path and state directory are rejected inside configured/static/process/session workspace roots (lexical and realpath checks), and host reads reject symlinks. The same checks apply to the default paths (`<DSH_HOME>/access-grants/policy.json`, `<DSH_HOME>/permission-grants/<tenantId>`); if `DSH_HOME` lies inside a workspace they fail closed too.
- **Defense in depth on every tool call**: `tools/pre-execute` decides before execution and `tools.guard` synchronously re-evaluates the current policy, identity, session settings and grants immediately before the tool runs, atomically consuming a grant use. Path-bearing capabilities are resolved to lexical and canonical (realpath) forms and both are evaluated; `guard` resolves paths again with fresh `lstat`/`realpath` to catch link swaps.
- **Auditable decisions**: append-only redacted JSONL audit log owned by the plugin; a failed audit write turns allow into deny.
- **No hidden defaults**: default configuration is explicit and safe (`tenantId: "personal"`, `policyPath: <DSH_HOME>/access-grants/policy.json`, `dataDir: <DSH_HOME>/permission-grants/<tenantId>`). At startup, when `allowPolicyEdit` is enabled (default), the plugin safely creates the policy parent directory outside workspaces (component-wise below the canonical existing ancestor; mode 0700 best effort on Windows; rejecting symlinked/non-directory parents on read, save and preparation) but never creates a policy file or hidden `allow` rules; with no policy file every tool call stays fail closed (`POLICY_UNAVAILABLE`). Invalid configuration fails plugin load; invalid policy at start leaves no policy (deny); invalid reload preserves the last valid policy.

### 2. Trust boundaries and assets

| Party / asset | Trust level | Notes |
|---|---|---|
| DSH runtime, Cordis host, tool pipeline | Trusted | Enforces gateway principal checks, sandbox and tool execution |
| Owner (user of the personal DSH) | Trusted | Owns policy, grants, UI actions; there is no separate admin/SSO identity |
| Model / tool calls / tool arguments | Untrusted | May be prompt-injected; cannot call owner-only Remote or change policy/grant directly |
| Policy file, state file, audit log | Integrity-critical | Paths configured by the owner outside workspaces; files mode 0600 / dir 0700 on POSIX; symlink-resistant |
| Browser UI | Owner-only surface | Renders grants and approval card; all mutations go through owner-only Remote |
| Third-party packages | None at runtime | Peer dependencies are provided by the DSH installation |

### 3. Threats and mitigations

| Threat | Mitigation |
|---|---|
| Agent calls an explicitly denied path/tool (e.g. `.env`) | `deny` has highest precedence; grants and session settings never override `deny`; `deny` rules still match `unknown` tools |
| Agent tries to widen rights or create a grant | Grants are created only by owner approval (or owner-only `issueGrant`); grant bounds are validated against the current rule; grant capability is a snapshot |
| Unknown tool bypasses policy | Unknown tools have effect `unknown`; `defaultAction` does not apply; only an explicit tool-name rule or grant tied to such a rule can allow/ask |
| Inherited subagent rights exceed parent | Subagent lineage is derived only from `origin === 'subagent'` + `parentSession` chain; grants/bounds/settings are re-evaluated for the child; `subagents: false` blocks inheritance; forks/side/rewind do not inherit |
| Prompt-injected agent calls management Remote | Gateway rejects non-owner principals (`remote-access/denied`); methods re-check `principalOf`; wire arguments strictly validated; no arbitrary paths accepted |
| Path traversal or symlink escape for policy/state/audit | Policy path fixed by config (default `<DSH_HOME>/access-grants/policy.json`); workspace containment checks lexical + realpath for configured and default paths; startup parent-directory preparation checks workspace containment before creation, creates missing components one by one below the canonical existing ancestor with mode 0700 (best effort on Windows) only outside workspaces, and rejects symlinked or non-directory parents; read/save also reject a symlinked or non-directory policy parent; accidental symlink target reads rejected (`lstat` + `O_NOFOLLOW` where available + `fstat`); atomic writes refuse symlinked targets; state directory symlink rejected; audit directory/file symlinks rejected for append and read; read-only workspace policy rejection at runtime (`POLICY_IN_WORKSPACE`) and state overlap rejection (`STATE_IN_WORKSPACE`) |
| Symlink/junction escape for tool-call paths | Path-bearing capabilities are resolved both lexically and via `lstat`/`realpath` (including link chains, symlinked ancestors and `cwd`); both forms are evaluated by the core and the strictest action wins (`deny > ask > allow`). Broken links, symlink loops, invalid/unavailable `cwd`, relative paths without `cwd` or filesystem errors fail closed with `PATH_RESOLUTION_FAILED` before policy evaluation/approval and without consuming grants or one-time markers. When lexical and real paths differ, approval shows the real path, TTL grant options are not offered (suppressed TTL option labels are rejected as `APPROVAL_INVALID_OPTION`, other unoffered labels as `APPROVAL_INVALID_ANSWER`), one-time approval is bound to both lexical and real capability and `guard` re-resolves paths to catch swaps; lexical grants do not cover changed real paths |
| Corrupt/huge/hostile policy or state file | Size caps, strict UTF-8, strict JSON/schema, per-record shape validation; corrupt state → `storage_corrupt` fail closed; last valid policy preserved on reload errors; fuzz/hardening tests |
| Race between approval and execution (abort, TTL, revoke, uses) | `guard` re-evaluates and atomically consumes grant uses; expired/revoked/exhausted grant denied; approval answer accepted only if its signal was not aborted (grace timeout / cancelled tool); late answers rejected; policy re-read after human wait before issuing TTL grant; parallel calls cannot overspend `maxUses` |
| Headless / no answerer hang or implicit allow | Missing answerer or `askGraceMs: 0` denies immediately; without a live owner client an `AbortSignal` bounds the wait to `askGraceMs`; only `allow` rules and pre-issued admin grants work headless |
| Audit tampering or secret leakage | Audit file symlink rejected; secret-looking keys redacted recursively (`password`, `passwd`, `secret`, `token`, `api_key`/`apiKey`, `authorization`, `cookie`, `credential`, `privateKey`); string/depth caps; model cannot read audit; owner-only `audit` Remote |
| Supply-chain / hidden runtime dependency | `dependencies` absent; only agreed devDependencies; client bundle verified to require only DSH baseline React modules; `check:zero-deps` rejects hidden runtime dependency fields |

### 4. What this plugin does NOT protect against

- **Opaque tools**: `bash`/shell and `run_code` are treated as opaque `execute` calls (no command parsing). If the owner allows them, the command can read/write anything the DSH sandbox allows and can access the network. Path resolution covers only path-bearing capabilities (`capability.paths.length > 0`); opaque calls with no extracted paths (including `bash`, web tools and patch calls without paths) are not covered by lexical/realpath evaluation. The plugin does not restrict network egress, proxy traffic or DNS.
- **Not an OS sandbox**: the plugin controls tool-call decisions, not process/filesystem isolation. DSH's own sandbox and OS permissions remain the enforcement boundary for side effects.
- **Symlink/junction evaluation boundary**: path resolution is call-time policy evaluation of extracted capability paths (`lstat` + `realpath`), not an OS-level ban on links or an `openat`-style path enforcement. A link whose real target is also allowed (or only ask-covered) follows the strictest of the lexical/real decisions; links replaced after `guard` fall under the TOCTOU window, and links inside opaque tools or raw `..` + link combinations are outside resolution (see below).
- **TOCTOU window**: checks run at `tools/pre-execute` and immediately before execution in the synchronous `guard`; path-bearing capabilities are re-resolved with fresh `lstat`/`realpath` in `guard`, but the filesystem is not frozen and a link/path replacement between `guard` and actual tool execution remains outside plugin control. The tool itself can still change files/state after the check (and between approval and execution the environment may change).
- **Missing or unavailable `cwd` for path resolution**: without a session `cwd`, relative-path calls fail closed with `PATH_RESOLUTION_FAILED` while absolute paths still resolve; a non-empty `cwd` that is invalid, missing or unresolvable fails closed for every path-bearing call, even when the capability paths are absolute. This is a deliberate behavior change for fail-closed path resolution.
- **Lexical `..` normalization before link resolution**: capability extraction collapses `..` segments lexically before the resolver inspects links. A raw argument that combines a symlink/junction with `..` (for example `link/../file`) is evaluated on its normalized lexical path; on platforms where the OS resolves the link before `..` (POSIX), that raw path can still reach a different target than the normalized capability. Direct symlink/junction calls without `..` are covered; do not rely on path resolution alone for raw `..` + link combinations.
- **Policy content is trusted as administrator intent**: a policy that allows broad tools/paths/`defaultAction: allow` (except for unknown effects), or a shell `allow` rule, intentionally grants broad access. Redaction in audit applies to logged event values, not to policy content (policies should not contain secrets).
- **Same-user / host attacker**: files are mode 0600/dir 0700 on POSIX best effort, but another process running as the same OS user (including a compromised DSH runtime or workspace tool with unrestricted OS access) can read or modify state, audit and policy files. The audit log is append-only by convention, not cryptographically signed or tamper-evident; it can be edited by an OS-level attacker. Windows ACLs are not configured beyond best-effort modes.
- **DSH core / browser shell compromise**: owner-only Remote, approval cards and DOM behavior rely on the trustworthiness of DSH's gateway, browser shell and owner session. A malicious DSH build or browser extension is out of scope.
- **Approval UI fallback**: the plugin's approval card shadows only marked questions (`accessGrantsApproval` metadata with exact option-label match). If metadata is missing/stripped or the DSH version changes the carrier, DSH's generic question card is used as fallback; host still validates the answer label strictly, but the dedicated safe-default UX is lost.
- **Client-side clock/status**: chip/panel expiration and “expiring soon” states use browser wall clock for display; permissions are always enforced by the host with host wall clock. Browser clock skew cannot grant access.
- **DOM Settings transition bridge**: “Open settings” searches DSH's settings modal/menu markup and localized section label. If DSH markup changes, it degrades silently (settings remain reachable manually) — it never grants access.
- **Unsaved policy edits**: the Settings editor warns via a dirty banner and `beforeunload`; switching sections inside the SPA modal without reloading is not intercepted by DSH, so unsaved text may be lost. Saving/reloading is explicit.
- **Session TTL semantics**: `"session"` grants have no expiry timestamp and DSH exposes no distinct “session permanently ended” event (`session/disposed` also happens on normal close/restart). They live until revoked, exhausted or cleaned up when exhausted/expired (duration grants). They survive `resume` by design.
- **Single-process storage**: in-process transaction guard serializes mutations in one DSH process; concurrent DSH processes sharing one `dataDir` are not coordinated (one tenant per DSH process is the supported model).
- **Audit retention**: no automatic rotation; `audit` reads fail closed above 16 MiB or on corrupt lines. Archive/rotate only while the plugin is stopped, or restore writeability if the log becomes unwritable (allow calls fail closed with `AUDIT_WRITE_FAILED` until fixed).
- **First-run availability (fail closed)**: after bundle installation with no existing policy file, the plugin loads successfully but denies all tool calls (`POLICY_UNAVAILABLE`) until the owner opens Settings → Access grants and saves a valid policy. Only the policy parent directory is created automatically (when policy editing is enabled); no policy file and no default `allow` rule is generated. Launching DSH from an ancestor of `DSH_HOME` (for example the user home directory) puts the default policy/state paths inside the process workspace; `apply` then rejects plugin activation fail closed (DSH itself continues with a warning), so launch DSH from a project directory outside `DSH_HOME` or configure explicit paths outside workspaces.
- **Not covered**: external IdP/SSO, multi-user battle-tested isolation, taint analysis, LLM auto-review, network policy, memory/filesystem forensic guarantees, plugin hot-reload of UI beyond DSH's own lifecycle.

### 5. Verification and security-review materials

Run from the repository root:

```sh
npm run check          # typecheck, build, tests, zero-deps, banned-apis, core autonomy, locale, client bundle, pack
npm run verify:dsh     # real DSH 0.3.0-rc.5 host composition (23 checks)
npm run verify:install # tarball bundle install + first-run defaults on DSH 0.3.0-rc.5 (10 checks)
```

- Real composition (`scripts/verify-dsh.mjs`, `test/fixtures/stage2-driver.mjs`): the `path-resolution` scenario creates a deterministic directory junction (Windows junction / POSIX directory symlink) inside the workspace pointing outside and checks that an ordinary workspace call is allowed, while workspace escape and a junction to an explicitly denied real path are denied with `Resolved real paths` audit notes. If the environment cannot create the link, the scenario fails explicitly as an environment error and is never silently skipped.

- Source scan gates: `scripts/check-zero-deps.mjs`, `scripts/check-banned-apis.mjs`, `scripts/check-core-autonomy.mjs`, `scripts/check-locale.mjs`, `scripts/check-client-bundle.mjs`.
- Hardening tests: `test/host-policy.test.mjs`, `test/host-store.test.mjs`, `test/host-audit.test.mjs`, `test/host-runtime.test.mjs`, `test/host-path-resolution.test.mjs`, `test/defaults-first-run.test.mjs`, `test/bundle-packaging.test.mjs`, `test/core-*.test.mjs` (symlinks/junctions, permissions, corrupt/huge/hostile files, abort races, parallel grant uses, TTL/revoke races, path-resolution fail-closed cases, defaults/first-run and pack composition, fuzzing). File-mode bit assertions (`0600`/`0700`) are POSIX-only and skipped on Windows where modes are best effort; symlink tests run when the platform permits creating links/junctions (directory junction tests cover Windows without admin privileges).
- Compatibility and version restrictions: [`COMPATIBILITY.md`](COMPATIBILITY.md).
- Dependency/file inventory and SBOM: [`SBOM.md`](SBOM.md), [`sbom.cdx.json`](sbom.cdx.json).

## Русский

### 1. Область и цели безопасности

`dsh-access-grants` — уровень контроля доступа на уровне вызовов инструментов DSH. Он дополняет, но не заменяет sandbox/approval-пресеты DSH и границу операционной системы.

Цели:

- **Ноль сторонних runtime-зависимостей**, **нет сети и телеметрии** в коде плагина (гейты `check:zero-deps`, `check:banned-apis`, `check:client-bundle`).
- **Политика — данные, а не код**: строгий JSON через `JSON.parse` и строгая схема; без YAML, eval, регулярных выражений для матчинга и исполняемых выражений.
- **Fail closed** при любой ошибке/неопределённости: нет/битая политика, ошибка хранилища, повреждённое состояние, неизвестная идентичность/эффект, отсутствие answerer'а, отмена подтверждения, ошибка аудита, истёкший/отозванный/исчерпанный грант → `deny`.
- **Управление только владельцем**: namespace Remote `/api/accessGrants/*` доступен только owner на gateway (политика `remoteAccess` не регистрируется), и каждый метод дополнительно проверяет `principalOf`. Модель и инструменты не могут создавать гранты, менять политику или читать аудит.
- **Политика и состояние вне workspace**: путь политики и каталог данных отклоняются внутри настроенных/статических/process/session рабочих корней (лексическая и realpath-проверка); чтение host-файлов отвергает symlink. Те же проверки применяются к путям по умолчанию (`<DSH_HOME>/access-grants/policy.json`, `<DSH_HOME>/permission-grants/<tenantId>`); если `DSH_HOME` лежит внутри workspace, они также дают fail closed.
- **Защита в глубину на каждом вызове**: `tools/pre-execute` решает до выполнения, а `tools.guard` синхронно перепроверяет текущую политику, идентичность, настройки сессии и гранты непосредственно перед запуском инструмента и атомарно списывает использование. Capability с путями разрешается в лексическую и каноническую (realpath) формы, и обе оцениваются; `guard` разрешает пути заново через свежие `lstat`/`realpath`, чтобы поймать подмену ссылки.
- **Аудит**: append-only JSONL с редактированием секретов; ошибка записи аудита превращает allow в deny.
- **Никаких скрытых умолчаний**: дефолтная конфигурация явная и безопасная (`tenantId: "personal"`, `policyPath: <DSH_HOME>/access-grants/policy.json`, `dataDir: <DSH_HOME>/permission-grants/<tenantId>`). При старте, если включено редактирование политики (`allowPolicyEdit`, по умолчанию), плагин безопасно создаёт родительский каталог политики вне workspace (покомпонентно под каноническим существующим предком; режим 0700 — best effort на Windows; symlink/не-каталог отклоняются при чтении, сохранении и подготовке), но никогда не создаёт файл политики и скрытые `allow`-правила; без файла политики все вызовы инструментов остаются fail closed (`POLICY_UNAVAILABLE`). Невалидный конфиг валит загрузку; невалидная политика при старте оставляет политику `null` (deny); невалидная перезагрузка сохраняет последнюю валидную политику.

### 2. Границы доверия и активы

| Сторона / актив | Доверие | Примечание |
|---|---|---|
| Runtime DSH, Cordis, tool pipeline | Доверенный | Проверяет principal в gateway, sandbox и выполнение инструментов |
| Владелец (пользователь личной установки) | Доверенный | Управляет политикой, грантами, UI; отдельного admin/SSO нет |
| Модель / вызовы / аргументы инструментов | Недоверенные | Могут быть prompt-injected; не могут напрямую вызывать owner-only Remote и менять политику/гранты |
| Файл политики, состояние, аудит | Критичны по целостности | Пути задаёт владелец вне workspace; права 0600/0700 на POSIX; защита от symlink |
| Браузерный UI | Поверхность владельца | Показывает гранты и карточку; все изменения идут через owner-only Remote |
| Сторонние пакеты | Отсутствуют в runtime | Peer-зависимости предоставляет установка DSH |

### 3. Угрозы и меры

| Угроза | Мера |
|---|---|
| Агент обращается к запрещённому пути/инструменту (`.env`) | `deny` строже всего; гранты/настройки не ослабляют `deny`; `deny`-правила матчат и `unknown`-инструменты |
| Агент пытается расширить права или создать грант | Грант создаётся только выбором владельца (или owner-only `issueGrant`); рамки проверяются по текущему правилу; capability — снимок |
| Неизвестный инструмент обходит политику | Эффект `unknown`; `defaultAction` не применяется; разрешить/спросить может только явное правило по имени инструмента (или грант к такому правилу) |
| Субагент получает больше родителя | Lineage только через `origin === 'subagent'` + `parentSession`; гранты/рамки/настройки перепроверяются для потомка; `subagents: false` запрещает наследование; форки/`side`/`rewind` не наследуют |
| Prompt-injected агент вызывает управляющий Remote | Gateway отклоняет non-owner (`remote-access/denied`); методы дополнительно проверяют `principalOf`; строгая валидация wire-аргументов; произвольные пути не принимаются |
| Выход из каталога / symlink для политики/состояния/аудита | Путь политики фиксирован конфигом (по умолчанию `<DSH_HOME>/access-grants/policy.json`); проверка workspace лексически и через realpath для заданных и дефолтных путей; подготовка родительского каталога при старте проверяет workspace до создания, создаёт отсутствующие компоненты по одному под каноническим существующим предком только вне workspace с режимом 0700 (best effort на Windows) и отклоняет symlink/не-каталог; чтение/сохранение также отклоняют symlink/не-каталог родителя; symlink-цель отвергается (`lstat` + `O_NOFOLLOW` где есть + `fstat`); атомарная запись отказывается заменять symlink; symlink-каталог данных отклоняется; symlink каталога/файла аудита отвергается при записи и чтении; в рантайме `POLICY_IN_WORKSPACE` и `STATE_IN_WORKSPACE` (включая пересечение в обе стороны) |
| Побег через symlink/junction для путей инструментов | Capability с путями разрешается и лексически, и через `lstat`/`realpath` (цепочки ссылок, symlink-предки и `cwd`); обе формы оцениваются ядром, выбирается строжайшее действие (`deny > ask > allow`). Битая ссылка, symlink loop, невалидный/недоступный `cwd`, относительный путь без `cwd` или ошибка ФС → fail closed с `PATH_RESOLUTION_FAILED` до оценки политики/approval без расхода грантов и одноразовых маркеров. При расхождении путей approval показывает реальный путь, TTL-опции гранта не предлагаются (подавленные TTL-метки отклоняются как `APPROVAL_INVALID_OPTION`, прочие не предложенные — как `APPROVAL_INVALID_ANSWER`), одноразовое подтверждение привязано к лексической и реальной capability, `guard` разрешает пути заново и ловит подмену; грант по лексическому пути не покрывает изменившийся реальный путь |
| Повреждённая/огромная/враждебная политика или состояние | Лимиты размера, строгий UTF-8, строгая схема/JSON, проверка каждой записи; повреждённое состояние → `storage_corrupt` fail closed; старая валидная политика сохраняется; фаззинг и hardening-тесты |
| Гонки подтверждения и выполнения (отмена, TTL, отзыв, использования) | `guard` перепроверяет и атомарно списывает использование; истёкший/отозванный/исчерпанный грант отклоняется; ответ подтверждения принимается только при неотменённом сигнале (grace-таймаут/отмена вызова), поздние ответы отвергаются; политика перечитывается после ожидания перед выдачей TTL-гранта; параллельные вызовы не превышают `maxUses` |
| Headless / нет answerer'а: зависание или неявный allow | Нет answerer'а или `askGraceMs: 0` → немедленный deny; без живого owner-клиента ожидание ограничено `askGraceMs`; в headless работают только `allow`-правила и предвыданные admin-гранты |
| Утечка секретов / подмена аудита | Symlink-аудит отклоняется; секретные ключи рекурсивно заменяются (`password`, `passwd`, `secret`, `token`, `api_key`/`apiKey`, `authorization`, `cookie`, `credential`, `privateKey`); лимиты длины/глубины; модель не читает аудит; owner-only `audit` Remote |
| Скрытые runtime-зависимости / supply chain | `dependencies` отсутствует; только согласованные devDependencies; клиентский бандл требует только baseline-модули React оболочки DSH; `check:zero-deps` отклоняет скрытые поля зависимостей |

### 4. Чего плагин НЕ защищает

- **Непрозрачные инструменты**: `bash`/shell и `run_code` рассматриваются как непрозрачный `execute` (без разбора команд). Если владелец их разрешил, команда может читать/писать всё, что позволяет sandbox DSH, и выходить в сеть. Разрешение путей покрывает только capability с путями (`capability.paths.length > 0`); непрозрачные вызовы без извлечённых путей (включая `bash`, web-инструменты и patch без путей) не покрываются лексической/realpath-оценкой. Плагин не ограничивает сеть, прокси и DNS.
- **Не ОС-песочница**: плагин управляет только решениями по вызовам инструментов; изоляцию процессов/ФС обеспечивают sandbox DSH и ОС.
- **Граница проверки symlink/junction**: разрешение путей — это оценка политики на момент вызова для извлечённых путей capability (`lstat` + `realpath`), а не запрет ссылок на уровне ОС и не `openat`-подобная защита путей. Ссылка, чья реальная цель тоже разрешена (или покрыта только `ask`), подчиняется строжайшему из лексического/реального решений; ссылки, подменённые после `guard`, попадают в TOCTOU-окно, а ссылки внутри непрозрачных инструментов или сырые комбинации `..` + ссылка вне разрешения путей (см. ниже).
- **TOCTOU-окно**: проверки идут в `tools/pre-execute` и непосредственно перед выполнением в синхронном `guard`; capability с путями повторно разрешается в `guard` через свежие `lstat`/`realpath`, но ФС не «замораживается», и подмена ссылки/пути между `guard` и фактическим выполнением инструмента остаётся вне контроля плагина. Сам инструмент может менять файлы/состояние после проверки (и среда может измениться между подтверждением и выполнением).
- **Отсутствие или недоступность `cwd` для разрешения путей**: без `cwd` сессии относительные пути завершаются fail closed с `PATH_RESOLUTION_FAILED`, а абсолютные по-прежнему резолвятся; непустой `cwd`, который невалиден, отсутствует или не резолвится, завершает fail closed любой вызов с путями, даже если пути capability абсолютные. Это осознанное изменение поведения ради fail-closed разрешения путей.
- **Лексическое схлопывание `..` до разрешения ссылок**: извлечение capability схлопывает сегменты `..` лексически до того, как резолвер проверит ссылки. Сырой аргумент с symlink/junction и `..` (например `link/../file`) оценивается по нормализованному лексическому пути; на платформах, где ОС раскрывает ссылку до `..` (POSIX), такой сырой путь может вести на иную цель, чем нормализованная capability. Прямые вызовы через symlink/junction без `..` покрыты; не полагайтесь только на разрешение путей для комбинаций `..` + ссылка в сырых аргументах.
- **Политика — доверенное намерение администратора**: политика с широкими `allow`/`defaultAction: allow` (кроме unknown) или разрешённым shell намеренно даёт широкий доступ. Редактирование аудита применяется к значениям событий, а не к содержимому политики (секретов в политике быть не должно).
- **Атакующий с тем же пользователем ОС / скомпрометированный хост**: права 0600/0700 на POSIX — best effort; другой процесс того же пользователя (включая скомпрометированный runtime DSH или инструмент с неограниченным доступом) может читать/менять состояние, аудит и политику. Аудит append-only по соглашению, но не подписан криптографически и не tamper-evident; Windows ACL отдельно не настраиваются.
- **Компрометация ядра DSH / браузерной оболочки**: owner-only Remote, карточка и DOM-поведение опираются на доверие к gateway, оболочке и сессии владельца. Вредоносная сборка DSH или браузерное расширение вне области защиты.
- **Fallback карточки подтверждения**: наша карточка перехватывает только размеченные вопросы (`accessGrantsApproval` с точным совпадением labels). Если метаданные отсутствуют/потеряны или версия DSH изменила carrier, используется штатная generic-карточка; host всё равно строго проверяет ответ, но безопасный default UX теряется.
- **Клиентские часы/статус**: chip/панель считают срок и «скоро истекают» по часам браузера для отображения; права всегда проверяет хост по своим часам. Сдвиг часов браузера не даёт доступ.
- **DOM-мост перехода в Settings**: «Открыть настройки» ищет модалку/меню DSH и локализованную подпись секции. При изменении разметки он молча деградирует (Settings доступны вручную) и никогда не выдаёт права.
- **Несохранённые изменения политики**: редактор предупреждает баннером и `beforeunload`; переключение секций внутри SPA-модалки без перезагрузки не перехватывается DSH, текст может потеряться. Сохранение/перезагрузка — явные действия.
- **Семантика `"session"` TTL**: у гранта нет `expiresAt`, а в DSH нет отдельного события окончательного конца сессии (`session/disposed` происходит и при обычном закрытии/перезапуске). Грант живёт до отзыва, исчерпания или очистки (для duration — по истечении); после `resume` сохраняется намеренно.
- **Однопроцессное хранилище**: транзакционный guard синхронизирует мутации в одном процессе DSH; несколько процессов DSH на одном `dataDir` не координируются (поддерживаемая модель — один тенант на процесс DSH).
- **Хранение аудита**: автоматической ротации нет; `audit` не читает файл >16 MiB и падает при битой строке. Архивировать/ротировать только при остановленном плагине; при ошибке записи allow-вызовы отклоняются (`AUDIT_WRITE_FAILED`) до исправления.
- **Доступность при первом запуске (fail closed)**: после установки bundle без существующего файла политики плагин загружается успешно, но отклоняет все вызовы инструментов (`POLICY_UNAVAILABLE`), пока владелец не откроет Settings → «Права доступа» и не сохранит корректную политику. Автоматически создаётся только родительский каталог политики (если включено редактирование политики); файл политики и `allow`-правила по умолчанию не создаются. Запуск DSH из каталога-предка `DSH_HOME` (например, из домашнего каталога) помещает дефолтные пути политики/состояния в process workspace; `apply` отклоняет активацию плагина fail closed (сам DSH продолжает работу с предупреждением), поэтому запускайте DSH из проекта вне `DSH_HOME` или задайте явные пути вне workspaces.
- **Вне области**: внешние IdP/SSO, многопользовательская изоляция, taint-анализ, LLM auto-review, сетевые политики, форензика ФС/памяти, гарантии hot-reload UI сверх жизненного цикла DSH.

### 5. Проверка и материалы для СБ

```sh
npm run check          # typecheck, сборка, тесты, zero-deps, banned-apis, core autonomy, locale, client bundle, pack
npm run verify:dsh     # реальная композиция DSH 0.3.0-rc.5 (23 проверки)
npm run verify:install # установка tarball-bundle + дефолты первого запуска на DSH 0.3.0-rc.5 (10 проверок)
```

- Реальная композиция (`scripts/verify-dsh.mjs`, `test/fixtures/stage2-driver.mjs`): сценарий `path-resolution` создаёт детерминированный directory junction (junction на Windows / directory symlink на POSIX) внутри workspace, ведущий наружу, и проверяет, что обычный вызов в workspace разрешён, а побег из workspace и ссылка на явно запрещённый реальный путь отклоняются с пометкой `Resolved real paths` в аудите. Если окружение не может создать ссылку, сценарий завершается явной ошибкой среды и никогда не пропускается молча.

- Гейты сканирования: `scripts/check-zero-deps.mjs`, `check-banned-apis.mjs`, `check-core-autonomy.mjs`, `check-locale.mjs`, `check-client-bundle.mjs`.
- Hardening-тесты: `test/host-policy.test.mjs`, `host-store.test.mjs`, `host-audit.test.mjs`, `host-runtime.test.mjs`, `test/host-path-resolution.test.mjs`, `test/defaults-first-run.test.mjs`, `test/bundle-packaging.test.mjs`, `test/core-*.test.mjs` (symlink/junction, права, повреждённые/огромные/враждебные файлы, гонки отмены, параллельные использования, TTL/отзыв, fail-closed разрешение путей, дефолты/первый запуск и состав tarball, фаззинг). Проверки битов прав (`0600`/`0700`) выполняются только на POSIX и пропускаются на Windows (best effort); symlink-тесты выполняются, если платформа позволяет создавать ссылки/junction (junction-тесты каталогов покрывают Windows без админ-прав).
- Совместимость и ограничение по версиям: [`COMPATIBILITY.md`](COMPATIBILITY.md).
- Перечень файлов/зависимостей и SBOM: [`SBOM.md`](SBOM.md), [`sbom.cdx.json`](sbom.cdx.json).
