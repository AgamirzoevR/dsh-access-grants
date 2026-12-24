# dsh-access-grants — Audit Log

## English

### 1. Location and format

- File: `<dataDir>/audit.jsonl` (default `dataDir`: `<DSH_HOME>/permission-grants/<tenantId>`).
- Format: append-only JSONL — one JSON object per line, UTF-8, newline-terminated.
- Permissions: file `0600`, directory `0700` where POSIX modes are supported (best effort on Windows).
- Owner access only: read through the owner-only Remote method `audit` (`request: { limit }`, integer 1…500; default 100). The model and tools have no API to read the audit file; the audit file is never injected into model context.
- Path safety: the log path must be a regular file, never a symlink or directory; reads/writes reject symlinks and invalid UTF-8 (`lstat`/`O_NOFOLLOW`/`fstat` where available). `readRecent` rejects files larger than 16 MiB and corrupt JSON lines.
- Writes never throw to callers: failures are returned to the runtime and stored in `AuditLog.lastError()` (`snapshot.errors.audit`). A failed audit write turns an `allow` decision into `deny` (`AUDIT_WRITE_FAILED`); failed grant issuance rolls back the new grant; guard consumption is conservative if a later audit write fails.

### 2. Redaction rules

- Any object key matching (case-insensitive) `password`, `passwd`, `secret`, `token`, `api_key`/`apiKey`/`api-key`, `authorization`, `cookie`, `credential`, `private_key`/`privateKey` has its value replaced with `[REDACTED]`, recursively through objects and arrays.
- Strings longer than 2000 characters are truncated to 2000 characters plus `...`.
- Nesting deeper than 8 levels becomes `[TRUNCATED]` (also protects against cyclic objects).
- `undefined` values are omitted; events are serialized as a single line via `JSON.stringify`.
- `at` is taken from a valid finite non-negative event timestamp, otherwise from the audit clock, falling back to `0` if the clock is invalid.
- Policy content is not logged except `policyHash`, counts and error messages/issues; policies should not contain secrets.

### 3. Event types

All events are objects with `at` (epoch ms), `type`, and usually `code` (stable English machine code).

| `type` | When | Main fields |
|---|---|---|
| `decision` | Every `tools/pre-execute` or `guard` allow/deny decision and internal error | `type`, `code`, `reasonCode`, `at`, `phase` (`pre-execute` \| `guard`), `action` (`allow` \| `deny`), `source` (`rule` \| `grant` \| `default` \| `error` \| `approval`), `tool`, `sessionId?`, `agentRole?`, `preset?`, `callId?`, `ruleId?`, `grantId?`, `explanation?` or `message?` |
| `approval` | Approval flow outcome: offer answered, denied, failed or aborted | `type: "approval"`, `code` (`approval_once`, `approval_grant`, `APPROVAL_DENIED`, `APPROVAL_INVALID_ANSWER`, `APPROVAL_UNAVAILABLE`, `APPROVAL_ABORTED`, `DELEGATED_CALLER`, …), `outcome` (`allow_once` \| `grant` \| `denied` \| `failed`), `at`, `tool`, `sessionId`, `agentRole`, `callId?`, `ruleId?`, `grantId?`, `detail?` |
| `grant_issued` | Admin `issueGrant` or approval TTL grant created | `type`, `code: "grant_issued"`, `at`, `grantId`, `sessionId`, `ruleId`, `source` (`admin` \| `approval`), `scope`, `ttl`, `expiresAt`, `maxUses`, `policyHash`, `capability`, `actor: "owner"` |
| `grant_used` | Guard consumed one use of a grant | `type`, `code: "grant_used"`, `at`, `phase: "guard"`, `grantId`, `sessionId`, `ruleId`, `tool`, `remainingUses`, `callId?` |
| `grant_revoked` | Owner revoked one grant or all grants | `type`, `code: "grant_revoked"`, `at`, `grantId`, `sessionId`, `ruleId`, `actor: "owner"`, `reason?`, `bulk?: true` |
| `grant_expired` | Cleanup removed expired/exhausted grants | `type`, `code: "grant_expired"`, `at`, `grantId`, `sessionId`, `ruleId`, `status` (`expired` \| `exhausted`) |
| `policy_loaded` | Initial load, manual reload, save or watcher reload succeeded | `type`, `code: "policy_loaded"`, `at`, `source` (`initial` \| `reload` \| `save`), `policyHash`, `rules`, `profiles` |
| `policy_error` | Initial load/reload/save failed (validation, tenant mismatch, read/write, symlink, workspace, too large, edit disabled…) | `type`, `code` (e.g. `policy.invalid_json`, `policy.unknown_field`, `policy.tenant_mismatch`, `policy.symlink`, `policy.path_in_workspace`), `at`, `source`, `message`, `issues?` |
| `settings_updated` | Session settings set or cleared | `type`, `code: "settings_updated"`, `at`, `sessionId`, `actor: "owner"`, `cleared?: true` or `profileId?`/`tightenings` count |
| `storage_error` | Tenant store failed to initialize at plugin startup | `type: "storage_error"`, `code` (`storage_corrupt` \| `storage_unavailable`), `message`, `at` |

Approval and decision failures include stable machine codes such as `APPROVAL_DENIED`, `APPROVAL_ABORTED`, `APPROVAL_UNAVAILABLE`, `APPROVAL_INVALID_ANSWER`, `APPROVAL_INVALID_OPTION`, `APPROVAL_INVALID_CALL`, `DELEGATED_CALLER`, `AUDIT_WRITE_FAILED`, `GRANT_NOT_ACTIVE`, `POLICY_UNAVAILABLE`, `POLICY_IN_WORKSPACE`, `STATE_IN_WORKSPACE`, `STORAGE_CORRUPT`, `STORAGE_UNAVAILABLE`, `IDENTITY_UNAVAILABLE`, `TOOL_ARGUMENTS_INVALID`, `CAPABILITY_INVALID`, `PATH_RESOLUTION_FAILED`, `CLOCK_INVALID`, `ACCESS_GRANTS_DENIED`, `ACCESS_GRANTS_INTERNAL`, `rule_allow`, `rule_ask`, `rule_deny`, `grant_allow`, `default_allow`, `default_ask`, `default_deny`.

Path resolution failures are recorded as `decision` events with `action: "deny"`, `source: "error"`, `code`/`reasonCode: "PATH_RESOLUTION_FAILED"`, the phase (`pre-execute` or `guard`) and a safe `message` (no file contents). When a path-bearing capability resolves to a different real path, `decision` events and approval details carry a `Resolved real paths: <lexical> -> <real>` note (`explanation` for rule/grant/approval decisions, `message`/`detail` for approval errors). Approval question details also show the resolved path and TTL grant options are not offered for such calls; suppressed TTL option labels are rejected as `APPROVAL_INVALID_OPTION` (other unoffered labels as `APPROVAL_INVALID_ANSWER`).

### 4. Example

```json
{"type":"decision","code":"rule_allow","reasonCode":"rule_allow","at":1700000000000,"phase":"pre-execute","action":"allow","source":"rule","tool":"read","sessionId":"s-1","agentRole":"main","callId":"call-1","ruleId":"read-src","explanation":"Rule \"read-src\" (policy action: allow) produced allow for read(read) paths=[src/app.ts]"}
```

### 5. Limitations and operations

- The journal is append-only by plugin convention, not cryptographically signed; the owner (or an OS-level process with file access) can edit it. Tamper-evidence requires external log shipping/anchoring.
- No automatic rotation or retention policy. `audit` refuses files above 16 MiB or with corrupt lines. Archive/rotate the file while the plugin is stopped, or fix permissions/disk space if writes fail — until then `allow` calls fail closed with `AUDIT_WRITE_FAILED`.
- `readRecent` scans lines in memory within the 16 MiB cap and returns the last `limit` entries.
- The audit log records decisions and mutations, not raw tool outputs or full policy text.

## Русский

### 1. Расположение и формат

- Файл: `<dataDir>/audit.jsonl` (`dataDir` по умолчанию — `<DSH_HOME>/permission-grants/<tenantId>`).
- Формат: append-only JSONL — один JSON-объект на строку, UTF-8, завершение `\n`.
- Права: файл `0600`, каталог `0700`, где поддерживаются POSIX-права (на Windows — best effort).
- Доступ только владельцу: чтение через owner-only Remote `audit` (`request: { limit }`, целое 1…500; по умолчанию 100). У модели и инструментов нет API чтения аудита; файл не попадает в контекст модели.
- Безопасность пути: журнал должен быть обычным файлом, не symlink/каталогом; чтение/запись отвергают symlink и невалидный UTF-8 (`lstat`/`O_NOFOLLOW`/`fstat`, где доступно). `readRecent` отвергает файлы >16 MiB и повреждённые JSON-строки.
- Запись не бросает исключения наружу: ошибка возвращается runtime и сохраняется в `AuditLog.lastError()` (`snapshot.errors.audit`). Ошибка записи аудита превращает `allow` в `deny` (`AUDIT_WRITE_FAILED`); при ошибке выдача гранта откатывается; при ошибке после списания использования в guard вызов отклоняется (консервативно).

### 2. Правила редактирования

- Ключи объектов, совпадающие (без учёта регистра) с `password`, `passwd`, `secret`, `token`, `api_key`/`apiKey`/`api-key`, `authorization`, `cookie`, `credential`, `private_key`/`privateKey`, рекурсивно заменяются на `[REDACTED]` (включая массивы).
- Строки длиннее 2000 символов обрезаются до 2000 + `...`.
- Глубина вложенности больше 8 уровней становится `[TRUNCATED]` (защищает и от циклических объектов).
- `undefined` опускается; событие сериализуется в одну строку через `JSON.stringify`.
- `at` берётся из конечной неотрицательной метки события, иначе из часов аудита, иначе `0`.
- Содержимое политики не логируется (только `policyHash`, счётчики, сообщения/ошибки/issues); секретов в политике быть не должно.

### 3. Типы событий

| `type` | Когда | Основные поля |
|---|---|---|
| `decision` | Каждое решение `tools/pre-execute`/`guard` и внутренняя ошибка | `code`/`reasonCode`, `at`, `phase`, `action`, `source`, `tool`, `sessionId?`, `agentRole?`, `preset?`, `callId?`, `ruleId?`, `grantId?`, `explanation?`/`message?` |
| `approval` | Итог approval-потока | `code`, `outcome` (`allow_once`/`grant`/`denied`/`failed`), `at`, `tool`, `sessionId`, `agentRole`, `callId?`, `ruleId?`, `grantId?`, `detail?` |
| `grant_issued` | `issueGrant` или TTL-грант из подтверждения | `grantId`, `sessionId`, `ruleId`, `source`, `scope`, `ttl`, `expiresAt`, `maxUses`, `policyHash`, `capability`, `actor: "owner"` |
| `grant_used` | Guard списал использование | `phase: "guard"`, `grantId`, `sessionId`, `ruleId`, `tool`, `remainingUses`, `callId?` |
| `grant_revoked` | Отзыв одного/всех грантов владельцем | `grantId`, `sessionId`, `ruleId`, `actor: "owner"`, `reason?`, `bulk?: true` |
| `grant_expired` | Очистка удалила истёкшие/исчерпанные | `grantId`, `sessionId`, `ruleId`, `status` |
| `policy_loaded` | Успешная загрузка/перезагрузка/сохранение | `source` (`initial`/`reload`/`save`), `policyHash`, `rules`, `profiles` |
| `policy_error` | Ошибка загрузки/перезагрузки/сохранения | `code` (например, `policy.invalid_json`, `policy.unknown_field`, `policy.tenant_mismatch`, `policy.symlink`, `policy.path_in_workspace`), `source`, `message`, `issues?` |
| `settings_updated` | Установка/сброс настроек сессии | `sessionId`, `actor: "owner"`, `cleared?: true` или `profileId?`, `tightenings` |
| `storage_error` | Ошибка инициализации хранилища при старте плагина | `type: "storage_error"`, `code`, `message`, `at` |

Ошибки подтверждения/решений используют стабильные коды: `APPROVAL_DENIED`, `APPROVAL_ABORTED`, `APPROVAL_UNAVAILABLE`, `APPROVAL_INVALID_ANSWER`, `APPROVAL_INVALID_OPTION`, `APPROVAL_INVALID_CALL`, `DELEGATED_CALLER`, `AUDIT_WRITE_FAILED`, `GRANT_NOT_ACTIVE`, `POLICY_UNAVAILABLE`, `POLICY_IN_WORKSPACE`, `STATE_IN_WORKSPACE`, `STORAGE_CORRUPT`, `STORAGE_UNAVAILABLE`, `IDENTITY_UNAVAILABLE`, `TOOL_ARGUMENTS_INVALID`, `CAPABILITY_INVALID`, `PATH_RESOLUTION_FAILED`, `CLOCK_INVALID`, `ACCESS_GRANTS_DENIED`, `ACCESS_GRANTS_INTERNAL`, `rule_allow`, `rule_ask`, `rule_deny`, `grant_allow`, `default_allow`, `default_ask`, `default_deny`.

Ошибки разрешения путей записываются как события `decision` с `action: "deny"`, `source: "error"`, `code`/`reasonCode: "PATH_RESOLUTION_FAILED"`, фазой (`pre-execute` или `guard`) и безопасным `message` (без содержимого файлов). Если capability с путями разрешается в другой реальный путь, события `decision` и детали approval содержат пометку `Resolved real paths: <lexical> -> <real>` (`explanation` для решений правил/грантов/подтверждений, `message`/`detail` для ошибок approval). В деталях approval-вопроса также показывается реальный путь, а TTL-опции гранта для таких вызовов не предлагаются; подавленные TTL-метки отклоняются как `APPROVAL_INVALID_OPTION` (прочие не предложенные метки — как `APPROVAL_INVALID_ANSWER`).

### 4. Пример

```json
{"type":"decision","code":"rule_allow","reasonCode":"rule_allow","at":1700000000000,"phase":"pre-execute","action":"allow","source":"rule","tool":"read","sessionId":"s-1","agentRole":"main","callId":"call-1","ruleId":"read-src","explanation":"Rule \"read-src\" (policy action: allow) produced allow for read(read) paths=[src/app.ts]"}
```

### 5. Ограничения и эксплуатация

- Append-only — соглашение плагина, не криптографическая подпись; владелец (или процесс ОС с доступом к файлам) может его менять. Tamper-evidence требует внешней выгрузки/якорения.
- Автоматической ротации и retention нет. `audit` отвергает файл >16 MiB или с битыми строками. Архивировать/ротировать при остановленном плагине; при ошибке записи исправить права/диск — до этого allow-вызовы отклоняются (`AUDIT_WRITE_FAILED`).
- `readRecent` читает строки в память в пределах 16 MiB и возвращает последние `limit` записей.
- Аудит фиксирует решения и мутации, но не сырой вывод инструментов и не полный текст политики.
