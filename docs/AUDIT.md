# dsh-access-grants — Audit Log

## English

### 1. Location and format

- File: `<dataDir>/audit.jsonl` (default `dataDir`: `<DSH_HOME>/permission-grants/<tenantId>`).
- Format: append-only JSONL — one JSON object per line, UTF-8, newline-terminated. New records carry a `chain` envelope (`seq`, `prevHash`, `hash`); legacy lines without `chain` are read as an unverified prefix (see §2).
- Permissions: file `0600`, directory `0700` where POSIX modes are supported (best effort on Windows).
- Owner access only: read through the owner-only Remote method `audit` (`request: { limit }`, integer 1…500; default 100). The model and tools have no API to read the audit file; the audit file is never injected into model context.
- Path safety: the log path must be a regular file, never a symlink or directory; reads/writes reject symlinks and invalid UTF-8 (`lstat`/`O_NOFOLLOW`/`fstat` where available). `readRecent` rejects files larger than 16 MiB, invalid UTF-8, corrupt JSON lines, non-object lines, malformed `chain` envelopes and broken chains.
- Head verification and fail-closed state: on the first append `AuditLog` lazily reads the active file (up to 16 MiB) and verifies it; `readRecent` verifies the file on every read. If the file is corrupt, oversized, a symlink/non-regular file, or a write fails, appends are rejected from then on without touching the file and `lastError()` (`snapshot.errors.audit`) holds the error; reads fail closed while the current file content is corrupt, and writes stay blocked until the plugin is restarted after repairing the file. Writes never throw to callers: failures are returned to the runtime and stored in `AuditLog.lastError()`. A failed audit write turns an `allow` decision into `deny` (`AUDIT_WRITE_FAILED`); failed grant issuance rolls back the new grant; guard consumption is conservative if a later audit write fails.

### 2. Hash chain and verification

Pure primitives live in `src/host/audit-chain.ts` (no I/O): `AUDIT_CHAIN_GENESIS`, `canonicalAuditEvent`, `computeAuditChainHash`, `parseAuditRecord`, `verifyAuditLines`.

**Envelope.** Every chained record has exactly one top-level `chain` object with exactly three fields:

```json
{"type":"decision","code":"rule_allow","at":1700000000000,"chain":{"seq":1,"prevHash":"GENESIS","hash":"<64 lowercase hex>"}}
```

- `seq` — positive safe integer; starts at `1` for the first chained record in the available history and increases strictly by `+1`.
- `prevHash` — `AUDIT_CHAIN_GENESIS` (`"GENESIS"`) for `seq: 1`, otherwise the previous record's `hash`.
- `hash` — 64 lowercase hex characters (SHA-256).
- The top-level `chain` field is owned by the plugin: a caller-supplied `chain` on an event is ignored and replaced by the computed envelope.

**Canonical event.** `canonicalAuditEvent(event)` produces the deterministic input for hashing:

- the top-level `chain` field is omitted (nested `chain` fields are ordinary event data);
- object keys are sorted recursively by UTF-16 code unit (`Array.prototype.sort()`), arrays keep their order;
- output is compact JSON with no whitespace; `undefined` object properties are omitted; non-finite numbers and unsupported array items become `null` (matching `JSON.stringify` for the written record).
- Redaction runs **before** canonicalization, hashing and writing, so the hash covers the already-redacted event (secrets never enter the hash or the file).

**Hash formula.** UTF-8 bytes, lowercase hex SHA-256:

```text
hash = sha256( seq + "\n" + prevHash + "\n" + canonicalEvent )
```

Worked example: for `{ "type": "decision", "code": "rule_allow", "at": 1700000000000 }` the canonical event is `{"at":1700000000000,"code":"rule_allow","type":"decision"}`, and with `seq = 1`, `prevHash = "GENESIS"` the hash is `243a529af4683236311c76f92f85f350c63d7afe0f00f779b14df456bcb26b86`.

**Legacy records.** Lines without a `chain` property are legacy records. They are accepted only before the first chained record and are counted as `legacyRecords`; they are not covered by any hash. A legacy-only log is valid (`chainedRecords: 0`, `firstSeq`/`lastSeq`/`headHash: null`). New records appended after a legacy prefix start a fresh chain at `seq: 1`, `prevHash: "GENESIS"`. A legacy line after any chained line is `broken` (`legacy_after_chain`).

**Verification result.** `verifyAuditLines(lines, options?)` returns:

- `status`: `empty` (no non-empty lines), `valid`, `valid_with_pruned_prefix` (only with `allowPrunedPrefix: true` when the first chained record has `seq > 1` and a non-genesis `prevHash`), or `broken`;
- `recordsChecked`, `chainedRecords`, `legacyRecords`, `firstSeq`, `lastSeq`, `headHash` (for a broken chain these describe the valid prefix before the first bad line; `firstSeq`/`lastSeq`/`headHash` are `null` when no chained record was accepted);
- `firstBroken` (only when `broken`): `{ line, seq, reason }`, where `line` is the 1-based non-empty line number, `seq` is the claimed sequence if parsed or `null`, and `reason` is one of `invalid_json`, `not_object`, `invalid_chain`, `legacy_after_chain`, `seq_mismatch`, `prev_hash_mismatch`, `hash_mismatch`. The result never includes event contents.

`verifyAuditLines` also accepts `expectedSeq`/`expectedPrevHash` to verify a continuation segment that starts after an already verified head.

**Tamper-evident, not tamper-proof.** The chain makes modification, insertion, reordering, duplicate sequence numbers, deletion in the middle and a wrong hash/`prevHash` detectable during verification, provided an expected head-hash (for example shipped/anchored externally) is available. It is not a signature or MAC and does not protect against an owner or an OS-level process with file access: such an actor can rewrite the whole file and recompute a consistent chain, or truncate/delete the tail. Without an externally anchored head-hash, tail truncation/replacement cannot be detected. Treat the log as tamper-evident evidence to ship/anchor externally, not as tamper-proof storage.

### 3. Redaction rules

- Any object key matching (case-insensitive) `password`, `passwd`, `secret`, `token`, `api_key`/`apiKey`/`api-key`, `authorization`, `cookie`, `credential`, `private_key`/`privateKey` has its value replaced with `[REDACTED]`, recursively through objects and arrays.
- Strings longer than 2000 characters are truncated to 2000 characters plus `...`.
- Nesting deeper than 8 levels becomes `[TRUNCATED]` (also protects against cyclic objects).
- `undefined` values are omitted; redaction happens before canonicalization and hashing, and events are serialized as a single line via `JSON.stringify` with the computed `chain` envelope.
- `at` is taken from a valid finite non-negative event timestamp, otherwise from the audit clock, falling back to `0` if the clock is invalid.
- Policy content is not logged except `policyHash`, counts and error messages/issues; policies should not contain secrets.

### 4. Event types

All events are objects with `at` (epoch ms), `type`, and usually `code` (stable English machine code); chained records additionally carry the `chain` envelope.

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

### 5. Example

```json
{"type":"decision","code":"rule_allow","reasonCode":"rule_allow","at":1700000000000,"phase":"pre-execute","action":"allow","source":"rule","tool":"read","sessionId":"s-1","agentRole":"main","callId":"call-1","ruleId":"read-src","explanation":"Rule \"read-src\" (policy action: allow) produced allow for read(read) paths=[src/app.ts]","chain":{"seq":1,"prevHash":"GENESIS","hash":"dc793fdf9154fd68435991a64495067a32be263d47a013f6ab1d2704b04d4dff"}}
```

Canonical event for the hash above (keys sorted, `chain` omitted):

```json
{"action":"allow","agentRole":"main","at":1700000000000,"callId":"call-1","code":"rule_allow","explanation":"Rule \"read-src\" (policy action: allow) produced allow for read(read) paths=[src/app.ts]","phase":"pre-execute","reasonCode":"rule_allow","ruleId":"read-src","sessionId":"s-1","source":"rule","tool":"read","type":"decision"}
```

### 6. Limitations and operations

- The journal is tamper-evident only relative to a trusted/anchored head-hash; it is not cryptographically signed and is not tamper-proof. The owner (or an OS-level process with file access) can edit or rewrite it, including recomputing a consistent chain or deleting the tail. Tamper-evidence across restarts/truncation requires external log shipping/anchoring of the head-hash.
- Legacy records before the chain prefix are not covered by hashes; mixing legacy records after the chain starts is reported as `broken`.
- No automatic rotation or retention policy yet (the planned rotation/retention/sealed-segment work is a later stage). `audit`/`readRecent` refuses files above 16 MiB, corrupt lines or broken chains; appends verify the existing head on first use and stay blocked after corruption or a write failure until the file is repaired and the plugin restarted. Archive/rotate the file while the plugin is stopped, or fix permissions/disk space if writes fail — until then `allow` calls fail closed with `AUDIT_WRITE_FAILED`.
- `readRecent` scans lines in memory within the 16 MiB cap and returns the last `limit` entries with their `chain` envelopes (legacy entries have none).
- The audit log records decisions and mutations, not raw tool outputs or full policy text.

## Русский

### 1. Расположение и формат

- Файл: `<dataDir>/audit.jsonl` (`dataDir` по умолчанию — `<DSH_HOME>/permission-grants/<tenantId>`).
- Формат: append-only JSONL — один JSON-объект на строку, UTF-8, завершение `\n`. Новые записи содержат конверт `chain` (`seq`, `prevHash`, `hash`); legacy-строки без `chain` читаются как непроверяемый префикс (см. §2).
- Права: файл `0600`, каталог `0700`, где поддерживаются POSIX-права (на Windows — best effort).
- Доступ только владельцу: чтение через owner-only Remote `audit` (`request: { limit }`, целое 1…500; по умолчанию 100). У модели и инструментов нет API чтения аудита; файл не попадает в контекст модели.
- Безопасность пути: журнал должен быть обычным файлом, не symlink/каталогом; чтение/запись отвергают symlink и невалидный UTF-8 (`lstat`/`O_NOFOLLOW`/`fstat`, где доступно). `readRecent` отвергает файлы >16 MiB, невалидный UTF-8, повреждённые JSON-строки, не-объекты, некорректные конверты `chain` и разорванные цепочки.
- Проверка head и fail-closed: при первом `append` `AuditLog` лениво читает активный файл (до 16 MiB) и проверяет его; `readRecent` проверяет файл при каждом чтении. При повреждении, превышении размера, symlink/не-обычном файле или ошибке записи дальнейшие `append` отклоняются без изменения файла, `lastError()` (`snapshot.errors.audit`) хранит ошибку; чтения fail closed, пока текущее содержимое файла повреждено, а запись остаётся заблокированной до перезапуска плагина после исправления файла. Запись не бросает исключения наружу: ошибка возвращается runtime и сохраняется в `AuditLog.lastError()`. Ошибка записи аудита превращает `allow` в `deny` (`AUDIT_WRITE_FAILED`); при ошибке выдача гранта откатывается; при ошибке после списания использования в guard вызов отклоняется (консервативно).

### 2. Hash-chain и верификация

Чистые примитивы — в `src/host/audit-chain.ts` (без I/O): `AUDIT_CHAIN_GENESIS`, `canonicalAuditEvent`, `computeAuditChainHash`, `parseAuditRecord`, `verifyAuditLines`.

**Конверт.** Каждая chained-запись имеет ровно один верхнеуровневый объект `chain` ровно с тремя полями:

```json
{"type":"decision","code":"rule_allow","at":1700000000000,"chain":{"seq":1,"prevHash":"GENESIS","hash":"<64 lowercase hex>"}}
```

- `seq` — положительное безопасное целое; начинается с `1` для первой chained-записи в доступной истории и строго растёт на `+1`.
- `prevHash` — `AUDIT_CHAIN_GENESIS` (`"GENESIS"`) для `seq: 1`, иначе `hash` предыдущей записи.
- `hash` — 64 шестнадцатеричных символа в нижнем регистре (SHA-256).
- Верхнеуровневое поле `chain` принадлежит плагину: переданный вызывающим `chain` в событии игнорируется и заменяется вычисленным конвертом.

**Каноническое событие.** `canonicalAuditEvent(event)` даёт детерминированный вход для хэша:

- верхнеуровневое поле `chain` исключается (вложенные `chain` — обычные данные события);
- ключи объектов рекурсивно сортируются по UTF-16 code unit (`Array.prototype.sort()`), порядок массивов сохраняется;
- вывод — компактный JSON без пробелов; свойства объекта со значением `undefined` опускаются; нефинитные числа и неподдерживаемые элементы массивов становятся `null` (как при `JSON.stringify` для записанной строки);
- редактирование секретов выполняется **до** канонизации, хэширования и записи, поэтому хэш считается по уже отредактированному событию (секреты не попадают ни в хэш, ни в файл).

**Формула хэша.** UTF-8 байты, SHA-256 в нижнем регистре hex:

```text
hash = sha256( seq + "\n" + prevHash + "\n" + canonicalEvent )
```

Пример: для `{ "type": "decision", "code": "rule_allow", "at": 1700000000000 }` каноническое событие — `{"at":1700000000000,"code":"rule_allow","type":"decision"}`, а при `seq = 1`, `prevHash = "GENESIS"` хэш равен `243a529af4683236311c76f92f85f350c63d7afe0f00f779b14df456bcb26b86`.

**Legacy-записи.** Строки без свойства `chain` — legacy-записи. Они допустимы только до первой chained-записи и учитываются в `legacyRecords`; хэшем они не покрыты. Журнал только из legacy-записей валиден (`chainedRecords: 0`, `firstSeq`/`lastSeq`/`headHash: null`). Новые записи после legacy-префикса начинают цепочку заново с `seq: 1`, `prevHash: "GENESIS"`. Legacy-строка после любой chained-строки — `broken` (`legacy_after_chain`).

**Результат проверки.** `verifyAuditLines(lines, options?)` возвращает:

- `status`: `empty` (нет непустых строк), `valid`, `valid_with_pruned_prefix` (только при `allowPrunedPrefix: true`, когда первая chained-запись имеет `seq > 1` и `prevHash` не genesis) или `broken`;
- `recordsChecked`, `chainedRecords`, `legacyRecords`, `firstSeq`, `lastSeq`, `headHash` (для `broken` описывают валидный префикс до первой плохой строки; `firstSeq`/`lastSeq`/`headHash` равны `null`, если ни одна chained-запись не принята);
- `firstBroken` (только для `broken`): `{ line, seq, reason }`, где `line` — номер непустой строки с 1, `seq` — заявленный номер последовательности (если распарсен) или `null`, `reason` — `invalid_json`, `not_object`, `invalid_chain`, `legacy_after_chain`, `seq_mismatch`, `prev_hash_mismatch` или `hash_mismatch`. Содержимое событий в результат не попадает.

`verifyAuditLines` также принимает `expectedSeq`/`expectedPrevHash` для проверки сегмента-продолжения после уже проверенного head.

**Tamper-evident, но не tamper-proof.** Цепочка позволяет обнаружить при верификации изменение, вставку, перестановку, дубликат `seq`, удаление в середине и неверный `hash`/`prevHash` при наличии ожидаемого head-hash (например, выгруженного/заякоренного вовне). Это не подпись и не MAC и не защищает от владельца или процесса ОС с доступом к файлам: такой актор может переписать весь файл и пересчитать согласованную цепочку либо обрезать/удалить хвост. Без внешне зафиксированного head-hash удаление/подмена хвоста не обнаруживается. Журнал следует считать tamper-evident доказательством для внешней выгрузки/якорения, а не tamper-proof хранилищем.

### 3. Правила редактирования

- Ключи объектов, совпадающие (без учёта регистра) с `password`, `passwd`, `secret`, `token`, `api_key`/`apiKey`/`api-key`, `authorization`, `cookie`, `credential`, `private_key`/`privateKey`, рекурсивно заменяются на `[REDACTED]` (включая массивы).
- Строки длиннее 2000 символов обрезаются до 2000 + `...`.
- Глубина вложенности больше 8 уровней становится `[TRUNCATED]` (защищает и от циклических объектов).
- `undefined` опускается; редактирование выполняется до канонизации и хэширования, событие сериализуется в одну строку через `JSON.stringify` с вычисленным конвертом `chain`.
- `at` берётся из конечной неотрицательной метки события, иначе из часов аудита, иначе `0`.
- Содержимое политики не логируется (только `policyHash`, счётчики, сообщения/ошибки/issues); секретов в политике быть не должно.

### 4. Типы событий

Все события — объекты с `at` (epoch ms), `type` и обычно `code` (стабильный английский машинный код); chained-записи дополнительно содержат конверт `chain`.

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

### 5. Пример

```json
{"type":"decision","code":"rule_allow","reasonCode":"rule_allow","at":1700000000000,"phase":"pre-execute","action":"allow","source":"rule","tool":"read","sessionId":"s-1","agentRole":"main","callId":"call-1","ruleId":"read-src","explanation":"Rule \"read-src\" (policy action: allow) produced allow for read(read) paths=[src/app.ts]","chain":{"seq":1,"prevHash":"GENESIS","hash":"dc793fdf9154fd68435991a64495067a32be263d47a013f6ab1d2704b04d4dff"}}
```

Каноническое событие для этого хэша (ключи отсортированы, `chain` исключён):

```json
{"action":"allow","agentRole":"main","at":1700000000000,"callId":"call-1","code":"rule_allow","explanation":"Rule \"read-src\" (policy action: allow) produced allow for read(read) paths=[src/app.ts]","phase":"pre-execute","reasonCode":"rule_allow","ruleId":"read-src","sessionId":"s-1","source":"rule","tool":"read","type":"decision"}
```

### 6. Ограничения и эксплуатация

- Журнал tamper-evident только относительно доверенного/заякоренного head-hash; он не подписан криптографически и не tamper-proof. Владелец (или процесс ОС с доступом к файлам) может его менять или переписать целиком, включая пересчёт согласованной цепочки или удаление хвоста. Для tamper-evidence между перезапусками/при усечении нужна внешняя выгрузка/якорение head-hash.
- Legacy-записи до начала цепочки не покрыты хэшами; смешение legacy после начала цепочки даёт `broken`.
- Автоматической ротации и retention пока нет (ротация/retention/sealed-сегменты — следующий этап). `audit`/`readRecent` отвергают файл >16 MiB, битые строки и разорванные цепочки; `append` проверяет существующий head при первом обращении и остаётся заблокированным после повреждения или ошибки записи до исправления файла и перезапуска плагина. Архивировать/ротировать при остановленном плагине; при ошибке записи исправить права/диск — до этого allow-вызовы отклоняются (`AUDIT_WRITE_FAILED`).
- `readRecent` читает строки в память в пределах 16 MiB и возвращает последние `limit` записей с их конвертами `chain` (у legacy-записей его нет).
- Аудит фиксирует решения и мутации, но не сырой вывод инструментов и не полный текст политики.
