# dsh-access-grants — Audit Log

## English

### 1. Location and format

- Active file: `<dataDir>/audit.jsonl` (default `dataDir`: `<DSH_HOME>/permission-grants/<tenantId>`). Sealed segments live in the same directory with monotonic zero-padded names `audit-000001.jsonl`, `audit-000002.jsonl`, … (strict canonical pattern `^audit-\d{6,}\.jsonl$` with a six-digit minimum and no redundant leading zeros: `audit-0000001.jsonl` is rejected). The hash chain continues across sealed segments and the active file.
- Format: append-only JSONL — one JSON object per line, UTF-8, newline-terminated. New records carry a `chain` envelope (`seq`, `prevHash`, `hash`); legacy lines without `chain` are read as an unverified prefix (see §2).
- Config: `auditMaxFileBytes` (integer, default `4 * 1024 * 1024`, range `65_536…16 * 1024 * 1024`) bounds the active file; `auditRetentionSegments` (integer, default `5`, range `1…100`) is how many newest sealed segments are kept. Unknown configuration fields and out-of-range or non-integer values are rejected at plugin load.
- Rotation and retention: before an append, if the active file is non-empty and `size(active) + byteLength(line + "\n") > auditMaxFileBytes`, the active file is checked as a regular non-symlink file, renamed to the next sealed segment (`audit-000001.jsonl`, …), chmod `0600` best effort, and the oldest sealed segments beyond `auditRetentionSegments` are deleted; the new record then goes to a fresh active file. A single line larger than `auditMaxFileBytes` is rejected explicitly without rotating or writing. Normal appends keep the active file within the threshold, and rotation fails closed on any rename/retention error without losing data (if retention fails after the rename, the previous active data remains in the new sealed segment and the new record is not written). `chmod` failures are best effort as described above. Retention deletes only oldest sealed segments and keeps at least one sealed segment for head recovery; pruning happens during rotation.
- Permissions: files `0600`, directory `0700` where POSIX modes are supported (best effort on Windows).
- Owner access only: read through the owner-only Remote method `audit` (`request: { limit }`, integer 1…500; default 100). The model and tools have no API to read the audit file; the audit file is never injected into model context.
- Path and segment safety: the active log path must be a regular file, never a symlink or directory; reads/writes reject symlinks and invalid UTF-8 (`lstat`/`O_NOFOLLOW`/`fstat` where available). Names starting with `audit-` are reserved for sealed segments: any non-canonical name, symlink, directory, non-regular file or segment above 16 MiB is rejected. `readRecent` rejects corrupt JSON lines, non-object lines, malformed `chain` envelopes, broken chains, legacy records after the chain, oversized files and histories above the total read limit.
- Head verification and fail-closed state: on first use `AuditLog` lazily verifies the available history — sealed segments in ascending numeric order, then the active file (up to 16 MiB per file, 64 MiB total). If the active file is empty or missing, the chain head is recovered from the newest sealed segment (or genesis when there is no chained history). If the oldest retained segment starts at `seq > 1` with a non-genesis `prevHash`, it is accepted as a pruned prefix; a sequence/`prevHash`/hash break at or between segments, a legacy line after the chain, or an unexpected segment entry is `broken`. `readRecent` verifies the history on every read and returns the last `limit` records across segments and the active file. If history is corrupt, oversized, blocked by a symlink/non-regular file or unexpected segment name, or rotation/retention/write fails, appends are rejected from then on without writing new records and without losing existing data (a failed retention after rotation leaves the previous active data in the new sealed segment); `lastError()` (`snapshot.errors.audit`) holds the error, reads fail closed while the history is corrupt, and writes stay blocked until the plugin is restarted after repairing the files. Writes never throw to callers: failures are returned to the runtime and stored in `AuditLog.lastError()`. A failed audit write turns an `allow` decision into `deny` (`AUDIT_WRITE_FAILED`); failed grant issuance rolls back the new grant; guard consumption is conservative if a later audit write fails.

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

**Legacy records.** Lines without a `chain` property are legacy records. They are accepted only before the first chained record and are counted as `legacyRecords`; they are not covered by any hash. A legacy-only log is valid (`chainedRecords: 0`, `firstSeq`/`lastSeq`/`headHash: null`). New records appended after a legacy prefix start a fresh chain at `seq: 1`, `prevHash: "GENESIS"`. A legacy-only active file can rotate into a sealed segment; the chain still starts at `seq: 1` in the next segment/active file, and verification reads the legacy prefix before the chain across segments. A legacy line after any chained line is `broken` (`legacy_after_chain`), including when the chain started in an earlier sealed segment.

**Verification result.** `verifyAuditLines(lines, options?)` returns:

- `status`: `empty` (no non-empty lines), `valid`, `valid_with_pruned_prefix` (only with `allowPrunedPrefix: true` when the first chained record has `seq > 1` and a non-genesis `prevHash`), or `broken`;
- `recordsChecked`, `chainedRecords`, `legacyRecords`, `firstSeq`, `lastSeq`, `headHash` (for a broken chain these describe the valid prefix before the first bad line; `firstSeq`/`lastSeq`/`headHash` are `null` when no chained record was accepted);
- `firstBroken` (only when `broken`): `{ line, seq, reason }`, where `line` is the 1-based non-empty line number, `seq` is the claimed sequence if parsed or `null`, and `reason` is one of `invalid_json`, `not_object`, `invalid_chain`, `legacy_after_chain`, `seq_mismatch`, `prev_hash_mismatch`, `hash_mismatch`. The result never includes event contents.

`verifyAuditLines` also accepts `expectedSeq`/`expectedPrevHash` to verify a continuation segment that starts after an already verified head. Legacy lines in such a continuation call (expected start other than `seq: 1`/`GENESIS`) are rejected as `legacy_after_chain`.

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

- The journal is tamper-evident only relative to a trusted/anchored head-hash; it is not cryptographically signed and is not tamper-proof. The owner (or an OS-level process with file access) can edit or rewrite it, including recomputing a consistent chain or deleting the tail. Tamper-evidence across restarts/truncation requires external log shipping/anchoring of the head-hash. Retention intentionally removes older sealed segments: when external anchoring is required, ship/anchor a segment's head-hash before it is pruned. After pruning, verification reports a pruned prefix (`valid_with_pruned_prefix` when enabled) and cannot prove integrity before the oldest retained record.
- Legacy records before the chain prefix are not covered by hashes; mixing legacy records after the chain starts is reported as `broken`.
- Automatic rotation keeps the active file under `auditMaxFileBytes` (default 4 MiB, max 16 MiB) and retention keeps the newest `auditRetentionSegments` (default 5, range 1…100) sealed segments. Rotation runs before an append would cross the threshold; a single line above the threshold is rejected. Retention prunes oldest segments only during rotation. If the active file is empty/missing, the head is restored from the newest sealed segment.
- Read and verification caps: 16 MiB per file and 64 MiB total across sealed segments plus the active file. Exceeding a cap, a corrupt line, broken chain, symlink/directory/non-regular segment, unexpected `audit-` segment name, invalid UTF-8 or a rotation/retention/write failure fails closed: `lastError()` (`snapshot.errors.audit`) is set, reads fail closed while history is corrupt, appends stay blocked in this process, and `allow` calls fail closed with `AUDIT_WRITE_FAILED` until the files are repaired and the plugin restarted. Data already rotated into a sealed segment is not discarded on a later retention error.
- Retention settings are independent: `auditRetentionSegments` (up to 100) times `auditMaxFileBytes` (up to 16 MiB) can exceed the 64 MiB total verification cap. Once retained history is above the cap, head loading and `readRecent` fail closed with the structured total-read-limit error and appends stay blocked; archive/remove older sealed segments manually while the plugin is stopped before restarting it.
- Manual operations: stop the plugin before archiving/moving the log; move `audit.jsonl` together with its `audit-*.jsonl` segments and keep canonical names. Do not rename/delete individual middle segments, place symlinks/directories with reserved `audit-` names in `dataDir`, or mix segments from different tenants; fix permissions/disk space if writes fail, then restart.
- `readRecent` scans JSONL lines within the 16 MiB/file and 64 MiB total caps and returns the last `limit` entries across sealed segments and the active file with their `chain` envelopes (legacy entries have none).
- The audit log records decisions and mutations, not raw tool outputs or full policy text.

## Русский

### 1. Расположение и формат

- Активный файл: `<dataDir>/audit.jsonl` (`dataDir` по умолчанию — `<DSH_HOME>/permission-grants/<tenantId>`). Sealed-сегменты лежат в том же каталоге с монотонными именами с ведущими нулями `audit-000001.jsonl`, `audit-000002.jsonl`, … (строгий канонический шаблон `^audit-\d{6,}\.jsonl$`, минимум шесть цифр с ведущими нулями без лишних нулей: `audit-0000001.jsonl` отклоняется). Hash-chain продолжается через sealed-сегменты и активный файл.
- Формат: append-only JSONL — один JSON-объект на строку, UTF-8, завершение `\n`. Новые записи содержат конверт `chain` (`seq`, `prevHash`, `hash`); legacy-строки без `chain` читаются как непроверяемый префикс (см. §2).
- Конфиг: `auditMaxFileBytes` (целое, по умолчанию `4 * 1024 * 1024`, диапазон `65_536…16 * 1024 * 1024`) ограничивает активный файл; `auditRetentionSegments` (целое, по умолчанию `5`, диапазон `1…100`) — сколько последних sealed-сегментов хранить. Неизвестные поля конфига и значения вне диапазона/нецелые отклоняются при загрузке плагина.
- Ротация и retention: перед `append`, если активный файл не пуст и `size(active) + byteLength(line + "\n") > auditMaxFileBytes`, активный файл проверяется как обычный не-symlink файл, переименовывается в следующий sealed-сегмент (`audit-000001.jsonl`, …), `chmod 0600` best effort, затем самые старые sealed-сегменты сверх `auditRetentionSegments` удаляются; новая запись пишется в новый пустой активный файл. Одиночная строка больше `auditMaxFileBytes` отклоняется явно без ротации и записи. Обычные `append` держат активный файл в пределах порога; ошибка переименования/retention приводит к fail closed без потери данных (при ошибке retention после переименования прежние данные активного файла сохранены в новом sealed-сегменте, новая запись не пишется). Ошибки `chmod` — best effort, как указано выше. Retention удаляет только самые старые sealed-сегменты и оставляет минимум один sealed-сегмент для восстановления head; удаление выполняется во время ротации.
- Права: файлы `0600`, каталог `0700`, где поддерживаются POSIX-права (на Windows — best effort).
- Доступ только владельцу: чтение через owner-only Remote `audit` (`request: { limit }`, целое 1…500; по умолчанию 100). У модели и инструментов нет API чтения аудита; файл не попадает в контекст модели.
- Безопасность пути и сегментов: активный журнал должен быть обычным файлом, не symlink/каталогом; чтение/запись отвергают symlink и невалидный UTF-8 (`lstat`/`O_NOFOLLOW`/`fstat`, где доступно). Имена, начинающиеся с `audit-`, зарезервированы за sealed-сегментами: неканоническое имя, symlink, каталог, не-обычный файл или сегмент >16 MiB отвергаются. `readRecent` отвергает повреждённые JSON-строки, не-объекты, некорректные конверты `chain`, разорванные цепочки, legacy-записи после начала цепочки, слишком большие файлы и историю сверх общего лимита чтения.
- Проверка head и fail-closed: при первом обращении `AuditLog` лениво проверяет доступную историю — sealed-сегменты по возрастанию номеров, затем активный файл (до 16 MiB на файл, 64 MiB суммарно). Если активный файл пуст или отсутствует, head цепочки восстанавливается из последнего sealed-сегмента (или genesis, если chained-истории нет). Если самый старый из сохранённых сегментов начинается с `seq > 1` и не-genesis `prevHash`, он принимается как усечённый префикс (pruned prefix); разрыв `seq`/`prevHash`/hash на границе или внутри сегмента, legacy-строка после начала цепочки или неожиданная запись сегмента дают `broken`. `readRecent` проверяет историю при каждом чтении и возвращает последние `limit` записей через сегменты и активный файл. При повреждении, превышении размера, symlink/не-обычном файле или неожиданном имени сегмента либо ошибке ротации/retention/записи дальнейшие `append` отклоняются без записи новых данных и без потери существующих (при ошибке retention после ротации прежние данные активного файла остаются в новом sealed-сегменте), а `lastError()` (`snapshot.errors.audit`) хранит ошибку; чтения fail closed, пока история повреждена, а запись остаётся заблокированной до перезапуска плагина после исправления файлов. Запись не бросает исключения наружу: ошибка возвращается runtime и сохраняется в `AuditLog.lastError()`. Ошибка записи аудита превращает `allow` в `deny` (`AUDIT_WRITE_FAILED`); при ошибке выдача гранта откатывается; при ошибке после списания использования в guard вызов отклоняется (консервативно).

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

**Legacy-записи.** Строки без свойства `chain` — legacy-записи. Они допустимы только до первой chained-записи и учитываются в `legacyRecords`; хэшем они не покрыты. Журнал только из legacy-записей валиден (`chainedRecords: 0`, `firstSeq`/`lastSeq`/`headHash: null`). Новые записи после legacy-префикса начинают цепочку заново с `seq: 1`, `prevHash: "GENESIS"`. Активный файл только из legacy-записей может ротироваться в sealed-сегмент; цепочка всё равно начинается с `seq: 1` в следующем сегменте/активном файле, а проверка читает legacy-префикс перед цепочкой через сегменты. Legacy-строка после любой chained-строки — `broken` (`legacy_after_chain`), в том числе когда цепочка началась в более раннем sealed-сегменте.

**Результат проверки.** `verifyAuditLines(lines, options?)` возвращает:

- `status`: `empty` (нет непустых строк), `valid`, `valid_with_pruned_prefix` (только при `allowPrunedPrefix: true`, когда первая chained-запись имеет `seq > 1` и `prevHash` не genesis) или `broken`;
- `recordsChecked`, `chainedRecords`, `legacyRecords`, `firstSeq`, `lastSeq`, `headHash` (для `broken` описывают валидный префикс до первой плохой строки; `firstSeq`/`lastSeq`/`headHash` равны `null`, если ни одна chained-запись не принята);
- `firstBroken` (только для `broken`): `{ line, seq, reason }`, где `line` — номер непустой строки с 1, `seq` — заявленный номер последовательности (если распарсен) или `null`, `reason` — `invalid_json`, `not_object`, `invalid_chain`, `legacy_after_chain`, `seq_mismatch`, `prev_hash_mismatch` или `hash_mismatch`. Содержимое событий в результат не попадает.

`verifyAuditLines` также принимает `expectedSeq`/`expectedPrevHash` для проверки сегмента-продолжения после уже проверенного head. Legacy-строки в таком вызове-продолжении (ожидаемый старт не `seq: 1`/`GENESIS`) отклоняются как `legacy_after_chain`.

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

- Журнал tamper-evident только относительно доверенного/заякоренного head-hash; он не подписан криптографически и не tamper-proof. Владелец (или процесс ОС с доступом к файлам) может его менять или переписать целиком, включая пересчёт согласованной цепочки или удаление хвоста. Для tamper-evidence между перезапусками/при усечении нужна внешняя выгрузка/якорение head-hash. Retention намеренно удаляет старые sealed-сегменты: если нужно внешнее якорение, выгрузите/заякорите head-hash сегмента до его удаления. После удаления проверка сообщает об усечённом префиксе (`valid_with_pruned_prefix`, если разрешено) и не может доказать целостность до самой старой сохранённой записи.
- Legacy-записи до начала цепочки не покрыты хэшами; смешение legacy после начала цепочки даёт `broken`.
- Автоматическая ротация держит активный файл в пределах `auditMaxFileBytes` (по умолчанию 4 MiB, максимум 16 MiB), retention хранит последние `auditRetentionSegments` (по умолчанию 5, диапазон 1…100) sealed-сегментов. Ротация выполняется перед `append`, который превысил бы порог; одиночная строка больше порога отклоняется. Retention удаляет старые сегменты только во время ротации. Если активный файл пуст/отсутствует, head восстанавливается из последнего sealed-сегмента.
- Лимиты чтения/проверки: 16 MiB на файл и 64 MiB суммарно по sealed-сегментам и активному файлу. Превышение лимита, битая строка, разорванная цепочка, symlink/каталог/не-обычный сегмент, неожиданное имя `audit-*`, невалидный UTF-8 или ошибка ротации/retention/записи приводят к fail closed: выставляется `lastError()` (`snapshot.errors.audit`), чтения fail closed при повреждённой истории, `append` блокируются в этом процессе, а `allow`-вызовы отклоняются с `AUDIT_WRITE_FAILED` до исправления файлов и перезапуска плагина. Уже ротированные в sealed-сегмент данные не теряются при последующей ошибке retention.
- Параметры retention независимы: `auditRetentionSegments` (до 100) × `auditMaxFileBytes` (до 16 MiB) может превысить общий лимит проверки 64 MiB. Если сохранённая история выше лимита, загрузка head и `readRecent` падают fail closed со структурированной ошибкой общего лимита чтения, а `append` остаются заблокированы; перед перезапуском плагина вручную архивируйте/удалите старые sealed-сегменты при остановленном плагине.
- Ручные операции: перед архивированием/переносом журнала остановите плагин и переносите `audit.jsonl` вместе с его сегментами `audit-*.jsonl`, сохраняя канонические имена. Не переименовывайте/не удаляйте отдельные средние сегменты, не размещайте symlink/каталоги с зарезервированными именами `audit-*` в `dataDir` и не смешивайте сегменты разных тенантов; при ошибке записи исправьте права/диск и перезапустите плагин.
- `readRecent` читает JSONL-строки в пределах лимитов 16 MiB/файл и 64 MiB суммарно и возвращает последние `limit` записей через sealed-сегменты и активный файл с их конвертами `chain` (у legacy-записей его нет).
- Аудит фиксирует решения и мутации, но не сырой вывод инструментов и не полный текст политики.
