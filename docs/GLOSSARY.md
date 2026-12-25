# dsh-access-grants — Domain Glossary

Словарь домена плагина `dsh-access-grants`: тонкогранулярные права на вызовы инструментов в сессиях DeepSeek Harness (DSH). Канонические термины — английские (они же используются в коде, JSON-ключах и машинных кодах); в скобках — русские эквиваленты для документации и UI.

## Language

### Actors and boundaries

**Tenant** (RU: тенант):
Логическая группа, заданная `tenantId` в конфиге плагина и в **Policy**; один процесс DSH обслуживает ровно один **Tenant**.
_Avoid_: Organization, workspace

**User / Owner** (RU: пользователь / владелец):
Владелец личной установки DSH, который управляет **Policy** тенанта и правами своих **Session**; отдельного `userId` нет.
_Avoid_: Account, admin, principal (для владельца)

**Session** (RU: сессия):
Диалог или задача с уникальным `sessionId`; **Session settings** и **Grant** привязаны к сессии.
_Avoid_: Chat, conversation

**Agent** (RU: агент):
Инициатор вызова инструмента, определяемый по `SessionHeader`: `main` (не субагент), `subagent` или `preset:<name>`.
_Avoid_: Caller, worker

**Subagent** (RU: субагент):
**Agent** с `origin === 'subagent'` и заполненным `parentSession`; наследует **Grant** только по цепочке **Lineage** и только если это разрешено **Grant bounds**.
_Avoid_: Child process, worker

**Fork** (RU: форк):
Новая **Session** с новым `sessionId`, даже если исторически сохранён `parentSession`; форк получает чистый лист и не наследует интерактивные **Grant**.
_Avoid_: Branch, copy

**Lineage** (RU: линия предков):
Упорядоченная цепочка **Session** от текущей к родительской, где переход к родителю допустим только для **Subagent**; используется для проверки наследования **Grant**.
_Avoid_: Chain, ancestry

**Subject scope** (RU: область субъекта):
Область действия **Grant**: конкретная **Session**, дерево субагентов сессии или **Agent** (с учётом селекторов агентов в **Rule** и **Grant bounds**).
_Avoid_: Scope (без уточнения), target

### Policy and decisions

**Capability** (RU: возможность):
Что именно разрешает вызов: имя инструмента, семантический **Tool effect** и типизированные цели (нормализованные пути); снимок capability фиксируется в **Grant**.
_Avoid_: Permission, operation

**Lexical path** (RU: лексический путь):
Нормализованный путь **Capability** до раскрытия ссылок (относительно `cwd` или абсолютный); именно по нему ядро строит лексическую **Decision** и снимок **Grant**.
_Avoid_: Raw path, requested path

**Real path / Resolved path** (RU: реальный путь):
Канонический путь цели после `lstat`/`realpath` (с учётом symlink/junction, цепочек ссылок и симлинк-предков/cwd); выражается относительно реального `cwd`, если цель внутри него, иначе абсолютно. Используется для второй оценки **Capability** и пометки `Resolved real paths` в аудите; при ошибке разрешения вызов отклоняется с `PATH_RESOLUTION_FAILED`.
_Avoid_: Target path, canonical link

**Tool effect** (RU: эффект инструмента):
Семантический эффект вызова: `read`, `write`, `delete`, `execute`, `network` или `unknown`; неизвестный инструмент имеет эффект `unknown` и требует явного правила по имени инструмента.
_Avoid_: Action (для эффекта), category

**Policy** (RU: политика тенанта):
JSON-документ версии `version: 1` с **Rule**, `defaultAction` и **Session profile**; задаёт жёсткие рамки и значения по умолчанию для **Tenant**.
_Avoid_: Config, ruleset, ACL

**Policy editor** (RU: редактор политики):
Визуальный режим Settings → «Права доступа» с вкладками «Правила» и «JSON»: форма представляет тот же строгий `policy v1`, JSON остаётся полным fallback; оба режима работают с одним черновиком и сохраняют только по явному действию владельца.
_Avoid_: Policy builder UI, visual config

**Policy draft** (RU: черновик политики):
Несохранённое каноническое состояние **Policy** в редакторе (общее для формы и JSON, включая deny-by-default черновик первого запуска); сравнивается с baseline для dirty-баннера и не записывается на диск без явного Save через owner-only `savePolicy`.
_Avoid_: Temp policy, unsaved config

**Rule** (RU: правило):
Элемент **Policy** с уникальным `id`, селекторами `match`, действием и (для `ask`) **Grant bounds**.
_Avoid_: Entry, matcher

**Rule action** (RU: действие правила):
Одно из значений `allow`, `ask`, `deny`; итоговое **Decision** выбирает строжайшее действие (`deny` > `ask` > `allow`) и применяет `defaultAction` только если ни одно правило не совпало.
_Avoid_: Effect, result

**Session profile** (RU: профиль сессии):
Именованный шаблон в `sessionProfiles` **Policy**, который может только ужесточать `defaultAction` и действия отдельных **Rule**; используется как основа **Session settings**.
_Avoid_: Preset, template

**Session settings** (RU: настройки сессии):
Пользовательские настройки прав конкретной **Session** в пределах **Policy**: выбранный **Session profile** и дополнительные **Tightening** по `ruleId`.
_Avoid_: User policy, overrides

**Tightening** (RU: ужесточение):
Перевод действия по шкале `allow` → `ask` → `deny` (или сохранение того же действия); ослабление запрещено на всех уровнях ниже **Policy**.
_Avoid_: Override, restriction

**Decision** (RU: решение):
Результат вычисления `evaluate(...)`: итоговое действие `allow`/`ask`/`deny`, источник (правило, грант, значение по умолчанию или ошибка), причина с машинным кодом и объяснение, какое правило или **Grant** сработали.
_Avoid_: Verdict, outcome

**Approval** (RU: подтверждение):
Выбор **User / Owner** в карточке подтверждения для `ask`-вызова: запретить, разрешить один раз или выдать **Grant** с разрешённым TTL; только Approval создаёт интерактивный **Grant**.
_Avoid_: Consent, prompt

### Grants and lifecycle

**Grant** (RU: грант):
Выданное **User / Owner** или администратором право на снимок **Capability** в рамках **Rule** и **Grant bounds**: с `tenantId`, `sessionId`, TTL/истечением, лимитом использований, `policyHash`, источником и статусом отзыва.
_Avoid_: Token, permission, allowance

**Administrative grant** (RU: административный грант):
**Grant** со `source: 'admin'`, явно выданный **User / Owner** через owner-only `issueGrant` (в UI — форма выдачи в панели сессии или Settings → «Гранты сессий») в рамках **Grant bounds** выбранного `ask`-**Rule**; не требует **Approval** и всегда пишется в **Audit** как `grant_issued`.
_Avoid_: Manual approval, auto grant

**Grant bounds** (RU: рамки гранта):
Блок `grant` в `ask`-**Rule**: допустимые TTL-варианты, `maxTtl`, `maxUses`, `subagents`, допустимые агенты и `scopes` (`call`/`rule`); **Grant** не может быть шире этих рамок.
_Avoid_: Limits, grant policy

**Policy hash** (RU: хеш политики):
Отпечаток валидной **Policy** (вычисляется хостом), сохраняемый в **Grant** для аудита и обнаружения изменений; при проверке **Grant** всегда переоценивается по текущей **Policy**.
_Avoid_: Version, digest

**Revocation** (RU: отзыв):
Пометка **Grant** как отозванного (`revoked: true`, `revokedAt`); отозванный грант не действует на следующие вызовы, включая субагентов.
_Avoid_: Deletion, cancel

### Operations and observability

**Audit** (RU: аудит):
Собственный append-only JSONL-журнал решений, выдач/использований/отзывов **Grant** и ошибок **Policy** с машинными кодами и редактированием секретов; не попадает в контекст модели.
_Avoid_: Log, telemetry
