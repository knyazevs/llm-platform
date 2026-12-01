# v0.9.2 — Source integrity and explicit configuration

- Release report schema 3: SHA-256 inventory of Rust sources, tests, configuration templates, workflow, documentation and packaging scripts. Recheck before packaging; packaged support files individually checked against report. Old report schema rejected.
- Gateway only reads `.env` in current working directory, not ancestors; an existing invalid file is an error. Added doctor regression test using parent and local `.env`.
- No changes to regional policy, collection of diagnostics or `/access`.
- Rust compilation and HTTP regression tests remain blocked: Cargo unavailable. Auxiliary tests are reported separately. Source hashes are local integrity checks, not signatures or CI attestation.

# v0.9.1 — release gate (uncompiled candidate)

- Release tests run the same binaries that are packaged, including Risk Lab.
- Packaging rejects incomplete/debug reports and changed binaries or Cargo.lock.
- CI shares one resolved lockfile across OS jobs and preserves reports.
- Test subprocesses ignore deployed application configuration; Cargo keeps configured network proxies.
- No change to collection, regional policy or model API.
- Local Rust build blocked; no stable release or executable distribution.

# v0.9.0 — System verification (source release)

- Единый runner `scripts/verify.py`: PASS/FAIL/BLOCKED/SKIP, JSON, ненулевой код при неполном полном прогоне. CI сохраняет отчёты по ОС; упаковка следует за успешной проверкой и сборкой.
- `tests/check_system.py`: активная сессия и региональный отказ, соответствие `/access`, Shadow Mode, отказ и обрыв mock upstream, незавершённый SSE, rollback локальной истории, параллельность и rate limit, best-effort logout, пять диагностических замеров.
- Risk Lab: 51 synthetic case теперь проверяет согласованность score, factors, reasons и decision с пользовательским отчётом и статус отозванного устройства.
- CLI: завершение сессии после ошибки чата или `models`, отдельный 5-секундный timeout logout. Аварийное завершение и потеря сети оставляют TTL/revoke.
- TESTING.md: матрица сценариев, инструкция CI и ручной release gate.
- Локально PASS 8 вспомогательных групп (включая тест Python-имитаций); 11 групп BLOCKED из-за отсутствия Cargo. Не проверены Rust/HTTP, реальная LM Studio, нативные keychain, внешний WAF и нагрузка. Региональные правила, API и SQLite-схема не изменены.

# v0.8.0 — Deployment and packaging

- Раздельные ZIP для CLI и Gateway/Risk Lab с платформенным манифестом и SHA-256; установщик без замены существующего релиза.
- Persistent server state, безопасная инициализация `.env` с новым admin token, лаунчеры PowerShell/sh.
- `llm-gateway doctor` и `doctor --public`: общая Rust-валидация конфигурации и MMDB, список моделей, локальный профиль безопасности. Не заменяет внешний аудит.
- Документация WAF с точным исключением POST `/auth/access`, резервных копий и миграции.
- CI: упаковка после тестов; тесты упаковки и doctor. Нет автопубликации, подписи релизов, системной службы и автоматического обновления.
- Схема БД, CLI-протокол и политика не менялись. Компиляция и HTTP-тест doctor ещё не выполнены в данной среде.

# v0.7.1 — User-facing access transparency

- `llm access`, `llm access --json`, `/access` и подсказка при отказе. Показывает серверную оценку, реальные факторы и неизвестные значения; вывод не передаётся модели.
- Отдельный подписанный diagnostic-only POST `/auth/access` без session token; зарегистрированный ключ, отдельное хранилище nonce, ограничение частоты, no-store. Доступен при региональном отказе и отзыве, если WAF пропускает диагностику.
- Переиспользует Policy Engine и общие константы баллов. Нет изменения региональных правил. Региональный score не является вероятностью или оценкой личности.
- SQL regression и HTTP/Rust тесты; Cargo и HTTP-проверки здесь не выполнены.

# v0.7.0 — Authorization hardening

- Ed25519 proof-of-possession на inference/logout: подпись связывает токен, метод, маршрут, хеш точного тела, время и одноразовый nonce. По умолчанию обязательна; локальный режим совместимости отключает обязательность.
- SQLite `request_nonces`: атомарная проверка повтора, сохранение хешей, удаление вместе с сессией, аддитивная миграция.
- OS credential store через keyring 3.6.3, явная миграция старого ключа, отсутствие автоматического plaintext fallback. Локальный тестовый режим явно маркирован.
- `revoke-sessions`, ручная замена ключа через revoke/enroll; старый ключ при миграции сохраняется. Уже начатый inference не прерывается.
- Новые unit/HTTP тесты; выполнены SQL-тесты и прежние вспомогательные проверки, включая гонку 16 подключений. Cargo, native keychain и HTTP/Rust тесты не проверены.
- Региональная политика, сбор диагностических данных и LM Studio backend не изменены. Не production-ready.

# v0.6.0

- MCP: явная конфигурация доверенных локальных stdio-серверов, классический JSON-RPC handshake, обнаружение инструментов, вызовы с подтверждением, ограничение размеров и времени, изоляция переменных окружения.
- Запрет MCP в plan/read-only; никакого автоматического поиска конфигурации в проектах.
- Ratatui: опциональный многострочный редактор промптов, сохранение прежнего режима потокового ответа.
- Синтетический MCP fixture и новый сквозной тест в CI.
- Протокол Gateway и схема SQLite не менялись.
- Не реализованы HTTP/modern MCP, полноценный TUI диалогов и точный токенизатор. Сборка Rust не подтверждена.

# 0.5.0 — Persistent CLI conversations and bounded context

- Opt-in named local SQLite conversations, scope binding (server/device/workspace/model), optimistic revision and generation guard, list/delete/clear. Default ephemeral behavior unchanged.
- Bound outbound serialized message/schema size by dropping whole oldest turns; preserve system and active turn. Not a tokenizer or a summary engine.
- Add `--read-only`, `/context`, `/permissions`, optional approved Git status/diff. No shell for Git invocation; trusted repositories only. Validate tool-call batch identities and avoid executing new calls at the final round.
- Add SQL regression, Rust unit tests and synthetic CLI/gateway integration tests to CI. Gateway policy and schema unchanged.
- Verified in preparation environment: SQL history/storage/analytics checks, dashboard stub, native Git diff invocation, Python syntax, TOML. Rust compilation, actual CLI tests and integration with LM Studio not executed. TUI/MCP, encrypted history and secure key storage deferred.

---

# 0.4.0 — Access analytics and historical policy replay

- Add atomic, retention-bound `event_replay` snapshots for new events; additive migration preserves v0.3 audit records. No client protocol changes.
- Add read-only `llm-gateway analytics --days 7` and authenticated `GET /admin/analytics?days=7`: UTC-day/stage counts, historical vs counterfactual effective decisions, coverage and bounded replay of up to 2000 latest eligible events.
- Share enrollment-only decision handling between Gateway and replay; no new blocking rules. Replay uses current policy, historical network metadata and observed review/history flags, not simulated session trajectories.
- Dashboard shows period aggregates, timeline, stage breakdown, mode comparison, reason explanations, and journal filters. Prevent stale requests from repopulating cleared admin data.
- Add SQL migration/retention/atomicity checks, Rust tests, dashboard stub test and smoke assertions. CI updated.

Verified locally: SQL checks, Python AST, Node syntax and DOM-stub checks, Cargo.toml and fixture JSON. Not verified: Rust build/tests, browser integration, actual LM Studio or tunnel, CI execution. Replay coverage is not measured accuracy or a false-positive rate. Snapshot data is linked to audit events and subject to existing retention.

---

# 0.3.0 — Diagnostic preview and offline Risk Lab

- New offline `llm diagnostics` command with exact report preview and local-only source/quality metadata. No login, network request or configuration change required.
- Native Windows locale via GetUserDefaultLocaleName; environment fallback elsewhere. Sanitized bounded locale and timezone labels. Existing opt-in report wire schema retained. No raw proxy values, hardware identifiers or interface names collected in the report.
- `doctor` now reports session issuance rather than claiming that a shadow-mode policy passed.
- New `llm-risk-lab` binary using actual production policy functions, 17 synthetic fixtures, 51 mode-specific expected outcomes, invariant checks, JSON output and nonzero exit on regression with `--check`.
- CI builds all three binaries on Windows/Linux/macOS and runs diagnostics privacy tests and Risk Lab. No new Rust dependencies or SQLite migration.

Verification in creation environment: supplemental SQL check, fixture JSON/schema checks, Python AST, TOML and dashboard JS syntax. Rust/Cargo absent; binary build, actual policy fixture execution, Windows native API and smoke tests not executed. No measured location accuracy, no native proxy/DNS inspection. See README for scope.

---

# 0.2.0 — Regional access review

- Policy now evaluates both geographic sources against configurable blocked/allowed country sets; source conflicts remain visible in audit reasons.
- Optional `VERIFY_COUNTRY_CHANGE` uses the most recent allowed known-country session within event retention.
- Temporary administrator review approvals are scoped to device + country + ASN (1 minute–7 days), auditable and revocable. No override of denied/unknown/conflicting countries or unknown ASN. Strict mode additionally requires reputation data.
- Known nonblocked networks requiring review may enroll with a valid one-time code but cannot obtain a session until reviewed; the event explicitly marks registration-only access.
- Admin dashboard and `/admin/reviews` list approvals; local commands create and revoke them. SQLite migration is additive on startup.
- Smoke test covers active session region change, replayed challenge, approval scope with unknown ASN, logout and existing tests. Added SQL-level supplementary checks to CI.

## Verification

Executed: `python tests/check_storage.py`, Python AST parsing, Cargo.toml parsing, Node dashboard syntax check, standalone synthetic edge fixture test. Not executed: Rust compilation, Rust unit tests, end-to-end Rust smoke test, real LM Studio and Cloudflare integration. No Rust/Cargo installed in the creation environment. No paid GeoIP data included. No claim of physical-location verification or production readiness.

Upgrade: back up `.env` and SQLite database; extract new source, merge config changes, rebuild both binaries, then run tests. Default policy unchanged (`shadow` in sample; country-change review off). Keep admin endpoints private and do not expose the LM Studio origin.
