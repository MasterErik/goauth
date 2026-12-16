# goauth — модель угроз и политика безопасности

Статус: пост-аудит (D1b завершён). Документ отражает фактическое состояние кода; при
добавлении новой поверхности (endpoint, провайдер, способ входа) раздел
обновляется до мержа.

## 1. Активы и границы доверия

| Актив | Где живёт | Угроза |
|---|---|---|
| Пароли (PHC argon2id) | `auth.users.password_hash` | утечка БД → офлайн-перебор |
| TOTP-секреты | `auth.users.totp_secret_enc` (AES-GCM конверт) | утечка БД + master-key |
| Refresh-токены | `auth.refresh_tokens`, только sha256-хэш | утечка БД бесполезна |
| Cookie-сессии | `auth.sessions`, только sha256-хэш id | то же |
| Ключи подписи RS256 | `auth.signing_keys`, приватный ключ в конверте | утечка БД + master-key |
| Master-key (APP_MASTER_KEY) | env процесса | компромисс хоста = всё |
| Браузерная сессия | `__Host-goauth-session` cookie | XSS/CSRF — mitigations ниже |

Границы: браузер ↔ web (TLS) ↔ процесс goauth ↔ PostgreSQL. Redis и
другие стороны отсутствуют.

## 2. Модель угроз (ключевые векторы)

### Pre-hijacking / линковка федеративных аккаунтов
Атака: противник заранее регистрирует локальный аккаунт на email жертвы
(или наоборот), рассчитывая на автолинку. Защита: линковка федеративной
идентичности разрешена только при `email_verified = true` ЛОКАЛЬНО у
существующего пользователя и провайдер входит в доверенный список
(`TrustEmailForLinking`); провайдеры без верифицированного email
(Facebook-класс) не используются для линковки вообще. Существование
аккаунта наружу не раскрывается (generic-ответы регистрации/сброса).

### Login CSRF / session fixation
Форма логина принимает только POST с same-origin проверкой
(CrossOriginProtection: Origin совпадает с Host/BaseURL, иначе 403).
Session cookie ставится только сервером (`__Host-`: Secure, HttpOnly,
SameSite=Lax, Path=/, без Domain); id сессии ротируется при каждом
логине/смене пароля (новая строка БД, старая гасится). Аутентификация
чужой сессией навязать нельзя — cookie не принимается из параметров
запроса.

### Code reuse / refresh reuse
Auth-коды: hash в `auth.oauth_codes`, TTL ≤ 60с, одноразовое погашение
атомарным `DELETE ... RETURNING`. Для защиты от случайного double-submit
клиента предусмотрено короткое grace-окно (`oidc.Config.AuthCodeGrace`,
по умолчанию 10с): повторное предъявление уже погашенного кода в пределах
`AuthCodeGrace` отклоняется без отзыва выданной refresh-семьи; повторное
использование кода после истечения `AuthCodeGrace` трактуется как reuse
и отзывает всю refresh-семью. Refresh: в БД только hash; ротация с grace
10с; повторное использование после grace = отзыв всей семьи. Подмена/перебор
невозможны офлайн (256-бит энтропия).

### Credential stuffing / перебор
Rate limiting (см. ниже), dummy-verify при отсутствии пользователя
(одинаковое время ответа), generic-сообщения об ошибке, argon2id с
семафором (защита от CPU-исчерпания). Lockout TOTP по счётчику неудач
на пользователя.

### Прочее
- Идентификационные данные наружу: только `sub` (непрозрачный),
  `client_id`, `kid`; числовые id не покидают БД.
- В логах нет паролей, токенов, TOTP-секретов и ссылок писем
  (actionURL содержит токен — mailer без SMTP его не логирует).
- MaxBytesReader 16 КиБ на POST своих страниц и `/oauth/token`
  (oversized → 413); вход валидируется на границе (длины, типы,
  допустимые значения) до бизнес-логики.
- CSP `default-src 'none'` без inline-скриптов, `frame-ancestors 'none'`,
  `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`,
  `Cache-Control: no-store` на ответах `/oauth/token`, странице
  `/profile` и страницах токенов/секретов TOTP.
- Секреты — только из env (`DATABASE_URL`, `APP_MASTER_KEY` и т.д.);
  в репозитории лишь `.env.example` без значений.

### Поверхности SSO-брокера (внешние провайдеры)

- `request_id` pending OIDC-запроса передаётся внутри зашифрованной
  аутентифицированной state-cookie (`__Host-goauth-oauth-state`), не
  отдельной cookie и не query-параметром — защита login-CSRF
  сохраняется (state сверяется constant-time до обмена кода).
- `OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS` (`SubjectAsLocalSub`) делает `sub`
  предсказуемым для перечисленных провайдеров: subject известен
  upstream-провайдеру. Это осознанный компромисс интеграции
  (соответствие `account_identity('sso', sub)` на стороне OMR);
  локальные аккаунты и провайдеры вне списка сохраняют случайный `sub`.
- `OAUTH_TRUST_EMAIL_PROVIDER_IDS`: список доверенных для линковки
  провайдеров централизован на уровне goauth и fail-fast валидируется
  при старте против `OAUTH_PROVIDER_IDS` (опечатка или несуществующий
  id блокирует запуск). Безусловная защита `facebook` в `broker`
  сохраняется: даже при указании `facebook` (в любом регистре/с
  пробелами) в `OAUTH_TRUST_EMAIL_PROVIDER_IDS` `trustedForLinking`
  всегда возвращает `false` — email от Facebook для линковки не
  доверяется никогда.
- `EmailsURL` (`OAUTH_<ID>_EMAILS_URL`, например GitHub `/user/emails`):
  вызывается в `broker`, только если после `id_token`/`userinfo` email
  пуст или не подтверждён; запрос ограничен `UpstreamTimeout` (дефолт
  10с), тело ответа `200 OK` ограничено `io.LimitReader(..., 64<<10)`
  (64 КиБ; ошибки дренируются до 4 КиБ). Выбираются исключительно
  записи с `verified: true` (предпочтительно `primary && verified`,
  иначе первый `verified: true`); неподтверждённые адреса игнорируются.
  Fallback-поле `default_email` в userinfo-ответе всегда маркируется
  `EmailVerified=false` — без явного подтверждения авто-линковка
  исключена.
- OIDC Discovery (`resolveOIDCDiscovery` в `cmd/server/main.go`):
  выполняется при старте для OIDC-провайдеров с пустым `AUTH_URL` или
  `TOKEN_URL`. Запрос к `<ISSUER>/.well-known/openid-configuration`
  ограничен `UPSTREAM_TIMEOUT` (дефолт 10с), тело ответа `200 OK`
  ограничено `io.LimitReader(..., 256<<10)` (256 КиБ; ошибки дренируются
  до 4 КиБ). Обязательны точное совпадение `doc.Issuer == p.Issuer`
  (защита от подмены метаданных) и валидация абсолютного `http(s)` URL
  для `authorization_endpoint`, `token_endpoint`, а также заполняемых
  из discovery `jwks_uri` и `userinfo_endpoint`.
- Создание аккаунта без email запрещено для всех провайдеров:
  `ErrOAuthEmailRequired`; Telegram/no-email идентичности только
  входят в существующие (линковка — оператор/seed, self-service
  endpoint отсутствует).
- Скрипт сидирования `scripts/seed-sso.sql` не пишет password-хэшей
  (`password_hash NULL`) — парольного входа у сидированных
  идентичностей нет.
- Orphan-состояние: если pending-запрос истекает между финализацией
  в broker и проверкой в web — сессия/refresh-семья остаются без
  выданного кода и истекают по своему TTL (сессия ≤24 ч); код при
  этом не выдаётся. Считается приемлемым.

## 3. Rate limiting

- `/login`, `/login/2fa`, `/register`, `/password-reset*` — 5/мин по IP
  (IPv6 агрегируется в /64) и 5/мин по аккаунт/email (нормализация
  регистра/пробелов). Политика `X-Forwarded-For` (edge-overwrite /
  rightmost untrusted hop): заголовок учитывается только если `RemoteAddr`
  принадлежит доверенным прокси из конфига (`TRUSTED_PROXIES`); цепочка
  просматривается справа налево и берётся крайний правый валидный IP, не
  входящий в `TRUSTED_PROXIES` (защита от спуфинга левого края
  заголовка; если все хопы доверенные — крайний левый валидный IP).
- `/oauth/token` — высокая квота по client_id (600/мин, burst 100), не
  по IP: клиенты — машины. Чужой токен чужому client_id не выдаётся
  (`introspection` и `RevokeToken` сверяют владельца `client_id` как для
  `refresh:<hex>`, так и для сырого refresh-токена; при несовпадении
  возвращается `invalid_client`). При отзыве refresh-токена отзывается
  его семья и очищается мета (память + БД); для access JWT (stateless)
  удаляется только мета `jti` (сам JWT истекает по `ACCESS_TTL` ≤15 мин);
  неизвестный токен по RFC 7009 даёт успех.
- Лимитеры in-memory, однопроцессные: масштабирование горизонтальное
  требует внешнего хранилища лимитов (известное ограничение, см. README).

## 4. Access-токен: TTL и тип (отклонение от RFC 9068)

- TTL access-токена — 15 минут (ACCESS_TTL). Это окно отзыва: отзыв
  сессий/семейств refresh не отзывает уже выданные access JWT — resource
  server обязан кэшировать/принимать токен не дольше 15 минут, а для
  чувствительных операций проверять свежесть через introspection
  endpoint.
- `typ` заголовка access-токена — `JWT`, а не `at+jwt` RFC 9068.
  Причина: zitadel/oidc v3.55.1 жёстко ставит `WithType("JWT")` в
  `pkg/op/signer.go` и не предоставляет хука/опции для подмены
  подписывателя (проверено по исходникам библиотеки; требуется форк).
  Руководство resource-серверам: не полагаться на `typ` при
  дифференциации access/id токенов — различать по `aud`/`client_id` и
  introspection; при строгом требовании `at+jwt` — фильтр на шлюзе или
  форк zitadel/oidc.

## 5. Рестарт процесса (семантика OIDC-состояния)

Runtime-состояние OP персистентно в `auth.oidc_runtime_states`
(pending auth-requests, мета refresh/access, tombstones кодов), поэтому
рестарт процесса:

- pending-логины (окно ≤10 минут) сохраняются — страница логина
  продолжает работать;
- выдача refresh-кода восстанавливается из `auth.oauth_codes`: при
  погашении кода после рестарта OP выпускает НОВУЮ refresh-семью и
  отзывает старую (revoke-by-family), поэтому обмен «до рестарта → после
  рестарта» не даёт двух живых семей; в id/amr-мете этот путь
  восстанавливается с `amr=pwd` (двухфакторность теряется для уже
  выпущенного кода — консервативнее с точки зрения доступа, хуже по
  AAL-гарантиям; для AAL2-решений RP должен перепроверить логин);
- повторное использование уже обменянного кода после рестарта
  блокируется tombstone и отзывает восстановленную семью.

## 6. TOTP: QR-fallback

На странице активации TOTP QR-код НЕ генерируется. Критерии выбора
библиотеки: лицензия MIT, объём ≤ ~25 КиБ кода в бинаре, без CDN и
inline-скриптов. Проверенные кандидаты: skip2/go-qrcode (MIT, ~200 КиБ),
rsc.io/qr (BSD-Go, не MIT, ~52 КиБ), tuotoo/qrcode (~3 МиБ) — ни один
не удовлетворяет критериям; собственный энкодер QR не пишется (риск
ошибок в security-критичной генерации). Fallback: страница показывает
секрет (base32) и `otpauth://` URI текстом — все аутентификаторы
поддерживают ручной ввод. Пересмотр решения — при появлении подходящей
библиотеки или выделенном бюджете на аудит собственного энкодера.

## 7. Федеративный вход: траст userinfo, AMR, JWKS-кэш, таймауты

### Userinfo-траст и границы доверия email

- Plain-OAuth2 (без OIDC): идентичность берётся ИСКЛЮЧИТЕЛЬНО из userinfo
  (`fetchUserInfo`: subject, email, email_verified) — id_token нет, проверять
  нечего (`broker/oauth2.go`, ветка `else` в `upstreamIdentity`).
- OIDC: email берётся из id_token; если в id_token email ПУСТОЙ —
  выполняется fallback в userinfo (subject сверяется, email и его
  `email_verified` дозаполняются из userinfo). Fallback только при пустом
  email в id_token — непустой email из id_token userinfo-значением не
  перезаписывается.
- Граница траста: `email_verified` от провайдера само по себе НЕ даёт
  линковку. Линковка существующего локального аккаунта разрешена только при
  `local.EmailVerified && providerVerified && trustedForLinking(providerID, p)`;
  `trustedForLinking` = провайдер разрешён конфигом
  (`OAUTH_TRUST_EMAIL_PROVIDER_IDS`) И это не facebook (последний
  исключается всегда, нормализация регистра/пробелов — «Facebook» не
  обходится). Несоответствие — `ErrOAuthLinkingDenied` (pre-hijacking).

### pendingTOTP — memory-only (принятое ограничение, решение D2=i)

Незавершённый TOTP-логин (шаг «пароль принят, ждём второй фактор») живёт
ТОЛЬКО в памяти процесса (`AuthService.pending` / тип `pendingTOTP` в
`broker/broker.go`): challenge TTL 5 минут, истёкшие вычищаются лениво при
Begin/Complete (без тикеров).
Рестарт процесса = повторный логин с нуля; состояние fail-closed — после
рестарта завершить начатый логин невозможно. Это осознанное ограничение
(в отличие от персистентного OIDC runtime-состояния, §5).

### AMR-семантика (id_token)

- Пароль → `amr=["pwd"]`; пароль + TOTP → `["pwd","otp"]`.
- Федеративный вход без 2FA → claim `amr` опускается.
- Федеративный вход с подтверждённым TOTP → `["otp"]`.
Реализация — единый finish-путь (`oidc/login.go`: `amrPassword`/`amrOTP`,
`CompleteLoginWithAMR`/`CompleteLoginWithResult`). Восстановление кода после
рестарта OP фиксирует `amr=["pwd"]` (см. §5) — двухфакторность уже выпущенного
кода не восстанавливается.

### JWKS-кэш upstream-провайдеров

Ключи upstream OIDC-провайдеров кэшируются per-provider (по JWKS-URL) с TTL
`JWKSCacheTTL` (по умолчанию 15 минут, `broker.Config`). При промахе по `kid`
выполняется refetch, но не чаще одного раза в 2 секунды (anti-herd,
`jwksRefetchMinInterval`); неудачный refetch существующий кэш не инвалидирует.
Следствие: выведенный из ротации ключ остаётся валидным до TTL (≤15 минут по
умолчанию). Свежесть проверяется при доступе — тикеров нет.

### Upstream-таймауты

Каждый upstream-сетевой вызов (token exchange, userinfo, emails, JWKS и
стартовый OIDC Discovery) ограничен `broker.Config.UpstreamTimeout`, по
умолчанию 10 секунд; в cmd/server — env `UPSTREAM_TIMEOUT` (см. таблицу
в README). Отсутствие таймаута в конфиге невозможно: значение 0
подменяется дефолтом, отрицательное — ошибка конфигурации.

## 8. Инварианты: реализация и подтверждение тестами

| Инвариант | Реализация (path:line) | Тест (name) |
|---|---|---|
| PHC argon2id + канальный семафор параллельных хэширований | `internal/crypto/password.go:128` (acquire), `:161` (Hash) | `internal/crypto/password_test.go`: TestPasswordSemaphoreLimit, TestPasswordSemaphoreContextCancel; PHC — TestPasswordRoundtrip, TestParsePasswordHashInvalid |
| Конверт AES-256-GCM + HKDF-субключи по назначению | `internal/crypto/envelope.go:121` (DeriveKey), `:54` (NewRowAAD), `:63` (NewPurposeAAD) | `internal/crypto/password_test.go`: TestHKDFPurposeSeparation, TestEnvelopeAADSubstitutionFails, TestEnvelopeRoundtripAndKeyIDRotation |
| Строгая линковка без Facebook | `broker/oauth2.go:770` (trustedForLinking) — нормализация `strings.ToLower(strings.TrimSpace(providerID))` исключает обход через регистр/пробелы | `broker/oauth2_test.go`: TestTrustedForLinkingFacebookNormalization, TestOAuthFacebookNotTrustedForLinking, TestOAuthPreHijackUnverifiedLocalDenied |
| Upstream state-cookie (`__Host-goauth-oauth-state`, constant-time до обмена кода) | `broker/oauth2.go:33` (`OAuthStateCookieName`), `:342` (`constantTimeStringEqual`), `:371` (сравнение до `cfg.Exchange` на `:377`) | `broker/oauth2_test.go`: TestOAuthStateCookieCSRFAndTamper; `web/web_test.go`: TestOAuthBeginRedirectsAndSetsStateCookie |
| Auth-коды / refresh-семьи (hash, TTL, grace, double-submit, reuse-отзыв) | `store/postgres` (интеграционные) + `oidc/storage.go:815` (`AuthRequestByCode`, `authCodeGrace` `:820, :836`), `oidc/oidc.go:86` (`defaultAuthCodeGrace`) | `store/postgres/integration_test.go`: TestAuthCodeConsumeAtomic, TestAuthCodeExpiredConsume, TestRefreshRotationGraceAndReuse, TestRefreshReuseOfRevokedRevokesSiblings, TestRuntimeStateLazyExpiryAndCleanup, TestCleanupAndLazyExpiryBoundaries; `oidc/oidc_test.go`: TestAuthCodeGraceWindowAndConcurrentSubmit; `oidc/integration_test.go`: TestPGRestartPendingAuthRequest |
| `typ=JWT` вместо RFC 9068 `at+jwt` — известное отклонение zitadel, не «чинится» | `oidc/client.go:75` (AccessTokenType), `oidc/oidc.go:12` | `oidc/oidc_test.go` (TestAuthorizeTokenFlow: assert typ=JWT), e2e `cmd/server/e2e_test.go` (TestE2EFullFlow: end-to-end) |
| `Cache-Control: no-store` на `/oauth/token`, `/profile`, TOTP-setup | `web/middleware.go:100` (opEndpoints), `:149` (noStore) | `web` unit-тесты (no-store incl. oversized 413) + e2e TestE2EFullFlow |
| Rate limit `/oauth/token` по client_id (600/мин); пустой/невалидный client_id не обходит лимитер — fallback-бакет `client:unknown\|<IP>` | `web/web.go:41`, `web/middleware.go:127-136` | `web/web_ratelimit_token_test.go`: TestTokenRateLimitMissingClientID, TestTokenRateLimitIndependentBuckets, TestTokenRateLimitDistinctClients |

## 9. Политика раскрытия уязвимостей

- Контакт: **erik.ivanov@gmail.com**. PGP-ключ/fingerprint: опционально
  (TODO до публичного релиза).
- Подтверждение получения: в течение 3 рабочих дней.
- Модель: скоординированное раскрытие (coordinated disclosure) —
  публичное раскрытие после выпуска фикса и согласования даты с
  репортёром; для критичных уязвимостей — expedited-релиз.
- Safe harbor: добросовестные исследования (без доступа к чужим данным,
  без DoS, без автоматизированного массового сканирования) не
  преследуются; при обнаружении чужих данных — остановиться и сообщить.
- Не раскрывать публично до фикса; детали эксплойта не публикуются
  раньше патча.
