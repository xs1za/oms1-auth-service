# OMS1 auth service

`OMS1` - микросервис авторизации. Он отвечает за выпуск и проверку JWT-токенов для пользователей и для межсервисного взаимодействия.

## Функции

- Авторизация пользователя по логину и паролю.
- Регистрация исполнителя по OTP, подтверждение телефона и роль `performer`.
- Refresh-токены с ротацией, logout и `GET /auth/me`.
- Восстановление пароля по OTP с отзывом активных сессий.
- Лимит OTP SMS: 3 отправки на номер и общий суточный предел.
- Выпуск JWT access token для пользователя с подписью RS256.
- Выпуск JWT access token для микросервисов `OMS2`, `OMS3`, `OMS4`, `OMS5` с подписью RS256.
- Публикация public JWKS для локальной проверки токенов.
- Проверка JWT-токена через endpoint `/auth/verify`.
- Публикация событий авторизации в Kafka.
- Хранение ролей, сроков работы операторов и внешних членств.
- Связь учетной записи с person_id и применение изменений из OMS2.
- Отзыв токенов после изменения ролей и доступа.

## Технологии

- Python 3.11
- FastAPI
- Uvicorn
- python-jose
- passlib bcrypt
- SQLAlchemy
- Alembic
- PostgreSQL
- confluent-kafka

## API

Source OpenAPI fragment: `api/openapi.yaml`. Он содержит public operations `/v1/auth/*` и ops Identity operations с `x-oms-plane: ops`; внутренние `/auth/service-token` и `/auth/verify` в fragment не входят.

### Регистрация и OTP SMS

Публичные маршруты (gateway rewrite `/v1/auth` -> `/auth`):

```text
POST /auth/registration/phone-verifications
POST /auth/registration/phone-verifications/{challenge_id}/confirm
POST /auth/registration
POST /auth/refresh
POST /auth/logout
GET  /auth/me
POST /auth/password-reset/requests
POST /auth/password-reset/confirm
```

OTP отправляется только через `SmsSender`. `SMS_PROVIDER=mock` разрешён вне production и всегда возвращает код `000000`; в production сервис не стартует с mock-провайдером, без `OTP_SMS_GLOBAL_DAILY_LIMIT`, ключей OTP и без `SMS_PROVIDER_API_KEY` для `http`. Телефон принимается в форматах `+7`, `8` и 10 цифр, нормализуется к `+7XXXXXXXXXX`; номера других стран отклоняются `422 invalid_phone`, чтобы не расходовать SMS-бюджет. Регистрация принимает `locale` (`ru-RU`, по умолчанию тоже `ru-RU`) и использует его для шаблонов SMS; неподдерживаемая локаль — `422 validation_error`. Код регистрации живёт 5 минут, код восстановления пароля — 15 минут, повторная отправка по номеру — не раньше 60 секунд, максимум 3 попытки ввода. При таймауте SMS-провайдера challenge переводится в `expired`, а строка доставки остаётся `pending` и продолжает занимать лимит 24 часа.

Лимит отправок общий для регистрации и восстановления пароля: не более 3 SMS на нормализованный номер за скользящие 24 часа и не более `OTP_SMS_GLOBAL_DAILY_LIMIT` отправок в целом. Слот резервируется в короткой транзакции под PostgreSQL advisory lock до вызова провайдера. Четвёртый запрос получает `429 sms_limit_exceeded` с `Retry-After`. При таймауте провайдера строка остаётся `pending` и продолжает занимать лимит 24 часа; при явном отказе провайдера строка переходит в `failed` и слот освобождается.

`POST /auth/registration` требует header `Idempotency-Key` (UUID), создаёт персону в OMS2 через `POST /api/v1/people/registration` с service JWT (`aud=OMS2`, scope `employees:register`, TTL 5 минут) и только затем пользователя OMS1, согласия, роль `performer` и refresh-токен. После создания персоны тикет фиксируется в состоянии `person_created` вместе с `person_id` и performer-сводкой; повтор из этого состояния завершает регистрацию без повторного вызова OMS2, поэтому недоступность OMS2 не блокирует ретрай. Пароли хранятся `bcrypt_sha256` (полный ввод до 128 символов, без обрезки на 72 байтах), старые `bcrypt`-хеши продолжают проверяться.

### Health check

```http
GET /health
```

Ответ:

```json
{
  "status": "ok",
  "service": "OMS1"
}
```

### Получить пользовательский токен

```http
POST /auth/token
Content-Type: application/json
```

Тело запроса:

```json
{
  "username": "admin",
  "password": "replace-with-ADMIN_INITIAL_PASSWORD"
}
```

Ответ:

```json
{
  "access_token": "jwt-token",
  "token_type": "bearer",
  "expires_at": "2026-01-20T10:00:00Z",
  "refresh_token": "opaque-refresh-token",
  "refresh_expires_at": "2026-02-19T10:00:00Z"
}
```

Refresh-токен хранится в БД только как SHA-256 hash. `POST /auth/refresh` ротирует пару; повторное использование отозванного токена возвращает `401 refresh_token_reused` и отзывает всю цепочку. `POST /auth/logout` увеличивает `auth_version`, поэтому ранее выданные access-токены перестают приниматься. `POST /auth/token` выпускает refresh-токен для любого пользовательского входа, включая администраторов и операторов; service-токены `/auth/service-token` refresh-токен не получают.

Просроченные данные удаляются командой `python -m app.retention` (Kubernetes CronJob `oms1-retention` запускает её ежедневно): истёкшие refresh-токены, `otp_sms_deliveries` старше 48 часов, а также истёкшие более 7 дней `registration_tickets` и `registration_challenges`.

User token подписан RS256, содержит `kid` в header и claims `iss=urn:it-spectr:oms1`, `aud=oms-api`, `typ=user`, `sub`, `uid`, `roles`, `scopes`, `consents`, `auth_version`, `iat`, `exp`, `jti`. Дополнительно могут присутствовать `person_id` и `organization_id`.

### Получить публичные ключи

```http
GET /.well-known/jwks.json
```

JWKS не требует токена и возвращает только public RSA parameters (`kty`, `use`, `alg`, `kid`, `n`, `e`). Private key в ответ не попадает. Endpoint доступен по ClusterIP сервиса OMS1 и не публикуется через API Gateway.

### Получить сервисный токен

```http
POST /auth/service-token
Content-Type: application/json
```

Тело запроса:

```json
{
  "client_id": "OMS2",
  "client_secret": "replace-with-OMS2_SERVICE_SECRET"
}
```

Service token содержит `aud` равный `client_id`, `typ=service`, `sub`, `scopes`, `iat`, `exp`, `jti` и тот же `iss`.

### Проверить токен

```http
GET /auth/verify
Authorization: Bearer <token>
```

Ответ:

```json
{
  "active": true,
  "subject": "admin",
  "type": "user",
  "scopes": ["users", "services", "employees"]
}
```

Для пользовательского токена /auth/verify также возвращает user_id, person_id, display_name, roles, organization_id и auth_version. Для service token ответ содержит scopes.

## Kafka events

Публикует OMS1:

- auth.user_logged_in - пользователь получил access token.
- auth.service_token_issued - выпущен токен сервиса.

Consumer-ов у этих топиков сейчас нет.

Читает от OMS2:

- people.access.v1: people.identity.changed обновляет имя связанной учетной записи; people.merged объединяет связи пользователей.
- Consumer group: oms1.people.access. OMS1 хранит inbox и последнюю aggregate_version для защиты от дублей и пропусков.

## Переменные окружения

| Переменная | Значение по умолчанию | Назначение |
| --- | --- | --- |
| `SERVICE_NAME` | `OMS1` | Имя сервиса |
| `APP_ENV` | `dev` | Окружение; `production` включает обязательные проверки настроек на старте |
| `JWT_ISSUER` | `urn:it-spectr:oms1` | Issuer access tokens |
| `JWT_USER_AUDIENCE` | `oms-api` | Audience user access token |
| `JWT_PRIVATE_KEY` | _нет_ | PEM private RSA key в Secret, не хранить в Git |
| `JWT_PRIVATE_KEY_PATH` | _нет_ | Путь к PEM private RSA key в runtime secret volume |
| `JWT_KEY_ID` | thumbprint ключа | `kid` в JWT header; при ротации задаётся явно |
| `JWT_PREVIOUS_PUBLIC_KEYS` | _нет_ | JSON array предыдущих public keys `[{"kid": "...", "public_key_pem": "..."}]` |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `60` | Общий TTL user и service access token |
| `REFRESH_TOKEN_TTL_DAYS` | `30` | TTL refresh-токена |
| `KAFKA_BOOTSTRAP_SERVERS` | `kafka.oms.svc.cluster.local:9092` | Kafka bootstrap servers |
| `DATABASE_URL` | `postgresql+psycopg://oms1@oms1-postgres.oms.svc.cluster.local:5432/oms1` | PostgreSQL connection URL. В k8s задается через Secret-backed env |
| `OMS2_BASE_URL` | `http://oms2.oms.svc.cluster.local` | Internal OMS2 base URL for person registration |
| `OMS2_REQUEST_TIMEOUT_SECONDS` | `10` | Timeout of the OMS2 registration call |
| `OMS2_SERVICE_TOKEN_TTL_SECONDS` | `300` | TTL внутреннего service JWT для вызова OMS2 |
| `SMS_PROVIDER` | `mock` | `mock` (только вне production) или `http` |
| `SMS_PROVIDER_API_URL` | _нет_ | HTTP endpoint SMS-провайдера |
| `SMS_PROVIDER_API_KEY` | _нет_ | Bearer key SMS-провайдера, только Secret; обязателен для `http` в production |
| `SMS_SENDER_NAME` | `OMS` | Имя отправителя SMS |
| `SMS_PROVIDER_TIMEOUT_SECONDS` | `5` | Timeout вызова SMS-провайдера |
| `OTP_SMS_HMAC_KEY` | _нет_ | HMAC key для `phone_hash`, обязателен в production |
| `OTP_CODE_HMAC_KEY` | _нет_ | HMAC key для hash OTP и registration ticket, обязателен в production |
| `OTP_PHONE_ENCRYPTION_KEY` | _нет_ | AES-GCM key для зашифрованного номера, обязателен в production |
| `OTP_SMS_GLOBAL_DAILY_LIMIT` | `1000` в dev/test | Общий лимит OTP SMS за 24 часа; в production обязателен |
| `OTP_CHALLENGE_TTL_SECONDS` | `300` | TTL кода регистрации |
| `OTP_RESET_TTL_SECONDS` | `900` | TTL кода восстановления пароля |
| `OTP_RESEND_COOLDOWN_SECONDS` | `60` | Минимальный интервал повторной отправки по номеру |
| `OTP_MAX_ATTEMPTS` | `3` | Максимум неверных попыток ввода кода |
| `REGISTRATION_TICKET_TTL_SECONDS` | `900` | TTL registration_ticket |
| `ADMIN_INITIAL_PASSWORD` | _нет_ | Начальный пароль `admin` для seed, не хранить в Git |
| `OMS2_SERVICE_SECRET` | _нет_ | Service secret `OMS2` для seed, не хранить в Git |
| `OMS3_SERVICE_SECRET` | _нет_ | Service secret `OMS3` для seed, не хранить в Git |
| `OMS4_SERVICE_SECRET` | _нет_ | Service secret `OMS4` для seed, не хранить в Git |
| `OMS5_SERVICE_SECRET` | _нет_ | Service secret `OMS5` для seed, не хранить в Git |

## Ключи подписи

OMS1 выпускает access tokens только алгоритмом RS256. Private key читается из `JWT_PRIVATE_KEY` или `JWT_PRIVATE_KEY_PATH`; файл и значение переменной не хранятся в Git. Для Dev/Kind ключ создаётся отдельно от Staging/Production.

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out oms1-jwt.pem
openssl rsa -in oms1-jwt.pem -pubout -out oms1-jwt.pub.pem
```

Kubernetes Secret `oms1-secret` должен содержать `JWT_PRIVATE_KEY` с PEM private key, `OTP_SMS_HMAC_KEY`, `OTP_CODE_HMAC_KEY` и `OTP_PHONE_ENCRYPTION_KEY`. Те же ключи задаются локально в `.env.k8s.oms1`. `JWT_PREVIOUS_PUBLIC_KEYS` заполняется при ротации, чтобы JWKS отдавал новый и предыдущий public keys одновременно:

```json
[
  {
    "kid": "oms1-2026-11",
    "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  }
]
```

`kid` активного ключа задаётся `JWT_KEY_ID`. Если переменная пуста, используется RFC 7638 thumbprint. Предыдущий key хранится в JWKS не меньше максимального TTL плюс 60 секунд.

TTL задаётся одной переменной `ACCESS_TOKEN_EXPIRE_MINUTES` для user и service tokens: Dev/Kind использует `60`, Staging/Production - значение от `1` до `5`.

## PostgreSQL storage

`OMS1` хранит пользователей, service clients, назначения ролей, периоды работы операторов и внешние членства в PostgreSQL. Таблицы создаются Alembic migrations:

```bash
alembic upgrade head
```

Начальные auth-данные создаются явной seed-командой:

```bash
python -m app.seed
```

Seed создает пользователя `admin` и service clients `OMS2`, `OMS3`, `OMS4`, `OMS5`. Пароли и service secrets берутся только из env-переменных и сохраняются в БД только в виде hash.

В Kubernetes PostgreSQL запускается отдельным workload/service `oms1-postgres`, не sidecar-контейнером в pod приложения `OMS1`. Данные локального kind-окружения сохраняются через PV/PVC в host-каталог:

```text
D:/ProjectsDocker/extrawork/.runtime/oms1-postgres-data
```

Если эту папку не удалять, данные сохраняются после перезагрузки компьютера или Docker Desktop. Восстановление окружения выполняется по `platform/docs/K8S_FULL_SETUP.md`, раздел 7.2.

Перед применением manifests создать реальный Kubernetes Secret `oms1-secret` из значений `.env.k8s.oms1` по инструкции `platform/docs/K8S_FULL_SETUP.md`. Secret-файлы с паролями не хранятся в репозитории.

## Локальный запуск

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
alembic upgrade head
python -m app.seed
uvicorn app.main:app --reload --host 0.0.0.0 --port 8001
```

Встроенный Swagger UI FastAPI для OMS1 будет доступен по адресу:

```text
http://localhost:8001/docs
```

Это Swagger только текущего сервиса OMS1. Общая Swagger UI страница для единой спецификации `platform/contracts/openapi_oms_microservices.json` запускается отдельно из корня проекта и открывается без `/docs`:

```powershell
docker rm -f oms-swagger-ui 2>$null
docker run -d --rm `
  --name oms-swagger-ui `
  -p 8088:8080 `
  -e SWAGGER_JSON=/spec/platform/contracts/openapi_oms_microservices.json `
  -v "D:/ProjectsDocker/extrawork:/spec" `
  swaggerapi/swagger-ui:v5.17.14
```

```text
http://localhost:8088
```

Если нужен порт `8001` именно для общей Swagger UI страницы, освободите этот порт от OMS1 и запустите контейнер с `-p 8001:8080`. URL будет `http://localhost:8001`, не `http://localhost:8001/docs`.

Через Gateway доступны API и операционные health endpoints `http://api.oms.test/health` и `http://ops.oms.test/oms1/health`. Встроенный Swagger UI через Gateway не публикуется; для него используйте port-forward из раздела Kubernetes.

Браузером можно открыть `GET /health`; token endpoints нужно вызывать как `POST` из Swagger UI, Postman или `curl`:

```text
GET  http://ops.oms.test/oms1/health
POST http://api.oms.test/v1/auth/token
```

## Docker

```bash
docker build -t oms1:latest .
docker run --rm -p 8001:8000 \
  -e JWT_PRIVATE_KEY_PATH=/run/secrets/oms1-jwt.pem \
  -v "$PWD/oms1-jwt.pem:/run/secrets/oms1-jwt.pem:ro" \
  oms1:latest
```

## Kubernetes

```bash
kubectl apply -f ../platform/k8s/namespace.yaml
kubectl -n oms create secret generic oms1-secret --from-env-file .env.k8s --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f k8s/
kubectl -n oms get pods -l app=oms1
```

Для локального доступа:

```bash
kubectl -n oms port-forward svc/oms1 8001:80
```

После port-forward встроенный Swagger UI OMS1 доступен по адресу:

```text
http://localhost:8001/docs
```
