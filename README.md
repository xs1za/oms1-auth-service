# OMS1 auth service

`OMS1` - микросервис авторизации. Он отвечает за выпуск и проверку JWT-токенов для пользователей и для межсервисного взаимодействия.

## Функции

- Авторизация пользователя по логину и паролю.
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

Source OpenAPI fragment: `api/openapi.yaml`. Он содержит public operation `POST /v1/auth/token` и ops Identity operations с `x-oms-plane: ops`; внутренние `/auth/service-token` и `/auth/verify` в fragment не входят.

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
  "expires_at": "2026-01-20T10:00:00Z"
}
```

User token подписан RS256, содержит `kid` в header и claims `iss=urn:it-spectr:oms1`, `aud=oms-api`, `typ=user`, `sub`, `uid`, `roles`, `scopes`, `auth_version`, `iat`, `exp`, `jti`. Дополнительно могут присутствовать `person_id` и `organization_id`.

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
| `JWT_ISSUER` | `urn:it-spectr:oms1` | Issuer access tokens |
| `JWT_USER_AUDIENCE` | `oms-api` | Audience user access token |
| `JWT_PRIVATE_KEY` | _нет_ | PEM private RSA key в Secret, не хранить в Git |
| `JWT_PRIVATE_KEY_PATH` | _нет_ | Путь к PEM private RSA key в runtime secret volume |
| `JWT_KEY_ID` | thumbprint ключа | `kid` в JWT header; при ротации задаётся явно |
| `JWT_PREVIOUS_PUBLIC_KEYS` | _нет_ | JSON array предыдущих public keys `[{"kid": "...", "public_key_pem": "..."}]` |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `60` | Общий TTL user и service access token |
| `KAFKA_BOOTSTRAP_SERVERS` | `kafka.oms.svc.cluster.local:9092` | Kafka bootstrap servers |
| `DATABASE_URL` | `postgresql+psycopg://oms1@oms1-postgres.oms.svc.cluster.local:5432/oms1` | PostgreSQL connection URL. В k8s задается через Secret-backed env |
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

Kubernetes Secret `oms1-secret` должен содержать `JWT_PRIVATE_KEY` с PEM private key. `JWT_PREVIOUS_PUBLIC_KEYS` заполняется при ротации, чтобы JWKS отдавал новый и предыдущий public keys одновременно:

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
