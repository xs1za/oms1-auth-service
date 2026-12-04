# OMS1 backlog

- Разделить JWT signing keys для dev/test/prod и добавить ротацию ключей.
- Добавить refresh-token flow.
- `OMS1-BACK-0005`: добавить API-тесты `GET /auth/verify` на конверт `401` (`detail.code` и `detail.message`). Endpoint не покрыт тестами; в `79c2d63` ответ уже вложенный, плоский `{"detail":"Not authenticated"}` на текущем образе не воспроизводится.
