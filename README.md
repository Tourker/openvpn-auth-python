# Openvpn-auth with keyloak

Мой кастомный плагин авторизации OpenVPN через Keycloak (OAuth2 + OIDC).

Реализует браузерный flow (WEB_AUTH) с кешированием refresh-токенов — пользователь авторизуется один раз, при последующих подключениях браузер не открывается.

---

## Зачем это нужно

Стандартный OpenVPN при каждом реконнекте требует повторной аутентификации. При интеграции с SSO это означает открытие браузера при каждом переподключении — после смены IP, выхода из сна, RDP-сессии и т.д. Это неудобно для пользователей.

Плагин решает эту проблему через:
- Кеширование refresh-токенов в SQLite по `(common_name, device_id)`
- Silent refresh при каждом реконнекте — токен обновляется без участия пользователя
- Браузер открывается только при первом подключении или по истечении TTL токена (раз в ~23 часа)

---

## Архитектура

```
OpenVPN Server
    │
    │ management interface (unix socket)
    ▼
openvpn-auth (Python asyncio)
    │
    ├── management.py     — обработка CONNECT/DISCONNECT событий
    ├── oauth2.py         — Keycloak OAuth2 клиент (browser flow, silent refresh, ROPC)
    ├── http_server.py    — aiohttp сервер для OAuth2 callback
    ├── storage.py        — SQLite хранилище refresh-токенов
    └── config.py         — конфигурация через env переменные
    └── requrements.txt   — необходимые модули
    └── templates         — директория с темплейтами страничек (по желанию можно сделать свои красивые с анимацией)
```
Также имеется файл демона для примера openvpn-auth.service (добавляем в /etc/systemd/system/). При желании можно запускать и напрямую через main.py.
Также при при необходимости можно добавить переменные напрямую вместо файла config.py. Добавлены как пример для запуска.

### Поток авторизации

```
Первое подключение:
  CONNECT → нет токена → WEB_AUTH URL → браузер открывается
  → пользователь логинится в Keycloak
  → callback → refresh_token сохраняется в SQLite
  → client-auth → клиент подключён

Повторные подключения:
  CONNECT → токен найден → silent refresh к Keycloak
  → токен валиден → client-auth (браузер не открывается)

Токен истёк (через ~23 часа):
  CONNECT → silent refresh failed → browser flow снова
```

---

## Ключевые решения

### device_id привязка токенов
Refresh-токен привязывается к паре `(common_name, device_id)`, где `device_id = UV_UUID || IV_HWADDR || ""`. Это позволяет одному пользователю иметь независимые сессии на разных устройствах (Windows, Linux, macOS) — каждое устройство авторизуется отдельно.

### Переиспользование browser flow
При реконнекте во время ожидания авторизации (`_browser_flow_or_reuse`) плагин обновляет `cid/kid` в существующем `pending_auth` вместо открытия нового окна браузера. Пользователь видит одно окно браузера даже при нескольких попытках подключения.

### Обработка REAUTH
OpenVPN с `auth-gen-token external-auth` периодически инициирует REAUTH через management interface. Плагин обрабатывает `session_state=AuthenticatedEmptyUser|Authenticated` — принимает без обращения к Keycloak, что исключает ложные разрывы соединения.

### Поддержка нескольких платформ
- **Windows/macOS/Linux (OpenVPN Connect 3.4+)** — browser flow через WEB_AUTH + silent refresh
- **Мобильные (Android/iOS)** — всегда browser flow
- **CLI клиенты** — SCRV1 (username + password + OTP через ROPC)
- **Bypass список** — устройства без авторизации (роутеры, IoT)

---

## Стек

- Python 3.10+, asyncio
- aiohttp — HTTP сервер для OAuth2 callback
- httpx — асинхронные запросы к Keycloak
- SQLite — хранилище токенов
- OpenVPN management interface protocol

---

## Требования

- Ubuntu 20.04+ / Debian 11+
- OpenVPN 2.6+ с `management-client-auth` и `WEB_AUTH` поддержкой
- Keycloak (или любой OIDC-совместимый провайдер)
- Python 3.10+

---

## Конфигурация

Все параметры передаются через переменные окружения в systemd unit:

```ini
Environment=OAUTH2_ISSUER=https://sso.example.com/realms/myrealm
Environment=OAUTH2_CLIENT_ID=openvpn-auth
Environment=OAUTH2_CLIENT_SECRET=your-secret
Environment=HTTP_BASEURL=https://vpn.example.com:9000
Environment=REFRESH_TOKEN_TTL=82800
Environment=PENDING_AUTH_TIMEOUT=180
Environment=BYPASS_COMMON_NAMES=router1,device2
Environment=LOG_LEVEL=INFO
```

---

## Диагностика

```bash
# Логи в реальном времени
journalctl -u openvpn-auth -f

# Токены в БД
sqlite3 /var/lib/openvpn-auth/tokens.db \
  "SELECT common_name, device_id, datetime(expires_at,'unixepoch') FROM refresh_tokens;"

# Принудить повторную авторизацию пользователя
sqlite3 /var/lib/openvpn-auth/tokens.db \
  "DELETE FROM refresh_tokens WHERE common_name='user.name';"
```
