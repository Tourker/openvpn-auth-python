import os

# OpenVPN management socket
OPENVPN_SOCKET = os.getenv("OPENVPN_SOCKET", "unix:///run/openvpn/server.sock")

# Keycloak / OAuth2
OAUTH2_ISSUER = os.getenv("OAUTH2_ISSUER")
OAUTH2_CLIENT_ID = os.getenv("OAUTH2_CLIENT_ID")
OAUTH2_CLIENT_SECRET = os.getenv("OAUTH2_CLIENT_SECRET", "")
OAUTH2_SCOPES = os.getenv("OAUTH2_SCOPES", "openid email profile")
# HTTP сервер для OAuth2 callback
HTTP_HOST = os.getenv("HTTP_HOST", "0.0.0.0")
HTTP_PORT = int(os.getenv("HTTP_PORT", "9000"))
HTTP_BASEURL = os.getenv("HTTP_BASEURL")

# Директория для шаблонов страниц успешной и ошибочной авторизации
TEMPLATES_DIR = os.getenv("TEMPLATES_DIR")

# TLS сертификаты (опционально)
HTTP_CERT = os.getenv("HTTP_CERT", "")
HTTP_KEY = os.getenv("HTTP_KEY", "")

# SQLite база для хранения refresh токенов
DB_PATH = os.getenv("DB_PATH", "/var/lib/openvpn-auth/tokens.db")

# Время жизни refresh токена в нашей БД (секунды), 25 часов
REFRESH_TOKEN_TTL = int(os.getenv("REFRESH_TOKEN_TTL", str(90000)))

# Bypass — список common_name через запятую которые не требуют авторизации
BYPASS_COMMON_NAMES = set(
    x.strip() for x in os.getenv("BYPASS_COMMON_NAMES", "").split(",") if x.strip()
)

# Валидация common_name из токена Keycloak
VALIDATE_COMMON_NAME_CLAIM = os.getenv("VALIDATE_COMMON_NAME_CLAIM", "preferred_username")

# Pending auth timeout — сколько секунд ждать пока пользователь залогинится в браузере
PENDING_AUTH_TIMEOUT = int(os.getenv("PENDING_AUTH_TIMEOUT", "180"))

# Логирование
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")