"""Устройства мастер-приложения: одноразовые коды и проверка подписи.

Ключ (ECDSA P-256) создаёт само устройство, секретная половина его не
покидает: такой ключ умеют держать внутри защищённого чипа и Android, и
Windows. Панель хранит только открытую половину, поэтому украденная копия
базы никого не впустит. Обмен описан в docs/master-app-protocol.md.
"""
import base64
import hashlib
import hmac
import re
import secrets
import shutil
import subprocess
import tempfile
import textwrap
import time
from pathlib import Path

from flask import current_app

from app.models import AppDevice, Setting

# Версия договора с приложением. Растёт, только когда прежнее приложение
# перестаёт понимать панель; новые поля в ответах её не меняют.
API = 1

# Номер устройства в сессии. Пока он там, вход действует, только если
# устройство не отключили (см. load_user в app/__init__.py).
SESSION_KEY = "_dev"

CODE_TTL = 120
NONCE_TTL = 60
MAX_DEVICES = 20
CODE_SETTING = "app_code"

# Без похожих знаков: 0 и O, 1 и I и L, U и V. 12 знаков — 59 бит.
_ALPHABET = "23456789ABCDEFGHJKMNPQRSTVWXYZ"

# Начало любого открытого ключа P-256 в формате SPKI DER, дальше 64 байта точки.
_P256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")


def domain() -> str:
    """Адрес панели, который устройство подписывает вместе с запросом. Чужой
    сервер не сможет переслать нам подпись, сделанную для него."""
    return (Setting.get("panel_domain", "") or "").strip().lower()


# --- одноразовый код ---------------------------------------------------------

def clean_code(code) -> str:
    return re.sub(r"[^A-Z0-9]", "", str(code or "").upper())[:32]


def _digest(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def make_code(user_id: int) -> str:
    """Новый код; прежний, если был, перестаёт действовать. Без commit."""
    code = "".join(secrets.choice(_ALPHABET) for _ in range(12))
    Setting.set(CODE_SETTING, f"{_digest(code)}:{int(time.time()) + CODE_TTL}:{int(user_id)}")
    return "-".join(textwrap.wrap(code, 4))


def find_code(code: str) -> tuple[str, int] | None:
    """(запись для burn_code, чей код) или None, если не подходит или устарел."""
    value = Setting.get(CODE_SETTING) or ""
    try:
        digest, until, user_id = value.split(":")
        fresh = int(until) >= time.time()
        user_id = int(user_id)
    except ValueError:
        return None
    if not fresh or not hmac.compare_digest(digest, _digest(code)):
        return None
    return value, user_id


def burn_code(value: str) -> bool:
    """Погасить код. False — его уже использовал кто-то другой. Без commit."""
    return Setting.query.filter_by(key=CODE_SETTING, value=value).delete(
        synchronize_session=False) == 1


# --- метка наблюдателя -------------------------------------------------------
# Чтобы проверить сервер в фоне, подписать запрос нельзя: ключ на телефоне ждёт
# отпечатка. Для этого устройство получает метку, по которой видна только
# сводка. Менять что-либо по ней нельзя.

def make_watch() -> tuple[str, str]:
    """(метка для устройства, её отпечаток для базы)."""
    token = secrets.token_urlsafe(32)
    return token, _digest(token)


def find_watch(header) -> AppDevice | None:
    """Чья метка в заголовке Authorization; None — ничья."""
    scheme, _, token = str(header or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None
    return AppDevice.query.filter_by(watch=_digest(token)).first()


# --- одноразовый запрос под подпись ------------------------------------------

def _nonce_mac(ms: int) -> str:
    key = str(current_app.config["SECRET_KEY"]).encode()
    return hmac.new(key, f"app-nonce:{ms}".encode(), hashlib.sha256).hexdigest()[:32]


def make_nonce() -> str:
    """Что подписать. Хранить не нужно: время защищено нашей подписью."""
    ms = time.time_ns() // 1_000_000
    return f"{ms}.{_nonce_mac(ms)}"


def nonce_time(nonce: str) -> int | None:
    """Когда выдан, в миллисекундах; None — не наш или устарел."""
    m = re.fullmatch(r"([0-9]{13})\.([0-9a-f]{32})", nonce)
    if not m or not hmac.compare_digest(m[2], _nonce_mac(int(m[1]))):
        return None
    age = time.time() - int(m[1]) / 1000
    return int(m[1]) if -NONCE_TTL <= age <= NONCE_TTL else None


# --- ключ и подпись ----------------------------------------------------------

def pair_text(code: str, key: str) -> str:
    return "\n".join(("codex-master-pair", domain(), code, key))


def login_text(device_id: str, nonce: str) -> str:
    return "\n".join(("codex-master-login", domain(), device_id, nonce))


def invite_text(device_id: str, nonce: str) -> str:
    return "\n".join(("codex-master-invite", domain(), device_id, nonce))


def _b64(text) -> bytes:
    try:
        return base64.b64decode(str(text or ""), validate=True)
    except ValueError:
        return b""


def clean_key(key) -> str:
    """Открытый ключ в одном и том же виде; пусто — это не ключ P-256."""
    der = _b64(key)
    return base64.b64encode(der).decode() if len(der) == 91 and der.startswith(_P256) else ""


def mark(key: str) -> str:
    """Примета ключа. Номера у одного устройства на разных серверах разные,
    а примета одна: по ней приложение отключает его сразу везде."""
    return hashlib.sha256(_b64(key)).hexdigest()[:16]


def verify(key: str, text: str, signature) -> bool:
    """Подписан ли text этим ключом (ECDSA, SHA-256, подпись в DER).

    Считает openssl: он есть на любом сервере, а своя криптография или новая
    зависимость ради одной проверки того не стоят.
    """
    sig = _b64(signature)
    exe = shutil.which("openssl")
    if not exe or not 8 <= len(sig) <= 80:
        return False
    pem = "\n".join(["-----BEGIN PUBLIC KEY-----", *textwrap.wrap(key, 64), "-----END PUBLIC KEY-----", ""])
    with tempfile.TemporaryDirectory() as tmp:
        key_file, sig_file = Path(tmp, "key.pem"), Path(tmp, "sig")
        key_file.write_text(pem, encoding="ascii")
        sig_file.write_bytes(sig)
        try:
            r = subprocess.run(
                [exe, "dgst", "-sha256", "-verify", str(key_file), "-signature", str(sig_file)],
                input=text.encode(), capture_output=True, timeout=10)
        except (subprocess.TimeoutExpired, OSError):
            return False
    return r.returncode == 0 and b"Verified OK" in r.stdout
