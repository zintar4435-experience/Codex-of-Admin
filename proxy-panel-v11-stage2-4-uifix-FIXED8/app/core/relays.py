"""
Промежуточные серверы (решение владельца 2026-10-21).

Зачем. 20–21.10.2026 мобильные операторы (Билайн, Т2) в одном городе
отрезали соединения с зарубежными серверами — у всех VPN разом, протокол
значения не имел. Против такого помогает только одно: телефон подключается
к адресу в России, а тот уже передаёт поток на основной сервер.

Как устроено.
  • Промежуточный сервер — «немой» пересыльщик портов (nftables DNAT на
    ЭТОТ сервер). Ключей не знает, ничего не расшифровывает: шифрование
    идёт от телефона до основного сервера, у пользователя тот же ключ и тот
    же IP на выходе в интернет.
  • Ставится одной командой (install_script): агент сам забирает из этой
    панели, на какой адрес и какие порты пересылать (config_text), и раз в
    пару минут сверяется. Управление — только отсюда.
  • Приложение узнаёт адреса промежуточных серверов из подписки (заголовок
    subscription_header) и ходит через них само, всегда; не работает ни один —
    напрямую (решение владельца 2026-12-25). В старых версиях приложения —
    только с галочкой «У меня блокировки».
  • Кто зайдёт на адрес промежуточного сервера браузером или сканером,
    увидит ровно то же, что на основном: соединение пересылается целиком,
    сертификаты на промежуточном сервере не нужны.

Порт 22 не пересылается никогда: на нём живёт ssh самого промежуточного
сервера (иначе владелец потерял бы к нему доступ). SSH-подключения на 22-м
порту через промежуточный сервер поэтому не ходят — приложение это знает
по списку портов в заголовке.
"""
import ipaddress
import re
import secrets
import urllib.parse
from datetime import datetime, timezone

from app.models import Inbound, Relay, Setting

# Версия формата заголовка подписки и ответа агенту.
FORMAT_VERSION = 1

# Заголовок подписки с адресами промежуточных серверов. Чужие клиенты
# неизвестный заголовок игнорируют.
SUBSCRIPTION_HEADER = "Coc-Relays"

# Порт ssh самого промежуточного сервера — не пересылается никогда.
RESERVED_PORTS = frozenset({22})

# 2 — счётчик трафика (2026-10-22): агент сообщает панели, сколько байт
# переслал. Агент версии 1 пересылает как раньше, только без счётчика.
# 3 — проверка канала до этого сервера (2026-12-26), см. add_quality_report.
AGENT_VERSION = "3"

# Сколько байт агент скачивает с этого сервера при проверке канала. Одного
# пинга мало: бывает, что соединение открывается, а данные через первые
# десятки килобайт замирают.
PROBE_SIZE = 256 * 1024
# Проверка идёт раз в 10 минут; старше этого — результату уже не верим.
QUALITY_MAX_AGE = 30 * 60

# Варианты «через РФ» в подписке для СТОРОННИХ приложений (решение владельца
# 2026-10-25): на айфоне нашего приложения нет, а чужие сами так не умеют
# — человек сам выбирает в своём клиенте сервер «(через РФ)». Настройка
# панели, по умолчанию включено ('1').
VARIANTS_SETTING = "relay_sub_variants"

# Сервер подписки (решение владельца 2026-12-28): отдельный сервер с
# отдельным именем, который только раздаёт подписку. Технически — тот же
# пересыльщик (Relay.role = "sub"), но пересылает лишь 443 и 80 (выпуск
# сертификата), в Coc-Relays и «через РФ» не входит. Имя ведёт (DNS) на него,
# а отвечает этот сервер (caddy.py: на этом имени открыт только /sub/).
# Адрес заблокировали — меняются сервер и запись DNS, ссылки прежние.
ROLE_SUB = "sub"
SUB_PORTS = [80, 443]
SUB_DOMAIN_SETTING = "sub_domain"
# Имя, прошедшее проверку: только с ним панель выдаёт новые ссылки.
SUB_CHECKED_SETTING = "sub_domain_checked"


def new_token() -> str:
    return secrets.token_urlsafe(24)


def _client_port(ib: Inbound) -> int | None:
    """Порт, на который подключается приложение (как в ссылке клиента)."""
    if ib.protocol == "naive":
        return 443
    if ib.protocol == "ssh":
        from app.core import ssh as ssh_core
        return ib.port or ssh_core.DEFAULT_PORT
    if ib.engine == "xray":
        from app.core.caddy import is_behind_caddy
        if is_behind_caddy(ib):
            return 443
    return ib.port


def forward_ports() -> list[int]:
    """TCP-порты включённых подключений, которые пересылает промежуточный
    сервер, и порт панели: через него ходит мастер-приложение. Без 22 (ssh
    самого промежуточного сервера)."""
    ports: set[int] = set()
    if (Setting.get("panel_domain", "") or "").strip():
        ports.add(443)
    for ib in Inbound.query.filter_by(enabled=True).all():
        try:
            port = _client_port(ib)
        except Exception:
            port = None
        if isinstance(port, int) and 1 <= port <= 65535 and port not in RESERVED_PORTS:
            ports.add(port)
    return sorted(ports)


def target_ip() -> str:
    """Публичный IPv4 этого (основного) сервера — куда пересылать. Пусто —
    надёжного адреса нет (тогда агенту отвечаем 503, и он ничего не
    трогает: см. api/relays.py).

    Порядок: настройка server_ip → кэш определения (10 минут, общий с
    /api/system/server-ip и «Маскировкой») → свежее определение. Только
    публичный адрес: за NAT запасной способ определения отдаёт частный
    10.x — переслать туда значило бы сломать все промежуточные серверы."""
    import time
    ip = (Setting.get("server_ip", "") or "").strip()
    if is_valid_host(ip):
        return ip
    from app.api import system as sysapi
    cache = sysapi._server_ip_cache
    old = not is_valid_host(cache["ip"]) or time.time() - cache["ts"] > 600
    # Неудачу помним минуту: список людей спрашивает адрес для каждого, а
    # одна попытка ждёт до 3 секунд.
    if old and time.time() - cache["miss"] > 60:
        detected = (sysapi._get_server_ip() or "").strip()
        if is_valid_host(detected):
            cache["ip"], cache["ts"] = detected, time.time()
        else:
            cache["miss"] = time.time()
    return cache["ip"] if is_valid_host(cache["ip"]) else ""


def public_base_url() -> str:
    """Адрес, который увидит клиент в ссылке подписки. Пусто — его пока нет:
    панель открыта через туннель, домен не задан."""
    from flask import request
    domain = (checked_sub_domain()
              or (Setting.get("panel_domain", "") or "").strip())
    if domain:
        return f"https://{domain}"
    host = request.host.rsplit(":", 1)[0].strip("[]").lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        return ""
    return request.host_url.rstrip("/")


def sub_domain() -> str:
    return (Setting.get(SUB_DOMAIN_SETTING, "") or "").strip()


def checked_sub_domain() -> str:
    d = sub_domain()
    return d if d and Setting.get(SUB_CHECKED_SETTING, "") == d else ""


def sub_domain_error(domain: str) -> str | None:
    """Почему имя не годится для сервера подписки. None — годится."""
    from app.core.input_validators import validate_domain
    ok, err = validate_domain(domain)
    if not ok:
        return err
    if _is_ipv4(domain):
        return "Нужно имя, а не IP: у IP не будет сертификата"
    panel = (Setting.get("panel_domain", "") or "").strip().lower()
    if not panel:
        return "Сначала настройте домен панели"
    # Поддомен не годится: заблокируют домен панели — пропадёт и он, а файл
    # переездов такую пару не примет (цепочка).
    if domain == panel or domain.endswith("." + panel):
        return f"Нужно отдельное имя, не {panel} и не его поддомен"
    if any((ib.domain or "").strip().lower() == domain for ib in Inbound.query.all()):
        return "Это имя уже занято подключением"
    return None


def check_sub_domain() -> tuple[bool, str]:
    """Проверить весь путь: имя → сервер подписки → этот сервер."""
    import socket
    import requests
    domain = sub_domain()
    if not domain:
        return False, "Имя не задано"
    hosts = {r.public_host for r in Relay.query.filter_by(role=ROLE_SUB, enabled=True)
             if is_valid_host(r.public_host)}
    if not hosts:
        return False, "Сервер подписки ещё не на связи — выполните на нём команду установки"
    try:
        found = {i[4][0] for i in socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)}
    except OSError:
        return False, f"Имя {domain} не находится — проверьте запись у регистратора"
    if not found <= hosts:
        return False, (f"Имя {domain} ведёт на {', '.join(sorted(found))}, а должно на "
                       f"{', '.join(sorted(hosts))}. Исправили недавно — подождите до часа")
    try:
        r = requests.get(f"https://{domain}/sub/check", timeout=10, allow_redirects=False)
    except requests.exceptions.SSLError:
        return False, "Сертификат ещё не выпущен — подождите пару минут и проверьте снова"
    except requests.RequestException:
        return False, "Сервер подписки не отвечает на порту 443 — проверьте его файрвол"
    if r.headers.get("Coc-Sub") != "1":
        return False, "Отвечает не эта панель — подождите пару минут и проверьте снова"
    return True, "Работает"


def _is_ipv4(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def is_valid_host(value: str) -> bool:
    """Адрес промежуточного сервера для приложения: публичный IPv4."""
    if not _is_ipv4(value):
        return False
    ip = ipaddress.ip_address(value)
    return not (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_unspecified or ip.is_reserved)


def _active_relays() -> list[tuple[str, str]]:
    """(имя, адрес) включённых промежуточных серверов с годным адресом, живые
    свежее — раньше, с плохим каналом — в конце, без повторов адреса."""
    relays = [r for r in Relay.query.filter_by(enabled=True).all()
              if r.role != ROLE_SUB]
    out: list[tuple[str, str]] = []

    def freshness(r: Relay):
        return r.last_seen.timestamp() if r.last_seen else 0.0

    now = datetime.now(timezone.utc)
    relays.sort(key=freshness, reverse=True)
    # Плохие не убираем: проверка могла ошибиться, а запасной путь нужен.
    relays.sort(key=lambda r: quality_state(r, now) == "bad")
    for r in relays:
        h = r.public_host
        if is_valid_host(h) and h not in [x[1] for x in out]:
            out.append((r.name, h))
    return out


def app_paths() -> list[str]:
    """Через какие адреса мастер-приложению пробовать дойти до панели, если
    напрямую не пускают. Трёх хватает, и рисунок с кодом остаётся крупным."""
    return [h for _, h in _active_relays()][:3]


def subscription_header() -> str | None:
    """Значение заголовка Coc-Relays или None, если промежуточных серверов
    нет. Формат (одна строка, без секретов):
        v=1; hosts=1.2.3.4,5.6.7.8; ports=443,8443
    hosts — в порядке, в котором приложение их пробует (живые свежее —
    раньше); ports — какие порты они пересылают."""
    hosts = [h for _, h in _active_relays()]
    ports = forward_ports()
    if not hosts or not ports:
        return None
    return (f"v={FORMAT_VERSION}; hosts={','.join(hosts)}; "
            f"ports={','.join(str(p) for p in ports)}")


def variants_enabled() -> bool:
    return (Setting.get(VARIANTS_SETTING, "1") or "1") != "0"


def is_own_app(user_agent: str | None) -> bool:
    """Запрос подписки от приложения Codex of Connect (User-Agent
    «codex-of-connect/<версия>», у старых — «/0.1»). Ему варианты «через РФ»
    не нужны: адреса промежуточных серверов оно берёт из заголовка Coc-Relays
    и выбирает само."""
    return (user_agent or "").strip().lower().startswith("codex-of-connect")


# vless://… и trojan://… — адрес сервера отдельно от имени для TLS/Reality
# (sni в параметрах ссылки), поэтому адрес можно заменить на промежуточный
# сервер, не трогая остального. NaiveProxy так нельзя: в его ссылке адрес и
# имя сайта — одно и то же (сторонние клиенты не умеют их развести).
_VARIANT_LINK = re.compile(
    r"^(vless|trojan)://([^@/?#\s]+)@([^:/?#\[\]\s]+|\[[^\]]+\]):(\d{1,5})([^#\s]*)(?:#(.*))?$")


def relay_variant_links(links: list[str]) -> list[str]:
    """Копии ссылок с адресом промежуточного сервера и пометкой «(через РФ)»
    в имени — для сторонних клиентов. Только для портов, которые промежуточный
    сервер пересылает (не 22). Пусто — настройка выключена или промежуточных
    серверов нет."""
    if not variants_enabled():
        return []
    relays = _active_relays()
    ports = set(forward_ports())
    if not relays or not ports:
        return []
    out: list[str] = []
    for link in links:
        m = _VARIANT_LINK.match(link.strip())
        if not m:
            continue
        scheme, user, host, port, rest, frag = m.groups()
        if int(port) not in ports:
            continue
        name = urllib.parse.unquote(frag or "")
        for relay_name, relay_host in relays:
            if relay_host == host:
                continue
            via = "через РФ" if len(relays) == 1 else f"через РФ, {relay_name}"
            label = f"{name} ({via})" if name else f"({via})"
            out.append(f"{scheme}://{user}@{relay_host}:{port}{rest}"
                       f"#{urllib.parse.quote(label)}")
    return out


def config_text(relay: Relay) -> str:
    """Ответ агенту промежуточного сервера (простой текст — агенту не нужен
    jq). enabled=0 — пересылку снять."""
    target = target_ip()
    enabled = relay.enabled
    ports = SUB_PORTS if relay.role == ROLE_SUB else forward_ports()
    lines = [
        f"format={FORMAT_VERSION}",
        f"enabled={1 if enabled else 0}",
        f"target={target if enabled else ''}",
        f"ports={','.join(str(p) for p in ports) if enabled else ''}",
    ]
    return "\n".join(lines) + "\n"


_EPOCH = re.compile(r"^[0-9a-f]{1,32}$")
_BYTES = re.compile(r"^[0-9]{1,18}$")  # влезает в BIGINT


def add_traffic_report(relay: Relay, epoch, up, down, now) -> bool:
    """Отчёт агента о счётчиках: прибавить прирост к накопленному.

    Агент шлёт байты с момента загрузки своей таблицы nftables и «эпоху» —
    метку этой загрузки. Та же эпоха — прибавляем разницу с прошлым
    отчётом; новая (агент перезагрузил правила, сервер перезагрузился) —
    счётчики начались с нуля, прибавляем их целиком. Кривой отчёт
    игнорируем: на пересылку он не влияет. True — отчёт принят."""
    if not all(isinstance(v, str) for v in (epoch, up, down)):
        return False
    if not (_EPOCH.match(epoch) and _BYTES.match(up) and _BYTES.match(down)):
        return False
    up_b, down_b = int(up), int(down)
    if (relay.counter_epoch == epoch and up_b >= (relay.counter_up or 0)
            and down_b >= (relay.counter_down or 0)):
        d_up = up_b - (relay.counter_up or 0)
        d_down = down_b - (relay.counter_down or 0)
    else:
        d_up, d_down = up_b, down_b
    relay.traffic_up = (relay.traffic_up or 0) + d_up
    relay.traffic_down = (relay.traffic_down or 0) + d_down
    relay.counter_up, relay.counter_down = up_b, down_b
    relay.counter_epoch = epoch
    if relay.traffic_since is None:
        relay.traffic_since = now
    return True


_SMALL_INT = re.compile(r"^[0-9]{1,9}$")


def add_quality_report(relay: Relay, args, now) -> bool:
    """Отчёт агента о канале «промежуточный → этот сервер»: sent/recv —
    пробные соединения, rtt — средняя задержка (мс), bytes — сколько пробных
    данных дошло (нет — не измерялось). Кривой отчёт игнорируем."""
    def num(key):
        v = args.get(key) or ""
        return int(v) if _SMALL_INT.match(v) else None

    sent, recv = num("sent"), num("recv")
    if not sent or recv is None or recv > sent:
        return False
    got = num("bytes")
    relay.quality_loss = round(100 * (sent - recv) / sent)
    relay.quality_rtt = num("rtt") if recv else None
    relay.quality_bytes = None if got is None else min(got, PROBE_SIZE)
    relay.quality_at = now
    return True


def quality_state(relay: Relay, now) -> str | None:
    """ok / warn / bad; None — проверки не было или она устарела."""
    at = relay.quality_at
    if at is None or relay.quality_loss is None:
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    if (now - at).total_seconds() > QUALITY_MAX_AGE:
        return None
    got = relay.quality_bytes
    if relay.quality_loss >= 20 or (got is not None and got < PROBE_SIZE):
        return "bad"
    # Одна потеря из двадцати (5%) — случайность.
    if relay.quality_loss >= 10 or (relay.quality_rtt or 0) >= 250:
        return "warn"
    return "ok"


def reset_traffic(relay: Relay, now) -> None:
    """Обнулить накопленное. Отметка агента остаётся — следующий отчёт
    прибавит только новый трафик."""
    relay.traffic_up = 0
    relay.traffic_down = 0
    relay.traffic_since = now


_SAFE_URL = re.compile(r"^https://[A-Za-z0-9.-]+(:\d{1,5})?$")
_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


def install_command(panel_url: str, token: str) -> str:
    return (f"curl -fsSL {panel_url}/relay-agent/{token}/install.sh "
            f"| sudo bash")


def install_script(panel_url: str, token: str) -> str:
    """Скрипт установки агента. panel_url и token проверяются строго —
    они подставляются в shell-скрипт."""
    if not _SAFE_URL.match(panel_url) or not _SAFE_TOKEN.match(token):
        raise ValueError("unsafe panel url or token")
    return (_INSTALL_TEMPLATE
            .replace("__PANEL_URL__", panel_url)
            .replace("__TOKEN__", token)
            .replace("__AGENT_VERSION__", AGENT_VERSION))


# Агент: nftables DNAT «все пересылаемые порты → основной сервер» +
# masquerade обратно. Таблица своя (ip coc_relay), чужие правила не
# трогает. Синхронизация — systemd-таймер раз в 2 минуты; панель
# недоступна — правила не меняются (пересылка продолжает работать).
_INSTALL_TEMPLATE = r"""#!/usr/bin/env bash
# Codex of Connect — промежуточный сервер (пересыльщик портов).
# Ставит агента, который забирает настройки из панели основного сервера
# и пересылает порты на него. Ключей и трафика в открытом виде здесь нет.
set -euo pipefail

PANEL_URL='__PANEL_URL__'
TOKEN='__TOKEN__'

if [ "$(id -u)" != 0 ]; then
  echo "Запустите от root: curl ... | sudo bash" >&2
  exit 1
fi

echo "== Codex of Connect: установка промежуточного сервера =="

if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq nftables curl ca-certificates >/dev/null
elif ! command -v nft >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
  echo "Нужны nft (nftables) и curl. Установите их и запустите снова." >&2
  exit 1
fi

install -d -m 700 /etc/coc-relay
umask 077
printf 'PANEL_URL=%s\nTOKEN=%s\n' "$PANEL_URL" "$TOKEN" > /etc/coc-relay/env

cat > /usr/local/bin/coc-relay-sync <<'SYNC'
#!/usr/bin/env bash
# Сверка с панелью: на какой адрес и какие порты пересылать.
set -euo pipefail
. /etc/coc-relay/env
STATE=/etc/coc-relay/rules.nft
EPOCH=/etc/coc-relay/counter-epoch

# Счётчик трафика: при каждой загрузке таблицы (смена портов, перезагрузка
# сервера) счётчики ядра обнуляются — новая «эпоха», панель по ней знает,
# что считать надо с нуля.
new_epoch() { head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$EPOCH"; }
counter_bytes() {
  nft list counter ip coc_relay "$1" 2>/dev/null \
    | sed -n 's/.*bytes \([0-9][0-9]*\).*/\1/p' | head -n 1 || true
}

remove_rules() {
  if nft list table ip coc_relay >/dev/null 2>&1; then
    nft delete table ip coc_relay
    echo "coc-relay: пересылка снята"
  fi
  rm -f "$STATE"
}

body=$(mktemp)
trap 'rm -f "$body" "$body.nft"' EXIT
# Панель не ответила как надо — правила не трогаем. После перезагрузки
# (правил в ядре ещё нет) поднимаем последние сохранённые: пересылка
# работает, даже если панель за границей сейчас недоступна.
keep_rules() {
  echo "coc-relay: $1 — правила не меняю"
  if [ -f "$STATE" ] && ! nft list table ip coc_relay >/dev/null 2>&1; then
    { echo "table ip coc_relay"; echo "delete table ip coc_relay"; cat "$STATE"; } | nft -f - \
      && new_epoch && echo "coc-relay: восстановил сохранённую пересылку"
  fi
  exit 0
}

# Сколько переслано с загрузки таблицы — уходит вместе с запросом настроек.
# Счётчиков нет (таблица старого агента или ещё не создана) — не сообщаем.
report=""
up=$(counter_bytes up); down=$(counter_bytes down)
if [ -n "$up" ] && [ -n "$down" ]; then
  [ -s "$EPOCH" ] || new_epoch
  report="&ep=$(cat "$EPOCH")&up=$up&down=$down"
fi

code=$(curl -4 -sS --max-time 20 -o "$body" -w '%{http_code}' \
  "$PANEL_URL/relay-agent/$TOKEN/config?v=__AGENT_VERSION__$report" || true)
code=${code:-000}

# Снимаем пересылку только по явной команде панели: 410 (сервер удалён из
# панели) или enabled=0 в настоящем ответе. 404, 5xx, чужая страница —
# «панель не та или недоступна», правила остаются.
if [ "$code" = 410 ]; then
  echo "coc-relay: сервер удалён из панели — снимаю пересылку"
  remove_rules
  exit 0
fi
if [ "$code" != 200 ]; then
  keep_rules "панель недоступна (HTTP $code)"
fi
if ! grep -qx 'format=1' "$body"; then
  keep_rules "ответ панели не похож на настройки"
fi

val() { sed -n "s/^$1=//p" "$body" | head -n 1 | tr -d '\r'; }
enabled=$(val enabled)
target=$(val target)
ports=$(val ports)

if [ "$enabled" = 0 ]; then
  remove_rules
  exit 0
fi
if [ "$enabled" != 1 ] || [ -z "$ports" ]; then
  keep_rules "в ответе панели нет портов"
fi
if ! [[ "$target" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  echo "coc-relay: некорректный адрес из панели — правила не меняю" >&2
  exit 0
fi
if ! [[ "$ports" =~ ^[0-9]{1,5}(,[0-9]{1,5})*$ ]]; then
  echo "coc-relay: некорректные порты из панели — правила не меняю" >&2
  exit 0
fi
# Порты, на которых слушает ssh этого сервера, не пересылаем никогда —
# иначе владелец потерял бы к нему доступ.
ssh_ports=" 22 "
if command -v ss >/dev/null 2>&1; then
  for sp in $(ss -Hltnp 2>/dev/null | awk '/sshd/ {n=split($4,a,":"); print a[n]}'); do
    ssh_ports="$ssh_ports$sp "
  done
fi
safe=""
for p in ${ports//,/ }; do
  if [ "$p" -lt 1 ] || [ "$p" -gt 65535 ]; then
    keep_rules "недопустимый порт $p"
  fi
  case "$ssh_ports" in *" $p "*) echo "coc-relay: порт $p занят ssh этого сервера — не пересылаю"; continue;; esac
  safe="$safe${safe:+, }$p"
done
if [ -z "$safe" ]; then
  remove_rules
  exit 0
fi
set_ports=$safe

cat > "$body.nft" <<NFT
table ip coc_relay {
  counter up { }
  counter down { }
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    fib daddr type local tcp dport { $set_ports } dnat to $target
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip daddr $target tcp dport { $set_ports } masquerade
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    ip daddr $target tcp dport { $set_ports } counter name "up"
    ip saddr $target tcp sport { $set_ports } counter name "down"
  }
}
NFT

if [ -f "$STATE" ] && cmp -s "$body.nft" "$STATE" \
    && nft list table ip coc_relay >/dev/null 2>&1; then
  exit 0
fi

{ echo "table ip coc_relay"; echo "delete table ip coc_relay"; cat "$body.nft"; } | nft -f -
new_epoch
install -m 600 "$body.nft" "$STATE"
echo "coc-relay: пересылка на $target, порты $set_ports"
SYNC
chmod 755 /usr/local/bin/coc-relay-sync

cat > /usr/local/bin/coc-relay-check <<'CHECK'
#!/usr/bin/env bash
# Проверка канала до основного сервера: задержка, потери и пробная передача
# данных. Результат уходит в панель. На пересылку не влияет.
set -euo pipefail
. /etc/coc-relay/env
STATE=/etc/coc-relay/rules.nft
[ -f "$STATE" ] || exit 0

target=$(sed -n 's/.*dnat to \([0-9.]*\).*/\1/p' "$STATE" | head -n 1)
ports=$(sed -n 's/.*dport { \([0-9, ]*\) } dnat to .*/\1/p' "$STATE" | head -n 1)
[ -n "$target" ] && [ -n "$ports" ] || exit 0
port=${ports%%,*}
case ", $ports," in *", 443,"*) port=443;; esac

# Соединяемся с тем же портом, что и приложение: обычный ping хостеры часто
# закрывают. Первый пакет ядро повторяет через секунду, поэтому «не успел за
# 0.9 с» — это потерянный пакет.
sent=20; recv=0; sum=0
for _ in $(seq "$sent"); do
  t=$(timeout 0.9 bash -c '
    a=${EPOCHREALTIME/[.,]/}
    exec 3<>"/dev/tcp/$1/$2" || exit 1
    b=${EPOCHREALTIME/[.,]/}
    echo $((b - a))' _ "$target" "$port" 2>/dev/null) || t=""
  if [[ "$t" =~ ^[0-9]+$ ]]; then
    recv=$((recv + 1)); sum=$((sum + t))
  fi
  sleep 0.3
done
report="sent=$sent&recv=$recv"
[ "$recv" = 0 ] || report="$report&rtt=$((sum / recv / 1000))"

# Пробная передача — именно с того адреса, куда идёт пересылка.
out=$(curl -4 -s --max-time 20 --connect-to "::$target:" -o /dev/null \
  -w '%{http_code} %{size_download}' "$PANEL_URL/relay-agent/$TOKEN/probe" || true)
code=${out%% *}; got=${out##* }; got=${got%%[.,]*}
# Другой код — ответила не проверка (старая панель, лимит): не судим.
case "$code" in 200|000) report="$report&bytes=${got:-0}";; esac

curl -4 -sS --max-time 20 --retry 3 --retry-delay 10 -o /dev/null \
  "$PANEL_URL/relay-agent/$TOKEN/quality?$report" || true
echo "coc-relay: проверка канала: $report"
CHECK
chmod 755 /usr/local/bin/coc-relay-check

cat > /etc/sysctl.d/99-coc-relay.conf <<'SYSCTL'
net.ipv4.ip_forward = 1
SYSCTL
sysctl -q -w net.ipv4.ip_forward=1

cat > /etc/systemd/system/coc-relay.service <<'UNIT'
[Unit]
Description=Codex of Connect relay: sync forwarding rules with the panel
Wants=network-online.target
After=network-online.target nftables.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/coc-relay-sync
UNIT

cat > /etc/systemd/system/coc-relay.timer <<'UNIT'
[Unit]
Description=Codex of Connect relay: periodic sync

[Timer]
OnBootSec=20s
OnUnitActiveSec=2min

[Install]
WantedBy=timers.target
UNIT

cat > /etc/systemd/system/coc-relay-check.service <<'UNIT'
[Unit]
Description=Codex of Connect relay: check the link to the main server
Wants=network-online.target
After=network-online.target coc-relay.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/coc-relay-check
UNIT

cat > /etc/systemd/system/coc-relay-check.timer <<'UNIT'
[Unit]
Description=Codex of Connect relay: periodic link check

[Timer]
OnBootSec=2min
OnUnitActiveSec=10min

[Install]
WantedBy=timers.target
UNIT

systemctl daemon-reload
systemctl enable --now coc-relay.timer >/dev/null
systemctl start coc-relay.service || true
systemctl enable --now coc-relay-check.timer >/dev/null
systemctl start --no-block coc-relay-check.service || true

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  echo
  echo "ВНИМАНИЕ: включён ufw. Он может не пропускать пересылаемый трафик."
  echo "Разрешите его сами (например: ufw default allow routed) — скрипт"
  echo "настройки файрвола не меняет."
elif command -v iptables >/dev/null 2>&1 && iptables -S FORWARD 2>/dev/null | grep -q "^-P FORWARD DROP"; then
  echo
  echo "ВНИМАНИЕ: файрвол запрещает пересылку (FORWARD DROP, например Docker)."
  echo "Разрешите пересылку сами — скрипт настройки файрвола не меняет."
fi

echo
echo "Готово. Состояние: journalctl -u coc-relay.service -n 20"
echo "В панели основного сервера этот сервер появится как «на связи» в течение пары минут."
"""
