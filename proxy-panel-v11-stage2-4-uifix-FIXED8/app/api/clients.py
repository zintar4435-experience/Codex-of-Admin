"""
REST API: Clients.
Includes connection link/config generation for all protocols.
"""
import base64
import json
import urllib.parse
import uuid as uuid_mod
from datetime import datetime, timezone, timedelta

from flask import Blueprint, request, jsonify
from flask_login import login_required
from sqlalchemy import func

from app.models import db, Client, Inbound, OldLink, Setting, TrafficStat
from app.core import server_region
from app.core.audit import log_action
from app.core.input_validators import validate_uuid, validate_email

bp = Blueprint("clients", __name__)


# ---------------------------------------------------------------------------
# Link generators
# ---------------------------------------------------------------------------

def _server(inbound: Inbound) -> str:
    """Адрес сервера для ссылки: домен inbound → panel_domain → server_ip →
    определённый самой панелью. Без последнего шага ссылки на панели без
    домена выходили с пустым адресом, пока владелец не сохранит настройки."""
    from app.core.relays import target_ip
    return (inbound.domain
            or Setting.get("panel_domain", "")
            or Setting.get("server_ip", "")
            or target_ip())


def _port(inbound: Inbound) -> str:
    """Возвращает порт как строку, или пустую строку если не задан."""
    return str(inbound.port) if inbound.port is not None else ""


_KINDS = {"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "shadowsocks": "Shadowsocks",
          "naive": "NaiveProxy", "socks": "SOCKS5", "ssh": "SSH"}


def _label(client: Client, inbound: Inbound) -> str:
    """Имя в ссылке (после «#») — под ним человек видит сервер в приложении.

    Название сервера задаёт владелец («Сервер» → «Настройки»). Пока оно пустое,
    остаётся имя человека, как раньше. Подключений у человека несколько —
    добавляем вид, а одинаковым ещё и номер: иначе в списке серверов стоят
    строки с одним и тем же именем и выбрать не из чего (отзывы, 31.12.2026)."""
    base = Setting.get("server_title", "") or client.name or inbound.tag
    kind = _KINDS.get(inbound.protocol, inbound.protocol)
    mine = [client]
    if client.share_token:
        mine = [c for c in Client.query.filter_by(share_token=client.share_token).order_by(Client.id)
                if c.id == client.id or c.is_active and c.inbound and c.inbound.enabled]
    if len(mine) < 2:
        return base
    same = [c.id for c in mine if c.id == client.id or c.inbound.protocol == inbound.protocol]
    return f"{base} · {kind}" + (f" {same.index(client.id) + 1}" if len(same) > 1 else "")


def _transport_link_params(inbound: "Inbound", tcfg: dict) -> dict:
    """Параметры транспорта для share-ссылки (vless/trojan).

    Возвращает dict с ключом 'type' (каноническое имя сети, h2→http) и
    параметрами, нужными клиенту для подключения по данному транспорту.
    Значения берутся из transport_config и совпадают с тем, что кладётся
    в серверный конфиг (_build_stream_settings).
    """
    tr = inbound.transport or "tcp"
    p: dict = {"type": "http" if tr == "h2" else tr}
    if tr == "ws":
        p["path"] = tcfg.get("path", "/")
        if tcfg.get("host"):
            p["host"] = tcfg["host"]
    elif tr == "grpc":
        p["serviceName"] = tcfg.get("service_name", "")
        p["mode"] = "gun"
    elif tr == "kcp":
        if tcfg.get("seed"):
            p["seed"] = tcfg["seed"]
        p["headerType"] = tcfg.get("header_type", "none")
    elif tr in ("h2", "httpupgrade", "splithttp"):
        p["path"] = tcfg.get("path", "/")
        host = tcfg.get("host") or (tcfg.get("hosts") or [None])[0]
        if host:
            p["host"] = host
    return p


def _vmess_link(client: Client, inbound: Inbound) -> str:
    tcfg = inbound.get_transport_config()
    server = _server(inbound)
    net = inbound.transport or "tcp"
    is_grpc = net == "grpc"
    obj = {
        "v": "2",
        "ps": _label(client, inbound),
        "add": server,
        "port": _port(inbound),
        "id": client.uuid,
        "aid": "0",
        "scy": "auto",
        "net": net,
        # Для gRPC vmess-формат кладёт serviceName в поле "path", а режим
        # ("gun"/"multi") — в поле "type". Для остальных транспортов "type"
        # это header type ("none"), а "path" — обычный путь.
        "type": "gun" if is_grpc else "none",
        "host": tcfg.get("host", ""),
        "path": tcfg.get("service_name", "") if is_grpc else tcfg.get("path", "/"),
        "tls": "tls" if inbound.tls_enabled else "",
        "sni": inbound.domain or Setting.get("panel_domain", ""),
        "alpn": "",
        "fp": "",
    }
    b64 = base64.b64encode(json.dumps(obj).encode()).decode()
    return f"vmess://{b64}"


def _vless_link(client: Client, inbound: Inbound) -> str:
    tcfg = inbound.get_transport_config()
    server = _server(inbound)
    params: dict = {
        "encryption": "none",
    }
    params.update(_transport_link_params(inbound, tcfg))
    # Метка расположения сервера для приложения (режим «За границей», см.
    # app/core/server_region.py). Ставим до ветвления — она нужна во всех
    # вариантах VLESS-ссылки. Чужие клиенты неизвестный параметр игнорируют.
    params[server_region.LINK_PARAM] = server_region.for_inbound(inbound)
    # Режим «за настоящим сайтом»: снаружи клиент идёт на ДОМЕН и порт 443
    # (там Caddy), а не на внутренний порт Xray — тот слушает только loopback.
    # TLS терминирует Caddy сертификатом нашего же домена, поэтому
    # security=tls и sni=домен, без Reality.
    from app.core.caddy import is_behind_caddy
    if is_behind_caddy(inbound):
        params["security"] = "tls"
        params["sni"] = inbound.domain or ""
        # Host-заголовок для ws/httpupgrade: если не задан явно, это наш же
        # домен — иначе Caddy не сматчит route по host.
        if not tcfg.get("host"):
            params["host"] = inbound.domain or ""
        qs = urllib.parse.urlencode(params)
        name = urllib.parse.quote(_label(client, inbound))
        return f"vless://{client.uuid}@{inbound.domain}:443?{qs}#{name}"
    if inbound.tls_enabled:
        params["security"] = "tls"
        params["sni"] = inbound.domain or Setting.get("panel_domain", "")
    elif tcfg.get("reality_public_key"):
        params["security"] = "reality"
        params["pbk"] = tcfg.get("reality_public_key", "")
        # SNI клиента обязан совпасть с одним из serverNames СЕРВЕРА.
        # В shared-443 (Reality на :443) сервер принудительно использует
        # _shared_443_server_names() (panel/naive домены) и ИГНОРИРУЕТ поле
        # reality_server_names из формы (оно в БД пустое). Поэтому ссылка
        # тоже должна брать SNI оттуда, иначе Reality-handshake не сойдётся.
        # В обычном режиме (Reality не на 443) берём из формы, как и сервер.
        from app.core.xray import _is_reality_shared_443, _shared_443_server_names
        if _is_reality_shared_443(inbound):
            server_names = _shared_443_server_names()
        else:
            server_names = tcfg.get("reality_server_names") or []
        params["sni"] = (server_names or [""])[0]
        params["sid"] = (tcfg.get("reality_short_ids") or [""])[0]
        params["fp"] = tcfg.get("fingerprint", "chrome")
    if client.flow:
        params["flow"] = client.flow

    qs = urllib.parse.urlencode(params)
    return f"vless://{client.uuid}@{server}:{_port(inbound)}?{qs}#{urllib.parse.quote(_label(client, inbound))}"


def _trojan_link(client: Client, inbound: Inbound) -> str:
    tcfg = inbound.get_transport_config()
    server = _server(inbound)
    password = client.password or client.uuid
    params: dict = {"security": "tls"}
    params.update(_transport_link_params(inbound, tcfg))
    sni = inbound.domain or Setting.get("panel_domain", "")
    if sni:
        params["sni"] = sni
    qs = urllib.parse.urlencode(params)
    return f"trojan://{urllib.parse.quote(password)}@{server}:{_port(inbound)}?{qs}#{urllib.parse.quote(_label(client, inbound))}"


def _shadowsocks_link(client: Client, inbound: Inbound) -> str:
    extra = inbound.get_extra_config()
    method = extra.get("method", "aes-256-gcm")
    # Fallback ДОЛЖЕН совпадать с серверным: caddy (_build_naive_catchall_route)
    # и xray (socks/shadowsocks) используют `c.password or c.uuid`. Если клиент
    # создан без пароля, сервер ждёт uuid — ссылка обязана отдать тот же uuid,
    # иначе авторизация не сойдётся (баг с пустым паролем в ссылке).
    password = client.password or client.uuid
    server = _server(inbound)
    # SIP002: userinfo MUST be URL-safe base64 без padding
    userinfo = base64.urlsafe_b64encode(
        f"{method}:{password}".encode()
    ).decode().rstrip("=")
    return f"ss://{userinfo}@{server}:{_port(inbound)}#{urllib.parse.quote(_label(client, inbound))}"


def _naive_link(client: Client, inbound: Inbound) -> str:
    username = client.username or client.name
    # Fallback ДОЛЖЕН совпадать с серверным: caddy (_build_naive_catchall_route)
    # и xray (socks/shadowsocks) используют `c.password or c.uuid`. Если клиент
    # создан без пароля, сервер ждёт uuid — ссылка обязана отдать тот же uuid,
    # иначе авторизация не сойдётся (баг с пустым паролем в ссылке).
    password = client.password or client.uuid
    domain = _server(inbound)
    # Метка расположения сервера (см. app/core/server_region.py) — query перед
    # #имя: парсер приложения читает её из стандартных параметров URI.
    region = urllib.parse.urlencode({server_region.LINK_PARAM: server_region.for_inbound(inbound)})
    return f"naive+https://{urllib.parse.quote(username)}:{urllib.parse.quote(password)}@{domain}:443?{region}#{urllib.parse.quote(_label(client, inbound))}"


def _socks_link(client: Client, inbound: Inbound) -> str:
    server = _server(inbound)
    username = client.username or client.name
    # Fallback ДОЛЖЕН совпадать с серверным: caddy (_build_naive_catchall_route)
    # и xray (socks/shadowsocks) используют `c.password or c.uuid`. Если клиент
    # создан без пароля, сервер ждёт uuid — ссылка обязана отдать тот же uuid,
    # иначе авторизация не сойдётся (баг с пустым паролем в ссылке).
    password = client.password or client.uuid
    userinfo = base64.b64encode(f"{username}:{password}".encode()).decode()
    return f"socks5://{userinfo}@{server}:{_port(inbound)}#{urllib.parse.quote(_label(client, inbound))}"


def _ssh_link(client: Client, inbound: Inbound) -> str | None:
    """Ссылка на SSH-узел. Формат НАШ СОБСТВЕННЫЙ — общепринятого не существует.

        ssh://USER@host:port?pk=<base64url PEM>&hk=<base64url host key>
             &cv=<баннер клиента>#Имя

    Ключи едут base64url, а не percent-кодированием: обычный base64 содержит
    '+', а Uri.decodeQueryComponent на клиенте превращает '+' в пробел — ключ
    молча приезжает битым. Плюс ссылка остаётся одной строкой, которую можно
    переслать в мессенджере, не порвав переводами строк.

    Возвращает None, если приватного ключа в панели нет (клиент принёс свой
    публичный) — собрать рабочую ссылку без ключа нельзя, и лучше честно не
    отдать её, чем отдать ссылку, которая не подключается.
    """
    import base64 as _b64
    from app.core import ssh as ssh_core

    # Приводим PEM к канону: без хвостовых пробелов и ровно с одним \n в
    # конце. Так ссылка не зависит от того, чем ключ пришёл в БД, и
    # раскодированное содержимое можно сразу сохранить в файл как есть.
    private = (client.ssh_private_key or "").strip()
    if not private:
        return None
    private += "\n"

    def b64u(text: str) -> str:
        return _b64.urlsafe_b64encode(text.encode()).decode().rstrip("=")

    server = _server(inbound)
    port = inbound.port or ssh_core.DEFAULT_PORT
    username = ssh_core.os_username(client.id)

    params = [f"pk={b64u(private)}"]
    host_key = ssh_core.get_host_public_key()
    if host_key:
        params.append(f"hk={b64u(host_key)}")
    # Баннер обычного OpenSSH: библиотечный по умолчанию («SSH-2.0-Go» и т.п.)
    # отличается от того, чем ходят живые администраторы, и делает клиента
    # выделяющимся среди прочего SSH. Маскировкой это не является — что это
    # SSH, видно с первого байта в любом случае.
    params.append("cv=SSH-2.0-OpenSSH_9.6")
    # Метка расположения сервера (см. app/core/server_region.py).
    params.append(f"{server_region.LINK_PARAM}={server_region.for_inbound(inbound)}")

    query = "&".join(params)
    return (f"ssh://{urllib.parse.quote(username)}@{server}:{port}"
            f"?{query}#{urllib.parse.quote(_label(client, inbound))}")


LINK_GENERATORS = {
    "vmess": _vmess_link,
    "vless": _vless_link,
    "trojan": _trojan_link,
    "shadowsocks": _shadowsocks_link,
    "naive": _naive_link,
    "socks": _socks_link,
    "ssh": _ssh_link,
}


def generate_link(client: Client, inbound: Inbound) -> str | None:
    gen = LINK_GENERATORS.get(inbound.protocol)
    if gen:
        try:
            return gen(client, inbound)
        except Exception:
            return None
    return None


# ---------------------------------------------------------------------------
# Защита от несовместимых полей (guardrails)
# ---------------------------------------------------------------------------

def _validate_client_flow(inbound: Inbound, flow) -> str | None:
    """Возвращает текст ошибки, если flow несовместим с инбаундом, иначе None.

    Flow (xtls-rprx-vision) технически работает ТОЛЬКО для VLESS с транспортом
    TCP и включённой защитой (TLS или Reality) — vision требует raw TCP+TLS.
    На любом другом сочетании Xray либо не примет конфиг, либо туннель будет
    нерабочим. Пустой flow допустим всегда.
    """
    if not flow:
        return None
    if inbound.protocol != "vless":
        return (
            f"Flow (XTLS) поддерживается только VLESS, а инбаунд использует "
            f"'{inbound.protocol}'. Уберите flow."
        )
    if (inbound.transport or "tcp") != "tcp":
        return (
            f"Flow (xtls-rprx-vision) требует транспорт TCP, а у инбаунда "
            f"'{inbound.transport}'. Flow работает только с TCP."
        )
    tcfg = inbound.get_transport_config()
    if not (inbound.tls_enabled or tcfg.get("reality_public_key")):
        return (
            "Flow (xtls-rprx-vision) требует TLS или Reality на инбаунде. "
            "Без шифрования vision не работает."
        )
    return None


# ---------------------------------------------------------------------------
# Человек и его подключения
#
# Человек — это записи Client с одним share_token, по одной на подключение.
# Ссылка подписки, имя, срок, лимит и доступ у них общие, поэтому действия
# ниже меняют все записи сразу, какой бы номер из них ни прислали.
# ---------------------------------------------------------------------------

class _Refused(Exception):
    """Запрос не выполнен: текст для человека и код ответа."""

    def __init__(self, text: str, code: int = 400):
        super().__init__(text)
        self.code = code


@bp.errorhandler(_Refused)
def _refused(e):
    db.session.rollback()
    return jsonify({"error": str(e)}), e.code


_SHARED = ("name", "share_token", "enabled", "expire_at", "traffic_limit_up", "traffic_limit_down")


def _expire_at(data: dict):
    try:
        if data.get("expire_days"):
            return datetime.now(timezone.utc) + timedelta(days=int(data["expire_days"]))
        if data.get("expire_at"):
            return datetime.fromisoformat(data["expire_at"])
    except (ValueError, TypeError, OverflowError):
        raise _Refused("Неверный формат expire_days/expire_at")
    return None


def _shared(data: dict) -> dict:
    """Общее для всех подключений нового человека — из запроса."""
    name = (data.get("name") or "").strip()
    if not name:
        raise _Refused("Поле name обязательно")
    return {
        "name": name,
        "share_token": data.get("share_token") or str(uuid_mod.uuid4()),
        "enabled": data.get("enabled", True),
        "expire_at": _expire_at(data),
        "traffic_limit_up": _parse_bytes(data.get("traffic_limit_up", 0)),
        "traffic_limit_down": _parse_bytes(data.get("traffic_limit_down", 0)),
    }


def _pick_inbounds(ids) -> list[Inbound]:
    try:
        ids = {int(x) for x in ids or []}
    except (TypeError, ValueError):
        raise _Refused("inbound_ids: нужен список номеров подключений")
    if not ids:
        raise _Refused("Выберите хотя бы одно подключение")
    found = Inbound.query.filter(Inbound.id.in_(ids)).order_by(Inbound.id).all()
    if len(found) != len(ids):
        raise _Refused("Такого подключения уже нет. Обновите страницу.", 404)
    return found


def _free(column, base: str, tail: str = "") -> str:
    """«Аня», а если занято — «Аня-2», «Аня-3»…

    Xray считает трафик по email, Caddy — по логину, и оба на весь сервер, а не
    на подключение: у двух записей с одинаковой меткой он засчитался бы каждой.
    """
    taken = {(v or "").lower() for (v,) in db.session.query(column)}
    value, n = base + tail, 1
    while value.lower() in taken:
        n += 1
        value = f"{base}-{n}{tail}"
    return value


def _add_row(inbound: Inbound, shared: dict, data: dict) -> Client:
    """Запись человека в одном подключении. data — личные поля из запроса."""
    name = shared["name"]
    # UUID: пользовательский — только проверка формата; если не прислал,
    # ниже подставится свежий uuid4().
    if data.get("uuid"):
        ok, err = validate_uuid(data["uuid"])
        if not ok:
            raise _Refused(err)

    # Email используется как stats-ключ Xray. Жёсткий формат не нужен
    # (xray примет любой непустой текст), но запрещены символы,
    # ломающие сам формат stats-query (`user>>>email>>>traffic`).
    email = (data.get("email") or "").strip()
    if email:
        ok, err = validate_email(email, strict=False)
        if not ok:
            raise _Refused(err)
        if Client.query.filter_by(inbound_id=inbound.id, email=email).first():
            # Двух одинаковых email Xray не примет: «User already exists».
            raise _Refused(f"Клиент с email '{email}' уже существует в этом inbound'е", 409)
    username = (data.get("username") or "").strip()
    if username and Client.query.filter_by(inbound_id=inbound.id, username=username).first():
        raise _Refused(f"Клиент с username '{username}' уже существует в этом inbound'е", 409)

    # Flow допустим только для VLESS+TCP+TLS/Reality (см. _validate_client_flow).
    flow_err = _validate_client_flow(inbound, data.get("flow"))
    if flow_err:
        raise _Refused(flow_err)

    client = Client(
        inbound_id=inbound.id,
        uuid=data.get("uuid") or str(uuid_mod.uuid4()),
        password=data.get("password"),
        username=username or _free(func.coalesce(Client.username, Client.name), name),
        email=email or _free(Client.email, name, "@panel"),
        flow=data.get("flow"),
        **shared,
    )
    # SSH-узел: клиенту нужна ключевая пара. Публичный ключ уедет в
    # authorized_keys системной учётки, приватный — в ссылку.
    # Клиент может принести СВОЙ публичный ключ (`ssh_public_key` в запросе) —
    # тогда приватный не генерируем и не храним вовсе: это строго безопаснее,
    # просто ссылку в таком случае придётся собирать вручную.
    if inbound.engine == "ssh":
        from app.core import ssh as ssh_core
        provided = (data.get("ssh_public_key") or "").strip()
        if provided:
            if not ssh_core.is_valid_public_key(provided):
                raise _Refused(
                    "ssh_public_key не похож на строку authorized_keys. "
                    "Поддерживаются ssh-ed25519 и ecdsa-sha2-nistp256/384; "
                    "ssh-rsa не принимаем — OpenSSH ≥8.8 по умолчанию "
                    "отклоняет его подпись."
                )
            client.ssh_public_key = provided
        else:
            pair = ssh_core.generate_keypair(comment=client.username)
            if pair is None:
                raise _Refused(
                    "Не удалось сгенерировать SSH-ключ (ssh-keygen). "
                    "Создайте ключ сами и передайте ssh_public_key.", 500)
            client.ssh_private_key, client.ssh_public_key = pair

    db.session.add(client)
    db.session.flush()
    return client


def _not_twice(name: str, inbounds: list[Inbound]):
    """Второй раз того же человека в то же подключение не заводим."""
    for ib in inbounds:
        if Client.query.filter_by(inbound_id=ib.id, name=name).first():
            raise _Refused(f"«{name}» уже есть в подключении {ib.tag}. Назовите иначе "
                           "или добавьте подключения в карточке этого человека.", 409)


def _set_connections(c: Client, want: list[Inbound]) -> tuple[Client, set[str]]:
    """Оставить человеку ровно эти подключения.

    Ключи в остальных подключениях не меняются, ссылка подписки тоже. Трафик
    убранного переходит к оставшемуся: иначе лимит обходился бы перестановкой.
    Возвращает запись, которая точно осталась, и затронутые движки.
    """
    rows = c.person()
    if not c.share_token:
        c.share_token = str(uuid_mod.uuid4())
    ids, have = {ib.id for ib in want}, {r.inbound_id for r in rows}
    added = [ib for ib in want if ib.id not in have]
    for ib in added:
        if Client.query.filter_by(inbound_id=ib.id, name=c.name).first():
            raise _Refused(f"«{c.name}» уже есть в подключении {ib.tag}. Если это один человек, "
                           "нажмите в его карточке «Объединить с другим».", 409)
    gone = [r for r in rows if r.inbound_id not in ids]
    engines = {ib.engine for ib in added} | {r.inbound.engine for r in gone}
    shared = {k: getattr(c, k) for k in _SHARED}
    left = [r for r in rows if r not in gone] + [_add_row(ib, shared, {}) for ib in added]
    keep = c if c in left else left[0]
    for r in gone:
        keep.traffic_used_up = (keep.traffic_used_up or 0) + (r.traffic_used_up or 0)
        keep.traffic_used_down = (keep.traffic_used_down or 0) + (r.traffic_used_down or 0)
        TrafficStat.query.filter_by(client_id=r.id).update({"client_id": keep.id}, synchronize_session=False)
        db.session.delete(r)
    return keep, engines


def _merge(ids: list) -> list[Client]:
    """Записанные по отдельности → один человек. Остаётся первый: его имя и
    ссылка. Прежние ссылки остальных открывают ту же подписку, ключи и логины
    не меняются, срок и лимит берём самые щедрые: связь ни у кого не пропадает.
    """
    people: list[list[Client]] = []
    for n in ids:
        c = db.session.get(Client, n) if isinstance(n, int) else None
        if c is None:
            raise _Refused("Такого человека уже нет. Обновите страницу.", 404)
        if not any(c in p for p in people):
            people.append(c.person())
    if len(people) < 2:
        raise _Refused("Выберите двух человек")

    # Оба есть в одном подключении: лишней считаем запись, которой ни разу не
    # пользовались. Обе в деле — решает владелец.
    rows: dict[int, Client] = {}
    extra = []
    for r in (r for p in people for r in p):
        twin = rows.setdefault(r.inbound_id, r)
        if twin is not r:
            idle = next((x for x in (r, twin) if _unused(x)), None)
            if idle is None:
                raise _Refused(f"«{r.name}» и «{twin.name}» оба пользуются подключением {r.inbound.tag}. "
                               "Уберите его у одного из них («Изменить» → «Подключения») и повторите.", 409)
            extra.append(idle)
            rows[r.inbound_id] = r if idle is twin else twin

    def limit(key: str) -> int:
        each = [getattr(p[0], key) or 0 for p in people]
        return sum(each) if all(each) else 0

    first = people[0][0]
    until = [p[0].expire_at for p in people]
    shared = {
        "name": first.name,
        "share_token": first.share_token or str(uuid_mod.uuid4()),
        "enabled": any(r.enabled for p in people for r in p),
        "expire_at": max(until) if all(until) else None,
        "traffic_limit_up": limit("traffic_limit_up"),
        "traffic_limit_down": limit("traffic_limit_down"),
    }
    for old in [p[0].share_token for p in people[1:]]:
        if old:
            OldLink.query.filter_by(share_token=old).update(
                {"share_token": shared["share_token"]}, synchronize_session=False)
            db.session.merge(OldLink(token=old, share_token=shared["share_token"]))
    for r in extra:
        db.session.delete(r)
    db.session.flush()

    marks = set()
    for r in rows.values():
        if r.name != shared["name"]:
            # Пустые логин и метка берутся из имени, а оно сейчас сменится.
            r.email = r.email or r.name
            if r.inbound.protocol in ("naive", "socks"):
                r.username = r.username or r.name
        if r.inbound.engine == "xray":
            # Одна метка на двоих: Xray засчитал бы трафик каждого обоим.
            if (r.email or r.name).lower() in marks:
                r.email = _free(Client.email, shared["name"], "@panel")
            marks.add((r.email or r.name).lower())
        for k, v in shared.items():
            setattr(r, k, v)
    return list(rows.values())


def _unused(c: Client) -> bool:
    return not (c.traffic_used_up or c.traffic_used_down
                or TrafficStat.query.filter_by(client_id=c.id).first())


def _apply(engines: set[str]) -> str:
    """Применить изменения человека одним заходом: «xray» применяет и Caddy."""
    from app.core.apply_runner import start_apply
    if "ssh" in engines and len(engines) > 1:
        from app.core.ssh import apply_ssh_config
        apply_ssh_config()          # только записывает список учёток
    return start_apply(next(e for e in ("xray", "naive", "ssh") if e in engines))


def _answer(c: Client, apply_id: str) -> dict:
    d = c.to_dict()
    d["link"] = generate_link(c, c.inbound)
    d["apply_id"] = apply_id
    return d


# ---------------------------------------------------------------------------
# CRUD endpoints
# ---------------------------------------------------------------------------

@bp.get("/")
@login_required
def list_all_clients():
    """Люди всех подключений разом — раздел «Люди» показывает их одним
    списком. Поля те же, что у list_clients."""
    result = []
    for inbound in Inbound.query.order_by(Inbound.id).all():
        for c in inbound.clients:
            d = c.to_dict()
            d["link"] = generate_link(c, inbound)
            result.append(d)
    return jsonify(result)


@bp.get("/inbound/<int:ib_id>")
@login_required
def list_clients(ib_id):
    inbound = Inbound.query.get_or_404(ib_id)
    result = []
    for c in inbound.clients:
        d = c.to_dict()
        d["link"] = generate_link(c, inbound)
        result.append(d)
    return jsonify(result)


@bp.post("/inbound/<int:ib_id>")
@login_required
def create_client(ib_id):
    """Человек с одним подключением."""
    inbound = Inbound.query.get_or_404(ib_id)
    data = request.get_json(force=True)
    shared = _shared(data)
    if not (data.get("email") and data.get("username")):
        _not_twice(shared["name"], [inbound])
    client = _add_row(inbound, shared, data)
    db.session.commit()

    apply_id = _apply({inbound.engine})
    log_action("client.create", target_type="client",
               target_id=client.id, target_name=client.name,
               details={"inbound_tag": inbound.tag})
    return jsonify(_answer(client, apply_id)), 201


@bp.post("/person")
@login_required
def create_person():
    """Человек с несколькими подключениями (inbound_ids) и одной ссылкой.
    Ключи, логины и пароли панель придумывает сама."""
    data = request.get_json(force=True)
    shared = _shared(data)
    inbounds = _pick_inbounds(data.get("inbound_ids"))
    _not_twice(shared["name"], inbounds)
    rows = [_add_row(ib, shared, {}) for ib in inbounds]
    db.session.commit()

    apply_id = _apply({ib.engine for ib in inbounds})
    log_action("client.create", target_type="client",
               target_id=rows[0].id, target_name=rows[0].name,
               details={"inbound_tag": ", ".join(ib.tag for ib in inbounds)})
    return jsonify(_answer(rows[0], apply_id)), 201


@bp.post("/merge")
@login_required
def merge_people():
    """Объединить записи одного человека. groups — [[номер, номер], …]: первый
    в каждой группе остаётся. Группы применяются одним заходом."""
    groups = (request.get_json(force=True) or {}).get("groups")
    if not isinstance(groups, list) or not groups or not all(isinstance(g, list) for g in groups):
        raise _Refused("groups: нужен список групп")
    done = [_merge(g) for g in groups]
    db.session.commit()

    apply_id = _apply({r.inbound.engine for rows in done for r in rows})
    for rows in done:
        log_action("client.merge", target_type="client",
                   target_id=rows[0].id, target_name=rows[0].name,
                   details={"inbound_tag": ", ".join(r.inbound.tag for r in rows)})
    return jsonify({"ids": [rows[0].id for rows in done], "apply_id": apply_id})


@bp.get("/<int:client_id>")
@login_required
def get_client(client_id):
    c = Client.query.get_or_404(client_id)
    d = c.to_dict()
    d["link"] = generate_link(c, c.inbound)
    return jsonify(d)


@bp.put("/<int:client_id>")
@login_required
def update_client(client_id):
    """Имя, срок, лимит и доступ меняются у человека целиком; email, логин,
    пароль и flow — только у этой записи. inbound_ids — какие подключения
    оставить человеку (без него набор не меняется)."""
    c = Client.query.get_or_404(client_id)
    data = request.get_json(force=True)

    # Email валидируем ТОЛЬКО если юзер реально его прислал в этом
    # запросе. На клиентах, созданных до появления этого валидатора,
    # email мог попасть с нестандартным форматом — не хотим блокировать
    # PUT, который email не трогает (смена name / enabled / лимитов).
    if "email" in data and data["email"]:
        ok, err = validate_email(data["email"], strict=False)
        if not ok:
            return jsonify({"error": err}), 400

    # Flow: валидируем только если юзер реально его прислал (как и email).
    if "flow" in data:
        flow_err = _validate_client_flow(c.inbound, data["flow"])
        if flow_err:
            return jsonify({"error": flow_err}), 400

    for field in ["username", "email", "flow"]:
        if field in data:
            setattr(c, field, data[field])
    # Only update password if non-empty string provided
    if data.get("password"):
        c.password = data["password"]

    common = {k: data[k] for k in ("name", "enabled") if k in data}
    if data.get("expire_days") or "expire_at" in data:   # expire_days: None, 0, "" all skip
        common["expire_at"] = _expire_at(data)
    for k in ("traffic_limit_up", "traffic_limit_down"):
        if k in data:
            common[k] = _parse_bytes(data[k])
    rows = c.person()
    for r in rows:
        for k, v in common.items():
            setattr(r, k, v)

    engines = {r.inbound.engine for r in rows}
    if "inbound_ids" in data:
        c, touched = _set_connections(c, _pick_inbounds(data["inbound_ids"]))
        engines |= touched
    db.session.commit()

    apply_id = _apply(engines)
    log_action("client.update", target_type="client",
               target_id=c.id, target_name=c.name,
               details={"fields": list(data.keys())})
    return jsonify(_answer(c, apply_id))


@bp.delete("/<int:client_id>")
@login_required
def delete_client(client_id):
    """Удалить человека со всеми его подключениями. Одно подключение убирает
    update_client (inbound_ids)."""
    c = Client.query.get_or_404(client_id)
    name, rows = c.name, c.person()
    engines = {r.inbound.engine for r in rows}
    tags = ", ".join(r.inbound.tag for r in rows)
    OldLink.forget(c.share_token)
    for r in rows:
        db.session.delete(r)
    db.session.commit()

    apply_id = _apply(engines)
    log_action("client.delete", target_type="client",
               target_id=client_id, target_name=name,
               details={"inbound_tag": tags})
    return jsonify({"ok": True, "apply_id": apply_id})


@bp.post("/<int:client_id>/reset-traffic")
@login_required
def reset_traffic(client_id):
    c = Client.query.get_or_404(client_id)
    rows = c.person()
    # Запомним сколько было сброшено — это часто бывает важно в аудите
    prev = {"reset_up": sum(r.traffic_used_up or 0 for r in rows),
            "reset_down": sum(r.traffic_used_down or 0 for r in rows)}
    for r in rows:
        r.reset_traffic()
    db.session.commit()
    log_action("client.reset_traffic", target_type="client",
               target_id=c.id, target_name=c.name, details=prev)
    return jsonify({"ok": True, "client": c.to_dict()})


@bp.post("/<int:client_id>/toggle")
@login_required
def toggle_client(client_id):
    c = Client.query.get_or_404(client_id)
    rows = c.person()
    on = not any(r.enabled for r in rows)
    for r in rows:
        r.enabled = on
    db.session.commit()

    apply_id = _apply({r.inbound.engine for r in rows})
    log_action("client.toggle", target_type="client",
               target_id=c.id, target_name=c.name,
               details={"enabled": on})
    return jsonify({"enabled": on, "apply_id": apply_id})


@bp.post("/<int:client_id>/rotate-token")
@login_required
def rotate_token(client_id):
    """Сгенерировать новый share_token. Старый URL подписки сразу инвалидируется.
    Используется, когда клиент потерял ссылку или нужно отозвать доступ.
    """
    c = Client.query.get_or_404(client_id)
    token = str(uuid_mod.uuid4())
    OldLink.forget(c.share_token)
    for r in c.person():
        r.share_token = token
    db.session.commit()
    log_action("client.rotate_token", target_type="client",
               target_id=c.id, target_name=c.name)
    return jsonify({"share_token": c.share_token})


# ---------------------------------------------------------------------------
# Top clients (для дашборда)
# ---------------------------------------------------------------------------

@bp.get("/top")
@login_required
def top_clients():
    """Возвращает топ N клиентов по суммарному трафику (up + down).

    Только клиентов с traffic > 0, чтобы не засорять список нулями.
    Сортировка по total desc.
    """
    try:
        limit = max(1, min(int(request.args.get("limit", 5)), 50))
    except (ValueError, TypeError):
        limit = 5

    # Берём с запасом и фильтруем нули в Python — порядок в БД сохраняется.
    # Альтернатива через ORDER BY (up+down) DESC даёт корректный результат
    # и работает на любых драйверах SQLAlchemy без diff'ов синтаксиса.
    candidates = (
        Client.query
        .order_by((Client.traffic_used_up + Client.traffic_used_down).desc())
        .limit(limit * 2)
        .all()
    )

    result = []
    for c in candidates:
        total = (c.traffic_used_up or 0) + (c.traffic_used_down or 0)
        if total <= 0:
            continue
        result.append({
            "id": c.id,
            "name": c.name,
            "inbound_id": c.inbound_id,
            "inbound_tag": c.inbound.tag,
            "up":    c.traffic_used_up or 0,
            "down":  c.traffic_used_down or 0,
            "total": total,
        })
        if len(result) >= limit:
            break

    return jsonify(result)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _apply_engine(inbound: Inbound):
    from app.core.xray import apply_xray_config
    from app.core.caddy import apply_caddy_config
    if inbound.engine == "xray":
        ok, msg = apply_xray_config()
        return ok, msg
    elif inbound.engine == "ssh":
        from app.core.ssh import apply_ssh_config
        return apply_ssh_config()
    else:
        apply_caddy_config()
        return True, None


def _parse_bytes(value) -> int:
    """Accept bytes as int, float GB, or string with GB suffix. 0 = unlimited."""
    if not value:
        return 0
    if isinstance(value, str):
        v = value.strip()
        if not v or v == "0":
            return 0
        if v.upper().endswith("GB"):
            return int(float(v[:-2]) * 1024 ** 3)
        try:
            return int(float(v))
        except ValueError:
            return 0
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0
