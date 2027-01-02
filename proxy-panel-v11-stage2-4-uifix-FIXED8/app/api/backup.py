"""
REST API: резервная копия конфигурации (экспорт/импорт).

Назначение: выгрузить ВСЕ inbounds вместе с вложенными клиентами в один
JSON-файл и затем восстановить их на другом/обновлённом сервере, если
данные были потеряны.

Что входит в дамп:
  - inbounds: все поля, включая секреты (probe_resistance_secret,
    transport_config с reality-ключами, TLS-пути) — без них восстановленный
    inbound будет нерабочим.
  - clients: все поля, включая uuid/password/share_token и накопленный
    трафик (traffic_used_*), чтобы статистика и ссылки клиентов сохранялись.

  - SSH-подключения с ключами клиентов, выходы, группы выходов и правила
    маршрутизации (ссылки между ними — по тегам: id на новом сервере другие).

Файл содержит все секреты открытым текстом — храните его как пароль.

Импорт:
  mode="skip" (по умолчанию): inbound с уже существующим tag пропускается.
  mode="replace": существующий inbound с тем же tag удаляется и создаётся заново.
  Каждый inbound импортируется в собственном savepoint — ошибка одного не
  срывает весь импорт. После импорта запускается apply конфигов.
"""
import json
import re
from datetime import datetime, timezone

from flask import Blueprint, request, jsonify, Response
from flask_login import login_required
from sqlalchemy.exc import SQLAlchemyError

from app.models import (
    db, Client, ExternalOutbound, Inbound, OldLink, OutboundGroup, Relay, RoutingRule,
)
from app.core.audit import log_action

bp = Blueprint("backup", __name__)

# share_token уходит в HTML-атрибуты списков и в публичный URL /sub/<token>.
# Формат — uuid4 (models.generate_uuid), поэтому принимаем только его.
_SHARE_TOKEN_RE = re.compile(r"[0-9a-fA-F-]{16,64}")


class _SkipInbound(Exception):
    """Внутренний сигнал: запись не прошла валидацию — откатить savepoint
    этого инбаунда и перейти к следующему, не срывая весь импорт."""

BACKUP_FORMAT = "proxy-panel-backup"
BACKUP_VERSION = 1


# ---------------------------------------------------------------------------
# Сериализация (полная, с секретами — это резервная копия)
# ---------------------------------------------------------------------------

def _client_export(c: Client) -> dict:
    return {
        "name": c.name,
        "uuid": c.uuid,
        "password": c.password,
        "username": c.username,
        "email": c.email,
        "flow": c.flow,
        "expire_at": c.expire_at.isoformat() if c.expire_at else None,
        "traffic_limit_up": c.traffic_limit_up or 0,
        "traffic_limit_down": c.traffic_limit_down or 0,
        "traffic_used_up": c.traffic_used_up or 0,
        "traffic_used_down": c.traffic_used_down or 0,
        "share_token": c.share_token,
        "ssh_public_key": c.ssh_public_key,
        "ssh_private_key": c.ssh_private_key,
        "enabled": c.enabled,
    }


def _inbound_export(ib: Inbound) -> dict:
    return {
        "tag": ib.tag,
        "engine": ib.engine,
        "protocol": ib.protocol,
        "port": ib.port,
        "domain": ib.domain,
        "tls_enabled": ib.tls_enabled,
        "tls_cert_path": ib.tls_cert_path,
        "tls_key_path": ib.tls_key_path,
        "tls_acme": ib.tls_acme,
        "transport": ib.transport,
        "transport_config": ib.transport_config or "{}",
        "probe_resistance_secret": ib.probe_resistance_secret,
        "extra_config": ib.extra_config or "{}",
        "enabled": ib.enabled,
        "exit_tag": ib.exit_tag,
        "exit_ru_direct": bool(ib.exit_ru_direct),
        "clients": [_client_export(c) for c in ib.clients],
    }


def _exit_export(e: ExternalOutbound) -> dict:
    return {
        "tag": e.tag, "protocol": e.protocol, "address": e.address,
        "port": e.port, "username": e.username, "password": e.password,
        "name": e.name, "config": e.config or "{}", "region": e.region,
        "enabled": bool(e.enabled),
    }


def _rule_export(r: RoutingRule) -> dict:
    return {
        "name": r.name, "priority": r.priority,
        "match_domains": r.get_match_domains(), "match_ips": r.get_match_ips(),
        "match_protocols": r.get_match_protocols(),
        "match_ports": r.match_ports, "match_network": r.match_network,
        "action": r.action, "dst_outbound_tag": r.dst_outbound_tag,
        "src_inbound_tag": r.src_inbound.tag if r.src_inbound else None,
        "dst_inbound_tag": r.dst_inbound.tag if r.dst_inbound else None,
        "enabled": bool(r.enabled),
    }


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------

@bp.get("/export")
@login_required
def export_all():
    inbounds = Inbound.query.order_by(Inbound.id).all()
    dump = {
        "format": BACKUP_FORMAT,
        "version": BACKUP_VERSION,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "inbound_count": len(inbounds),
        "client_count": sum(len(ib.clients) for ib in inbounds),
        "inbounds": [_inbound_export(ib) for ib in inbounds],
        # Прежние ссылки объединённых людей: без них у человека пропала бы подписка.
        "old_links": [{"token": o.token, "share_token": o.share_token} for o in OldLink.query.all()],
        # Промежуточные серверы: без токенов агенты
        # после восстановления потеряли бы связь с панелью.
        "relays": [
            {"name": r.name, "token": r.token, "host": r.host,
             "enabled": bool(r.enabled), "role": r.role}
            for r in Relay.query.order_by(Relay.id).all()
        ],
        "exits": [_exit_export(e) for e in
                  ExternalOutbound.query.order_by(ExternalOutbound.id).all()],
        "exit_groups": [
            {"tag": g.tag, "name": g.name, "members": g.get_members(),
             "enabled": bool(g.enabled)}
            for g in OutboundGroup.query.order_by(OutboundGroup.id).all()
        ],
        "routing_rules": [_rule_export(r) for r in
                          RoutingRule.query.order_by(RoutingRule.id).all()],
    }
    log_action("backup.export",
               details={"inbounds": dump["inbound_count"],
                        "clients": dump["client_count"]})
    import json
    body = json.dumps(dump, ensure_ascii=False, indent=2)
    fname = "proxy-panel-backup-" + datetime.now().strftime("%Y%m%d-%H%M%S") + ".json"
    return Response(
        body,
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


# ---------------------------------------------------------------------------
# Import
# ---------------------------------------------------------------------------

def _parse_dt(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except (ValueError, TypeError):
        return None


def _build_client(ib_id: int, c: dict) -> Client:
    used_up = int(c.get("traffic_used_up") or 0)
    used_down = int(c.get("traffic_used_down") or 0)
    return Client(
        inbound_id=ib_id,
        name=(c.get("name") or "imported").strip(),
        uuid=c.get("uuid"),
        password=c.get("password"),
        username=c.get("username"),
        email=c.get("email"),
        flow=c.get("flow"),
        expire_at=_parse_dt(c.get("expire_at")),
        traffic_limit_up=int(c.get("traffic_limit_up") or 0),
        traffic_limit_down=int(c.get("traffic_limit_down") or 0),
        traffic_used_up=used_up,
        traffic_used_down=used_down,
        # last_seen_* = used_*, чтобы первый тик после восстановления не
        # удвоил трафик (см. comment в models.Client / _ensure_schema).
        last_seen_up=used_up,
        last_seen_down=used_down,
        share_token=c.get("share_token"),
        ssh_public_key=c.get("ssh_public_key"),
        ssh_private_key=c.get("ssh_private_key"),
        enabled=bool(c.get("enabled", True)),
    )


def _validate_imported_inbound(d: dict, *, replace_id: int | None) -> str | None:
    """БЕЗОПАСНОСТЬ (аудит 2026-07): импорт обязан проходить те же проверки,
    что и обычное создание инбаунда (POST /api/inbounds/).

    Раньше _build_inbound клал поля из файла в БД напрямую, и через «дамп»
    можно было создать то, что REST-путь запрещает: протокол вне белого
    списка (например dokodemo — произвольный port-forward на localhost-сервисы
    вроде admin API Caddy), занять служебный порт, подсунуть зарезервированный
    tag (direct/block/api), протащить любые символы в tag (XSS в списках).
    Файл бэкапа приходит извне (его могут прислать/подменить), поэтому
    доверять ему нельзя.

    Возвращает текст ошибки или None. Проверки намеренно ТЕ ЖЕ, что в
    inbounds.py, чтобы импорт не мог обойти ни одну из них.

    Файлы сертификатов на существование НЕ проверяем (в отличие от create):
    восстановление на чистый сервер — штатный сценарий, а cert-bridge
    синхронизирует их позже. Ограничиваемся защитой от traversal.
    """
    from app.api.inbounds import (
        ENABLED_XRAY_PROTOCOLS, NAIVE_PROTOCOLS, SSH_PROTOCOLS, VALID_TRANSPORTS,
        _check_port_conflicts, _request_is_reality, _validate_naive_inbound_domain,
    )
    from app.core.input_validators import (
        validate_domain, validate_enum, validate_port, validate_tag,
    )

    ok, err = validate_tag(d.get("tag"))
    if not ok:
        return err

    engine = d.get("engine", "xray")
    ok, err = validate_enum(engine, ("xray", "naive", "ssh"), label="engine")
    if not ok:
        return err

    protocol = d.get("protocol") or ""
    allowed = {"naive": NAIVE_PROTOCOLS, "ssh": SSH_PROTOCOLS}.get(
        engine, ENABLED_XRAY_PROTOCOLS)
    if protocol not in allowed:
        return (f"протокол '{protocol}' недоступен для engine={engine} "
                f"(разрешены: {', '.join(sorted(allowed))})")

    # transport_config / extra_config хранятся как JSON-текст: битая строка
    # уронила бы генератор конфига уже после записи в БД.
    tcfg = {}
    for field in ("transport_config", "extra_config"):
        raw = d.get(field) or "{}"
        if not isinstance(raw, str):
            return f"{field} должен быть JSON-строкой"
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            return f"{field} не является валидным JSON"
        if not isinstance(parsed, dict):
            return f"{field} должен быть JSON-объектом"
        if field == "transport_config":
            tcfg = parsed

    if engine == "xray":
        transport = d.get("transport")
        if transport is not None and transport not in VALID_TRANSPORTS:
            return f"неверный транспорт: {transport}"
        # Reality определяем так же, как REST-путь — по ключу в transport_config.
        is_reality = _request_is_reality({"protocol": protocol, "transport_config": tcfg})
        ok, err, port = validate_port(d.get("port"), allow_reality_443=is_reality)
        if not ok:
            return err
        conflict = _check_port_conflicts(
            port, exclude_inbound_id=replace_id, is_reality=is_reality)
        if conflict:
            return conflict
    elif engine == "ssh":
        # За SSH стоит один системный sshd — второе подключение невозможно.
        other = Inbound.query.filter(Inbound.engine == "ssh", Inbound.id != replace_id).first()
        if other:
            return f"SSH-подключение уже есть (тег '{other.tag}')"
        port = d.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            return "порт SSH — число от 1 до 65535"
    else:
        err = _validate_naive_inbound_domain(d.get("domain"))
        if err:
            return err

    domain = d.get("domain")
    if domain:
        ok, err = validate_domain(domain)
        if not ok:
            return err

    for field in ("tls_cert_path", "tls_key_path"):
        path = d.get(field)
        if path and (not str(path).startswith("/") or ".." in str(path)):
            return f"{field} должен быть абсолютным путём без '..'"

    return None


def _validate_imported_client(c: dict) -> str | None:
    """Те же проверки, что POST /api/clients/ — файл бэкапа недоверенный.
    Главное: name попадает в списки UI, uuid/email/share_token — в ссылки."""
    from app.core.input_validators import validate_email, validate_uuid

    name = (c.get("name") or "").strip()
    if not name:
        return "клиент без имени"
    if len(name) > 128:
        return "имя клиента длиннее 128 символов"

    if c.get("uuid"):
        ok, err = validate_uuid(c["uuid"])
        if not ok:
            return err
    if c.get("email"):
        ok, err = validate_email(c["email"])
        if not ok:
            return err
    token = c.get("share_token")
    if token is not None and not _SHARE_TOKEN_RE.fullmatch(str(token)):
        return "share_token имеет неверный формат"

    pub, priv = c.get("ssh_public_key"), c.get("ssh_private_key")
    if pub is not None:
        from app.core.ssh import is_valid_public_key
        if not isinstance(pub, str) or not is_valid_public_key(pub):
            return "ssh_public_key имеет неверный формат"
    if priv is not None and not (
            isinstance(priv, str) and len(priv) < 20000
            and priv.startswith("-----BEGIN OPENSSH PRIVATE KEY-----")):
        return "ssh_private_key имеет неверный формат"
    return None


def _str_list(value) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _import_exits(data: dict, mode: str, errors: list[str]) -> int:
    """Выходы и группы. Идут ДО подключений: те ссылаются на них по тегу."""
    from app.api.outbounds import ALLOWED_PROTOCOLS
    from app.core.exits import KEY_PROTOCOLS
    from app.core.input_validators import (
        validate_hostname_or_ip, validate_port, validate_tag,
    )
    from app.core.server_region import REGIONS
    from app.core.xray import _build_external_outbound

    created = 0
    for d in data.get("exits") or []:
        if not isinstance(d, dict):
            continue
        tag = d.get("tag")
        ok, err = validate_tag(tag)
        if ok and d.get("protocol") not in (*ALLOWED_PROTOCOLS, *KEY_PROTOCOLS):
            ok, err = False, "неизвестный протокол"
        if ok:
            ok, err = validate_hostname_or_ip(d.get("address"))
        port = None
        if ok:
            ok, err, port = validate_port(d.get("port"), check_panel_conflicts=False)
        if ok and not isinstance(d.get("config") or "{}", str):
            ok, err = False, "config должен быть JSON-строкой"
        if not ok:
            errors.append(f"выход '{tag}' пропущен: {err}")
            continue
        existing = ExternalOutbound.query.filter_by(tag=tag).first()
        if existing and mode == "skip":
            continue
        fields = {
            "protocol": d["protocol"], "address": d["address"], "port": port,
            "username": d.get("username"), "password": d.get("password"),
            "name": (d["name"][:128] if isinstance(d.get("name"), str) else None),
            "config": d.get("config") or "{}",
            "region": d.get("region") if d.get("region") in REGIONS else None,
            "enabled": bool(d.get("enabled", True)),
        }
        # Проверяем на отдельном объекте: битый ключ не должен попасть в БД.
        if _build_external_outbound(ExternalOutbound(tag=tag, **fields)) is None:
            errors.append(f"выход '{tag}' пропущен: повреждены параметры ключа")
            continue
        if existing:
            for k, v in fields.items():
                setattr(existing, k, v)
        else:
            db.session.add(ExternalOutbound(tag=tag, **fields))
            created += 1
    db.session.flush()

    known = {e.tag for e in ExternalOutbound.query.all()}
    for d in data.get("exit_groups") or []:
        if not isinstance(d, dict):
            continue
        tag = d.get("tag")
        ok, err = validate_tag(tag)
        members = [m for m in _str_list(d.get("members")) if m in known]
        if ok and not members:
            ok, err = False, "нет ни одного известного выхода"
        if not ok:
            errors.append(f"группа '{tag}' пропущена: {err}")
            continue
        existing = OutboundGroup.query.filter_by(tag=tag).first()
        if existing and mode == "skip":
            continue
        grp = existing or OutboundGroup(tag=tag)
        grp.name = (d["name"][:128] if isinstance(d.get("name"), str) else tag)
        grp.members = json.dumps(members)
        grp.enabled = bool(d.get("enabled", True))
        db.session.add(grp)
    db.session.flush()
    return created


def _import_rules(data: dict, mode: str, errors: list[str]) -> int:
    """Правила маршрутизации. Идут ПОСЛЕ подключений и выходов."""
    from app.api.routing import _normalize_network, _validate_rule_data

    tags = {ib.tag: ib.id for ib in Inbound.query.all()}
    created = 0
    for d in data.get("routing_rules") or []:
        if not isinstance(d, dict) or not isinstance(d.get("name"), str):
            continue
        name = d["name"][:128]
        src, dst = d.get("src_inbound_tag"), d.get("dst_inbound_tag")
        # Без источника правило стало бы действовать на ВСЕХ — не создаём.
        missing = [t for t in (src, dst) if t is not None and t not in tags]
        if missing:
            errors.append(f"правило '{name}' пропущено: нет подключения {missing[0]}")
            continue
        fields = {
            "match_domains": _str_list(d.get("match_domains")),
            "match_ips": _str_list(d.get("match_ips")),
            "match_ports": d.get("match_ports"),
            "match_network": d.get("match_network"),
            "action": d.get("action"),
            "dst_inbound_id": tags.get(dst), "dst_outbound_tag": d.get("dst_outbound_tag"),
        }
        err = _validate_rule_data(fields)
        if err:
            errors.append(f"правило '{name}' пропущено: {err}")
            continue
        existing = RoutingRule.query.filter_by(name=name).first()
        if existing and mode == "skip":
            continue
        rule = existing or RoutingRule(name=name)
        prio = d.get("priority")
        rule.priority = prio if isinstance(prio, int) else 100
        rule.src_inbound_id = tags.get(src)
        rule.dst_inbound_id = fields["dst_inbound_id"]
        rule.dst_outbound_tag = fields["dst_outbound_tag"]
        rule.match_domains = json.dumps(fields["match_domains"])
        rule.match_ips = json.dumps(fields["match_ips"])
        rule.match_protocols = json.dumps(_str_list(d.get("match_protocols")))
        rule.match_ports = fields["match_ports"]
        rule.match_network = _normalize_network(fields["match_network"])
        rule.action = fields["action"]
        rule.enabled = bool(d.get("enabled", True))
        if not existing:
            db.session.add(rule)
            created += 1
    db.session.flush()
    return created


def _build_inbound(d: dict) -> Inbound:
    return Inbound(
        tag=d["tag"],
        engine=d.get("engine", "xray"),
        protocol=d.get("protocol", ""),
        port=d.get("port"),
        domain=d.get("domain"),
        tls_enabled=bool(d.get("tls_enabled", False)),
        tls_cert_path=d.get("tls_cert_path"),
        tls_key_path=d.get("tls_key_path"),
        tls_acme=bool(d.get("tls_acme", False)),
        transport=d.get("transport"),
        transport_config=d.get("transport_config") or "{}",
        probe_resistance_secret=d.get("probe_resistance_secret"),
        extra_config=d.get("extra_config") or "{}",
        enabled=bool(d.get("enabled", True)),
        exit_tag=(d.get("exit_tag") if d.get("engine") == "xray"
                  and isinstance(d.get("exit_tag"), str) else None),
        exit_ru_direct=bool(d.get("exit_ru_direct", False)),
    )


@bp.post("/import")
@login_required
def import_all():
    payload = request.get_json(force=True, silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Тело запроса должно быть JSON-объектом"}), 400

    # Принимаем как сам дамп, так и обёртку {"mode":..., "data": <дамп>}.
    mode = payload.get("mode", "skip")
    data = payload.get("data", payload)
    if mode not in ("skip", "replace"):
        return jsonify({"error": "mode должен быть 'skip' или 'replace'"}), 400

    if not isinstance(data, dict) or data.get("format") != BACKUP_FORMAT:
        return jsonify({"error": "Неверный формат файла резервной копии"}), 400
    inbounds = data.get("inbounds")
    if not isinstance(inbounds, list):
        return jsonify({"error": "В дампе нет списка inbounds"}), 400

    created_ib = skipped_ib = created_cl = skipped_cl = 0
    errors: list[str] = []
    engines_touched: set[str] = set()

    created_exits = created_rules = 0
    try:
        with db.session.begin_nested():
            created_exits = _import_exits(data, mode, errors)
    except SQLAlchemyError as e:
        errors.append(f"выходы не восстановлены: {type(e).__name__}")

    for d in inbounds:
        if not isinstance(d, dict) or not isinstance(d.get("tag"), str):
            errors.append("повреждённая запись подключения пропущена")
            continue
        tag = d["tag"].strip()
        if not tag:
            errors.append("inbound без tag пропущен")
            continue
        try:
            with db.session.begin_nested():
                existing = Inbound.query.filter_by(tag=tag).first()
                if existing:
                    if mode == "skip":
                        skipped_ib += 1
                        continue
                    db.session.delete(existing)
                    db.session.flush()

                # БЕЗОПАСНОСТЬ: файл бэкапа недоверенный — валидируем теми же
                # правилами, что и REST-создание. exclude_inbound_id нужен для
                # mode=replace: собственный порт заменяемого инбаунда не должен
                # считаться конфликтом (запись уже удалена выше, но проверка
                # порта опирается на БД до commit).
                verr = _validate_imported_inbound(
                    d, replace_id=(existing.id if existing else None))
                if verr:
                    errors.append(f"inbound '{tag}' пропущен: {verr}")
                    skipped_ib += 1
                    raise _SkipInbound

                ib = _build_inbound(d)
                if ib.exit_tag and not (
                        ExternalOutbound.query.filter_by(tag=ib.exit_tag).first()
                        or OutboundGroup.query.filter_by(tag=ib.exit_tag).first()):
                    errors.append(f"у '{tag}' не найден выход {ib.exit_tag}: "
                                  "трафик пойдёт напрямую")
                    ib.exit_tag = None
                db.session.add(ib)
                db.session.flush()  # получить ib.id
                engines_touched.add(ib.engine)

                for c in (d.get("clients") or []):
                    if not isinstance(c, dict):
                        skipped_cl += 1
                        continue
                    cerr = _validate_imported_client(c)
                    if cerr:
                        errors.append(f"клиент в '{tag}' пропущен: {cerr}")
                        skipped_cl += 1
                        continue
                    try:
                        with db.session.begin_nested():
                            db.session.add(_build_client(ib.id, c))
                            db.session.flush()
                            created_cl += 1
                    except SQLAlchemyError:
                        # дубликат email/username в рамках inbound и т.п.
                        skipped_cl += 1
                created_ib += 1
        except _SkipInbound:
            # Инбаунд не прошёл валидацию: savepoint откатился, сообщение
            # уже в errors[]. Продолжаем импорт остальных.
            continue
        except SQLAlchemyError as e:
            errors.append(f"inbound '{tag}': {type(e).__name__}")

    try:
        with db.session.begin_nested():
            created_rules = _import_rules(data, mode, errors)
    except SQLAlchemyError as e:
        errors.append(f"правила не восстановлены: {type(e).__name__}")
    if created_exits or created_rules or data.get("exits") or data.get("routing_rules"):
        engines_touched.add("xray")

    for od in data.get("old_links") or []:
        pair = [od.get(k) for k in ("token", "share_token")] if isinstance(od, dict) else []
        if pair and all(isinstance(v, str) and _SHARE_TOKEN_RE.fullmatch(v) for v in pair) \
                and (mode == "replace" or db.session.get(OldLink, pair[0]) is None):
            db.session.merge(OldLink(token=pair[0], share_token=pair[1]))

    # Промежуточные серверы — по токену: есть такой — пропускаем (skip) или
    # обновляем (replace), нет — создаём. Мусорные записи молча пропускаем.
    from app.core import relays as relays_core
    for rd in data.get("relays") or []:
        if not isinstance(rd, dict):
            continue
        token = rd.get("token")
        if not isinstance(token, str) or not relays_core._SAFE_TOKEN.match(token):
            continue
        host = rd.get("host") if isinstance(rd.get("host"), str) else None
        if host and not relays_core.is_valid_host(host):
            host = None
        name = (rd.get("name") if isinstance(rd.get("name"), str) else "")[:128] \
            or "Промежуточный сервер"
        role = relays_core.ROLE_SUB if rd.get("role") == relays_core.ROLE_SUB else None
        existing = Relay.query.filter_by(token=token).first()
        if existing is None:
            db.session.add(Relay(name=name, token=token, host=host, role=role,
                                 enabled=bool(rd.get("enabled", True))))
        elif mode == "replace":
            existing.name, existing.host, existing.role = name, host, role
            existing.enabled = bool(rd.get("enabled", True))

    try:
        db.session.commit()
    except SQLAlchemyError as e:
        db.session.rollback()
        return jsonify({"error": f"Не удалось сохранить импорт: {type(e).__name__}"}), 500

    # Применяем конфиги затронутых движков (async). Если xray недоступен —
    # данные всё равно восстановлены; apply вернёт ошибку отдельно.
    apply_ids = {}
    try:
        from app.core.apply_runner import start_apply
        for eng in engines_touched:
            apply_ids[eng] = start_apply(eng)
    except Exception as e:  # noqa: BLE001
        errors.append(f"apply не запущен: {e}")

    log_action("backup.import",
               details={"mode": mode, "created_inbounds": created_ib,
                        "skipped_inbounds": skipped_ib,
                        "created_clients": created_cl,
                        "skipped_clients": skipped_cl})

    return jsonify({
        "ok": True,
        "mode": mode,
        "created_inbounds": created_ib,
        "skipped_inbounds": skipped_ib,
        "created_clients": created_cl,
        "skipped_clients": skipped_cl,
        "created_exits": created_exits,
        "created_rules": created_rules,
        "errors": errors,
        "apply_ids": apply_ids,
    })
