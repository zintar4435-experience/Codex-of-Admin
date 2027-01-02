"""
Subscription URL — публичный endpoint для клиентских приложений
(v2rayN, v2box, NekoBox, Streisand, sing-box, Clash и т.д.).

Один URL `/sub/<share_token>` возвращает base64-объединение всех
ссылок клиентов, у которых задан этот же share_token. Это позволяет:
  - дать одному пользователю один URL вместо набора ссылок vless://…
  - автоматически обновлять список при добавлении/удалении inbound'а
    на стороне сервера (клиент перечитывает подписку периодически).

Защита: токен — UUID4 (122 бита энтропии). Никаких других проверок:
ни Referer, ни IP — это убьёт мобильные клиенты в роуминге.
Если нужно отозвать URL — админ генерирует клиенту новый share_token
через панель (POST /api/clients/<id>/rotate-token).
"""
import base64
from datetime import timezone
from flask import Blueprint, abort, Response, request

from app.models import (db, Client, Inbound, OldLink, RoutingRule, Setting,
                        ROUTING_ACTION_INBOUND, ROUTING_ACTION_OUTBOUND)
from app.api.clients import generate_link
from app.core import relays as relays_core

bp = Blueprint("subscription", __name__)

# Порядок в подписке: NaiveProxy и SSH запасные, поэтому идут последними.
_FIRST = {"xray": 0, "naive": 1, "ssh": 2}

# Разрешение приложению Codex of Connect самому переходить между
# подключениями этой подписки.
AUTO_HEADER = "Coc-Auto"


def _same_way_out(inbounds: list[Inbound]) -> bool:
    """Все подключения выпускают в интернет из одного места. Иначе при
    переходе у человека посреди работы сменились бы адрес и страна."""
    if len({(ib.exit_tag, bool(ib.exit_tag and ib.exit_ru_direct)) for ib in inbounds}) > 1:
        return False
    return RoutingRule.query.filter(
        RoutingRule.enabled.is_(True),
        RoutingRule.src_inbound_id.in_([ib.id for ib in inbounds]),
        RoutingRule.action.in_((ROUTING_ACTION_INBOUND, ROUTING_ACTION_OUTBOUND)),
    ).first() is None


@bp.get("/check")
def check():
    """Метка для проверки сервера подписки (core/relays.check_sub_domain)."""
    return Response("ok\n", mimetype="text/plain",
                    headers={"Coc-Sub": "1", "Cache-Control": "no-store"})


def _rows(token: str) -> list[Client]:
    """Записи по ссылке. Прежняя ссылка объединённого человека тоже годится."""
    found = Client.query.filter_by(share_token=token).all()
    if not found:
        old = db.session.get(OldLink, token)
        found = Client.query.filter_by(share_token=old.share_token).all() if old else []
    return found


@bp.get("/<token>")
def subscription(token: str):
    # Базовая защита от мусорных запросов: токен — это UUID, длина 36.
    # Чуть более широкие границы (32-64) на случай, если позже добавим
    # сокращённые токены или другой формат.
    if not token or not (16 <= len(token) <= 64):
        abort(404)

    clients = _rows(token)
    if not clients:
        abort(404)
    clients.sort(key=lambda c: (_FIRST.get(c.inbound.engine, 9) if c.inbound else 9, c.id))

    # Собираем ссылки только от активных клиентов (учитывая enabled / expire / limit).
    # Это важно: если у клиента закончился срок или лимит, его строка не должна
    # уходить в подписку — иначе клиент-приложение продолжит подключаться
    # до следующего обновления, забирая впустую соединения.
    links: list[str] = []
    working: list[Inbound] = []
    total_used_up   = 0
    total_used_down = 0
    total_limit_up   = 0
    total_limit_down = 0
    soonest_expire  = None

    for c in clients:
        # Накапливаем статистику ДЛЯ ВСЕХ клиентов с этим токеном —
        # включая отключённых: пользователь должен видеть, сколько уже потрачено,
        # а не сколько потрачено "активной частью".
        total_used_up   += c.traffic_used_up   or 0
        total_used_down += c.traffic_used_down or 0
        # Лимит у человека один на все подключения.
        total_limit_up   = max(total_limit_up, c.traffic_limit_up or 0)
        total_limit_down = max(total_limit_down, c.traffic_limit_down or 0)
        if c.expire_at:
            ea = c.expire_at
            if ea.tzinfo is None:
                ea = ea.replace(tzinfo=timezone.utc)
            if soonest_expire is None or ea < soonest_expire:
                soonest_expire = ea

        if not c.is_active:
            continue
        # Подключение выключено — его ключ в подписку не идёт, даже если сам
        # клиент включён (полевой случай 15.11: старое подключение выключили,
        # а люди продолжали видеть в приложении и старый сервер, и новый).
        if not c.inbound or not c.inbound.enabled:
            continue
        link = generate_link(c, c.inbound)
        if link:
            links.append(link)
            working.append(c.inbound)

    # Сторонним приложениям (айфон и др.) — ещё и копии серверов «(через РФ)»
    # через промежуточные серверы: сами они их выбирать не умеют,
    # человек выбирает такой сервер сам. Нашему приложению — без дублей.
    if not relays_core.is_own_app(request.headers.get("User-Agent")):
        try:
            links += relays_core.relay_variant_links(links)
        except Exception:
            pass

    body = base64.b64encode("\n".join(links).encode("utf-8")).decode("ascii")

    # Subscription-Userinfo: стандартный заголовок, понимаемый большинством
    # клиентских приложений. Формат: "upload=N; download=N; total=N; expire=UNIX_TS".
    # Все четыре поля опциональны; пропускаем то, что неизвестно.
    info_parts = [f"upload={total_used_up}", f"download={total_used_down}"]
    total_limit = total_limit_up + total_limit_down
    if total_limit > 0:
        info_parts.append(f"total={total_limit}")
    if soonest_expire:
        info_parts.append(f"expire={int(soonest_expire.timestamp())}")

    headers = {
        "Content-Type": "text/plain; charset=utf-8",
        # Сколько часов клиент должен ждать перед очередным запросом подписки.
        # 12 — разумный компромисс между «не дёргать сервер каждые 5 минут»
        # и «увидеть новый inbound сегодня же».
        "Profile-Update-Interval": "12",
        "Subscription-Userinfo": "; ".join(info_parts),
        # Cache-Control: подписка содержит секреты — клиентам и прокси
        # запрещено её кэшировать.
        "Cache-Control": "no-store, no-cache, must-revalidate",
    }
    # Название сервера — под ним приложение показывает эту подписку. Заголовок
    # общепринятый (Happ, Hiddify, v2rayTun…); base64 — потому что в заголовке
    # допустима только латиница.
    title = Setting.get("server_title", "")
    if title:
        headers["Profile-Title"] = "base64:" + base64.b64encode(title.encode("utf-8")).decode("ascii")
    if len(working) > 1 and _same_way_out(working):
        headers[AUTO_HEADER] = "1"
    # Промежуточные серверы для приложения Codex of Connect
    # (app/core/relays.py). Чужие клиенты заголовок
    # игнорируют; без промежуточных серверов его нет вовсе.
    try:
        relays_header = relays_core.subscription_header()
    except Exception:
        relays_header = None
    if relays_header:
        headers[relays_core.SUBSCRIPTION_HEADER] = relays_header

    return Response(body, status=200, headers=headers)
