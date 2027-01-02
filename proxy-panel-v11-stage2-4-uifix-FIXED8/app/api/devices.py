"""Мастер-приложение: кому открыт доступ и как оно входит.

/api/devices — для владельца в панели: список устройств, код для нового.
/api/app     — для самого приложения: подключиться по коду, потом входить
               подписью. После входа оно работает с теми же /api, что и панель.
"""
import secrets
from datetime import datetime, timedelta, timezone

from flask import Blueprint, jsonify, request, session
from flask_login import current_user, login_required, login_user
from sqlalchemy import func

from app import limiter
from app.core import devices
from app.core import relays as relays_core
from app.core.audit import log_action
from app.models import db, AppDevice, Client, Inbound, Relay, Setting, TrafficStat, User

bp = Blueprint("devices", __name__)
app_bp = Blueprint("master_app", __name__)


def _body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _no(why: str, text: str, status: int = 400):
    """why — для приложения, text — для человека."""
    return jsonify({"error": text, "why": why}), status


def _unplugged():
    return _no("device", "Это устройство отключили в панели. Подключите его заново.", 401)


def _refuse(dev: AppDevice, text, data: dict):
    """Свежий ли запрос и подписан ли этим устройством; text собирает строку,
    которую оно должно было подписать. None — всё верно, и запрос погашен."""
    asked = str(data.get("nonce") or "")
    ms = devices.nonce_time(asked)
    if ms is None:
        return _no("nonce", "Запрос устарел", 401)
    if not devices.verify(dev.public_key, text(dev.id, asked), data.get("sig")):
        return _no("sig", "Подпись не сошлась. Проверьте адрес панели.", 401)
    # Каждый запрос срабатывает один раз: принимаем только более новые.
    used = AppDevice.query.filter(AppDevice.id == dev.id, AppDevice.nonce_ms < ms).update(
        {"nonce_ms": ms, "last_seen_at": datetime.now(timezone.utc), "last_ip": request.remote_addr},
        synchronize_session=False)
    db.session.commit()
    return None if used else _no("nonce", "Запрос уже использован", 401)


# --- в панели ----------------------------------------------------------------

@bp.get("/")
@login_required
def list_devices():
    here = session.get(devices.SESSION_KEY)
    rows = AppDevice.query.order_by(AppDevice.created_at).all()
    return jsonify({"domain": devices.domain(),
                    "devices": [{**d.to_dict(), "mark": devices.mark(d.public_key),
                                 "current": d.id == here} for d in rows]})


@bp.post("/code")
@login_required
@limiter.limit("10 per minute")
def new_code():
    """Код для нового устройства. Пароль спрашиваем ещё раз: устройство получает
    полный доступ и не выпадет, когда закончится этот вход. Приложение пароля не
    знает, вместо него — свежая подпись: телефон просит для неё отпечаток."""
    data = _body()
    dev = db.session.get(AppDevice, session.get(devices.SESSION_KEY) or "")
    if dev is not None and data.get("sig"):
        refused = _refuse(dev, devices.invite_text, data)
        if refused:
            return refused
    elif not current_user.check_password(str(data.get("password") or "")):
        log_action("device.code", details={"ok": False, "reason": "bad_current"})
        return jsonify({"error": "Неверный пароль"}), 400
    domain = devices.domain()
    if not domain:
        return jsonify({"error": "Сначала подключите домен: приложению нужен защищённый адрес"}), 400
    if AppDevice.query.count() >= devices.MAX_DEVICES:
        return jsonify({"error": f"Подключено уже {devices.MAX_DEVICES} устройств. Отключите лишние."}), 400
    code = devices.make_code(current_user.id)
    db.session.commit()
    log_action("device.code")
    # Первый раз приложение знает только то, что в коде: дорогу в обход оно тоже
    # берёт отсюда.
    text = "#".join(filter(None, [domain, code, ",".join(relays_core.app_paths())]))
    return jsonify({"code": code, "text": text, "expires_in": devices.CODE_TTL})


@bp.delete("/<device_id>")
@login_required
def delete_device(device_id: str):
    dev = db.session.get(AppDevice, device_id)
    if dev is None:
        return jsonify({"error": "Это устройство уже отключено"}), 404
    name = dev.name
    db.session.delete(dev)
    db.session.commit()
    log_action("device.delete", target_type="device", target_name=name)
    return jsonify({"ok": True})


# --- для приложения ----------------------------------------------------------

def _about() -> dict:
    from app.api.system import _panel_version
    return {"api": devices.API, "version": _panel_version(), "domain": devices.domain(),
            "title": Setting.get("server_title", "") or "",
            "via": relays_core.app_paths()}


@app_bp.before_request
def _https_only():
    if not request.is_secure:
        return _no("https", "Приложение подключается только по защищённому адресу", 403)


@app_bp.after_request
def _not_cached(resp):
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app_bp.post("/pair")
@limiter.limit("10 per minute")
def pair():
    data = _body()
    key = devices.clean_key(data.get("key"))
    if not key:
        return _no("key", "Панель не понимает ключ этого приложения. Обновите приложение.")
    code = devices.clean_code(data.get("code"))
    found = devices.find_code(code)
    if not found:
        return _no("code", "Код не подошёл или устарел. Покажите в панели новый.")
    # Подпись до гашения кода: сбой в приложении не должен его тратить.
    if not devices.verify(key, devices.pair_text(code, key), data.get("sig")):
        return _no("sig", "Подпись не сошлась. Проверьте адрес панели.")
    value, user_id = found
    user = db.session.get(User, user_id)
    if user is None or not devices.burn_code(value):
        db.session.rollback()
        return _no("code", "Код уже использован. Покажите в панели новый.")

    name = "".join(c if c.isprintable() else " " for c in str(data.get("name") or ""))
    watch, watch_digest = devices.make_watch()
    dev = AppDevice(
        id=secrets.token_hex(16), user_id=user.id, public_key=key, watch=watch_digest,
        name=" ".join(name.split())[:40] or "Без имени",
        kind="pc" if data.get("kind") == "pc" else "phone",
        last_ip=request.remote_addr)
    # То же устройство подключают заново: прежняя запись не нужна.
    AppDevice.query.filter_by(public_key=key).delete(synchronize_session=False)
    db.session.add(dev)
    db.session.commit()
    log_action("device.add", username=user.username, target_type="device", target_name=dev.name)
    return jsonify({"device": dev.id, "watch": watch, **_about()}), 201


@app_bp.get("/nonce")
@limiter.limit("60 per minute")
def nonce():
    return jsonify({"nonce": devices.make_nonce()})


@app_bp.post("/login")
@limiter.limit("30 per minute")
def login():
    data = _body()
    dev = db.session.get(AppDevice, str(data.get("device") or ""))
    user = db.session.get(User, dev.user_id) if dev else None
    if user is None:
        return _unplugged()
    refused = _refuse(dev, devices.login_text, data)
    if refused:
        return refused
    session.clear()
    login_user(user)
    session.permanent = True
    session[devices.SESSION_KEY] = dev.id
    session["_csrf"] = secrets.token_urlsafe(32)
    return jsonify({"csrf": session["_csrf"], "user": user.username, **_about()})


def _silent(relay: Relay, now: datetime) -> int | None:
    """Сколько секунд промежуточный не приходил; None — ещё ни разу."""
    if relay.last_seen is None:
        return None
    return max(0, int((now - relay.last_seen.replace(tzinfo=timezone.utc)).total_seconds()))


@app_bp.get("/summary")
@limiter.limit("60 per minute")
def summary():
    """Весь сервер одним ответом. По метке, а не по входу: приложение
    спрашивает и в фоне, когда приложить палец некому. Ссылок и ключей здесь
    быть не должно: метка лежит в приложении без защиты отпечатком."""
    from app.api import system
    if devices.find_watch(request.headers.get("Authorization")) is None:
        return _unplugged()
    now = datetime.now(timezone.utc)
    people = Client.people(Client.query.all())
    up, down = db.session.query(
        func.sum(TrafficStat.delta_up), func.sum(TrafficStat.delta_down)
    ).filter(TrafficStat.recorded_at >= now - timedelta(hours=24)).one()
    return jsonify({
        **_about(),
        "now": int(now.timestamp()),
        "ip": relays_core.target_ip(),
        "status": system.fresh_status(),
        "people": {"total": len(people), "on": sum(any(c.is_active for c in p) for p in people)},
        "inbounds_on": Inbound.query.filter_by(enabled=True).count(),
        "day": {"up": int(up or 0), "down": int(down or 0)},
        "relays": [{"id": r.id, "name": r.name, "role": r.role or "vpn", "silent": _silent(r, now),
                    "quality": relays_core.quality_state(r, now)}
                   for r in Relay.query.filter_by(enabled=True).order_by(Relay.id)],
        **system.collect_alerts(),
    })
