"""Мастер-приложение: код одноразовый, вход подписью, отключённое не входит."""
import base64
import hashlib
import shutil
import subprocess
import time
from datetime import datetime, timedelta, timezone

import pytest
from flask import g
from sqlalchemy import inspect, text

from app.core import devices
from app.models import db, AppDevice, AuditLog, Client, Inbound, Relay, Setting, TrafficStat

OPENSSL = shutil.which("openssl")
pytestmark = pytest.mark.skipif(not OPENSSL, reason="openssl не установлен")

PASSWORD = "correct-horse-1"
DOMAIN = "panel.example.com"


def openssl(*args, data=None):
    return subprocess.run([OPENSSL, *map(str, args)], input=data, capture_output=True, check=True).stdout


def ask(http, method, path, **kw):
    # В тестах все запросы делят один контекст: забываем, кто спрашивал до нас.
    for k in ("_login_user", "app_device"):
        g.pop(k, None)
    return http.open(path, method=method, **kw)


class Phone:
    """Делает то же, что приложение. Подписываемые строки записаны здесь
    отдельно от кода панели: это договор из docs/master-app-protocol.md."""

    def __init__(self, app, folder):
        self.http, self.pem = app.test_client(), folder / "key.pem"
        self.id = self.csrf = self.watch = ""
        openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.pem)
        self.key = base64.b64encode(openssl("ec", "-in", self.pem, "-pubout", "-outform", "DER")).decode()

    def ask(self, method, path, **kw):
        kw.setdefault("headers", {"X-CSRF-Token": self.csrf})
        return ask(self.http, method, path, base_url="https://" + DOMAIN, **kw)

    def sign(self, *lines):
        return base64.b64encode(openssl("dgst", "-sha256", "-sign", self.pem, data="\n".join(lines).encode())).decode()

    def pair(self, code, domain=DOMAIN):
        r = self.ask("POST", "/api/app/pair", json={
            "code": code.lower(), "name": " Мой\nтелефон ", "kind": "phone", "key": self.key,
            "sig": self.sign("codex-master-pair", domain, code.replace("-", ""), self.key)})
        self.id = (r.get_json() or {}).get("device", self.id)
        self.watch = (r.get_json() or {}).get("watch", self.watch)
        return r

    def nonce(self):
        return self.ask("GET", "/api/app/nonce").get_json()["nonce"]

    def login(self, nonce=None, domain=DOMAIN):
        nonce = nonce or self.nonce()
        r = self.ask("POST", "/api/app/login", json={
            "device": self.id, "nonce": nonce, "sig": self.sign("codex-master-login", domain, self.id, nonce)})
        self.csrf = (r.get_json() or {}).get("csrf", self.csrf)
        return r


@pytest.fixture()
def owner(admin):
    Setting.set("panel_domain", DOMAIN)
    db.session.commit()
    return admin


@pytest.fixture()
def phone(app, tmp_path):
    return Phone(app, tmp_path)


def code_from(owner):
    r = ask(owner, "POST", "/api/devices/code", json={"password": PASSWORD})
    assert r.status_code == 200, r.get_json()
    d = r.get_json()
    assert d["text"] == f"{DOMAIN}#{d['code']}"
    return d["code"]


@pytest.fixture()
def paired(owner, phone):
    assert phone.pair(code_from(owner)).status_code == 201
    return phone


def test_phone_works_like_the_panel(owner, paired):
    assert paired.ask("GET", "/api/clients/").status_code == 302       # ещё не вошёл
    r = paired.login()
    assert r.status_code == 200 and r.get_json()["user"] == "admin"
    assert paired.ask("GET", "/api/clients/").status_code == 200
    assert paired.ask("POST", "/api/system/skip-domain", headers={}).status_code == 403
    assert paired.ask("POST", "/api/system/skip-domain").status_code == 200
    last = AuditLog.query.order_by(AuditLog.id.desc()).first().to_dict()
    assert last["action"] == "settings.skip_domain" and last["details"]["device"] == "Мой телефон"
    seen = ask(owner, "GET", "/api/devices/").get_json()["devices"]
    assert [(d["name"], d["current"]) for d in seen] == [("Мой телефон", False)]
    assert seen[0]["last_seen_at"] and "public_key" not in seen[0]


def test_code_works_once(app, owner, phone, tmp_path):
    code = code_from(owner)
    assert phone.pair(code).status_code == 201
    (tmp_path / "2").mkdir()
    r = Phone(app, tmp_path / "2").pair(code)
    assert r.status_code == 400 and r.get_json()["why"] == "code"
    assert AppDevice.query.count() == 1


def test_code_expires_and_new_one_replaces_it(owner, phone):
    old = code_from(owner)
    new = code_from(owner)
    assert phone.pair(old).get_json()["why"] == "code"
    digest, _, uid = Setting.get(devices.CODE_SETTING).split(":")
    Setting.set(devices.CODE_SETTING, f"{digest}:1000:{uid}")
    db.session.commit()
    assert phone.pair(new).get_json()["why"] == "code"


def test_code_is_not_shown_in_settings(owner):
    code_from(owner)
    assert devices.CODE_SETTING not in ask(owner, "GET", "/api/system/settings").get_json()


def test_code_needs_password_and_domain(admin):
    r = ask(admin, "POST", "/api/devices/code", json={"password": "wrong"})
    assert r.status_code == 400 and "пароль" in r.get_json()["error"]
    r = ask(admin, "POST", "/api/devices/code", json={"password": PASSWORD})
    assert r.status_code == 400 and "домен" in r.get_json()["error"]


def test_list_needs_login(client):
    assert client.get("/api/devices/").status_code == 302


def test_bad_signature_does_not_spend_the_code(owner, phone):
    """Подпись для другого адреса: чужой сервер пересылает нам наш же запрос."""
    code = code_from(owner)
    assert phone.pair(code, domain="evil.example.net").get_json()["why"] == "sig"
    assert phone.pair(code).status_code == 201
    assert phone.login(domain="evil.example.net").get_json()["why"] == "sig"


def test_login_request_works_once(paired):
    first, second = paired.nonce(), paired.nonce()
    assert paired.login(second).status_code == 200
    for used in (second, first, "1700000000000." + "0" * 32, "мусор"):
        r = paired.login(used)
        assert r.status_code == 401 and r.get_json()["why"] == "nonce", used


def test_same_phone_again_replaces_itself(owner, paired):
    old = paired.id
    assert paired.pair(code_from(owner)).status_code == 201
    assert [d.id for d in AppDevice.query.all()] == [paired.id] != [old]


def test_unplugged_phone_is_out_at_once(owner, paired):
    paired.login()
    assert ask(owner, "DELETE", "/api/devices/" + paired.id).status_code == 200
    assert paired.ask("GET", "/api/clients/").status_code == 302
    r = paired.login()
    assert r.status_code == 401 and r.get_json()["why"] == "device"


def test_phone_cannot_outlive_unplugging(paired):
    """Ни обычного входа взамен своего, ни чужого кода на вход владельцу."""
    paired.login()
    r = paired.ask("POST", "/api/system/onboarding-handoff")
    assert r.status_code == 403 and "приложения" in r.get_json()["error"]
    assert paired.ask("POST", "/api/system/2fa/setup", json={}).status_code == 400
    r = paired.ask("POST", "/api/system/change-password",
                   json={"current_password": PASSWORD, "password": "correct-horse-2"})
    assert r.status_code == 200
    assert paired.ask("GET", "/api/clients/").status_code == 200
    db.session.delete(db.session.get(AppDevice, paired.id))
    db.session.commit()
    assert paired.ask("GET", "/api/clients/").status_code == 302


def test_only_https(client):
    r = client.get("/api/app/nonce")
    assert r.status_code == 403 and r.get_json()["why"] == "https"


def test_only_our_kind_of_key(phone):
    assert devices.clean_key(phone.key) == phone.key
    for bad in ("", None, "не ключ", "AAAA", phone.key[:-4], base64.b64encode(b"\x30" * 91).decode()):
        assert devices.clean_key(bad) == ""
    assert not devices.verify(phone.key, "текст", "")
    assert devices.verify(phone.key, "текст", phone.sign("текст"))
    assert not devices.verify(phone.key, "другой", phone.sign("текст"))


# --- сводка по метке наблюдателя ---------------------------------------------

def summary(phone, watch):
    return phone.ask("GET", "/api/app/summary", headers={"Authorization": "Bearer " + watch})


@pytest.fixture()
def server(app, monkeypatch):
    """Состояние служб подставное; список — сколько раз его собирали."""
    from app.api import system
    runs = []
    monkeypatch.setitem(system._status_cache, "data", {"xray": {"active": True}})
    monkeypatch.setitem(system._status_cache, "ts", time.time() - 60)
    monkeypatch.setattr(system, "_collect_status", lambda: runs.append(1) or {"xray": {"active": False}})
    Setting.set("server_ip", "9.9.9.9")
    db.session.commit()
    return runs


def test_summary_shows_the_whole_server(paired, server):
    now = datetime.now(timezone.utc)
    ib = Inbound(tag="v1", engine="xray", protocol="vless", port=2083, transport="tcp",
                 transport_config="{}", extra_config="{}", enabled=True)
    db.session.add(ib)
    db.session.flush()
    anya = Client(name="Аня", inbound_id=ib.id, email="a@panel.local",
                  uuid="00000000-0000-4000-8000-000000000001", expire_at=now + timedelta(days=3))
    marat = Client(name="Марат", inbound_id=ib.id, email="m@panel.local", enabled=False)
    db.session.add_all([
        anya, marat,
        Relay(name="Первый", token="a" * 32, enabled=True, last_seen=now - timedelta(minutes=20)),
        Relay(name="Новый", token="b" * 32, enabled=True),
        Relay(name="Выключен", token="c" * 32, enabled=False)])
    db.session.flush()
    db.session.add_all([TrafficStat(client_id=anya.id, delta_up=10, delta_down=20),
                        TrafficStat(client_id=anya.id, delta_up=5, delta_down=5,
                                    recorded_at=now - timedelta(days=2))])
    db.session.commit()

    r = summary(paired, paired.watch)
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store"
    d = r.get_json()
    assert d["api"] == devices.API and d["domain"] == DOMAIN and d["ip"] == "9.9.9.9"
    assert abs(d["now"] - now.timestamp()) < 60
    assert d["people"] == {"total": 2, "on": 1} and d["inbounds_on"] == 1
    assert d["day"] == {"up": 10, "down": 20}
    assert [(x["name"], x["quality"]) for x in d["relays"]] == [("Первый", None), ("Новый", None)]
    assert 1200 <= d["relays"][0]["silent"] < 1300 and d["relays"][1]["silent"] is None
    assert [x["name"] for x in d["expiring_soon"]] == ["Аня"] and d["near_limit"] == []
    # Служба упала минуту назад: прошлый ответ из памяти сказал бы, что работает.
    assert d["status"]["xray"]["active"] is False
    assert summary(paired, paired.watch).status_code == 200 and server == [1]
    body = r.get_data(as_text=True)
    assert "00000000-0000-4000" not in body and "a" * 32 not in body


def test_watch_mark_opens_only_the_summary(owner, paired, server):
    assert db.session.get(AppDevice, paired.id).watch not in ("", None, paired.watch)
    for bad in ("", "wrong", paired.id):
        r = summary(paired, bad)
        assert r.status_code == 401 and r.get_json()["why"] == "device"
    r = paired.ask("GET", "/api/clients/", headers={"Authorization": "Bearer " + paired.watch})
    assert r.status_code == 302
    assert summary(paired, paired.watch).status_code == 200
    ask(owner, "DELETE", "/api/devices/" + paired.id)
    assert summary(paired, paired.watch).status_code == 401


def test_old_database_gets_the_watch_column(app):
    from app import _ensure_schema
    with db.engine.begin() as conn:
        conn.execute(text("ALTER TABLE app_devices DROP COLUMN watch"))
    _ensure_schema()
    assert "watch" in {c["name"] for c in inspect(db.engine).get_columns("app_devices")}


# --- второе устройство и раздел внутри приложения ----------------------------

def invite(phone, asked, what="codex-master-invite"):
    return {"nonce": asked, "sig": phone.sign(what, DOMAIN, phone.id, asked)}


def test_phone_brings_another_device_without_password(app, owner, paired, tmp_path):
    paired.login()
    asked = invite(paired, paired.nonce())
    r = paired.ask("POST", "/api/devices/code", json=asked)
    assert r.status_code == 200, r.get_json()
    (tmp_path / "2").mkdir()
    second = Phone(app, tmp_path / "2")
    assert second.pair(r.get_json()["code"]).status_code == 201
    assert second.login().status_code == 200

    r = paired.ask("POST", "/api/devices/code", json=asked)
    assert r.status_code == 401 and r.get_json()["why"] == "nonce"
    r = paired.ask("POST", "/api/devices/code", json=invite(paired, paired.nonce(), "codex-master-login"))
    assert r.status_code == 401 and r.get_json()["why"] == "sig"
    # Без подписи приложение, как и браузер, должно знать пароль.
    assert paired.ask("POST", "/api/devices/code", json={}).status_code == 400
    assert ask(owner, "POST", "/api/devices/code", json=invite(paired, paired.nonce())).status_code == 400


def test_mark_is_the_same_on_every_server(owner, paired):
    seen = ask(owner, "GET", "/api/devices/").get_json()["devices"]
    assert seen[0]["mark"] == hashlib.sha256(base64.b64decode(paired.key)).hexdigest()[:16]


def test_section_inside_the_app_has_no_home_screen(owner, paired):
    paired.login()
    page = paired.ask("GET", "/relays").get_data(as_text=True)
    assert 'class="st app"' in page and '"app": true' in page
    for page in (ask(owner, "GET", "/relays"), paired.ask("GET", "/dashboard")):
        page = page.get_data(as_text=True)
        assert 'class="st"' in page and '"app": false' in page


# --- дорога в обход ----------------------------------------------------------

def test_app_learns_the_way_around(owner, phone, server):
    """Напрямую до панели могут не пускать: адреса промежуточных приложение
    узнаёт из кода, а потом из каждой сводки."""
    from app.core import relays
    vpn = Relay(name="Первый", token="a" * 32, host="1.1.1.1", enabled=True)
    db.session.add_all([
        vpn,
        Relay(name="Подписка", token="b" * 32, host="8.8.8.8", enabled=True, role="sub"),
        Relay(name="Выключен", token="c" * 32, host="8.8.4.4", enabled=False)])
    db.session.commit()
    r = ask(owner, "POST", "/api/devices/code", json={"password": PASSWORD}).get_json()
    assert r["text"] == f"{DOMAIN}#{r['code']}#1.1.1.1"
    assert phone.pair(r["code"]).get_json()["via"] == ["1.1.1.1"]
    assert summary(phone, phone.watch).get_json()["via"] == ["1.1.1.1"]
    # Порт панели пересылается, даже если подключений на нём нет.
    assert Inbound.query.count() == 0 and "ports=443\n" in relays.config_text(vpn)
