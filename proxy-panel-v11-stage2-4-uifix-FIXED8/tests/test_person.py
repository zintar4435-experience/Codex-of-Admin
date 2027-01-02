"""Один человек — одна ссылка, даже если подключений у него несколько."""
import base64
from datetime import datetime, timedelta, timezone

import pytest

from app.models import db, Client, ExternalOutbound, Inbound, RoutingRule, Setting, TrafficStat

GB = 1024 ** 3


@pytest.fixture()
def applied(monkeypatch):
    """Что и сколько раз применили."""
    from app.core import apply_runner
    calls = []
    monkeypatch.setattr(apply_runner, "start_apply", lambda engine: calls.append(engine) or "test")
    return calls


@pytest.fixture()
def cons(app):
    """Три подключения: два Xray и NaiveProxy между ними."""
    Setting.set("panel_domain", "panel.example.com")
    out = []
    for n, p in enumerate(("vless", "naive", "vless"), 1):
        ib = Inbound(tag=f"c{n}", engine="naive" if p == "naive" else "xray", protocol=p, port=2080 + n,
                     domain="vpn.example.com" if p == "naive" else None, transport="tcp",
                     transport_config="{}", extra_config="{}", enabled=True)
        db.session.add(ib)
        out.append(ib)
    db.session.commit()
    return [ib.id for ib in out]


def _add(admin, ids, name="Аня", **more):
    return admin.post("/api/clients/person", json={"name": name, "inbound_ids": ids, **more})


def _rows(name="Аня"):
    db.session.expire_all()
    return Client.query.filter_by(name=name).order_by(Client.id).all()


def _sub(client, token):
    r = client.get(f"/sub/{token}")
    return r, [x.partition(":")[0] for x in base64.b64decode(r.data).decode("utf-8").split("\n") if x]


# ── Создание ─────────────────────────────────────────────────────

def test_one_link_for_several_connections(admin, cons, applied):
    r = _add(admin, cons, expire_days=30, traffic_limit_down=5 * GB)
    assert r.status_code == 201 and r.get_json()["link"].startswith("vless://")
    rows = _rows()
    assert [c.inbound_id for c in rows] == cons
    assert len({(c.share_token, c.expire_at, c.traffic_limit_down) for c in rows}) == 1
    assert len({c.uuid for c in rows}) == 3
    assert applied == ["xray"]          # всё одним применением: Caddy входит в него же
    assert _sub(admin, rows[0].share_token)[1] == ["vless", "vless", "naive+https"]


def test_traffic_is_counted_once(admin, cons):
    """Xray считает по email, Caddy по логину, и оба на весь сервер."""
    _add(admin, cons)
    for ib in cons:
        admin.post(f"/api/clients/inbound/{ib}", json={"name": "Оля"})
    rows = Client.query.all()
    assert len(rows) == 6
    assert len({c.email.lower() for c in rows}) == len({c.username.lower() for c in rows}) == 6
    assert _rows()[0].email == "Аня@panel" and _rows()[0].username == "Аня"


def test_separate_links_still_possible(admin, cons):
    for ib in cons[:2]:
        assert admin.post(f"/api/clients/inbound/{ib}", json={"name": "Аня"}).status_code == 201
    assert len({c.share_token for c in _rows()}) == 2


@pytest.mark.parametrize("ids,code", [([], 400), (None, 400), (["x"], 400), ([999], 404)])
def test_wrong_connections(admin, cons, ids, code):
    r = _add(admin, ids)
    assert r.status_code == code and r.get_json()["error"]
    assert not _rows()


def test_nothing_is_left_half_done(admin, cons):
    """Второе подключение занято тем же именем — в первом записи тоже нет."""
    admin.post(f"/api/clients/inbound/{cons[1]}", json={"name": "Аня"})
    r = _add(admin, cons)
    assert r.status_code == 409 and "Аня" in r.get_json()["error"]
    assert [c.inbound_id for c in _rows()] == [cons[1]]
    assert _add(admin, cons, name="").status_code == 400
    assert _add(admin, cons, name="Оля", expire_days="много").status_code == 400
    assert not _rows("Оля")


# ── Изменения касаются человека целиком ──────────────────────────

def test_changes_reach_every_connection(admin, cons, applied):
    _add(admin, cons)
    last = _rows()[-1]
    email = [c.email for c in _rows()]
    r = admin.put(f"/api/clients/{last.id}", json={"name": "Анна", "expire_days": 10, "traffic_limit_down": GB})
    assert r.status_code == 200
    rows = _rows("Анна")
    assert len(rows) == 3 and len({c.expire_at for c in rows}) == 1 and {c.traffic_limit_down for c in rows} == {GB}
    assert [c.email for c in rows] == email
    admin.put(f"/api/clients/{last.id}", json={"expire_at": None})
    assert {c.expire_at for c in _rows("Анна")} == {None}
    assert applied == ["xray"] * 3


def test_switch_link_reset_and_delete(admin, cons):
    _add(admin, cons)
    rows = _rows()
    first, old = rows[0].id, rows[0].share_token
    rows[2].traffic_used_down = GB
    rows[1].enabled = False
    db.session.commit()

    assert admin.post(f"/api/clients/{first}/toggle").get_json()["enabled"] is False
    assert {c.enabled for c in _rows()} == {False}
    assert admin.post(f"/api/clients/{first}/toggle").get_json()["enabled"] is True
    assert {c.enabled for c in _rows()} == {True}

    admin.post(f"/api/clients/{first}/reset-traffic")
    assert sum(c.traffic_used_down for c in _rows()) == 0

    new = admin.post(f"/api/clients/{first}/rotate-token").get_json()["share_token"]
    assert new != old and {c.share_token for c in _rows()} == {new}
    assert admin.get(f"/sub/{old}").status_code == 404

    assert admin.delete(f"/api/clients/{first}").status_code == 200
    assert not _rows()


def test_add_and_remove_connections(admin, cons, applied):
    admin.post(f"/api/clients/inbound/{cons[0]}", json={"name": "Аня", "traffic_limit_down": 5 * GB})
    c = _rows()[0]
    first, token, key = c.id, c.share_token, c.uuid
    c.traffic_used_down = 3 * GB
    db.session.add(TrafficStat(client_id=first, delta_down=3 * GB))
    db.session.commit()

    # Добавили: прежний ключ и ссылка те же, общее перешло на новые записи.
    r = admin.put(f"/api/clients/{first}", json={"inbound_ids": cons})
    assert r.get_json()["id"] == first
    rows = _rows()
    assert [x.inbound_id for x in rows] == cons and rows[0].uuid == key
    assert {x.share_token for x in rows} == {token} and {x.traffic_limit_down for x in rows} == {5 * GB}

    # Убрали первое: его трафик и история остались за человеком.
    r = admin.put(f"/api/clients/{first}", json={"inbound_ids": cons[1:]})
    left = _rows()
    assert [x.inbound_id for x in left] == cons[1:] and r.get_json()["id"] == left[0].id
    assert sum(x.traffic_used_down for x in left) == 3 * GB
    assert TrafficStat.query.one().client_id == left[0].id

    # Совсем без подключений нельзя, и отказ ничего не портит.
    assert admin.put(f"/api/clients/{left[0].id}", json={"name": "Б", "inbound_ids": []}).status_code == 400
    assert len(_rows()) == 2
    assert applied == ["xray"] * 3


def test_naive_only_does_not_touch_xray(admin, cons, applied):
    _add(admin, [cons[1]])
    assert applied == ["naive"]


# ── Общий срок и лимит ───────────────────────────────────────────

def test_limit_is_shared(admin, cons):
    _add(admin, cons, traffic_limit_down=10 * GB)
    rows = _rows()
    rows[0].traffic_used_down, rows[1].traffic_used_down = 6 * GB, 3 * GB
    db.session.commit()
    assert all(c.is_active for c in _rows())
    r, _ = _sub(admin, rows[0].share_token)
    assert r.headers["Subscription-Userinfo"] == f"upload=0; download={9 * GB}; total={10 * GB}"
    near = admin.get("/api/system/alerts").get_json()["near_limit"]
    assert [(x["name"], x["pct"]) for x in near] == [("Аня", 90.0)]

    _rows()[2].traffic_used_down = GB
    db.session.commit()
    assert not any(c.is_active for c in _rows())
    assert _sub(admin, rows[0].share_token)[1] == []


def test_limit_closes_every_connection(app, admin, cons, monkeypatch):
    from app.core import caddy, scheduler, ssh, xray
    for mod, name in ((xray, "apply_xray_config"), (caddy, "apply_caddy_config"), (ssh, "apply_ssh_config")):
        monkeypatch.setattr(mod, name, lambda *_a, **_k: (True, None))
    monkeypatch.setattr(scheduler, "_app_ref", app)
    _add(admin, cons, traffic_limit_down=GB)
    _add(admin, cons, name="Оля")
    _rows()[1].traffic_used_down = 2 * GB
    db.session.commit()
    scheduler._enforce_limits()
    assert {c.enabled for c in _rows()} == {False}
    assert {c.enabled for c in _rows("Оля")} == {True}


def test_expiring_person_is_one_alert(admin, cons):
    _add(admin, cons, expire_days=3)
    assert len(admin.get("/api/system/alerts").get_json()["expiring_soon"]) == 1


# ── Разрешение приложению переходить самому ──────────────────────

def _auto(client):
    return _sub(client, _rows()[0].share_token)[0].headers.get("Coc-Auto")


def test_app_may_switch_inside_one_server(admin, cons):
    _add(admin, cons)
    assert _auto(admin) == "1"


def test_nothing_to_switch_between(admin, cons):
    _add(admin, cons[:2])
    db.session.get(Inbound, cons[1]).enabled = False
    db.session.commit()
    assert _auto(admin) is None


def test_different_exit_means_no_switching(admin, cons):
    """Иначе посреди работы у человека сменились бы адрес и страна."""
    _add(admin, cons)
    db.session.get(Inbound, cons[0]).exit_tag = "nl"
    db.session.commit()
    assert _auto(admin) is None


@pytest.mark.parametrize("action,want", [("outbound", None), ("block", "1")])
def test_own_rule_of_a_connection(admin, cons, action, want):
    _add(admin, cons)
    db.session.add(ExternalOutbound(tag="nl", protocol="socks", address="192.0.2.1", port=1080))
    db.session.add(RoutingRule(name="п", src_inbound_id=cons[0], action=action, dst_outbound_tag="nl", enabled=True))
    db.session.commit()
    assert _auto(admin) == want


def test_expired_link_gives_nothing(admin, cons):
    _add(admin, cons)
    for c in _rows():
        c.expire_at = datetime.now(timezone.utc) - timedelta(days=1)
    db.session.commit()
    r, links = _sub(admin, _rows()[0].share_token)
    assert links == [] and "Coc-Auto" not in r.headers
