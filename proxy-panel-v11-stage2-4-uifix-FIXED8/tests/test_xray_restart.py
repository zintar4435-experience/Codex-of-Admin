"""Перезапуск Xray рвёт связь у всех: без изменений в настройках его быть не должно."""
import types

import pytest

from app.core import xray
from app.models import db, Client, Inbound


@pytest.fixture()
def server(app, monkeypatch, tmp_path):
    """Сервер с одним человеком. Считает перезапуски, состояние службы задаётся."""
    state = types.SimpleNamespace(restarts=0, active="active", starts=True)
    monkeypatch.setattr(xray, "XRAY_CONFIG_PATH", str(tmp_path / "config.json"))

    def restart():
        state.restarts += 1
        return state.starts, "ok" if state.starts else "не поднялся"

    monkeypatch.setattr(xray, "reload_xray", restart)
    monkeypatch.setattr(xray.subprocess, "run",
                        lambda *_a, **_k: types.SimpleNamespace(stdout=state.active + "\n", returncode=0))

    ib = Inbound(tag="t1", engine="xray", protocol="vless", port=2081, transport="tcp",
                 transport_config="{}", extra_config="{}", enabled=True)
    db.session.add(ib)
    db.session.flush()
    db.session.add(Client(name="Аня", inbound_id=ib.id, email="a1@panel.local"))
    db.session.commit()

    assert xray.apply_xray_config()[0]
    assert state.restarts == 1  # первый запуск: сравнивать ещё не с чем
    return state


def test_same_settings_do_not_restart(server):
    person = Client.query.first()
    person.name = "Анна"  # для Xray человек — это email и ключ
    person.traffic_limit_down = 10 ** 12  # лимит считает панель
    db.session.commit()
    ok, _ = xray.apply_xray_config()
    assert ok
    assert server.restarts == 1


def test_new_person_restarts(server):
    db.session.add(Client(name="Боря", inbound_id=Inbound.query.first().id, email="b1@panel.local"))
    db.session.commit()
    assert xray.apply_xray_config()[0]
    assert server.restarts == 2


def test_disabled_person_restarts(server):
    Client.query.first().enabled = False
    db.session.commit()
    assert xray.apply_xray_config()[0]
    assert server.restarts == 2


def test_button_always_restarts(server):
    assert xray.apply_xray_config(force=True)[0]
    assert server.restarts == 2


@pytest.mark.parametrize("state", ["inactive", "failed", "activating"])
def test_stopped_xray_is_started(server, state):
    server.active = state
    assert xray.apply_xray_config()[0]
    assert server.restarts == 2


def test_written_but_not_started_settings_restart(server, tmp_path):
    """Панель остановили между записью файла и перезапуском."""
    db.session.add(Client(name="Боря", inbound_id=Inbound.query.first().id, email="b1@panel.local"))
    db.session.commit()
    xray.write_xray_config()
    assert xray.apply_xray_config()[0]
    assert server.restarts == 2


def test_button_in_panel_forces_restart(server, admin):
    r = admin.post("/api/system/restart/xray")
    assert r.status_code == 200
    assert r.get_json()["ok"] is True
    assert server.restarts == 2
