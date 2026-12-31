"""Поминутная история трафика: не растёт вечно и не попадает в память целиком."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import event, insert, text

from app.models import db, Client, Inbound, TrafficStat


@pytest.fixture()
def people(app):
    """Два подключения, в каждом один человек с историей. Номера: (подключение, человек)."""
    ids = []
    for n in (1, 2):
        ib = Inbound(tag=f"t{n}", engine="xray", protocol="vless", port=2080 + n, transport="tcp",
                     transport_config="{}", extra_config="{}", enabled=True)
        db.session.add(ib)
        db.session.flush()
        c = Client(name=f"Человек {n}", inbound_id=ib.id, email=f"p{n}@panel.local", traffic_used_up=500)
        db.session.add(c)
        db.session.flush()
        ids.append((ib.id, c.id))
        now = datetime.now(timezone.utc)
        db.session.execute(insert(TrafficStat), [
            {"client_id": c.id, "recorded_at": now - timedelta(days=d), "delta_up": 1, "delta_down": 2}
            for d in (0, .5, 6, 29, 31, 60, 90, 200)])
    db.session.commit()
    return ids


def _rows(client_id):
    db.session.rollback()
    return TrafficStat.query.filter_by(client_id=client_id).count()


@pytest.mark.parametrize("what", ["inbounds", "clients"])
def test_delete_does_not_load_history(admin, people, what):
    """Загрузка всей истории съедала память сервера, и система убивала панель."""
    (ib, person), (_, other) = people
    loaded = []

    def seen(target, _context):
        loaded.append(target)

    event.listen(TrafficStat, "load", seen)
    try:
        r = admin.delete(f"/api/{what}/{ib if what == 'inbounds' else person}")
    finally:
        event.remove(TrafficStat, "load", seen)
    assert r.status_code == 200 and r.get_json()["ok"]
    assert loaded == []
    assert _rows(person) == 0 and _rows(other) == 8
    assert Client.query.filter_by(id=person).count() == 0


def test_old_records_are_cleaned(app, people, monkeypatch):
    from app.core import scheduler
    monkeypatch.setattr(scheduler, "_app_ref", app)
    monkeypatch.setattr(scheduler, "_TRAFFIC_CLEANUP_BATCH", 3)   # частями, не за раз
    scheduler._cleanup_traffic_history()
    for _, person in people:
        assert _rows(person) == 4
        assert db.session.get(Client, person).traffic_used_up == 500


def test_history_still_counts_the_day(admin, people):
    hours = admin.get("/api/system/traffic-history?hours=24").get_json()
    assert sum(h["up"] for h in hours) == 4 and sum(h["down"] for h in hours) == 8


def test_indexes_added_to_existing_base(app):
    import app as app_pkg

    def names():
        with db.engine.connect() as conn:
            return {r[0] for r in conn.execute(text(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'traffic_stats'"))}

    want = {"ix_traffic_stats_client_id", "ix_traffic_stats_recorded_at"}
    assert want <= names()
    with db.engine.begin() as conn:
        for name in want:
            conn.execute(text(f"DROP INDEX {name}"))
    assert not want & names()
    app_pkg._ensure_schema()
    assert want <= names()
