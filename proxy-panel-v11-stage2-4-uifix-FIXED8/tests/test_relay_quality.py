"""Проверка канала «промежуточный → основной сервер»."""
from datetime import datetime, timedelta, timezone

import pytest

from app.core import relays as core
from app.models import Relay, db


def _relay(name, ip):
    r = Relay(name=name, host=ip, token=core.new_token(), enabled=True,
              last_seen=datetime.now(timezone.utc))
    db.session.add(r)
    db.session.commit()
    return r


@pytest.mark.parametrize("query,state", [
    (f"sent=20&recv=20&rtt=45&bytes={core.PROBE_SIZE}", "ok"),
    (f"sent=20&recv=18&rtt=45&bytes={core.PROBE_SIZE}", "warn"),
    (f"sent=20&recv=10&rtt=45&bytes={core.PROBE_SIZE}", "bad"),
    ("sent=20&recv=20&rtt=45&bytes=16384", "bad"),
    ("sent=20&recv=0&bytes=0", "bad"),
    ("sent=20&recv=20&rtt=45", "ok"),
])
def test_report(client, query, state):
    r = _relay("a", "8.8.8.8")
    assert client.get(f"/relay-agent/{r.token}/quality?{query}").status_code == 200
    now = datetime.now(timezone.utc)
    assert core.quality_state(r, now) == state
    assert core.quality_state(r, now + timedelta(hours=1)) is None


def test_broken_report_is_ignored(client):
    r = _relay("a", "8.8.8.8")
    assert client.get(f"/relay-agent/{r.token}/quality?sent=5&recv=9").status_code == 400
    assert r.quality_at is None


def test_bad_relay_goes_last_but_stays(app):
    bad, good = _relay("bad", "8.8.8.8"), _relay("good", "1.1.1.1")
    now = datetime.now(timezone.utc)
    bad.last_seen = now + timedelta(minutes=1)
    assert core.add_quality_report(bad, {"sent": "20", "recv": "2", "rtt": "40"}, now)
    db.session.commit()
    assert [h for _, h in core._active_relays()] == ["1.1.1.1", "8.8.8.8"]


def test_probe(client):
    r = _relay("a", "8.8.8.8")
    assert len(client.get(f"/relay-agent/{r.token}/probe").data) == core.PROBE_SIZE
