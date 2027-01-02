"""Название сервера: под ним человек видит сервер в приложении."""
import base64
from urllib.parse import unquote

import pytest

from app.models import db, Client, Inbound, Setting

TOKEN = "11111111-1111-4111-8111-111111111111"


@pytest.fixture()
def person(app):
    """Один человек. Добавляет ему подключения нужных видов."""
    Setting.set("panel_domain", "panel.example.com")

    def add(*protocols, enabled=True):
        for p in protocols:
            n = Inbound.query.count() + 1
            ib = Inbound(tag=f"t{n}", engine="naive" if p == "naive" else "xray", protocol=p, port=2080 + n,
                         domain="vpn.example.com" if p == "naive" else None, transport="tcp",
                         transport_config="{}", extra_config="{}", enabled=enabled)
            db.session.add(ib)
            db.session.flush()
            db.session.add(Client(name="Аня", inbound_id=ib.id, email=f"a{n}@panel.local", share_token=TOKEN))
        db.session.commit()

    return add


def _sub(client):
    r = client.get(f"/sub/{TOKEN}")
    links = base64.b64decode(r.data).decode("utf-8").split("\n")
    return r, [unquote(x.rpartition("#")[2]) for x in links]


def test_without_title_as_before(client, person):
    person("vless")
    r, names = _sub(client)
    assert names == ["Аня"]
    assert "Profile-Title" not in r.headers


def test_title_reaches_the_app(admin, person):
    person("vless")
    assert admin.put("/api/system/settings", json={"server_title": "  Германия \n "}).status_code == 200
    r, names = _sub(admin)
    assert names == ["Германия"]
    kind, _, value = r.headers["Profile-Title"].partition(":")
    assert kind == "base64" and base64.b64decode(value).decode("utf-8") == "Германия"


def test_names_never_repeat(client, person):
    Setting.set("server_title", "Германия")
    person("vless", "naive", "vless")
    # NaiveProxy запасной: в списке он последний, когда бы его ни создали.
    assert _sub(client)[1] == ["Германия · VLESS 1", "Германия · VLESS 2", "Германия · NaiveProxy"]


def test_switched_off_connection_does_not_count(client, person):
    person("vless")
    person("naive", enabled=False)
    assert _sub(client)[1] == ["Аня"]


def test_too_long_title(admin):
    assert admin.put("/api/system/settings", json={"server_title": "я" * 41}).status_code == 400
