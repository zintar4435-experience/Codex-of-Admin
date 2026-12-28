"""Общая подготовка тестов: отдельная БД во временном каталоге, без Xray/Caddy."""
import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

if os.name == "nt":  # fcntl есть только в Linux; для локального запуска тестов
    import types
    sys.modules.setdefault("fcntl", types.SimpleNamespace(
        LOCK_EX=2, LOCK_UN=8, flock=lambda *_: None))

os.environ.setdefault("SECRET_KEY", "tests")


@pytest.fixture()
def app(monkeypatch, tmp_path):
    import app as app_pkg
    monkeypatch.setattr(app_pkg, "_start_caddy_config_pusher", lambda _a: None)
    monkeypatch.setenv("DATABASE_URL", "sqlite:///" + (tmp_path / "t.db").as_posix())
    from app.core import apply_runner, geo_validator
    monkeypatch.setattr(apply_runner, "start_apply", lambda *_a, **_k: "test")
    monkeypatch.setattr(geo_validator, "validate_config", lambda *_a, **_k: (True, ""))
    a = app_pkg.create_app({"TESTING": True})
    app_pkg.limiter.enabled = False
    from app.models import db, User
    with a.app_context():
        u = User(username="admin")
        u.set_password("correct-horse-1")
        db.session.add(u)
        db.session.commit()
        yield a
        db.session.remove()


@pytest.fixture()
def client(app):
    return app.test_client()


def csrf(client):
    with client.session_transaction() as s:
        s["_csrf"] = "t"
    return {"X-CSRF-Token": "t"}


@pytest.fixture()
def admin(client):
    r = client.post("/auth/login", json={"username": "admin", "password": "correct-horse-1"})
    assert r.status_code == 200
    client.environ_base["HTTP_X_CSRF_TOKEN"] = "t"
    csrf(client)
    return client
