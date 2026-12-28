"""Сервер подписки: только раздаёт подписку, в списки VPN не попадает."""
from datetime import datetime, timezone

from app.core import caddy, relays as core
from app.models import Relay, Setting, db


def _add(role, ip):
    r = Relay(name=role or "vpn", host=ip, token=core.new_token(), enabled=True,
              role=role, last_seen=datetime.now(timezone.utc))
    db.session.add(r)
    db.session.commit()
    return r


def _panel():
    Setting.set("panel_domain", "panel.example.com")
    Setting.set("server_ip", "9.9.9.9")
    db.session.commit()


def test_not_in_vpn_lists_and_own_ports(app):
    _panel()
    sub, _ = _add("sub", "8.8.8.8"), _add(None, "1.1.1.1")
    assert [h for _, h in core._active_relays()] == ["1.1.1.1"]
    assert "ports=80,443\n" in core.config_text(sub)


def test_domain_rules(admin):
    _panel()
    for bad in ("panel.example.com", "s.panel.example.com", "8.8.8.8", "x y"):
        assert admin.put("/api/relays/sub-domain", json={"domain": bad}).status_code == 400
    assert admin.put("/api/relays/sub-domain", json={"domain": "Sub.Example.net"}).status_code == 200
    assert core.sub_domain() == "sub.example.net"


def test_links_switch_only_after_check(admin, monkeypatch):
    _panel()
    admin.put("/api/relays/sub-domain", json={"domain": "sub.example.net"})
    assert core.checked_sub_domain() == ""
    monkeypatch.setattr(core, "check_sub_domain", lambda: (False, "нет"))
    admin.post("/api/relays/sub-check")
    assert core.checked_sub_domain() == ""
    monkeypatch.setattr(core, "check_sub_domain", lambda: (True, "Работает"))
    admin.post("/api/relays/sub-check")
    assert core.checked_sub_domain() == "sub.example.net"
    admin.put("/api/relays/sub-domain", json={"domain": "other.example.net"})
    assert core.checked_sub_domain() == ""


def test_caddy_opens_only_subscription(app):
    _panel()
    Setting.set("sub_domain", "sub.example.net")
    db.session.commit()
    cfg = caddy.generate_caddy_config()
    routes = cfg["apps"]["http"]["servers"]["https"]["routes"]
    mine = [r for r in routes if "sub.example.net" in r["match"][0].get("host", [])]
    proxied = [r for r in mine if r["handle"][-1]["handler"] == "reverse_proxy"]
    assert [r["match"][0]["path"] for r in proxied] == [["/sub/*"]]
    assert "sub.example.net" in cfg["apps"]["tls"]["automation"]["policies"][0]["subjects"]


def test_check_marker(client):
    assert client.get("/sub/check").headers["Coc-Sub"] == "1"
