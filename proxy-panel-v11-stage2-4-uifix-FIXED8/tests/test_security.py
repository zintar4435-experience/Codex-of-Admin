"""Замки на исправления безопасности. Каждый тест — конкретная бывшая дыра."""
import json
import os
import re
import subprocess
import time
from pathlib import Path

import pytest

from app.models import db, Client, ExternalOutbound, Inbound, OutboundGroup, RoutingRule, Setting, User

ROOT = Path(__file__).resolve().parent.parent
PUB = "ssh-ed25519 " + "A" * 60
PRIV = "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----\n"


def _vless(tag="v1", port=2083):
    ib = Inbound(tag=tag, engine="xray", protocol="vless", port=port, transport="tcp",
                 transport_config="{}", extra_config="{}", enabled=True)
    db.session.add(ib)
    db.session.commit()
    return ib


# --- доступ клиентов внутрь сервера -----------------------------------------

def test_private_addresses_blocked_before_any_user_rule(app):
    from app.core.xray import generate_xray_config
    _vless()
    db.session.add(RoutingRule(name="всё напрямую", priority=1, action="direct",
                               match_ports="1-65535", enabled=True))
    db.session.commit()
    rules = generate_xray_config()["routing"]["rules"]
    assert rules[0]["outboundTag"] == "api"
    ip_rule = next(i for i, r in enumerate(rules) if "127.0.0.0/8" in r.get("ip", []))
    user_rule = next(i for i, r in enumerate(rules) if r.get("port") == "1-65535")
    assert ip_rule < user_rule
    assert rules[ip_rule]["outboundTag"] == "block"
    assert rules[ip_rule]["inboundTag"] == ["v1"]


def test_access_log_off_by_default(app):
    from app.core.xray import generate_xray_config
    assert generate_xray_config()["log"]["access"] == "none"
    Setting.set("xray_access_log", "1")
    assert generate_xray_config()["log"]["access"].endswith("access.log")


def test_scripts_keep_the_locks():
    install = (ROOT / "install.sh").read_text(encoding="utf-8")
    update = (ROOT / "update.sh").read_text(encoding="utf-8")
    for s in (install, update):
        assert "AllowTcpForwarding local" in s and "AllowTcpForwarding yes" not in s
        assert "install_egress_guard" in s and "harden_code_permissions" in s
        assert "xcaddy@latest" not in s
        assert not re.search(r'chown -R "\$\{PANEL_USER\}:\$\{PANEL_USER\}" "\$\{PANEL_DIR\}"\s*$', s, re.M)
    assert "ExecStartPre=+" not in install
    assert "0.0.0.0:5000}" not in install


def test_update_pauses_the_watchdog(tmp_path):
    """Сторож поднимал панель посреди обновления, пока venv ещё собирался."""
    src = (ROOT / "update.sh").read_text(encoding="utf-8")
    body = src[src.index("update_panel() {"):]
    assert body.index("pause_watchdog") < body.index("systemctl stop proxy-panel")
    assert body.index("build_panel_venv") < body.index("start_panel_services")

    # Настоящий сторож против отметки, которую ставит обновление.
    script = tmp_path / "watchdog.sh"
    script.write_text(src.split("<<'WATCHDOG'\n", 1)[1].split("\nWATCHDOG\n", 1)[0] + "\n",
                      encoding="utf-8")
    calls, state = tmp_path / "calls", tmp_path / "state"
    for name, text in (("systemctl", 'echo "$*" >> "$WD_CALLS"\n[ "$1" = is-enabled ]\n'),
                       ("sleep", "exit 0\n")):
        (tmp_path / name).write_text("#!/bin/sh\n" + text, encoding="utf-8")
        (tmp_path / name).chmod(0o755)

    def starts_services(mark):
        calls.write_text("")
        state.write_text(str(int(time.time()) + mark))
        subprocess.run(["bash", str(script)], check=True, timeout=30, env={
            **os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "WD_SYSTEMCTL": str(tmp_path / "systemctl"), "WD_CALLS": str(calls),
            "WD_STATE": str(state), "WD_LOG": str(tmp_path / "log")})
        return "start " in calls.read_text()

    assert starts_services(-1000)
    assert not starts_services(900)


# --- вход --------------------------------------------------------------------

def test_dashboard_without_domain(admin):
    assert admin.get("/dashboard").location.endswith("/setup")
    assert "Продолжить без домена" in admin.get("/setup").get_data(as_text=True)
    assert admin.post("/api/system/skip-domain").get_json()["ok"]
    assert admin.get("/dashboard").status_code == 200


def test_skip_domain_needs_login_and_csrf(client, admin):
    admin.environ_base.pop("HTTP_X_CSRF_TOKEN")
    assert admin.post("/api/system/skip-domain").status_code == 403


def test_cookie_secure_follows_scheme(client):
    cred = {"username": "admin", "password": "correct-horse-1"}
    r = client.post("/auth/login", json=cred, base_url="http://localhost:5000")
    assert "Secure" not in r.headers["Set-Cookie"]
    r = client.post("/auth/login", json=cred, base_url="https://panel.example.com")
    assert "Secure" in r.headers["Set-Cookie"]


def test_login_lock_is_shared_and_per_address(client):
    bad = {"username": "admin", "password": "x"}
    for _ in range(10):
        assert client.post("/auth/login", json=bad).status_code == 401
    good = {"username": "admin", "password": "correct-horse-1"}
    assert client.post("/auth/login", json=good).status_code == 429
    other = {"REMOTE_ADDR": "203.0.113.9"}
    assert client.post("/auth/login", json=good, environ_overrides=other).status_code == 200


def test_totp_code_works_once(app):
    from app.core import totp
    u = User.query.first()
    u.totp_secret = totp.generate_secret()
    db.session.commit()
    now = time.time()
    code = totp._code_at(u.totp_secret, int(now // 30))
    assert totp.verify_once(u, code, at=now)
    assert not totp.verify_once(u, code, at=now)
    nxt = totp._code_at(u.totp_secret, int(now // 30) + 1)
    assert totp.verify_once(u, nxt, at=now + 30)


def test_2fa_disable_needs_password_and_code(admin):
    from app.core import totp
    u = User.query.first()
    u.totp_secret, u.totp_enabled = totp.generate_secret(), True
    db.session.commit()
    pw = "correct-horse-1"
    url = "/api/system/2fa/disable"
    code = totp._code_at(u.totp_secret, int(time.time() // 30))
    assert admin.post(url, json={"password": pw}).status_code == 400
    assert admin.post(url, json={"code": code}).status_code == 400
    assert admin.post(url, json={"password": pw, "code": code}).status_code == 200


def test_security_headers(client):
    h = client.get("/auth/login").headers
    assert h["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in h["Content-Security-Policy"]


def test_subscription_base_url(admin):
    Setting.set("setup_skipped", "1")
    db.session.commit()
    page = admin.get("/inbounds", base_url="http://localhost:5000").get_data(as_text=True)
    assert 'base: "",' in page
    Setting.set("panel_domain", "panel.example.com")
    db.session.commit()
    page = admin.get("/inbounds", base_url="http://localhost:5000").get_data(as_text=True)
    assert 'base: "https://panel.example.com",' in page


# --- исходящие запросы панели -------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://127.0.0.1:2019/", "http://169.254.169.254/", "http://[::1]/",
    "http://100.64.0.1/", "file:///etc/passwd"])
def test_fetch_refuses_private(url):
    from app.core.url_guard import fetch_public_text
    with pytest.raises(ValueError):
        fetch_public_text(url)


def test_redirect_to_private_refused():
    import urllib.error
    import urllib.request
    from app.core.url_guard import _GuardedRedirect
    with pytest.raises(urllib.error.URLError):
        _GuardedRedirect().redirect_request(
            urllib.request.Request("http://example.com"), None, 302, "", {},
            "http://127.0.0.1:2019/config/")


# --- резервная копия ----------------------------------------------------------

def _fill():
    db.session.add(ExternalOutbound(tag="ex1", protocol="socks", address="203.0.113.5", port=1080))
    db.session.add(OutboundGroup(tag="grp1", name="Группа", members='["ex1"]'))
    v = _vless()
    v.exit_tag = "grp1"
    s = Inbound(tag="ssh1", engine="ssh", protocol="ssh", port=22,
                transport_config="{}", extra_config="{}", enabled=True)
    db.session.add(s)
    db.session.flush()
    db.session.add(Client(name="Друг", inbound_id=s.id, username="u1",
                          ssh_public_key=PUB, ssh_private_key=PRIV))
    db.session.add(RoutingRule(name="r1", priority=5, action="outbound", dst_outbound_tag="ex1",
                               src_inbound_id=v.id, match_domains='["domain:example.com"]'))
    db.session.commit()


def test_backup_round_trip(admin):
    _fill()
    dump = json.loads(admin.get("/api/backup/export").data)
    for m in (RoutingRule, Client, Inbound, OutboundGroup, ExternalOutbound):
        for row in m.query.all():
            db.session.delete(row)
        db.session.commit()
    r = admin.post("/api/backup/import", json={"mode": "skip", "data": dump}).get_json()
    assert r["errors"] == [] and r["created_inbounds"] == 2 and r["created_clients"] == 1
    assert Client.query.one().ssh_private_key == PRIV
    assert Inbound.query.filter_by(tag="v1").one().exit_tag == "grp1"
    rule = RoutingRule.query.one()
    assert rule.src_inbound.tag == "v1" and rule.dst_outbound_tag == "ex1"
    # повтор ничего не дублирует
    admin.post("/api/backup/import", json={"mode": "skip", "data": dump})
    assert RoutingRule.query.count() == 1 and Inbound.query.count() == 2
    # и режим «заменить» тоже
    r = admin.post("/api/backup/import", json={"mode": "replace", "data": dump}).get_json()
    assert r["errors"] == []
    assert RoutingRule.query.count() == 1 and Inbound.query.count() == 2


def test_backup_rule_with_lost_source_not_widened(admin):
    _fill()
    dump = json.loads(admin.get("/api/backup/export").data)
    RoutingRule.query.delete()
    db.session.commit()
    dump["routing_rules"][0]["src_inbound_tag"] = "нет-такого"
    r = admin.post("/api/backup/import", json={"mode": "skip", "data": dump}).get_json()
    assert RoutingRule.query.count() == 0 and any("r1" in e for e in r["errors"])


@pytest.mark.parametrize("body", [
    {"data": []}, {"data": "x"}, {"format": "proxy-panel-backup", "inbounds": [1, None, {"tag": 5}]}])
def test_backup_garbage_is_not_500(admin, body):
    assert admin.post("/api/backup/import", json=body).status_code in (200, 400)
