"""Новый вид панели: адреса открывают свой раздел, скрипты целы, данные отдаются."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from app.models import db, Client, Inbound, Setting, SplitTunnelList

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "app" / "static"
NODE = shutil.which("node")


@pytest.fixture()
def panel(admin):
    Setting.set("setup_skipped", "1")
    db.session.commit()
    return admin


def _person(domain=None):
    ib = Inbound(tag="v1", engine="xray", protocol="vless", port=2083, transport="tcp", domain=domain,
                 transport_config="{}", extra_config="{}", enabled=True)
    db.session.add(ib)
    db.session.flush()
    c = Client(name="Аня", inbound_id=ib.id, uuid="00000000-0000-4000-8000-000000000001", email="a@panel.local")
    db.session.add(c)
    db.session.commit()
    return ib, c


@pytest.mark.parametrize("url,sec,tab,flt", [
    ("/dashboard", "", "", None), ("/people", "ppl", "", None), ("/clients/7", "ppl", "", 7),
    ("/inbounds", "con", "", None), ("/traffic", "trf", "", None), ("/stealth", "stl", "", None),
    ("/relays", "rel", "", None), ("/cascade", "ext", "", None), ("/security", "rul", "", None),
    ("/routing", "rul", "own", None), ("/split-tunnel", "rul", "lst", None), ("/server", "srv", "", None)])
def test_address_opens_its_section(panel, url, sec, tab, flt):
    r = panel.get(url)
    assert r.status_code == 200
    page = r.get_data(as_text=True)
    start = re.search(r"start: (\{.*\})", page).group(1)
    assert f'"sec": "{sec}"' in start and f'"tab": "{tab}"' in start
    assert f'"flt": {flt if flt is not None else "null"}' in start


def test_pages_need_login(client):
    for url in ("/people", "/traffic", "/server"):
        assert "/auth/login" in client.get(url).location


def test_page_files_exist_and_are_versioned(panel):
    """Статика лежит в кэше 30 дней: без ?v= после обновления открылся бы старый вид."""
    pages = [panel.get(u).get_data(as_text=True) for u in ("/people", "/setup", "/setup-progress")]
    pages.append((ROOT / "app/templates/pages/login.html").read_text(encoding="utf-8"))
    for page in pages:
        used = re.findall(r'(?:src|href)="/static/([^"]+)"', page)
        assert any("panel.css" in u for u in used)
        for u in used:
            name, _, version = u.partition("?v=")
            assert (STATIC / name).is_file(), name
            assert version or not name.startswith("panel/"), u
    css = (STATIC / "panel/panel.css").read_text(encoding="utf-8")
    for font in re.findall(r"url\(([^)]+)\)", css):
        assert (STATIC / "panel" / font).is_file(), font
    assert css.count("{") == css.count("}")


def test_login_page_opens(client):
    page = client.get("/auth/login").get_data(as_text=True)
    assert 'name="username"' in page and 'name="password"' in page and 'name="code"' in page


def test_everyone_in_one_list(panel):
    ib, c = _person("vpn.example.com")
    rows = panel.get("/api/clients/").get_json()
    assert [(r["id"], r["inbound_id"], r["name"]) for r in rows] == [(c.id, ib.id, "Аня")]
    assert rows[0]["link"].startswith("vless://")


def test_everyone_needs_login(client):
    assert client.get("/api/clients/").status_code in (302, 401)


def test_split_list_opens_with_content(panel):
    """Без содержимого форма правки открывалась пустой, и сохранение стирало список."""
    lst = SplitTunnelList(name="Банки", list_type="domain", action="direct", content="domain:bank.example")
    db.session.add(lst)
    db.session.commit()
    assert panel.get(f"/api/split-tunnel/{lst.id}").get_json()["content"] == "domain:bank.example"
    assert panel.get("/api/split-tunnel/999").status_code == 404


def test_link_has_address_without_domain_and_settings(panel, monkeypatch):
    """Панель без домена, настройки не сохраняли: адрес в ссылке — определённый."""
    from app.api import system
    monkeypatch.setitem(system._server_ip_cache, "ip", "")
    monkeypatch.setitem(system._server_ip_cache, "miss", 0.0)
    monkeypatch.setattr(system, "_get_server_ip", lambda: "9.9.9.9")
    _person()
    assert "@9.9.9.9:2083" in panel.get("/api/clients/").get_json()[0]["link"]


def test_unknown_address_is_not_asked_for_everyone(panel, monkeypatch):
    """Адрес не определяется: каждая попытка — до 3 секунд, на всех хватит одной."""
    from app.api import system
    tries = []
    monkeypatch.setitem(system._server_ip_cache, "ip", "")
    monkeypatch.setitem(system._server_ip_cache, "miss", 0.0)
    monkeypatch.setattr(system, "_get_server_ip", lambda: tries.append(1) or "10.0.0.5")
    ib, _ = _person()
    for i in range(5):
        db.session.add(Client(name=f"n{i}", inbound_id=ib.id, email=f"{i}@panel.local",
                              uuid=f"00000000-0000-4000-8000-00000000001{i}"))
    db.session.commit()
    assert len(panel.get("/api/clients/").get_json()) == 6
    assert len(tries) == 1


def test_subscription_address_follows_settings(panel):
    """Имя и домен меняют без перезагрузки страницы: свежий адрес отдаёт API."""
    from app.core import relays
    base = lambda: panel.get("/api/relays/").get_json()["base"]
    Setting.set("panel_domain", "panel.example.com")
    db.session.commit()
    assert base() == "https://panel.example.com"
    Setting.set(relays.SUB_DOMAIN_SETTING, "sub.example.net")
    db.session.commit()
    assert base() == "https://panel.example.com"        # имя ещё не проверено
    Setting.set(relays.SUB_CHECKED_SETTING, "sub.example.net")
    db.session.commit()
    assert base() == "https://sub.example.net"


def test_outdated_page_is_told_to_reload(panel):
    r = panel.post("/api/system/skip-domain", headers={"X-CSRF-Token": "old"})
    assert r.status_code == 403 and r.get_json()["stale"] is True


def test_restart_caddy_starts_stopped_service(panel, monkeypatch):
    from app.api import system
    ran, answers = [], [(False, "refused"), (True, "OK")]
    monkeypatch.setattr(system, "apply_caddy_config", lambda: answers.pop(0))
    monkeypatch.setattr(system, "_service_status", lambda name: {"name": name, "active": False})
    monkeypatch.setattr(system.subprocess, "run", lambda cmd, **_k: ran.append(cmd))
    monkeypatch.setattr(system.time, "sleep", lambda _s: None)
    assert panel.post("/api/system/restart/caddy").get_json()["ok"]
    assert ran == [["sudo", "/usr/bin/systemctl", "restart", "caddy"]]


@pytest.mark.skipif(not NODE, reason="node не установлен")
@pytest.mark.parametrize("name", sorted(p.name for p in (STATIC / "panel").glob("*.js")))
def test_script_syntax(name):
    r = subprocess.run([NODE, "--check", str(STATIC / "panel" / name)], capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr


@pytest.mark.skipif(not NODE, reason="node не установлен")
def test_every_screen_draws():
    """Обход всех разделов, форм и основных кнопок на выдуманных данных."""
    r = subprocess.run([NODE, str(ROOT / "tests/panel/smoke.js")], capture_output=True, text=True,
                       encoding="utf-8", timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr


def test_file_names_survive_windows():
    """con.js, aux.py и подобные Windows не распакует, а Git на нём не примет."""
    bad = {"con", "prn", "aux", "nul"} | {f"{n}{i}" for n in ("com", "lpt") for i in range(1, 10)}
    assert [p.name for d in ("app", "server", "tests") for p in (ROOT / d).rglob("*")
            if p.name.split(".")[0].lower() in bad] == []
