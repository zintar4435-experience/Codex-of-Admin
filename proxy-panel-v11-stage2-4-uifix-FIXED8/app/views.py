"""Page views blueprint.

Панель — одна страница (templates/app.html), разделы рисуют скрипты из
static/panel. У каждого раздела свой адрес: здесь адрес превращается в
«какой раздел открыть». Прежние адреса страниц работают, чтобы не ломать
закладки.
"""
from flask import Blueprint, render_template, redirect, session, url_for, request
from flask_login import login_required
from app.core.devices import SESSION_KEY
from app.models import Setting

bp = Blueprint("views", __name__)


def _app(sec: str = "", tab: str = "", flt: int | None = None):
    """Страница панели, открытая на разделе sec (пусто — главный экран).

    app — раздел открыт внутри мастер-приложения: главный экран рисует оно
    само, поэтому здесь остаётся один раздел на всё окно."""
    inside = bool(sec and session.get(SESSION_KEY))
    return render_template("app.html", start={"sec": sec, "tab": tab, "flt": flt, "app": inside})


@bp.get("/")
def index():
    return redirect(url_for("views.dashboard"))


# --- Первая настройка --------------------------------------------------------

@bp.get("/setup-progress")
@login_required
def setup_progress():
    domain = Setting.get("panel_domain", "")
    return render_template("pages/setup_progress.html", domain=domain)


@bp.get("/setup")
@login_required
def setup():
    return render_template("pages/setup.html")


@bp.post("/setup")
@login_required
def setup_post():
    """No-JS fallback. В текущем UI форма submit'ится через JS на
    /api/system/enable-https — этот обработчик нужен только если
    JavaScript отключён в браузере.
    """
    from app.api.system import _do_https_setup
    panel_domain = request.form.get("panel_domain", "").strip()
    acme_email   = request.form.get("acme_email", "").strip()
    # Пользователь подтвердил продолжить, несмотря на DNS-предупреждение
    force        = request.form.get("force") == "1"

    if not panel_domain:
        return render_template("pages/setup.html", error="Домен панели обязателен",
                               panel_domain=panel_domain, acme_email=acme_email)

    ok, msg = _do_https_setup(panel_domain, acme_email, force=force)

    if not ok and msg == "dns_warning":
        # Показываем форму с предупреждением + скрытым input force=1, чтобы
        # повторный submit прошёл через force-ветку. Раньше тут стояло force=True
        # безусловно — это сжигало rate-limit Let's Encrypt, когда DNS не настроен.
        return render_template("pages/setup.html",
                               warning="Домен пока не указывает на этот сервер. "
                                       "Сертификат может не выпуститься. Продолжить?",
                               show_force=True,
                               panel_domain=panel_domain, acme_email=acme_email)

    if not ok:
        return render_template("pages/setup.html", error=msg,
                               panel_domain=panel_domain, acme_email=acme_email)

    return redirect(url_for("views.setup_progress"))


# --- Разделы панели ----------------------------------------------------------

@bp.get("/dashboard")
@login_required
def dashboard():
    # Домен необязателен: «Продолжить без домена» на странице настройки.
    if not Setting.get("panel_domain") and Setting.get("setup_skipped") != "1":
        return redirect(url_for("views.setup"))
    return _app()


@bp.get("/people")
@login_required
def people():
    return _app("ppl")


@bp.get("/clients/<int:ib_id>")
@login_required
def clients(ib_id):
    """Люди одного подключения."""
    return _app("ppl", flt=ib_id)


@bp.get("/inbounds")
@login_required
def inbounds():
    return _app("con")


@bp.get("/traffic")
@login_required
def traffic():
    return _app("trf")


@bp.get("/stealth")
@login_required
def stealth():
    return _app("stl")


@bp.get("/relays")
@login_required
def relays():
    return _app("rel")


@bp.get("/cascade")
@login_required
def cascade():
    return _app("ext")


@bp.get("/security")
@login_required
def security():
    return _app("rul")


@bp.get("/routing")
@login_required
def routing():
    return _app("rul", tab="own")


@bp.get("/split-tunnel")
@login_required
def split_tunnel():
    return _app("rul", tab="lst")


@bp.get("/server")
@login_required
def server():
    return _app("srv")


# Старые URL /system и /settings — теперь редиректы на /server.
# Сохраняем их, чтобы не ломать сохранённые ссылки и закладки.
@bp.get("/system")
@login_required
def system():
    return redirect(url_for("views.server"))


@bp.get("/settings")
@login_required
def settings():
    return redirect(url_for("views.server"))
