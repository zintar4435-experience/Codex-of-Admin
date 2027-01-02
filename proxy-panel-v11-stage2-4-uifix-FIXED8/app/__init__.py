"""
Flask application factory.
"""
import os
import hmac
import secrets
from datetime import timedelta
from flask import Flask, g, has_request_context, request, jsonify, session
from flask.sessions import SecureCookieSessionInterface
from flask_login import LoginManager
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from sqlalchemy import event
from sqlalchemy.engine import Engine
import sqlite3

from app.models import db, AppDevice, User

limiter = Limiter(get_remote_address, default_limits=[])


@event.listens_for(Engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    if isinstance(dbapi_connection, sqlite3.Connection):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        # busy_timeout: при конкурентной записи (2+ процесса/треда) ждём до 5с
        # освобождения блокировки вместо мгновенного "database is locked".
        cursor.execute("PRAGMA busy_timeout=5000")
        # synchronous=NORMAL — безопасный и быстрый режим для WAL.
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.close()


class _SchemeAwareSessions(SecureCookieSessionInterface):
    """Флаг Secure у cookie — по тому, как открыта панель сейчас.

    Через домен (HTTPS) cookie всегда Secure. Но панель открывают и через
    SSH-туннель, http://localhost:5000 — там с постоянным Secure часть
    браузеров cookie не сохраняет, и войти нельзя как раз тогда, когда домен
    сломался. Схему за Caddy сообщает ProxyFix.
    """

    def get_cookie_secure(self, app):
        return has_request_context() and request.is_secure


def create_app(config_overrides: dict = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)

    # --- Persistent SECRET_KEY ---
    # Приоритет: переменная окружения → файл .secret_key → генерация при первом запуске.
    # Это гарантирует сохранение сессий между перезапусками сервиса.
    _key_path = os.path.join(app.instance_path, ".secret_key")
    if os.path.exists(_key_path):
        _secret = open(_key_path).read().strip()
    else:
        os.makedirs(app.instance_path, exist_ok=True)
        _secret = os.urandom(32).hex()
        open(_key_path, "w").write(_secret)
        os.chmod(_key_path, 0o600)

    # --- Base config ---
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY", _secret),
        SQLALCHEMY_DATABASE_URI=os.environ.get(
            "DATABASE_URL",
            f"sqlite:///{os.path.join(app.instance_path, 'panel.db')}"
        ),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        # Кэширование статики (шрифты/иконки/логотип/css) браузером на 30 дней.
        # Без этого Flask отдаёт Cache-Control: no-cache, и браузер на КАЖДОЙ
        # странице перепроверяет все статические файлы отдельными запросами к
        # серверу. На сети с заметным RTT это давало 1-2 секунды задержки на
        # каждую загрузку. С max-age статика берётся из кэша без обращения к
        # серверу. Имена файлов стабильны; при обновлении ассетов нужен
        # hard-refresh (или поднять версию в ссылке).
        SEND_FILE_MAX_AGE_DEFAULT=timedelta(days=30),
        SESSION_COOKIE_SECURE=os.environ.get("HTTPS_ENABLED", "false") == "true",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        # Idle-таймаут сессии (правка #5): без этого авторизация жила, пока
        # открыта вкладка, и не истекала никогда. Делаем сессию permanent
        # со скользящим сроком — Flask продлевает его при каждом запросе
        # (SESSION_REFRESH_EACH_REQUEST=True по умолчанию), так что после
        # N часов бездействия требуется повторный вход.
        PERMANENT_SESSION_LIFETIME=timedelta(
            hours=int(os.environ.get("SESSION_LIFETIME_HOURS", "12"))
        ),
        REMEMBER_COOKIE_DURATION=timedelta(days=7),
        REMEMBER_COOKIE_HTTPONLY=True,
        REMEMBER_COOKIE_SECURE=os.environ.get("HTTPS_ENABLED", "false") == "true",
    )

    app.session_interface = _SchemeAwareSessions()

    if config_overrides:
        app.config.update(config_overrides)

    os.makedirs(app.instance_path, exist_ok=True)

    # --- Extensions ---
    db.init_app(app)
    limiter.init_app(app)

    from app.core.devices import SESSION_KEY

    login_manager = LoginManager(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Требуется авторизация"
    # strong: Flask-Login дополнительно привязывает сессию к отпечатку
    # клиента и сбрасывает её при несовпадении.
    login_manager.session_protection = "strong"

    @login_manager.user_loader
    def load_user(user_id):
        """БЕЗОПАСНОСТЬ (аудит 2026-07): id в cookie имеет вид "<id>:<хвост
        хеша пароля>" (см. User.get_id). Сверяем хвост — после смены пароля
        все ранее выпущенные cookie становятся недействительными.

        Старые cookie (без ":") принимаем как невалидные — пользователь
        просто войдёт заново; это разовое неудобство при обновлении панели.
        """
        raw = str(user_id)
        if ":" not in raw:
            return None
        uid, _, fingerprint = raw.partition(":")
        try:
            user = db.session.get(User, int(uid))
        except (TypeError, ValueError):
            return None
        if user is None:
            return None
        expected = user.password_hash[-16:]
        # compare_digest — как и везде в проекте при сравнении секретов.
        if not hmac.compare_digest(fingerprint, expected):
            return None
        # Вход из мастер-приложения действует, пока устройство не отключили.
        device_id = session.get(SESSION_KEY)
        if device_id:
            device = db.session.get(AppDevice, device_id)
            if device is None or device.user_id != user.id:
                return None
            g.app_device = device.name          # для журнала действий
        return user

    # --- CSRF protection (правка #7) ---
    # Токен на сессию. app.html кладёт его в window.PANEL.csrf,
    # P.api() (static/panel/core.js) шлёт его в X-CSRF-Token на мутирующих
    # запросах. Проверяем на сервере. SameSite=Lax остаётся как второй
    # эшелон. GET/HEAD не проверяются.
    #
    # Исключения — эндпоинты, вызываемые с отдельных страниц, а не из
    # app.html: форма входа и страницы
    # первичного онбординга. Они защищены SameSite=Lax + (где применимо)
    # логином, а JSON-эндпоинты — ещё и требованием Content-Type:
    # application/json (form-запрос из чужой формы до них не доходит).
    #
    # БЕЗОПАСНОСТЬ (аудит 2026-07): "/setup" ИЗ СПИСКА УБРАН. Он принимал
    # обычную form-urlencoded форму и менял состояние системы (panel_domain,
    # acme_email → перегенерация конфига Caddy, HTTPS_ENABLED и GUNICORN_BIND
    # в .env). SameSite=Lax блокирует cross-SITE POST, но НЕ same-site: панель
    # живёт на поддомене, и каждый naive-инбаунд — на соседнем поддомене того
    # же домена, поэтому форма с любого из них считалась бы same-site.
    # Подменив panel_domain, атакующий перевешивал route панели на свой домен
    # и отрезал владельца от панели (GUNICORN_BIND уже 127.0.0.1). При этом
    # POST /setup — только no-JS fallback: формы в setup.html нет вовсе (UI
    # шлёт JSON на /api/system/enable-https), так что снятие исключения ничего
    # не ломает. Если no-JS форму когда-нибудь добавят — csrf_token() доступен
    # глобально через context_processor, достаточно скрытого поля _csrf
    # (как уже сделано для logout в app.html).
    _CSRF_EXEMPT = {
        "/auth/login",
        "/api/system/enable-https",
        "/api/system/onboarding-handoff",
        "/api/system/restart-self",
        # Мастер-приложение: своей сессии ещё нет, вместо неё подпись ключом.
        "/api/app/pair",
        "/api/app/login",
    }
    _CSRF_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

    # Метка для ссылок на стили и скрипты панели: статика лежит в кэше браузера
    # 30 дней, и без метки после обновления открывался бы прежний вид.
    with os.scandir(os.path.join(app.static_folder, "panel")) as _files:
        asset_v = format(max(int(f.stat().st_mtime) for f in _files), "x")

    @app.context_processor
    def _inject_csrf():
        def csrf_token():
            tok = session.get("_csrf")
            if not tok:
                tok = secrets.token_urlsafe(32)
                session["_csrf"] = tok
            return tok
        from app.core.relays import public_base_url
        return {"csrf_token": csrf_token, "public_base_url": public_base_url,
                "asset_v": asset_v}

    @app.before_request
    def _csrf_and_session():
        # Скользящий idle-таймаут: помечаем сессию permanent, но только
        # когда в ней уже что-то есть (не плодим cookie на публичном /sub).
        if session:
            session.permanent = True
        # CSRF-проверка покрывает ВСЕ мутирующие запросы, а не только /api/.
        # Раньше формы вне /api/ (например, /auth/logout) проходили без
        # проверки токена — теперь нет. Токен принимается из заголовка
        # X-CSRF-Token (JS-хелпер api()) или из поля формы _csrf (logout).
        if request.method in _CSRF_METHODS:
            if request.path in _CSRF_EXEMPT:
                return
            sent = (request.headers.get("X-CSRF-Token", "")
                    or request.form.get("_csrf", ""))
            token = session.get("_csrf", "")
            if not (token and sent and hmac.compare_digest(sent, token)):
                # stale — знак странице, что её пора обновить (core.js).
                return jsonify({"error": "CSRF-токен отсутствует или неверен",
                                "stale": True}), 403

    @app.after_request
    def _security_headers(resp):
        # Панель нельзя встроить в чужую страницу и заставить нажать кнопку.
        # script-src не задаём: шаблоны используют встроенные скрипты.
        h = resp.headers
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("Referrer-Policy", "same-origin")
        h.setdefault("Content-Security-Policy",
                     "frame-ancestors 'none'; base-uri 'self'; "
                     "form-action 'self'; object-src 'none'")
        return resp

    # --- Blueprints ---
    from app.api.auth import bp as auth_bp
    from app.api.inbounds import bp as inbounds_bp
    from app.api.clients import bp as clients_bp
    from app.api.routing import bp as routing_bp
    from app.api.split_tunnel import bp as split_bp
    from app.api.system import bp as system_bp
    from app.api.outbounds import bp as outbounds_bp
    from app.api.exits import bp as exits_bp
    from app.api.stealth import bp as stealth_bp
    from app.api.security import bp as security_bp
    from app.api.subscription import bp as subscription_bp
    from app.api.backup import bp as backup_bp
    from app.api.relays import bp as relays_bp, agent_bp as relay_agent_bp
    from app.api.devices import bp as devices_bp, app_bp as master_app_bp
    from app.views import bp as views_bp

    app.register_blueprint(auth_bp, url_prefix="/auth")
    app.register_blueprint(inbounds_bp, url_prefix="/api/inbounds")
    app.register_blueprint(clients_bp, url_prefix="/api/clients")
    app.register_blueprint(routing_bp, url_prefix="/api/routing")
    app.register_blueprint(split_bp, url_prefix="/api/split-tunnel")
    app.register_blueprint(system_bp, url_prefix="/api/system")
    app.register_blueprint(outbounds_bp, url_prefix="/api/outbounds")
    app.register_blueprint(exits_bp, url_prefix="/api/exits")
    app.register_blueprint(stealth_bp, url_prefix="/api/stealth")
    app.register_blueprint(security_bp, url_prefix="/api/security")
    app.register_blueprint(backup_bp, url_prefix="/api/backup")
    # Subscription URL — публичный (без авторизации), доступ только по токену.
    app.register_blueprint(subscription_bp, url_prefix="/sub")
    app.register_blueprint(relays_bp, url_prefix="/api/relays")
    app.register_blueprint(relay_agent_bp, url_prefix="/relay-agent")
    app.register_blueprint(devices_bp, url_prefix="/api/devices")
    app.register_blueprint(master_app_bp, url_prefix="/api/app")
    app.register_blueprint(views_bp)

    # --- DB init ---
    # ВАЖНО: create_app выполняется ПАРАЛЛЕЛЬНО несколькими процессами
    # (2 воркера gunicorn + шедулер). Без сериализации два процесса
    # одновременно видят «настройки X нет», оба вставляют — второй падает
    # на UNIQUE constraint, воркер умирает, systemd-старт фейлится
    # (наблюдалось вживую на xray_dns при обновлении). Файловый замок
    # (flock) пускает в инициализацию по одному; остальные ждут и видят
    # уже готовую БД. Замок локальный для машины — ровно наш случай.
    import fcntl
    _init_lock_path = os.path.join(app.instance_path, ".db-init.lock")
    with app.app_context():
        with open(_init_lock_path, "w") as _lk:
            fcntl.flock(_lk, fcntl.LOCK_EX)
            try:
                db.create_all()
                _ensure_schema()      # добавление недостающих колонок без Alembic
                _seed_defaults()
            finally:
                fcntl.flock(_lk, fcntl.LOCK_UN)

    # Шедулер запускается отдельным systemd-юнитом proxy-panel-scheduler.service.
    # См. app/core/scheduler.py:run_blocking — внутри веб-приложения он не нужен.

    # --- Error handlers: always return JSON for API routes ---
    from flask import request, jsonify
    from sqlalchemy.exc import OperationalError, SQLAlchemyError

    @app.errorhandler(OperationalError)
    def handle_db_error(e):
        app.logger.error("DB OperationalError: %s", e)
        if request.path.startswith("/api/"):
            return jsonify({"error": "Ошибка базы данных. Проверьте права на /instance/panel.db"}), 500
        # Текст исключения (SQL, пути) — только в журнал, не в ответ.
        return "Ошибка базы данных. Подробности в журнале сервера.", 500

    @app.errorhandler(SQLAlchemyError)
    def handle_sqlalchemy_error(e):
        app.logger.error("SQLAlchemyError: %s", e)
        if request.path.startswith("/api/"):
            return jsonify({"error": f"Ошибка БД: {type(e).__name__}"}), 500
        # Текст исключения (SQL, пути) — только в журнал, не в ответ.
        return "Ошибка базы данных. Подробности в журнале сервера.", 500

    @app.errorhandler(500)
    def handle_500(e):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Внутренняя ошибка сервера"}), 500
        return e

    # --- Сжатие ответов (gzip, stdlib — без зависимостей) ---
    # HTML страниц панели 40-110 КБ; несжатый он занимает 3-4 сетевых круга
    # (TCP slow-start) — на линке с RTT ~250мс это плюс ~секунда на КАЖДЫЙ
    # переход по меню. gzip жмёт его в ~6-8 раз. В HTTPS-режиме сжимает Caddy
    # (encode на маршруте панели), этот хук — для прямого доступа на :5000
    # (HTTP-режим). Двойного сжатия нет: Caddy пропускает ответы, у которых
    # уже стоит Content-Encoding.
    import gzip as _gzip

    _COMPRESSIBLE = {
        "text/html", "application/json", "text/css",
        "application/javascript", "image/svg+xml", "text/plain",
    }

    @app.after_request
    def _compress_response(resp):
        if (resp.direct_passthrough                      # статика через send_file
                or resp.status_code != 200
                or "Content-Encoding" in resp.headers
                or resp.mimetype not in _COMPRESSIBLE):
            return resp
        if "gzip" not in request.headers.get("Accept-Encoding", "").lower():
            return resp
        body = resp.get_data()
        if len(body) < 500:                              # мелочь сжимать незачем
            return resp
        packed = _gzip.compress(body, 6)
        if len(packed) >= len(body):
            return resp
        resp.set_data(packed)
        resp.headers["Content-Encoding"] = "gzip"
        resp.headers["Content-Length"] = str(len(packed))
        # Vary — чтобы промежуточные кэши не отдали сжатое клиенту без gzip.
        vary = resp.headers.get("Vary", "")
        if "accept-encoding" not in vary.lower():
            resp.headers["Vary"] = f"{vary}, Accept-Encoding" if vary else "Accept-Encoding"
        return resp

    if os.environ.get("HTTPS_ENABLED", "false").lower() == "true":
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1, x_for=1)

    # --- Caddy config push на старте панели ---
    # Caddy запускается с минимальным /etc/caddy/Caddyfile (только admin
    # endpoint на localhost:2019). Полная конфигурация HTTPS-серверов
    # генерируется панелью и пушится в Caddy через admin API. Эта
    # конфигурация живёт только в памяти Caddy.
    #
    # Если по любой причине Caddy потеряет runtime-конфиг (reload через
    # systemctl, ручной рестарт, OOM-kill и т.п.), HTTPS-серверы исчезнут
    # и панель станет недоступна по домену. Раньше это случалось каждую
    # ночь из-за logrotate с postrotate-reload — починено через
    # copytruncate в /etc/logrotate.d/caddy.
    #
    # Этот фоновый поток — defense in depth: даже если Caddy потеряет
    # конфиг ПО ЛЮБОЙ ДРУГОЙ причине, рестарт панели (systemctl restart
    # proxy-panel) её восстановит. С учётом gunicorn'a с двумя воркерами
    # вызов происходит дважды (по разу на воркер); apply_caddy_config —
    # идемпотентен, повторный пуш просто заменяет конфиг тем же самым.
    _start_caddy_config_pusher(app)

    return app


def _start_caddy_config_pusher(app):
    """Фоновый поток, который через 5 секунд после старта панели пушит
    актуальный конфиг в Caddy admin API.

    Делается в отдельном потоке, чтобы НЕ блокировать старт gunicorn'a,
    если Caddy в этот момент недоступен (его таймаут на /load может
    висеть десятки секунд). При любой ошибке — пишем warning, дальше
    панель работает как обычно.
    """
    import threading
    import time

    def _worker():
        # Небольшая задержка — на случай, если систему только что
        # подняли и Caddy ещё не успел начать слушать localhost:2019.
        time.sleep(5)
        try:
            # Импорт внутри потока — чтобы любые проблемы с импортом
            # не падали в момент старта приложения.
            from app.core.caddy import apply_caddy_config
            with app.app_context():
                apply_caddy_config()
            app.logger.info("Caddy config (re)applied on panel startup")
        except Exception as e:
            # Намеренно широкий except — что бы ни пошло не так, это не
            # должно ронять панель. Если Caddy лёг, можно повторить
            # вручную: see app.core.caddy.apply_caddy_config()
            app.logger.warning(
                "Could not apply Caddy config on panel startup: %s. "
                "Panel will work, but Caddy may need manual config push.",
                e,
            )

    # daemon=True — поток умрёт вместе с воркером, не блокируя shutdown.
    t = threading.Thread(target=_worker, name="caddy-config-pusher", daemon=True)
    t.start()


def _ensure_schema():
    """Идемпотентная миграция схемы для случаев, когда Alembic не используется.

    Добавляет недостающие колонки в существующие таблицы через ALTER TABLE.
    SQLAlchemy db.create_all() умеет только создавать новые таблицы — для
    эволюции существующей схемы (новое поле в Client и т.п.) этот метод
    бесполезен, поэтому делаем вручную.

    Каждый блок должен быть проверкой "если колонки нет — добавить":
    повторный запуск на уже мигрированной БД ничего не делает.
    """
    from sqlalchemy import inspect, text

    inspector = inspect(db.engine)

    # --- clients: last_seen_up / last_seen_down (правка #4: учёт трафика после рестарта) ---
    if "clients" in inspector.get_table_names():
        existing = {c["name"] for c in inspector.get_columns("clients")}
        with db.engine.begin() as conn:
            if "last_seen_up" not in existing:
                conn.execute(text(
                    "ALTER TABLE clients ADD COLUMN last_seen_up BIGINT DEFAULT 0"
                ))
                # Инициализация: считаем, что в прошлом тике мы видели в Xray
                # ровно то, что уже накоплено в traffic_used_up. Без этого на
                # первом же тике после апгрейда дельта = весь Xray cumulative,
                # и трафик удвоится. Безопасно даже если Xray был перезапущен:
                # _accumulate_delta поймает "new < last_seen" и сам обработает.
                conn.execute(text(
                    "UPDATE clients SET last_seen_up = COALESCE(traffic_used_up, 0)"
                ))
            if "last_seen_down" not in existing:
                conn.execute(text(
                    "ALTER TABLE clients ADD COLUMN last_seen_down BIGINT DEFAULT 0"
                ))
                conn.execute(text(
                    "UPDATE clients SET last_seen_down = COALESCE(traffic_used_down, 0)"
                ))

            # --- clients: share_token для subscription URL (этап 2) ---
            # У существующих клиентов токена нет — раздаём уникальные UUID.
            # default=generate_uuid сработает только на INSERT, поэтому на
            # старых строках нужен явный UPDATE.
            if "share_token" not in existing:
                import uuid as _uuid
                conn.execute(text(
                    "ALTER TABLE clients ADD COLUMN share_token VARCHAR(36)"
                ))
                rows = conn.execute(text("SELECT id FROM clients")).fetchall()
                for (cid,) in rows:
                    conn.execute(
                        text("UPDATE clients SET share_token = :tok WHERE id = :id"),
                        {"tok": str(_uuid.uuid4()), "id": cid},
                    )

    # --- clients: ключевая пара для SSH-узлов ---
    # У клиентов остальных движков остаются NULL и ни на что не влияют.
    if "clients" in inspector.get_table_names():
        existing = {c["name"] for c in inspector.get_columns("clients")}
        with db.engine.begin() as conn:
            if "ssh_public_key" not in existing:
                conn.execute(text("ALTER TABLE clients ADD COLUMN ssh_public_key TEXT"))
            if "ssh_private_key" not in existing:
                conn.execute(text("ALTER TABLE clients ADD COLUMN ssh_private_key TEXT"))

    # --- inbounds: одноразовый сброс tls_acme для Xray (правка #3) ---
    # Опция Auto-ACME для Xray-инбаундов никогда не работала (путь
    # /etc/ssl/caddy/{domain}/cert.pem не существует). Старые записи могли
    # иметь tls_acme=1; сбрасываем их в 0, чтобы убрать шум из логов.
    # Маркер в settings защищает от случайного повторного сброса, если
    # пользователь вручную выставит флаг для будущей реализации экспорта.
    if "inbounds" in inspector.get_table_names() and "settings" in inspector.get_table_names():
        with db.engine.begin() as conn:
            marker = conn.execute(text(
                "SELECT value FROM settings WHERE key = 'migration_xray_tls_acme_reset'"
            )).fetchone()
            if marker is None:
                conn.execute(text(
                    "UPDATE inbounds SET tls_acme = 0 WHERE tls_acme = 1 AND engine = 'xray'"
                ))
                conn.execute(text(
                    "INSERT INTO settings (key, value) VALUES ('migration_xray_tls_acme_reset', '1')"
                ))

    # --- routing_rules: match_network (TCP / UDP / оба) ---
    # NULL по умолчанию (= оба, без фильтрации). Включается в Xray-конфиг
    # только если значение не NULL — обратная совместимость для всех
    # существующих правил.
    if "routing_rules" in inspector.get_table_names():
        existing = {c["name"] for c in inspector.get_columns("routing_rules")}
        if "match_network" not in existing:
            with db.engine.begin() as conn:
                conn.execute(text(
                    "ALTER TABLE routing_rules ADD COLUMN match_network VARCHAR(8)"
                ))

    # --- inbounds: выход в интернет (каскад) ---
    # NULL/0 — трафик выходит прямо с этого сервера, как до обновления.
    if "inbounds" in inspector.get_table_names():
        existing = {c["name"] for c in inspector.get_columns("inbounds")}
        with db.engine.begin() as conn:
            if "exit_tag" not in existing:
                conn.execute(text("ALTER TABLE inbounds ADD COLUMN exit_tag VARCHAR(64)"))
            if "exit_ru_direct" not in existing:
                conn.execute(text("ALTER TABLE inbounds ADD COLUMN exit_ru_direct BOOLEAN DEFAULT 0"))

    # --- external_outbounds: выходы-серверы по ключу (VLESS/Trojan) ---
    # Старые SOCKS/HTTP получают NULL/'{}' — генератор их строит как раньше.
    if "external_outbounds" in inspector.get_table_names():
        existing = {c["name"] for c in inspector.get_columns("external_outbounds")}
        with db.engine.begin() as conn:
            if "name" not in existing:
                conn.execute(text("ALTER TABLE external_outbounds ADD COLUMN name VARCHAR(128)"))
            if "config" not in existing:
                conn.execute(text("ALTER TABLE external_outbounds ADD COLUMN config TEXT DEFAULT '{}'"))
            if "region" not in existing:
                conn.execute(text("ALTER TABLE external_outbounds ADD COLUMN region VARCHAR(8)"))

    # --- relays: счётчик трафика промежуточного сервера (2026-10-22) ---
    if "relays" in inspector.get_table_names():
        existing = {c["name"] for c in inspector.get_columns("relays")}
        with db.engine.begin() as conn:
            for col, ddl in (
                ("traffic_up", "BIGINT DEFAULT 0"),
                ("traffic_down", "BIGINT DEFAULT 0"),
                ("traffic_since", "DATETIME"),
                ("counter_up", "BIGINT DEFAULT 0"),
                ("counter_down", "BIGINT DEFAULT 0"),
                ("counter_epoch", "VARCHAR(32)"),
                # Проверка канала (2026-12-26)
                ("quality_at", "DATETIME"),
                ("quality_loss", "INTEGER"),
                ("quality_rtt", "INTEGER"),
                ("quality_bytes", "INTEGER"),
                ("role", "VARCHAR(8)"),
            ):
                if col not in existing:
                    conn.execute(text(f"ALTER TABLE relays ADD COLUMN {col} {ddl}"))

    # --- app_devices: метка наблюдателя (2027-01-01) ---
    if "app_devices" in inspector.get_table_names():
        existing = {c["name"] for c in inspector.get_columns("app_devices")}
        if "watch" not in existing:
            with db.engine.begin() as conn:
                conn.execute(text("ALTER TABLE app_devices ADD COLUMN watch VARCHAR(64)"))

    # --- traffic_stats: индексы (2026-12-31) ---
    # create_all() не добавляет их в уже существующую таблицу. Без них удаление
    # человека и график за сутки перебирали бы всю историю.
    if "traffic_stats" in inspector.get_table_names():
        with db.engine.begin() as conn:
            for col in ("client_id", "recorded_at"):
                conn.execute(text(
                    f"CREATE INDEX IF NOT EXISTS ix_traffic_stats_{col} ON traffic_stats ({col})"))

    # --- users: поля двухфакторной аутентификации (TOTP) ---
    # Старые БД не имеют этих колонок; добавляем с безопасными значениями
    # по умолчанию (2FA выключена, секрета нет) — на вход это не влияет.
    if "users" in inspector.get_table_names():
        existing = {c["name"] for c in inspector.get_columns("users")}
        with db.engine.begin() as conn:
            if "totp_secret" not in existing:
                conn.execute(text("ALTER TABLE users ADD COLUMN totp_secret VARCHAR(64)"))
            if "totp_enabled" not in existing:
                conn.execute(text("ALTER TABLE users ADD COLUMN totp_enabled BOOLEAN DEFAULT 0 NOT NULL"))
            if "recovery_codes" not in existing:
                conn.execute(text("ALTER TABLE users ADD COLUMN recovery_codes TEXT"))

    # --- clients: unique constraints на (inbound_id, email) и (inbound_id, username) ---
    # SQLite не поддерживает ADD CONSTRAINT после создания таблицы. Единственный
    # способ добавить unique index — CREATE UNIQUE INDEX IF NOT EXISTS.
    # Перед созданием индекса дедуплицируем существующие строки (если есть):
    # из каждой группы дубликатов оставляем запись с наименьшим id, остальные удаляем.
    if "clients" in inspector.get_table_names():
        with db.engine.begin() as conn:
            # Проверяем, созданы ли уже индексы (idempotent)
            existing_idx = {row[0] for row in conn.execute(
                text("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='clients'")
            ).fetchall()}

            if "uq_client_inbound_email" not in existing_idx:
                # Дедуп по email: удаляем дубликаты, оставляем наименьший id
                conn.execute(text("""
                    DELETE FROM clients WHERE id NOT IN (
                        SELECT MIN(id) FROM clients GROUP BY inbound_id, email
                    )
                """))
                conn.execute(text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_client_inbound_email "
                    "ON clients (inbound_id, email)"
                ))

            if "uq_client_inbound_username" not in existing_idx:
                # Дедуп по username
                conn.execute(text("""
                    DELETE FROM clients WHERE id NOT IN (
                        SELECT MIN(id) FROM clients GROUP BY inbound_id, username
                    )
                """))
                conn.execute(text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_client_inbound_username "
                    "ON clients (inbound_id, username)"
                ))


def _seed_defaults():
    """Create default settings if they don't exist.

    Вторая линия защиты от гонки параллельных процессов (первая — flock в
    create_app): каждый ключ коммитится отдельно, и если параллельный процесс
    успел вставить его первым — ловим IntegrityError, откатываемся и идём
    дальше. Настройка в БД уже есть, что нам и нужно.
    """
    from sqlalchemy.exc import IntegrityError
    from app.models import Setting
    defaults = {
        "xray_api_port": "10085",
        "xray_log_level": "warning",
        "xray_domain_strategy": "IPIfNonMatch",
        "panel_domain": "",
        "acme_email": "",
        "xray_dns": "",                       # DoH-URL/IP; пусто = системный DNS
        "xray_dns_query_strategy": "UseIP",
    }
    for key, value in defaults.items():
        if db.session.get(Setting, key) is None:
            try:
                db.session.add(Setting(key=key, value=value))
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
