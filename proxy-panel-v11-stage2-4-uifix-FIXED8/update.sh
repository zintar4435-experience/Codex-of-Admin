#!/usr/bin/env bash
# ============================================================
# ProxyPanel — скрипт обновления компонентов (stage1-15)
# Использование: sudo bash update.sh [xray|caddy|panel|all]
#
# Отличия от исходной версии:
#   1. Caddy пересобирается через xcaddy с настоящим NaiveProxy-форком
#      (github.com/klzgrad/forwardproxy), а не официальным
#      caddyserver/forwardproxy. См. комментарий в install.sh.
#   2. update_panel() — sanity-check перед rsync (требует наличия
#      requirements.txt / run.py / app/ рядом с update.sh).
#
# Stage1-14 (только NaiveProxy сборка, остальное без изменений):
#   - CADDY_VERSION понижена с v2.11.3 на v2.10.2.
#   - update_caddy() записывает /etc/caddy/.naive-build-info с
#     версиями для отладки. Печатает "было → стало" если файл уже есть.
#
# Stage1-15 (фикс stage1-14):
#   - FORWARDPROXY_VERSION теперь полный commit hash вместо тэга
#     v2.10.0-naive. Go-модули не принимают тэги "v2.x.y-*" для
#     модулей без /v2 в module path; та же сборка по hash работает.
# ============================================================
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}[+]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[✗]${NC} $*"; exit 1; }

[[ $EUID -ne 0 ]] && error "Запустите от root: sudo bash update.sh [xray|caddy|panel|all]"

usage() {
    echo "Использование: sudo bash update.sh [xray|caddy|panel|all]"
    exit 1
}

[[ $# -eq 0 ]] && usage

# ── Версии компонентов (менять здесь при обновлении) ─────────
XRAY_VERSION="26.3.27"         # https://github.com/XTLS/Xray-core/releases
                                # (последний стабильный; апстрим перешёл на
                                # датированные версии ГГ.М.Д). ВНИМАНИЕ: в
                                # Xray ≥24.12 транспорт h2 удалён (миграция
                                # на XHTTP) — панель h2 больше не предлагает.
GO_VERSION="1.25.0"             # нужен только для пересборки Caddy
XCADDY_VERSION="v0.4.7"         # закреплён: @latest тянул бы что угодно
CADDY_VERSION="v2.10.2"         # последний hotfix в 2.10.x line
                                # ВАЖНО: НЕ повышать до v2.11.x без
                                # одновременной проверки совместимости с
                                # FORWARDPROXY_VERSION. См. шапку install.sh.
FORWARDPROXY_VERSION="d62c80d3dd2c706b6b87579844d2397bddd18317"
                                # Commit hash, к которому привязан тэг
                                # v2.10.0-naive. Pin по hash, не по тэгу:
                                # Go-модули отказываются собирать модули
                                # без /v2 суффикса по тэгам "v2.x.y-*"
                                # (подробнее в шапке install.sh).

# ── Пути установки ────────────────────────────────────────────
PANEL_DIR="/opt/proxy-panel"
PANEL_USER="proxypanel"
ENV_FILE="${PANEL_DIR}/instance/.env"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=server/harden.sh
source "${SCRIPT_DIR}/server/harden.sh"

# ─────────────────────────────────────────────────────────────
# ensure_xray_service_unit_safe — чинит /etc/systemd/system/xray.service
# у старых установок, в которых:
#   - ExecReload=/bin/kill -HUP $MAINPID  → Xray не умеет HUP-reload,
#     процесс молча умирал при `systemctl reload-or-restart xray` и
#     дальше не поднимался, потому что Restart=on-failure clean-exit
#     не ловит. Симптом: после любой смены конфига Xray мёртв, порт
#     не слушает, клиенты получают timeout.
#   - Restart=on-failure → не покрывает clean-exits. Меняем на always.
# Идемпотентно. Если xray в момент миграции был мёртв (как раз из-за
# этого бага) — поднимаем.
# ─────────────────────────────────────────────────────────────
ensure_xray_service_unit_safe() {
    local unit="/etc/systemd/system/xray.service"
    [[ -f "${unit}" ]] || return 0
    # Уже починено?
    if ! grep -q "ExecReload=" "${unit}" && grep -q "^Restart=always" "${unit}"; then
        return 0
    fi
    info "Обновление ${unit}: убираем ExecReload (Xray не поддерживает HUP) + Restart=always..."
    cp -p "${unit}" "${unit}.before-fix-reload" 2>/dev/null || true
    # Полная перезапись (содержание короткое, проще чем sed-патчить).
    cat > "${unit}" <<'XRAY_UNIT'
[Unit]
Description=Xray Service
After=network.target

[Service]
User=xray
ExecStart=/usr/local/bin/xray run -c /etc/xray/config.json
# ExecReload намеренно отсутствует — см. комментарий в install.sh.
# Tl;dr: Xray не умеет hot-reload по SIGHUP, поэтому единственный
# корректный способ применить новый конфиг — systemctl restart.
Restart=always
RestartSec=5s
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
XRAY_UNIT
    chmod 644 "${unit}"
    systemctl daemon-reload

    # Если Xray в данный момент мёртв (типичная ситуация для тех, кого
    # этот баг укусил) и enabled — поднимаем сразу.
    if systemctl is-enabled xray --quiet 2>/dev/null \
       && ! systemctl is-active xray --quiet 2>/dev/null; then
        info "  ✓ Xray был остановлен, поднимаю с новой политикой Restart=always..."
        systemctl start xray || warn "Не удалось стартовать xray, проверьте journalctl -u xray"
    fi
    info "  ✓ Юнит-файл xray.service починен"
}

# ─────────────────────────────────────────────────────────────
# ensure_system_bin_perms — БЕЗОПАСНОСТЬ (аудит 2026-07).
# Старые install.sh делали `chown root:proxypanel` + `chmod 775` на
# /usr/local/bin и /usr/local/share/xray. Право записи в КАТАЛОГ = право
# подменить (unlink+create) любой файл внутри, даже принадлежащий root.
# А оттуда root запускает watchdog по cron (каждые 2 минуты), xray-update.sh
# и xray-cert-sync.sh через sudo NOPASSWD, плюс сами бинарники xray/caddy.
# Итог: компрометация процесса панели давала root на всём сервере.
# Панели запись сюда не нужна (она только читает/запускает), поэтому
# возвращаем root:root 755. Идемпотентно: если права уже верные — no-op.
# ─────────────────────────────────────────────────────────────
ensure_system_bin_perms() {
    local fixed=false
    local d
    for d in /usr/local/bin /usr/local/share/xray; do
        [[ -d "${d}" ]] || continue
        # Проверяем и владельца-группу, и биты записи для группы/остальных.
        local owner group mode
        owner=$(stat -c '%U' "${d}" 2>/dev/null || echo "?")
        group=$(stat -c '%G' "${d}" 2>/dev/null || echo "?")
        mode=$(stat -c '%a' "${d}" 2>/dev/null || echo "?")
        if [[ "${owner}" != "root" || "${group}" != "root" || "${mode}" != "755" ]]; then
            chown root:root "${d}"
            chmod 755 "${d}"
            info "  Права ${d} приведены к root:root 755 (было ${owner}:${group} ${mode})"
            fixed=true
        fi
    done
    if $fixed; then
        info "Безопасность: убрано право записи панели в системные каталоги"
    fi
}

# ─────────────────────────────────────────────────────────────
# ensure_panel_ufw_sudoers — добавляет в /etc/sudoers.d/proxypanel-xray-update
# read-only права на `ufw status`/`ufw status verbose`, если их там ещё нет.
# Нужно для фичи «панель показывает в UI, какие порты открыты в UFW при
# создании инбаунда». Только чтение, никакого allow/delete.
# Идемпотентно — если строки уже есть, ничего не делает.
# ─────────────────────────────────────────────────────────────
ensure_panel_ufw_sudoers() {
    local sudoers="/etc/sudoers.d/proxypanel-xray-update"
    # Если самого файла нет — установка нетипична, не лезем (фикс к этой
    # установке не применяется — у юзера должно было быть всё сделано
    # руками или старым install.sh).
    [[ -f "${sudoers}" ]] || return 0
    # Уже добавлено?
    if grep -q "/usr/sbin/ufw status" "${sudoers}"; then
        return 0
    fi
    info "Добавляем read-only права на 'ufw status' в sudoers (для UI-индикатора файрвола)..."
    # Бэкап перед изменением.
    cp -p "${sudoers}" "${sudoers}.before-ufw-status" 2>/dev/null || true
    # Подставляем PANEL_USER из текущего файла (на случай нестандартного юзера).
    local panel_user
    panel_user=$(awk -F'[[:space:]]+' '/NOPASSWD:/ {print $1; exit}' "${sudoers}")
    if [[ -z "${panel_user}" ]]; then
        warn "Не смог определить PANEL_USER из ${sudoers}; пропускаем."
        return 0
    fi
    cat >> "${sudoers}" <<EOF
# Read-only: панель показывает в UI, какие порты открыты в UFW при
# создании/редактировании инбаунда. Только read-команды, никаких
# allow/delete — менять файрвол должен админ руками (см. README).
${panel_user} ALL=(root) NOPASSWD: /usr/sbin/ufw status
${panel_user} ALL=(root) NOPASSWD: /usr/sbin/ufw status verbose
EOF
    chmod 440 "${sudoers}"
    if ! visudo -c -f "${sudoers}" >/dev/null 2>&1; then
        warn "Синтаксис sudoers после добавления невалиден, откатываемся."
        mv -f "${sudoers}.before-ufw-status" "${sudoers}"
        return 1
    fi
    info "  ✓ ufw status разрешён для ${panel_user}"
}

# ─────────────────────────────────────────────────────────────
# ensure_caddy_logrotate_safe — гарантирует, что
# /etc/logrotate.d/caddy использует copytruncate, а не reload.
# Идемпотентно — повторные вызовы ничего не делают, если файл
# уже корректный.
#
# Важный нюанс (исправлено в stage1-12). Прошлая версия этой
# функции писала бэкап как /etc/logrotate.d/caddy.before-copytruncate
# — НО logrotate читает ВСЕ файлы в /etc/logrotate.d/ независимо от
# имени, и видя два правила для одного /var/log/caddy/access.log
# (текущее + бэкап) отказывался работать с ошибкой
# "duplicate log entry". В результате logrotate-сервис падал каждую
# ночь, логи Caddy накапливались без ротации. Теперь бэкапы кладём в
# /var/lib/proxy-panel/migrations/ — отдельная директория, logrotate
# туда не смотрит.
# ─────────────────────────────────────────────────────────────
ensure_caddy_logrotate_safe() {
    local target="/etc/logrotate.d/caddy"
    local backup_dir="/var/lib/proxy-panel/migrations"
    [[ -f "${target}" ]] || return 0

    # Уборка артефакта старой миграции, если он есть. До stage1-12 бэкап
    # сохранялся прямо в /etc/logrotate.d/caddy.before-copytruncate, что
    # ломало logrotate. Если такой файл есть — переносим в safe-место.
    if [[ -f "/etc/logrotate.d/caddy.before-copytruncate" ]]; then
        mkdir -p "${backup_dir}"
        mv -f "/etc/logrotate.d/caddy.before-copytruncate" \
              "${backup_dir}/caddy-logrotate.before-copytruncate.legacy"
        info "  Перенёс старый бэкап logrotate-каддy из /etc/logrotate.d/ в ${backup_dir}/ (фикс ночного logrotate-фейла)"
    fi

    # Если в файле УЖЕ есть copytruncate и НЕТ postrotate-reload — всё ок.
    if grep -q "copytruncate" "${target}" && ! grep -q "systemctl reload caddy" "${target}"; then
        return 0
    fi
    info "Обновление /etc/logrotate.d/caddy на copytruncate (фикс ночных обрывов HTTPS)..."
    mkdir -p "${backup_dir}"
    # Бэкап в /var/lib/proxy-panel/migrations/ — logrotate туда не лезет.
    local stamp; stamp=$(date +%Y%m%d-%H%M%S)
    cp -p "${target}" "${backup_dir}/caddy-logrotate.before-copytruncate.${stamp}" 2>/dev/null || true
    cat > "${target}" <<'LRCADDY'
/var/log/caddy/*.log {
    daily
    missingok
    rotate 14
    compress
    notifempty
    # copytruncate вместо postrotate-reload: чтобы Caddy не терял
    # runtime-конфиг при ротации логов. См. install.sh комментарий.
    copytruncate
}
LRCADDY
    chmod 644 "${target}"
}

# ─────────────────────────────────────────────────────────────
# ensure_scheduler_unit — устанавливает systemd-юнит для шедулера,
# если его ещё нет (для апгрейда со старых версий, где шедулер
# работал внутри gunicorn). Идемпотентно.
# ─────────────────────────────────────────────────────────────
ensure_xray_cert_bridge() {
    # Устанавливает cert-bridge (Caddy→Xray) на существующих установках:
    # каталог /etc/xray/certs, скрипт xray-cert-sync.sh, cron.daily и
    # sudoers-строку. Идемпотентно.
    info "Проверка cert-bridge (сертификаты Caddy → Xray)..."
    mkdir -p /etc/xray/certs
    harden_xray_dir

    cat > /usr/local/bin/xray-cert-sync.sh <<'CERTSYNC'
#!/usr/bin/env bash
# Копирует TLS-сертификаты Caddy в читаемое Xray место:
# /etc/xray/certs/<domain>/{cert.pem,key.pem} (640 root:xray).
set -euo pipefail
CADDY_CERTS="${CADDY_CERTS_DIR:-/var/lib/caddy/.local/share/caddy/certificates}"
XRAY_CERTS="${XRAY_CERTS_DIR:-/etc/xray/certs}"
CERT_GROUP="${XRAY_CERT_GROUP:-xray}"
[[ -d "$CADDY_CERTS" ]] || { echo "Caddy cert storage не найден: $CADDY_CERTS"; exit 0; }
mkdir -p "$XRAY_CERTS"
shopt -s nullglob
synced=0
for cadir in "$CADDY_CERTS"/*/; do
  for domdir in "$cadir"*/; do
    domain="$(basename "$domdir")"
    crt="$domdir$domain.crt"; key="$domdir$domain.key"
    [[ -f "$crt" && -f "$key" ]] || continue
    dst="$XRAY_CERTS/$domain"; mkdir -p "$dst"
    if getent group "$CERT_GROUP" >/dev/null 2>&1; then
      install -m 640 -o root -g "$CERT_GROUP" "$crt" "$dst/cert.pem"
      install -m 640 -o root -g "$CERT_GROUP" "$key" "$dst/key.pem"
    else
      install -m 640 "$crt" "$dst/cert.pem"; install -m 640 "$key" "$dst/key.pem"
    fi
    synced=$((synced+1))
  done
done
echo "xray-cert-sync: synced ${synced} cert(s) into ${XRAY_CERTS}"
CERTSYNC
    chmod 755 /usr/local/bin/xray-cert-sync.sh
    chown root:root /usr/local/bin/xray-cert-sync.sh

    cat > /etc/cron.daily/proxy-panel-cert-sync <<'EOF'
#!/bin/bash
/usr/local/bin/xray-cert-sync.sh >/dev/null 2>&1 || true
EOF
    chmod +x /etc/cron.daily/proxy-panel-cert-sync

    # sudoers-строка (если ещё нет)
    local sudoers="/etc/sudoers.d/proxypanel-xray-update"
    if [[ -f "${sudoers}" ]] && ! grep -q "xray-cert-sync.sh" "${sudoers}"; then
        cp -p "${sudoers}" "${sudoers}.before-cert-bridge" 2>/dev/null || true
        local panel_user
        panel_user=$(awk -F'[[:space:]]+' '/NOPASSWD:/ {print $1; exit}' "${sudoers}")
        if [[ -n "${panel_user}" ]]; then
            echo "${panel_user} ALL=(root) NOPASSWD: /usr/local/bin/xray-cert-sync.sh" >> "${sudoers}"
            chmod 440 "${sudoers}"
            if ! visudo -c -f "${sudoers}" >/dev/null 2>&1; then
                warn "sudoers после добавления cert-sync невалиден — откат."
                mv -f "${sudoers}.before-cert-bridge" "${sudoers}"
            fi
        fi
    fi
    # Первичный синк — вдруг сертификаты уже есть.
    /usr/local/bin/xray-cert-sync.sh >/dev/null 2>&1 || true
    info "  ✓ cert-bridge готов"
}

ensure_ssh_engine() {
    # Раскатывает SSH-движок на уже работающих установках. Идемпотентно.
    #
    # ЗАЧЕМ SSH. Это единственный протокол, по которому не бьёт объёмная
    # заморозка соединений (net4people #490). Маскировки в нём нет — он нужен
    # как запасная нога, которая ломается по другим причинам, чем TLS.
    #
    # РАЗДЕЛЕНИЕ ПРАВ. Панель (proxypanel) только пишет желаемое состояние в
    # /var/lib/proxy-panel/ssh/state.json; учётки заводит и счётчики считает
    # root-скрипт по таймеру. Панели никаких новых sudo-прав НЕ выдаётся.
    local src="${SCRIPT_DIR}/server/coc-ssh-sync.py"
    if [[ ! -f "${src}" ]]; then
        warn "server/coc-ssh-sync.py нет в архиве — SSH-движок пропущен"
        return 0
    fi

    mkdir -p /var/lib/proxy-panel/ssh /var/lib/coc-ssh
    chown root:"${PANEL_USER}" /var/lib/proxy-panel/ssh
    chmod 770 /var/lib/proxy-panel/ssh
    chown root:root /var/lib/coc-ssh
    chmod 751 /var/lib/coc-ssh

    getent group cocssh >/dev/null || groupadd --system cocssh

    # sshd: запирающий Match-блок для туннельных учёток.
    mkdir -p /etc/ssh/sshd_config.d
    local sshd_conf="/etc/ssh/sshd_config.d/50-coc-tunnel.conf"
    local sshd_tmp="${sshd_conf}.new"
    cat > "${sshd_tmp}" <<'SSHDCONF'
# Codex of Connect: туннельные учётки (группа cocssh).
# Только проброс TCP-портов: ни шелла, ни PTY, ни agent/X11-forwarding.
# Файл ставится update.sh; правки здесь перезапишутся при обновлении.
Match Group cocssh
    PermitTTY no
    X11Forwarding no
    AllowAgentForwarding no
    AllowStreamLocalForwarding no
    PermitTunnel no
    # Только прямой проброс (-L/-D). Обратный (-R) открывал бы порты на сервере.
    # Доступ к 127.0.0.1 и внутренним сетям закрывает /etc/coc/coc-guard.nft.
    AllowTcpForwarding local
    ForceCommand /usr/sbin/nologin
    PasswordAuthentication no
    KbdInteractiveAuthentication no
SSHDCONF
    chmod 644 "${sshd_tmp}"
    mv "${sshd_tmp}" "${sshd_conf}"
    # Проверяем ПЕРЕД reload: с битым конфигом sshd не поднимется, и сервер
    # останется без входа вообще.
    if sshd -t 2>/dev/null; then
        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
    else
        rm -f "${sshd_conf}"
        warn "sshd отклонил конфиг туннельных учёток — блок удалён, sshd не тронут"
    fi

    # Ставим из каталога установщика, а НЕ из ${PANEL_DIR}: туда пишет панель,
    # и запуск оттуда root'ом обесценил бы разделение прав.
    install -m 755 -o root -g root "${src}" /usr/local/bin/coc-ssh-sync.py

    cat > /etc/systemd/system/coc-ssh-sync.service <<'EOF'
[Unit]
Description=Codex of Connect — синхронизация SSH-учёток и счётчиков трафика
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/coc-ssh-sync.py
EOF

    cat > /etc/systemd/system/coc-ssh-sync.timer <<'EOF'
[Unit]
Description=Codex of Connect — таймер синхронизации SSH

[Timer]
OnBootSec=30s
OnUnitActiveSec=60s
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload
    systemctl enable --now coc-ssh-sync.timer >/dev/null 2>&1 || true
    info "SSH-движок: синхронизатор и таймер установлены"
}


ensure_watchdog() {
    # Устанавливает сторож (авто-восстановление) на существующих установках:
    # скрипт proxy-panel-watchdog.sh + cron.d каждые 2 минуты. Идемпотентно —
    # просто перезаписывает актуальной версией. Восстановление минимальное:
    # при реальном сбое перезапускает proxy-panel (панель заново пушит конфиг
    # в Caddy), с cooldown и перепроверками против ложных срабатываний.
    info "Проверка сторожа (авто-восстановление)..."
    cat > /usr/local/bin/proxy-panel-watchdog.sh <<'WATCHDOG'
#!/usr/bin/env bash
# Сторож панели: раз в ~2 минуты (cron.d) проверяет здоровье и при реальном
# сбое восстанавливает. Запускается root'ом. Команды переопределяемы env
# (для тестов). Не трогает ничего, если всё в порядке.
set -uo pipefail

SYSTEMCTL="${WD_SYSTEMCTL:-systemctl}"
CURL="${WD_CURL:-curl}"
STATE="${WD_STATE:-/var/lib/proxy-panel/watchdog.state}"
ENV_FILE="${WD_ENV_FILE:-/opt/proxy-panel/instance/.env}"
LOG="${WD_LOG:-/var/log/proxy-panel-watchdog.log}"
COOLDOWN="${WD_COOLDOWN:-300}"
HEALTH_URL="http://127.0.0.1:5000/api/system/health"
CADDY_CFG_URL="http://127.0.0.1:2019/config/"

log(){ echo "$(date -Is) $*" >> "$LOG" 2>/dev/null || true; command -v logger >/dev/null 2>&1 && logger -t proxy-panel-watchdog "$*" || true; }
mkdir -p "$(dirname "$STATE")" 2>/dev/null || true

now=$(date +%s)
last=0; [[ -f "$STATE" ]] && last=$(cat "$STATE" 2>/dev/null || echo 0)
cooldown_active(){ (( now - last < COOLDOWN )); }

restart_panel(){  # минимальное восстановление: панель заново пушит конфиг в Caddy
  if cooldown_active; then log "проблема [$1], но cooldown ($(( COOLDOWN-(now-last) ))с) — пропуск"; return 1; fi
  echo "$now" > "$STATE"
  log "ВОССТАНОВЛЕНИЕ [$1]: restart proxy-panel"
  $SYSTEMCTL restart proxy-panel 2>/dev/null || true
  $SYSTEMCTL start proxy-panel-scheduler 2>/dev/null || true
  return 0
}

svc_active(){ $SYSTEMCTL is-active "$1" --quiet 2>/dev/null; }
svc_enabled(){ $SYSTEMCTL is-enabled "$1" --quiet 2>/dev/null; }
panel_healthy(){ $CURL -m 5 -sf "$HEALTH_URL" >/dev/null 2>&1; }

# 1) Включённый сервис не активен → поднять (с перепроверкой на «моргание»).
for svc in xray caddy proxy-panel proxy-panel-scheduler; do
  if svc_enabled "$svc" && ! svc_active "$svc"; then
    sleep 6
    svc_active "$svc" && continue     # само поднялось — это было «моргание»
    if cooldown_active; then log "$svc не активен, но cooldown — пропуск"; exit 0; fi
    echo "$now" > "$STATE"
    log "ВОССТАНОВЛЕНИЕ: сервис $svc не активен → start"
    $SYSTEMCTL start "$svc" 2>/dev/null || true
    exit 0
  fi
done

# 2) Панель не отвечает локально (gunicorn завис) → restart panel.
if ! panel_healthy; then
  sleep 8
  panel_healthy && exit 0            # транзиентно — игнор
  restart_panel "панель не отвечает /health"; exit 0
fi

# 3) HTTPS-режим, но Caddy потерял runtime-конфиг (нет https-routes) → re-push.
https_on="false"
[[ -f "$ENV_FILE" ]] && grep -qi '^HTTPS_ENABLED=true' "$ENV_FILE" && https_on="true"
if [[ "$https_on" == "true" ]]; then
  cfg=$($CURL -m 5 -s "$CADDY_CFG_URL" 2>/dev/null || echo "")
  if [[ -n "$cfg" ]]; then
    routes="?"
    if command -v jq >/dev/null 2>&1; then
      routes=$(echo "$cfg" | jq -r '((.apps.http.servers.https.routes)//[])|length' 2>/dev/null || echo "?")
    else
      echo "$cfg" | grep -q '"routes"' && routes=1 || routes=0
    fi
    if [[ "$routes" == "0" ]]; then
      sleep 6
      cfg2=$($CURL -m 5 -s "$CADDY_CFG_URL" 2>/dev/null || echo "")
      echo "$cfg2" | grep -q '"routes"' && exit 0   # появилось — игнор
      restart_panel "Caddy без https-routes (потерян конфиг)"; exit 0
    fi
  fi
fi
exit 0
WATCHDOG
    chmod 755 /usr/local/bin/proxy-panel-watchdog.sh
    chown root:root /usr/local/bin/proxy-panel-watchdog.sh

    cat > /etc/cron.d/proxy-panel-watchdog <<'EOF'
# Сторож панели: авто-восстановление при сбоях. Каждые 2 минуты, от root.
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
*/2 * * * * root /usr/local/bin/proxy-panel-watchdog.sh >/dev/null 2>&1
EOF
    chmod 644 /etc/cron.d/proxy-panel-watchdog
    chown root:root /etc/cron.d/proxy-panel-watchdog
    info "  ✓ сторож готов"
}

ensure_panel_workers() {
    # Поднимает gunicorn с 1 до 2 воркеров у уже установленных панелей,
    # чтобы запросы не стояли в очереди (фикс «затупов»). Идемпотентно:
    # если уже 2+ воркеров или строка не найдена — ничего не делает.
    local unit="/etc/systemd/system/proxy-panel.service"
    [[ -f "${unit}" ]] || return 0
    if grep -q -- "--workers 1 " "${unit}"; then
        info "Поднимаю gunicorn до 2 воркеров (фикс отзывчивости панели)..."
        sed -i 's/--workers 1 /--workers 2 /' "${unit}"
        systemctl daemon-reload
    fi
}

ensure_scheduler_unit() {
    if [[ -f /etc/systemd/system/proxy-panel-scheduler.service ]]; then
        return 0
    fi
    info "Установка systemd-юнита proxy-panel-scheduler..."
    cat > /etc/systemd/system/proxy-panel-scheduler.service <<EOF
[Unit]
Description=ProxyPanel Background Scheduler
After=network.target proxy-panel.service xray.service caddy.service
Wants=proxy-panel.service

[Service]
User=${PANEL_USER}
WorkingDirectory=${PANEL_DIR}
Environment=HOME=/home/proxypanel
EnvironmentFile=${ENV_FILE}
ExecStart=${PANEL_DIR}/venv/bin/python run.py --scheduler
Restart=on-failure
RestartSec=10s

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable proxy-panel-scheduler
}

# ─────────────────────────────────────────────────────────────
# update_xray — скачивает и заменяет бинарник, не трогает конфиг
# ─────────────────────────────────────────────────────────────
update_xray() {
    info "=== Обновление Xray ==="

    local version_before
    version_before=$(xray version 2>/dev/null | head -1 || echo "не установлен")
    info "Версия до:  ${version_before}"

    # Скрипт сам проверяет архив до остановки сервиса.
    install_xray_updater
    /usr/local/bin/xray-update.sh "${XRAY_VERSION}" \
        || error "Xray не обновлён, прежняя версия продолжает работать."

    local version_after
    version_after=$(xray version 2>/dev/null | head -1 || echo "не определена")
    info "Версия после: ${version_after}"
    info "Xray обновлён. Конфиг (/etc/xray/config.json) не изменён."
    echo ""
}

# ─────────────────────────────────────────────────────────────
# update_caddy — пересобирает Caddy через xcaddy с klzgrad/forwardproxy
#                на ЯВНОМ ТЭГЕ v2.10.0-naive (а не на плавающем @naive)
#                и Caddy v2.10.2 (последний hotfix в 2.10.x line,
#                совместим с плагином). Не трогает конфиги в /etc/caddy/.
# ─────────────────────────────────────────────────────────────
update_caddy() {
    info "=== Обновление Caddy (пересборка с NaiveProxy) ==="
    info "    Caddy ${CADDY_VERSION} + forwardproxy commit ${FORWARDPROXY_VERSION:0:12}"

    # Печатаем, что было раньше — особенно полезно для диагностики при
    # переходе с stage1-13 (Caddy v2.11.3) на stage1-14 (v2.10.2).
    local version_before
    version_before=$(caddy version 2>/dev/null || echo "не установлен")
    info "Версия Caddy до:  ${version_before}"
    if [[ -f /etc/caddy/.naive-build-info ]]; then
        info "Текущая сборка (из /etc/caddy/.naive-build-info):"
        sed 's/^/    /' /etc/caddy/.naive-build-info
    else
        # На stage1-13 этого файла нет — это нормально.
        local fp_before
        fp_before=$(caddy list-modules --versions 2>/dev/null \
                    | awk '/http\.handlers\.forward_proxy/ {print $2}')
        info "Текущий forward_proxy: ${fp_before:-неизвестна} (маркер-файла нет — это сборка ≤ stage1-13)"
    fi

    export PATH="/usr/local/go/bin:$PATH"
    if ! command -v go &>/dev/null; then
        error "Go не найден в PATH. Установите Go ${GO_VERSION} или выполните install.sh."
    fi
    info "Используется: $(go version)"

    info "Установка/обновление xcaddy..."
    GOBIN=/usr/local/bin /usr/local/go/bin/go install \
        github.com/caddyserver/xcaddy/cmd/xcaddy@${XCADDY_VERSION} \
        || error "Не удалось установить xcaddy. Проверьте сеть и доступность proxy.golang.org."

    info "Сборка Caddy ${CADDY_VERSION} с NaiveProxy плагином (commit ${FORWARDPROXY_VERSION:0:12}, 2-5 мин)..."
    local build_dir
    build_dir=$(mktemp -d)
    cd "${build_dir}"

    HOME=/root /usr/local/bin/xcaddy build "${CADDY_VERSION}" \
        --with github.com/caddyserver/forwardproxy=github.com/klzgrad/forwardproxy@${FORWARDPROXY_VERSION} \
        --output "${build_dir}/caddy" \
        || error "Не удалось собрать Caddy ${CADDY_VERSION} с NaiveProxy форком (klzgrad/forwardproxy@${FORWARDPROXY_VERSION})."

    # Сервис останавливаем только на время замены файла, а не на всю сборку.
    info "Остановка сервиса caddy..."
    systemctl stop caddy
    install -m 755 "${build_dir}/caddy" /usr/local/bin/caddy
    cd /root
    rm -rf "${build_dir}"
    setcap cap_net_bind_service=+ep /usr/local/bin/caddy

    info "Запуск сервиса caddy..."
    systemctl start caddy

    local version_after
    version_after=$(caddy version 2>/dev/null || echo "не определена")
    info "Версия Caddy после: ${version_after}"

    # Проверка: модуль forward_proxy должен присутствовать
    if caddy list-modules 2>/dev/null | grep -q "http.handlers.forward_proxy"; then
        info "Модуль http.handlers.forward_proxy на месте."
        local fp_after
        fp_after=$(caddy list-modules --versions 2>/dev/null \
                   | awk '/http\.handlers\.forward_proxy/ {print $2}')
        info "forward_proxy после: ${fp_after:-неизвестна}"
        # Обновляем маркер-файл.
        cat > /etc/caddy/.naive-build-info <<NAIVEINFO
caddy_version=${CADDY_VERSION}
forwardproxy_pin=${FORWARDPROXY_VERSION}
forwardproxy_runtime=${fp_after:-unknown}
go_version=$(go version 2>/dev/null | awk '{print $3}')
built_at=$(date -Iseconds)
NAIVEINFO
        chmod 644 /etc/caddy/.naive-build-info
        chown caddy:caddy /etc/caddy/.naive-build-info 2>/dev/null || true
    else
        warn "В собранном Caddy НЕТ модуля forward_proxy. NaiveProxy работать НЕ будет."
    fi

    info "Caddy обновлён. Конфиги (/etc/caddy/) не изменены."
    echo ""
}

# Сторож (cron, каждые 2 минуты) поднимает остановленную панель. Во время
# обновления это вредно: он запускал её, пока venv ещё собирался, и обновление
# обрывалось на «gunicorn: not found». Отметка времени вперёд понятна и сторожу
# прежних версий: пока она не прошла, он ничего не трогает.
WATCHDOG_STATE="/var/lib/proxy-panel/watchdog.state"

pause_watchdog() {
    mkdir -p "$(dirname "${WATCHDOG_STATE}")"
    # Снимается при любом выходе, в том числе по ошибке: тогда сторож сам
    # поднимет панель. Если обновление убили — отметка истечёт за 20 минут.
    trap 'rm -f "${WATCHDOG_STATE}"' EXIT
    echo "$(( $(date +%s) + 900 ))" > "${WATCHDOG_STATE}"
    # Сторож, запущенный до отметки, её не видел — ждём, пока закончит.
    local i
    for i in {1..30}; do
        pgrep -f /usr/local/bin/proxy-panel-watchdog.sh >/dev/null 2>&1 || break
        sleep 1
    done
    # Он мог записать поверх своё время.
    echo "$(( $(date +%s) + 900 ))" > "${WATCHDOG_STATE}"
}

# Неудачный первый запуск не обрывает обновление: раньше из-за него не
# запускался шедулер.
start_panel_services() {
    local ok=true
    info "Запуск сервиса proxy-panel..."
    if ! systemctl start proxy-panel; then
        warn "Панель не поднялась с первого раза — запускаю ещё раз..."
        sleep 3
        systemctl restart proxy-panel || ok=false
    fi
    info "Запуск шедулера..."
    systemctl start proxy-panel-scheduler \
        || warn "Шедулер не запустился: journalctl -u proxy-panel-scheduler -n 50"
    $ok || error "Файлы обновлены, но панель не запустилась.
Причина будет в выводе: journalctl -u proxy-panel -n 50 --no-pager"
}

# ─────────────────────────────────────────────────────────────
# update_panel — синхронизирует файлы панели, не трогает БД
# ─────────────────────────────────────────────────────────────
update_panel() {
    info "=== Обновление панели ==="

    # Sanity-check: убеждаемся, что update.sh запущен из корня
    # распакованного архива, а не из произвольного места.
    for required in requirements.txt requirements.lock run.py app server/harden.sh; do
        if [[ ! -e "${SCRIPT_DIR}/${required}" ]]; then
            error "В каталоге ${SCRIPT_DIR} отсутствует '${required}'.
Запустите update.sh из корня распакованного архива
(там должны лежать update.sh, run.py, requirements.txt и app/)."
        fi
    done

    # ─────────────────────────────────────────────────────────────
    # PRE-FLIGHT: компилим все .py и парсим все .html у НОВОГО кода
    # ДО того, как остановим сервис и тронем файлы. Так панель
    # никогда не уезжает в "сломан до перезапуска" состояние из-за
    # синтакс-ошибки в каком-то одном файле.
    # ─────────────────────────────────────────────────────────────
    info "Pre-flight: компиляция Python и проверка Jinja..."
    # Python берём системный: venv прежних версий принадлежал панели, и
    # запускать его от root нельзя. Jinja2 ставим во временный venv.
    local pre_dir PY
    pre_dir="$(mktemp -d)"
    python3 -m venv "${pre_dir}/v" \
        && "${pre_dir}/v/bin/pip" install -q --only-binary :all: --require-hashes \
            -r "${SCRIPT_DIR}/requirements.lock" \
        || { rm -rf "${pre_dir}"; error "Не удалось скачать зависимости. Панель не тронута."; }
    PY="${pre_dir}/v/bin/python"

    # py_compile: компилирует все .py в SCRIPT_DIR/app — если синтакс
    # битый, упадёт с понятным сообщением. Не трогает /opt/proxy-panel.
    if ! "${PY}" -m compileall -q "${SCRIPT_DIR}/app" "${SCRIPT_DIR}/run.py"; then
        error "Pre-flight: ошибка компиляции Python в ${SCRIPT_DIR}/app.
Обновление прервано, текущая установка не тронута."
    fi

    # Jinja: парсим каждый шаблон. Sintax errors там не ловятся py_compile'ом.
    if ! "${PY}" - <<PYCHECK
import os, sys
from jinja2 import Environment, FileSystemLoader, exceptions
tdir = "${SCRIPT_DIR}/app/templates"
env = Environment(loader=FileSystemLoader(tdir))
bad = []
for root, _, files in os.walk(tdir):
    for f in files:
        if not f.endswith(".html"):
            continue
        rel = os.path.relpath(os.path.join(root, f), tdir)
        try:
            env.parse(open(os.path.join(root, f)).read())
        except exceptions.TemplateSyntaxError as e:
            bad.append(f"  {rel}: {e}")
if bad:
    print("Jinja syntax errors:\n" + "\n".join(bad), file=sys.stderr)
    sys.exit(1)
PYCHECK
    then
        error "Pre-flight: один или несколько Jinja-шаблонов содержат ошибки.
Обновление прервано, текущая установка не тронута."
    fi
    rm -rf "${pre_dir}"
    info "Pre-flight: код синтаксически валиден."

    # Чистим .pyc-артефакты от compileall, чтобы они не уехали в rsync.
    find "${SCRIPT_DIR}/app" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true

    local version_before="не определена"
    [[ -f "${PANEL_DIR}/VERSION" ]] && version_before=$(cat "${PANEL_DIR}/VERSION")
    info "Версия до:  ${version_before}"

    pause_watchdog
    info "Остановка сервиса proxy-panel..."
    systemctl stop proxy-panel
    systemctl stop proxy-panel-scheduler 2>/dev/null || true

    info "Синхронизация файлов (instance/, venv/ и мусор исключены)..."
    rsync -a \
        --exclude='__pycache__' \
        --exclude='*.pyc' \
        --exclude='*.bak' \
        --exclude='patch_v*.sh' \
        --exclude='instance/' \
        --exclude='venv/' \
        "${SCRIPT_DIR}/" "${PANEL_DIR}/"

    # Defensive-check после rsync
    for required in requirements.txt run.py app/__init__.py; do
        if [[ ! -e "${PANEL_DIR}/${required}" ]]; then
            error "После rsync в ${PANEL_DIR} нет '${required}'. Обновление прервано."
        fi
    done

    # Старые установки без домена слушали 0.0.0.0:5000. Новое умолчание —
    # только 127.0.0.1; чтобы обновление не отрезало владельца, прежний режим
    # записываем явно и предупреждаем.
    if [[ -f "${ENV_FILE}" && ! -L "${ENV_FILE}" ]] \
        && ! grep -q '^GUNICORN_BIND=' "${ENV_FILE}" \
        && ! grep -qi '^HTTPS_ENABLED=true' "${ENV_FILE}"; then
        echo "GUNICORN_BIND=0.0.0.0:5000" >> "${ENV_FILE}"
        warn "Панель открыта по http://IP:5000 без шифрования (как и раньше)."
        warn "Безопаснее: в ${ENV_FILE} поставьте GUNICORN_BIND=127.0.0.1:5000 и"
        warn "заходите через ssh -L 5000:127.0.0.1:5000 root@сервер → http://localhost:5000"
    fi

    # Уверяемся, что /etc/logrotate.d/caddy использует copytruncate, а не
    # postrotate-reload. На старых установках там стоял reload — он по
    # ночам выбивал runtime-конфиг Caddy и панель становилась недоступна
    # по HTTPS. Этот блок — идемпотентный фикс той ошибки для всех уже
    # работающих установок.
    ensure_caddy_logrotate_safe

    # БЕЗОПАСНОСТЬ: снимаем право записи панели в /usr/local/bin и
    # /usr/local/share/xray, если его выдал старый install.sh (эскалация до
    # root через подмену watchdog/sudo-скриптов). Идемпотентно.
    ensure_system_bin_perms

    # Уверяемся, что у proxypanel есть read-only sudo на `ufw status`.
    # Нужно для нового UI-индикатора «порт открыт в UFW или нет»
    # в форме создания/редактирования инбаунда. Идемпотентно.
    ensure_panel_ufw_sudoers

    # Чиним /etc/systemd/system/xray.service — на старых установках
    # там стоял ExecReload=/bin/kill -HUP $MAINPID и Restart=on-failure.
    # Xray не умеет HUP-reload, процесс умирал на любой apply_xray_config
    # и больше не поднимался. См. полный разбор в комментарии функции.
    # Идемпотентно: если файл уже правильный — ничего не делает.
    ensure_xray_service_unit_safe

    info "Обновление Python-зависимостей..."
    find "${PANEL_DIR}/app" -name __pycache__ -type d -prune -exec rm -rf {} +
    if build_panel_venv; then
        "${PANEL_DIR}/venv/bin/python" -m compileall -q "${PANEL_DIR}/app" "${PANEL_DIR}/run.py" || true
    else
        # Прежний venv не запускаем от root: он мог принадлежать панели.
        warn "Зависимости не обновлены (сеть?) — оставлены прежние."
    fi

    ensure_scheduler_unit
    ensure_panel_workers
    ensure_xray_cert_bridge
    ensure_ssh_engine
    ensure_watchdog
    install_perms_unit
    install_xray_updater
    install_backup_cron
    install_egress_guard || true
    harden_code_permissions

    start_panel_services

    local version_after="не определена"
    [[ -f "${PANEL_DIR}/VERSION" ]] && version_after=$(cat "${PANEL_DIR}/VERSION")
    info "Версия после: ${version_after}"
    info "Панель обновлена. База данных (instance/panel.db) не тронута."
    echo ""
}

# ── Диспетчер ─────────────────────────────────────────────────
case "$1" in
    xray)  update_xray ;;
    caddy) update_caddy ;;
    panel) update_panel ;;
    all)   update_xray; update_caddy; update_panel ;;
    *)     usage ;;
esac
