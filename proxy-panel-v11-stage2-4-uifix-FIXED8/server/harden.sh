# shellcheck shell=bash
# Общая защитная часть install.sh и update.sh (подключается через source).
# Всё идемпотентно. Ждёт от вызывающего: PANEL_DIR, PANEL_USER, SCRIPT_DIR,
# функции info/warn/error.

# Код и venv — root, панели только instance/. Раньше весь каталог принадлежал
# панели, а update.sh запускал оттуда pip и python ОТ ROOT: взломанная панель
# подменяла их и получала сервер целиком при ближайшем обновлении.
harden_code_permissions() {
    find "${PANEL_DIR}" -mindepth 1 -maxdepth 1 ! -name instance \
        -exec chown -R -h root:root {} +
    # Ссылки пропускаем: chmod по ссылке изменил бы права чужого файла.
    find "${PANEL_DIR}" -mindepth 1 -maxdepth 1 ! -name instance ! -type l \
        -exec chmod -R u+rwX,go+rX,go-w {} +
    chown root:root "${PANEL_DIR}"
    chmod 755 "${PANEL_DIR}"
    mkdir -p "${PANEL_DIR}/instance"
    chown -R -h "${PANEL_USER}:${PANEL_USER}" "${PANEL_DIR}/instance"
    chmod 750 "${PANEL_DIR}/instance"
}

# Собирает venv от root из requirements.lock (версии и хеши зафиксированы).
# Новый venv готовится полностью ДО замены: нет сети — старый цел.
# Результат: ${PANEL_DIR}/venv.
build_panel_venv() {
    local work
    work="$(mktemp -d)"
    python3 -m venv "${work}/dl" || return 1
    "${work}/dl/bin/pip" download -q --only-binary :all: --require-hashes \
        -r "${SCRIPT_DIR}/requirements.lock" -d "${work}/wheels" \
        || { rm -rf "${work}"; return 1; }

    rm -rf "${PANEL_DIR}/venv.old"
    [[ -e "${PANEL_DIR}/venv" ]] && mv "${PANEL_DIR}/venv" "${PANEL_DIR}/venv.old"
    if python3 -m venv "${PANEL_DIR}/venv" \
        && "${PANEL_DIR}/venv/bin/pip" install -q --no-index --find-links "${work}/wheels" \
            --require-hashes -r "${SCRIPT_DIR}/requirements.lock"; then
        rm -rf "${PANEL_DIR}/venv.old" "${work}"
        return 0
    fi
    rm -rf "${PANEL_DIR}/venv" "${work}"
    [[ -e "${PANEL_DIR}/venv.old" ]] && mv "${PANEL_DIR}/venv.old" "${PANEL_DIR}/venv"
    return 1
}

# Права на instance/ чинит отдельная служба БЕЗ EnvironmentFile. Раньше это
# делала строка ExecStartPre=+chown в proxy-panel.service: она выполнялась от
# root, но с переменными из .env, а .env пишет сама панель. Строка LD_PRELOAD=
# в нём означала выполнение чужого кода от root.
install_perms_unit() {
    cat > /etc/systemd/system/proxy-panel-perms.service <<UNIT
[Unit]
Description=ProxyPanel: права на каталог данных
Before=proxy-panel.service proxy-panel-scheduler.service

[Service]
Type=oneshot
ExecStart=/bin/chown -R -h ${PANEL_USER}:${PANEL_USER} ${PANEL_DIR}/instance
UNIT
    local unit="/etc/systemd/system/proxy-panel.service"
    if [[ -f "${unit}" ]]; then
        sed -i '/^ExecStartPre=+/d' "${unit}"
        grep -q '^Wants=proxy-panel-perms.service' "${unit}" \
            || sed -i 's/^After=network.target xray.service caddy.service.*/&\nWants=proxy-panel-perms.service\nAfter=proxy-panel-perms.service/' "${unit}"
        # По умолчанию панель слушает только сам сервер (вход через ssh -L).
        sed -i 's/GUNICORN_BIND:-0\.0\.0\.0:5000/GUNICORN_BIND:-127.0.0.1:5000/' "${unit}"
    fi
    systemctl daemon-reload
}

# /etc/xray: липкий бит. Панель и Xray могут менять только СВОИ файлы и не
# могут подменить каталог certs, куда root копирует сертификаты.
harden_xray_dir() {
    [[ -d /etc/xray ]] || return 0
    # Панель входит в группу xray: читает журналы и пишет config.json.
    usermod -aG xray "${PANEL_USER}"
    chown root:xray /etc/xray
    chmod 1770 /etc/xray
    if [[ -f /etc/xray/config.json && ! -L /etc/xray/config.json ]]; then
        chown -h "${PANEL_USER}:xray" /etc/xray/config.json
        chmod 640 /etc/xray/config.json
    fi
    if [[ -L /etc/xray/certs ]]; then
        warn "/etc/xray/certs оказался ссылкой — удаляю"
        rm -f /etc/xray/certs
    fi
    mkdir -p /etc/xray/certs
    chown -R -h root:xray /etc/xray/certs
    chmod 750 /etc/xray/certs
}

# Запрет клиентам VPN ходить на внутренние службы сервера.
install_egress_guard() {
    if [[ ! -x /usr/sbin/nft ]]; then
        apt-get install -y -qq nftables || true
    fi
    if [[ ! -x /usr/sbin/nft ]]; then
        warn "nft не установлен — ВНУТРЕННИЕ СЛУЖБЫ НЕ ЗАЩИЩЕНЫ от клиентов VPN"
        return 1
    fi
    getent group cocssh >/dev/null || groupadd --system cocssh
    mkdir -p /etc/coc
    install -m 644 -o root -g root "${SCRIPT_DIR}/server/coc-guard.nft" /etc/coc/coc-guard.nft
    cat > /etc/systemd/system/coc-guard.service <<'UNIT'
[Unit]
Description=Codex of Connect: защита внутренних служб от клиентов VPN
After=local-fs.target nftables.service ufw.service
Before=xray.service caddy.service proxy-panel.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/coc/coc-guard.nft
ExecReload=/usr/sbin/nft -f /etc/coc/coc-guard.nft

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable coc-guard.service >/dev/null 2>&1 || true
    if /usr/sbin/nft -c -f /etc/coc/coc-guard.nft && systemctl restart coc-guard.service; then
        info "Внутренние службы закрыты от клиентов VPN"
    else
        warn "Правила coc-guard не загрузились — ВНУТРЕННИЕ СЛУЖБЫ НЕ ЗАЩИЩЕНЫ. Проверьте: journalctl -u coc-guard"
        return 1
    fi
}

install_xray_updater() {
    install -m 755 -o root -g root "${SCRIPT_DIR}/server/xray-update.sh" /usr/local/bin/xray-update.sh
}

install_backup_cron() {
    install -m 755 -o root -g root \
        "${SCRIPT_DIR}/server/proxy-panel-backup.sh" /usr/local/bin/proxy-panel-backup.sh
    cat > /etc/cron.daily/proxy-panel-backup <<CRON
#!/bin/bash
exec /usr/sbin/runuser -u ${PANEL_USER} -- /usr/local/bin/proxy-panel-backup.sh
CRON
    chmod 755 /etc/cron.daily/proxy-panel-backup
}
