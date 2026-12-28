#!/usr/bin/env bash
# Ежедневная копия базы панели. Запускается ОТ ИМЕНИ proxypanel, а не root:
# каталог копий принадлежит панели, и root, пишущий туда, мог бы по
# подложенной ссылке перезаписать любой файл системы.
#
# Копии лежат на этом же сервере и спасают от ошибок, но не от потери
# сервера: файл из «Резервная копия → Экспорт» храните отдельно.
set -euo pipefail
umask 077

DB="${PP_DB:-/opt/proxy-panel/instance/panel.db}"
DIR="${PP_BACKUP_DIR:-/opt/proxy-panel/instance/backups}"
KEEP=7

[[ -f "${DB}" ]] || exit 0
mkdir -p "${DIR}"
sqlite3 "${DB}" ".backup '${DIR}/.new.db'"
mv -f "${DIR}/.new.db" "${DIR}/panel-$(date +%Y%m%d).db"

# Имена содержат дату, поэтому обычная сортировка = сортировка по времени.
mapfile -t old < <(find "${DIR}" -maxdepth 1 -type f -name 'panel-*.db' | sort -r | tail -n +$((KEEP + 1)))
for f in "${old[@]}"; do rm -f -- "${f}"; done
