#!/usr/bin/env bash
# Обновление Xray. Панель вызывает его через sudo: xray-update.sh <version>
#
# БЕЗОПАСНОСТЬ. Скрипт выполняется от root, а вызвать его может процесс
# панели. Поэтому аргументу не доверяем, даже если панель его уже проверила:
#   • версия — строго цифры и точки (иначе «../» увёл бы ссылку в чужой
#     репозиторий на том же github.com);
#   • рабочий каталог — случайный, 0700 (в предсказуемый /tmp/xray-upd можно
#     было заранее подложить свой файл);
#   • нет контрольной суммы или она не сошлась — отказ, старый Xray работает.
set -euo pipefail
umask 077

VERSION="${1:-}"
if [[ ! "${VERSION}" =~ ^[0-9]{1,4}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
    echo "Использование: xray-update.sh <версия>, например 26.3.27"
    exit 1
fi

BIN="${XRAY_BIN_PATH:-/usr/local/bin/xray}"
BASE="https://github.com/XTLS/Xray-core/releases/download/v${VERSION}/Xray-linux-64.zip"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

echo "Скачивание Xray v${VERSION}..."
wget -q -O "${WORK}/xray.zip" "${BASE}" \
    || { echo "Ошибка загрузки архива"; exit 1; }
wget -q -O "${WORK}/xray.zip.dgst" "${BASE}.dgst" \
    || { echo "Не удалось скачать контрольную сумму — обновление отменено"; exit 1; }

EXPECTED="$(sed -n 's/^SHA2-256= *//p' "${WORK}/xray.zip.dgst" | head -1 | tr -d '\r')"
[[ "${EXPECTED}" =~ ^[0-9a-fA-F]{64}$ ]] \
    || { echo "В .dgst нет корректной строки SHA2-256 — обновление отменено"; exit 1; }
echo "${EXPECTED}  ${WORK}/xray.zip" | sha256sum --check --status - \
    || { echo "Проверка SHA-256 не прошла — обновление отменено"; exit 1; }

unzip -q -o "${WORK}/xray.zip" xray -d "${WORK}/new"
[[ -f "${WORK}/new/xray" && ! -L "${WORK}/new/xray" ]] \
    || { echo "В архиве нет файла xray — обновление отменено"; exit 1; }

systemctl stop xray
install -m 755 "${WORK}/new/xray" "${BIN}"
setcap cap_net_bind_service=+ep "${BIN}"
systemctl start xray

echo "Xray обновлён до v${VERSION}"
