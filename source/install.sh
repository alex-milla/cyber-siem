#!/usr/bin/env bash
# SIEM-LXC: instalación/actualización en LXC Debian 12 (ejecutar como root).
# Uso: bash install.sh  (se puede lanzar desde cualquier directorio; usa la
# carpeta donde está este script como origen).
set -euo pipefail

APP_DIR="/opt/siem"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="$APP_DIR/venv"

[ "$(id -u)" -eq 0 ] || { echo "ERROR: ejecuta como root (dentro del LXC)"; exit 1; }
[ "$SRC_DIR" != "$APP_DIR" ] || { echo "ERROR: ejecuta install.sh desde el repo, no desde $APP_DIR"; exit 1; }

export DEBIAN_FRONTEND=noninteractive

echo "[1/9] Paquetes base..."
apt-get update
apt-get install -y python3 python3-venv python3-pip git curl ca-certificates gnupg sqlite3 openssl tar \
  libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b libcairo2 libgdk-pixbuf-2.0-0 shared-mime-info fontconfig fonts-dejavu-core

echo "[2/9] ClickHouse (repo oficial)..."
# La clave y el repo son los documentados por ClickHouse (el repo deb no tiene rama lts).
if [ ! -f /usr/share/keyrings/clickhouse-keyring.gpg ]; then
  curl -fsSL 'https://packages.clickhouse.com/rpm/lts/repodata/repomd.xml.key' \
    | gpg --dearmor -o /usr/share/keyrings/clickhouse-keyring.gpg
  chmod 644 /usr/share/keyrings/clickhouse-keyring.gpg
fi
echo "deb [signed-by=/usr/share/keyrings/clickhouse-keyring.gpg] https://packages.clickhouse.com/deb stable main" \
  > /etc/apt/sources.list.d/clickhouse.list
apt-get update
apt-get install -y clickhouse-server clickhouse-client

# Hardening: ClickHouse solo escucha en localhost.
if [ -d /etc/clickhouse-server/config.d ]; then
  cat > /etc/clickhouse-server/config.d/listen-localhost.xml <<'XML'
<clickhouse>
    <listen_host>127.0.0.1</listen_host>
</clickhouse>
XML
fi
systemctl enable clickhouse-server
systemctl restart clickhouse-server

echo "[3/9] Esperando a que ClickHouse responda..."
CH_READY=0
for _ in $(seq 1 30); do
  if clickhouse-client --host 127.0.0.1 --query "SELECT 1" >/dev/null 2>&1; then
    CH_READY=1
    break
  fi
  sleep 2
done
if [ "$CH_READY" -ne 1 ]; then
  echo "ERROR: ClickHouse no responde en 127.0.0.1:8123"
  journalctl -u clickhouse-server -n 30 --no-pager || true
  exit 1
fi

echo "[4/9] Copiando proyecto a $APP_DIR..."
mkdir -p "$APP_DIR/data"
# Se copia todo menos .env (se preserva el del destino), datos, venv y cachés.
tar -C "$SRC_DIR" \
  --exclude='./.env' --exclude='./.venv' --exclude='./venv' --exclude='./data' \
  --exclude='./.scratch' --exclude='./.pytest_cache' --exclude='./.git' \
  --exclude='__pycache__' --exclude='*.pyc' \
  -cf - . | tar -C "$APP_DIR" -xf -

echo "[5/9] Entorno Python..."
python3 -m venv "$VENV"
"$VENV/bin/pip" install --quiet --upgrade pip
"$VENV/bin/pip" install --quiet -r "$APP_DIR/requirements.txt"

echo "[6/9] Secretos (.env)..."
if [ ! -f "$APP_DIR/.env" ]; then
  cp "$APP_DIR/.env.example" "$APP_DIR/.env"
  echo "  .env creado desde .env.example: edita CF_API_TOKEN antes de usar el poller."
fi

set_env_value() {  # set_env_value KEY VALUE FILE
  local key="$1" value="$2" file="$3"
  if grep -q "^${key}=" "$file"; then
    sed -i "s|^${key}=.*|${key}=${value}|" "$file"
  else
    echo "${key}=${value}" >> "$file"
  fi
}

env_value() {  # env_value KEY FILE -> valor actual ('' si no está)
  grep -E "^$1=" "$2" | tail -n1 | cut -d= -f2- || true
}

if [ "$(env_value APP_SECRET_KEY "$APP_DIR/.env")" = "change_me" ] || [ -z "$(env_value APP_SECRET_KEY "$APP_DIR/.env")" ]; then
  set_env_value APP_SECRET_KEY "$(openssl rand -hex 32)" "$APP_DIR/.env"
  echo "  APP_SECRET_KEY generado."
fi
CH_USER_VAL="$(env_value CH_USER "$APP_DIR/.env")"
CH_USER_VAL="${CH_USER_VAL:-siem}"
CHPASS="$(env_value CH_PASSWORD "$APP_DIR/.env")"
if [ "$CHPASS" = "change_me" ] || [ -z "$CHPASS" ]; then
  CHPASS="$(openssl rand -hex 24)"
  set_env_value CH_PASSWORD "$CHPASS" "$APP_DIR/.env"
  echo "  CH_PASSWORD generado (está en $APP_DIR/.env)."
fi
chmod 600 "$APP_DIR/.env"

echo "[7/9] ClickHouse: usuario y esquema..."
clickhouse-client --host 127.0.0.1 --query "CREATE USER IF NOT EXISTS ${CH_USER_VAL} IDENTIFIED BY '${CHPASS}'"
clickhouse-client --host 127.0.0.1 --query "ALTER USER ${CH_USER_VAL} IDENTIFIED BY '${CHPASS}'"
clickhouse-client --host 127.0.0.1 --query "GRANT ALL ON siem.* TO ${CH_USER_VAL}"
clickhouse-client --host 127.0.0.1 --queries-file "$APP_DIR/sql/init_clickhouse.sql"

echo "[8/9] Servicios systemd..."
for unit_file in "$APP_DIR"/deploy/*.service "$APP_DIR"/deploy/*.timer; do
  if [ -e "$unit_file" ]; then
    unit="$(basename "$unit_file")"
    sed "s|__APP_DIR__|$APP_DIR|g" "$unit_file" > "/etc/systemd/system/$unit"
  fi
done
systemctl daemon-reload

UNITS_ENABLE=()
for unit_file in "$APP_DIR"/deploy/*.timer; do
  if [ -e "$unit_file" ]; then
    UNITS_ENABLE+=("$(basename "$unit_file")")
  fi
done
if [ -f "$APP_DIR/deploy/siem-web.service" ]; then
  UNITS_ENABLE+=("siem-web.service")
fi
if [ "${#UNITS_ENABLE[@]}" -gt 0 ]; then
  systemctl enable --now "${UNITS_ENABLE[@]}"
fi

echo "[9/9] Primera pasada del poller..."
if systemctl start siem-poller.service; then
  echo "  poller OK"
else
  echo "  AVISO: la primera pasada del poller ha fallado; revisa el log:"
  journalctl -u siem-poller -n 30 --no-pager || true
fi

echo
echo "Instalación completada."
echo "  1) Edita $APP_DIR/.env y pon CF_API_TOKEN (y los tokens de IA que uses)."
echo "  2) Lanza una pasada: systemctl start siem-poller.service && journalctl -u siem-poller -n 50 --no-pager"
if [ -f "$APP_DIR/app/create_admin.py" ]; then
  echo "  3) Crea el admin: $VENV/bin/python $APP_DIR/app/create_admin.py"
fi
if [ -f "$APP_DIR/deploy/siem-web.service" ]; then
  echo "  Consola: http://<ip-del-lxc>:8000"
fi
