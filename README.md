# cyber-siem

Mini SIEM self-hosted para vigilar los eventos de firewall y el tráfico de varios dominios de Cloudflare (multi-tenant), con detección de campañas, análisis asistido por IA e informes.

> Estado actual: **v0.0.0.2** — fases 1 (ingesta) y 2 (consola v1) implementadas. Detección, IA e informes llegan en fases posteriores (ver `md/estado.md`).

## Estructura

```text
md/
  siem-lxc-especificación-completa-del-proyecto.md   # especificación
  estado.md                                          # estado y decisiones del proyecto
source/
  install.sh             # instalación/actualización en LXC Debian 12 (root)
  config/config.yaml     # general / tenancy / cloudflare
  sql/init_clickhouse.sql
  ingest/cf_poller.py    # poller Cloudflare -> ClickHouse
  app/                   # consola web FastAPI (Jinja2 + HTMX + ECharts, vendorizados)
  deploy/                # unidades systemd (siem-web.service, siem-poller.{service,timer})
  tests/                 # pytest (sin red ni BD reales)
```

## Qué hace

- **Ingesta (`ingest/cf_poller.py`)**: sincroniza zonas y tenants en SQLite, descarga eventos de firewall de Cloudflare por zona (`firewallEventsAdaptive`, paginado y con dedupe por `rayName`), los normaliza e inserta en ClickHouse (`siem.events`); recalcula `siem.daily_stats` con las peticiones de `httpRequestsAdaptiveGroups`. Checkpoint y solape para no perder ni duplicar eventos.
- **Consola (`app/`)**: login con cookie firmada y contraseñas bcrypt; roles `admin` / `analyst` / `client` con aislamiento estricto por tenant; dashboard con KPIs, gráfico de los últimos 14 días y tarjeta de ocupación de disco (admin); explorador de eventos con filtros (incluido dominio), HTMX y paginación, mostrando en cada fila el dominio con color propio y el tenant propietario; campañas (listado, detalle, cambio de estado); CRUD de IoCs; gestión de usuarios; página **Sistema** (`/admin/system`) con el desglose de disco del LXC (sistema de ficheros, SQLite, tablas de ClickHouse, logs y tamaño de la app).

## Inicio rápido (desarrollo)

Requisitos: Python 3.11+, un ClickHouse accesible y el esquema de `source/sql/init_clickhouse.sql` aplicado.

```bash
cd source
python -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt
cp .env.example .env      # rellena CF_API_TOKEN y APP_SECRET_KEY
```

Comandos (desde `source/`):

```bash
python -m ingest.cf_poller --dry-run          # prueba de lectura contra Cloudflare
python -m ingest.cf_poller                    # una pasada real de ingesta
python -m app.create_admin --username admin   # crea/actualiza usuario (pide contraseña)
uvicorn app.main:app --host 0.0.0.0 --port 8000
python -m pytest -q
```

## Despliegue en LXC (Debian 12, root)

```bash
bash install.sh
# Durante la instalación (paso 9/10) pide el usuario administrador y su contraseña (dos veces, sin eco).
nano /opt/siem/.env                              # CF_API_TOKEN
systemctl start siem-poller.service
# Consola: http://<ip-del-lxc>:8000  (solo LAN/Tailscale; no exponer el puerto 8000 a internet)
```

`install.sh` instala dependencias y ClickHouse, copia el proyecto a `/opt/siem`, crea el venv, genera los secretos que falten en `.env` (permisos 600, nunca los sobreescribe), aplica el esquema, habilita las unidades de `deploy/` (poller con timer cada 15 min y consola web) y crea el usuario administrador pidiendo usuario/contraseña por consola (si ya existe un admin, no lo modifica; en ejecuciones no interactivas lo omite y avisa). Para añadir otros usuarios o cambiar contraseñas: `/opt/siem/venv/bin/python -m app.create_admin --username admin` (upsert; `--role` y `--tenant` para analyst/client).

## Seguridad

- Los secretos (`CF_API_TOKEN`, `APP_SECRET_KEY`, `CH_PASSWORD`) viven solo en `.env` / variables de entorno; `env/` está ignorado por git y nunca se versiona.
- La consola incluye cabeceras de seguridad (CSP, `X-Frame-Options: DENY`, `nosniff`), protección anti open-redirect en el login y validación de todas las entradas. Ver límites conocidos (CSRF por `SameSite=Lax`, sin HTTPS propio) en `md/estado.md`.

## Fases

| Fase | Estado |
|---|---|
| 1. Ingesta | Hecha y verificada contra la API real (dry-run) |
| 2. Consola v1 | Hecha (62 tests) |
| 3. Detección (reglas, correlación, feeds) | Pendiente |
| 4. Análisis con IA | Pendiente |
| 5. Informes | Pendiente |
| 6. Validación / hardening | Pendiente |
