# cyber-siem

Mini SIEM self-hosted para vigilar los eventos de firewall y el tráfico de varios dominios de Cloudflare (multi-tenant), con detección de campañas, análisis asistido por IA e informes.

> Estado actual: **v0.0.0.10** — fases 1 (ingesta), 2 (consola v1 + actualizador), 3 (detección), 4 (IA: análisis de campañas, triaje automático y consultas ad-hoc), 5 (informes semanales MD/HTML/PDF con resumen IA) y 6 (hardening) implementadas, con **panel Admin → IA / APIs** (perfiles con clave cifrada, todos los proveedores soportados, ventana de contexto, pipeline y trabajos en segundo plano), **Admin → Ajustes** (poller cada hora por defecto y parámetros editables) y **agentes pequeños de campaña** (extracción de indicadores por trozos, OSINT con `web_search` de Unsloth, informe ampliado, chat append-only y guardado manual de IoCs), con normalización tolerante de JSON, reintento de reparación y visibilidad de fallos intermedios para modelos locales pequeños. Interfaz **estilo OPNsense** con menú lateral colapsable, temas claro y oscuro y gzip. Queda la validación con infraestructura real en el LXC.

## Estructura

```text
source/
  install.sh             # instalación/actualización en LXC Debian 12 (root)
  VERSION                # versión instalada (p. ej. 0.0.0.10)
  config/config.yaml     # general / tenancy / cloudflare / detection (whitelist)
  config/ai.yaml         # proveedores IA (OpenAI-compatible) y cadenas por tarea
  config/rules/          # reglas YAML de detección (brute-force.yaml, scanner-patterns.yaml)
  sql/init_clickhouse.sql
  ingest/cf_poller.py    # poller Cloudflare -> ClickHouse
  detection/             # motor de reglas (engine.py), feeds IoC (feeds.py), correlación/contexto (correlation.py)
  ai/                    # capa IA: schemas.py, client.py (transporte multi-proveedor + server tools Unsloth), transport.py,
                         #   crypto.py (AES-256-GCM), registry.py (perfiles/tareas en BD, window_fit, pipeline, cerrojo, telemetría),
                         #   jobs.py (cola en segundo plano), sanitizer.py, router.py (tareas y prompts),
                         #   chunker.py (troceado por ventana), agents.py (extractor, OSINT web_search, analista y chat)
  reports/               # informe semanal: weekly.py (datos, MD/HTML/PDF) y templates/weekly.{md,html}.j2; salida en reports/out/ (ignorada por git)
  app/                   # consola web FastAPI (Jinja2 + HTMX + ECharts, vendorizados) + actualizador
  deploy/                # unidades systemd (siem-web, siem-poller, siem-detect, siem-triage, siem-report, siem-backup, siem-update)
  tests/                 # pytest (sin red ni systemd reales)
```

## Qué hace

- **Ingesta (`ingest/cf_poller.py`)**: sincroniza zonas y tenants en SQLite, descarga eventos de firewall de Cloudflare por zona (`firewallEventsAdaptive`, paginado y con dedupe por `rayName`), los normaliza e inserta en ClickHouse (`siem.events`); recalcula `siem.daily_stats` con las peticiones de `httpRequestsAdaptiveGroups`. Checkpoint y solape para no perder ni duplicar eventos.
- **Interfaz (v0.0.0.8, estilo OPNsense)**: menú **lateral izquierdo** agrupado (Monitorización / Operación / Administración) con iconos SVG inline, **colapsable a rail de iconos** en escritorio (estado en `localStorage`) y off-canvas en móvil; los grupos con más de una opción se pliegan/despliegan. **Temas claro y oscuro** seleccionables desde la barra superior (cookie `siem_theme`, renderizado en servidor sin parpadeo; el gráfico del dashboard se recolorea al cambiar). Sin frameworks ni recursos externos: CSS propio, `htmx.min.js` solo en Eventos, `echarts.min.js` solo en Dashboard y `GZipMiddleware` de Starlette comprimiendo HTML/CSS/JS.
- **Consola (`app/`)**: login con cookie firmada y contraseñas bcrypt; roles `admin` / `analyst` / `client` con aislamiento estricto por tenant; dashboard con KPIs, gráfico de los últimos 14 días y tarjeta de ocupación de disco (admin); explorador de eventos con filtros (incluido dominio), HTMX y paginación, mostrando en cada fila el dominio con color propio y el tenant propietario; campañas (listado, detalle, cambio de estado); CRUD de IoCs; gestión de usuarios; página **Sistema** (`/admin/system`) con el desglose de disco del LXC (sistema de ficheros, SQLite, tablas de ClickHouse, logs y tamaño de la app).
- **Detección (`detection/`)**: reglas YAML estilo Sigma simplificado evaluadas **en SQL sobre ClickHouse** (ventanas por `toStartOfInterval`, `group_by`, `min_events`, whitelist de infraestructura propia en `config.yaml`); feeds públicos de IoC (TweetFeed, OpenPhish, listas de `agentic-attack-detections`: user-agents, IPs y dominios de escáneres agénticos); correlación determinista en campañas (misma zona, ventana ≤24 h, misma IP/ASN/patrón) con dedupe entre pasadas; `build_campaign_context()` genera el JSON de contexto de cada campaña (top ASNs, paths, UAs, acciones WAF, países, IoCs coincidentes, mismas IPs en otras zonas del tenant), que se muestra en el detalle de campaña. Servicio diario `siem-detect.service` a las 06:00 (`siem-detect.timer`).
- **Panel Admin → IA / APIs (`/admin/ai`, solo admin)**: gestión de **perfiles de proveedor** (todos los del documento: `custom`/local OpenAI-compatible, `openai`, `mistral`, `gemini`, `nvidia`, `meta`, `anthropic`, `azure`, `ollama` nativo y `ollama_cloud`) con Base URL, modelo/deployment, `max_tokens`, `context_tokens` (0 = autodetectar), `timeout`, **Búsqueda web en servidor** (flag `web_search`: envía `enable_tools`/`enabled_tools: ["web_search"]`/`permission_mode: "off"` solo a ese perfil local; requiere token de Unsloth con permiso de herramientas) y **clave API guardada cifrada (AES-256-GCM derivada de `APP_SECRET_KEY`, nunca se muestra)**; botones **Probar** (ping corto), **Listar modelos** (`/v1/models`, `/models`, `/api/tags`, con sugerido y ventana publicada) y **Detectar ventana** (`/props` de llama.cpp o ventana conocida). **Cadenas por tarea** (orden de fallback, temperatura, `think`), trabajos recientes y telemetría de llamadas. La primera vez importa `config/ai.yaml` (y las claves de `.env` cifradas); luego manda la BD y el actualizador ya no pisa `ai.yaml` ni las reglas existentes.
- **Motor IA v2 (`ai/client.py`, `ai/transport.py`, `ai/registry.py`)**: Base URL normalizada, `stream:false`, `max_tokens` efectivo, reintento único ante 502/503/504, payload adaptable ante 400/422, razonamiento desactivado por defecto para locales (`chat_template_kwargs`, `/no_think`, limpieza de `<think>`, reintento con más presupuesto si la salida queda vacía), errores accionables (fin de contexto con cifras, modelo no encontrado, 503 cargando, 401/403, 429, 404…), **presupuesto de ventana** (`window_fit`: reserva ~40 % a la salida y recorta con aviso) y **pipeline map-reduce** en tareas de texto cuando el contexto no cabe en modelos locales pequeños. **Cerrojo global** (`llm_lock`) para no saturar la GPU entre web, timers y CLI, y telemetría por llamada en `llm_call_log`.
- **Trabajos IA en segundo plano**: «Analizar con IA», «Consultas IA» y `/api/ai/...` encolan un `llm_job` (`202`/redirección con `job=<id>`) y la página hace polling a `/api/ai/jobs/{id}` (fase, progreso y partes); se pueden cancelar si aún están en cola (`POST /api/ai/jobs/{id}/cancel`). El worker es único (una GPU) y comparte el cerrojo global con `siem-triage`/`siem-report`.
- **Agentes pequeños de campaña (v0.0.0.9, `ai/agents.py`, `ai/chunker.py`)**: en el detalle de campaña hay botones para ejecutar agentes concretos bajo demanda —**Extraer indicadores** (lee los logs por trozos que caben en la ventana del modelo y fusiona los resultados de forma determinista), **Buscar en campañas conocidas** (OSINT con la herramienta `web_search` de Unsloth Desktop, solo en perfiles locales marcados; devuelve hallazgos con URL/fecha/confianza) y **Generar informe**— además del pipeline completo **Analizar con IA** (evidencia → extracción → OSINT → informe). La evidencia (`build_campaign_evidence`) sale de los logs: agregados con conteos, muestra de eventos crudos, timeline e historial de indicadores del mismo tenant; el contexto se trocea siempre por presupuesto de tokens (ventana detectada por `/props` o conservadora de 8192 si es desconocida, nunca ventanas cloud para locales) y se reduce de forma determinista si no cabe. El informe ampliado (`CampaignAnalysis` compatible) incluye indicadores estructurados, evidencia observada, MITRE con justificación, campañas conocidas/OSINT, IoCs candidatos, ideas de hunting y limitaciones. Los IoCs candidatos se muestran en pantalla y solo se guardan en `ioc` (fuente `ai`) con el botón manual **Guardar IoC**. El **chat de ampliación** (`campaign_chat_message`, append-only) responde en segundo plano con progreso usando el informe, artefactos, historial y logs relevantes recuperados de ClickHouse; si una respuesta contradice o matiza algo anterior se añade como mensaje nuevo con aviso «Corrección/Matiz» sin modificar el informe ni los mensajes previos. Para modelos locales pequeños (v0.0.0.10): extracción JSON tolerante (varias posiciones, comas finales, vallas, listas envueltas), esquemas que normalizan campos devueltos como string/lista/dict (p. ej. `framework_similarity`), **un reintento correctivo** cuando la respuesta no es JSON válido o no valida, y artefactos `error`/OSINT `skipped` con el motivo real visibles en la UI cuando un agente intermedio falla.
- **Análisis con IA (`ai/`, `/api/ai/campaigns/{id}/analyze`)**: botón **Analizar con IA** en Campañas y en el detalle (admin/analyst). Construye el contexto de la campaña, lo envía a la cadena de proveedores OpenAI-compatible de `config/ai.yaml` (Unsloth local → Mistral público como fallback; los proveedores públicos reciben las IPs enmascaradas), valida la respuesta con Pydantic (`verdict`, `confidence`, `campaign_type`, `framework_similarity`, `mitre_attack`, `severity`, `narrative`, `recommended_actions`, `false_positive_risk`) y guarda el `AiAnalysis`; la campaña pasa de `new` a `analyzed`. CLI: `python -m ai.router --analyze CMP_ID`.
- **Triaje diario IA (`triage_diario`)**: `siem-triage.timer` (06:15, tras la detección) ejecuta `python -m ai.router --triage --save`: prioriza las campañas `new` (P1–P5 + resumen de una línea), lo guarda en `campaign.triage_priority/triage_one_liner/triaged_at` y se muestra como badge en Campañas y en el detalle.
- **Consultas ad-hoc en lenguaje natural (`/consultas`, `/api/ai/ask`)**: cualquier usuario autenticado pregunta en español sobre los datos de **su ámbito** (últimos 7 días: agregados por dominio, top IPs/ASN/paths/UA, acciones WAF, países, campañas recientes con triaje/análisis e IoCs). La IA (`consulta_adhoc`, local por defecto; IPs enmascaradas si el proveedor es público) responde solo con ese resumen en Markdown seguro y la consulta queda en el historial del usuario (`aiquery`).
- **Informes semanales (`reports/weekly.py`, `/reports`)**: agrega la semana por dominio (peticiones, bloqueos, IPs únicas, eventos firewall y top IPs/ASN/paths desde ClickHouse), lista las campañas confirmadas con su último análisis IA y genera **Markdown + HTML imprimible + PDF** (weasyprint; si no está disponible, avisa y genera MD/HTML). Incluye un **Resumen ejecutivo (IA)** (`resumen_informe`, proveedores locales `orin` → `unsloth-local`); si la IA no está disponible el informe se genera igual indicando «sin resumen IA» (se puede desactivar con `reports.ai_summary: false`, `SIEM_REPORTS_AI=0` o `--no-ai`). Se guarda en `reports/out/` y se descarga desde la consola (`/reports`, con formulario de fechas; por defecto la última semana completa). El ámbito multi-tenant se respeta: admin sin filtros genera el informe global; analyst/client o admin con tenant/dominio filtrado generan informes con sufijo hash de sus zonas, y unos no ven ni descargan los de otros. Timer semanal `siem-report.timer` (lunes 06:30) que genera el informe global; CLI `python -m reports.weekly [--start AAAA-MM-DD --end AAAA-MM-DD]`.
- **Panel Admin → Ajustes (`/admin/settings`, solo admin)**: cambia sin SSH los parámetros del **poller** (`poll_interval_min`, `fetch_limit`, `lookback_hours`, `overlap_minutes`, `daily_stats_refresh_days`), la **detección** (`window_hours`, `feeds_enabled`, whitelist `exclude_ips`/`exclude_ua_regex`/`exclude_paths` con validación de IPs y regex) y el **resumen IA del informe** (`ai_summary`), y muestra el estado/próxima ejecución de los timers `siem-*.timer`. Los valores se guardan como *overrides* tipados en SQLite (`app_setting`, migración 4) sobre `config/config.yaml` (el YAML no se toca y el actualizador lo sigue preservando), se aplican en la siguiente pasada y, al guardar el intervalo, la app escribe un drop-in de systemd para `siem-poller.timer` (`siem-poller.timer.d/override.conf`) y ejecuta `daemon-reload` + `restart` (si systemctl falla, guarda el ajuste y avisa). El poller pasa a ejecutarse **cada hora** por defecto (`OnUnitActiveSec=60min`), muy por debajo de los límites de la API de Cloudflare (300 consultas GraphQL / 5 min; los datasets adaptativos retienen 31 días).
- **Actualizaciones desde la consola (`/admin/updates`, solo admin)**: comprueba la última release de GitHub, la descarga en staging, hace **backup** del código y de SQLite en `data/backups/`, instala dependencias si cambian, **valida** el código nuevo con `python -m app.selfcheck` (copia temporal de la BD), sustituye el código conservando `.env`, `data/`, `venv/` y `config/config.yaml`, aplica migraciones (`app/migrations.py`), reinicia `siem-web.service` y comprueba `/healthz`. Si algo falla hace **rollback automático** (código + BD + dependencias). La página permite ver el estado en vivo y el log, y **restaurar** cualquier backup (solo código o código + BD, con copia previa del estado actual). El trabajo lo hace `siem-update.service` (`app/updater.py`), independiente del proceso web.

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
python -m detection.engine --dry-run          # evalúa reglas y muestra campañas sin escribir
python -m detection.engine                    # feeds IoC + reglas + campañas (lo mismo que siem-detect.service)
python -m ai.router --analyze CMP_ID          # análisis IA de una campaña (config/ai.yaml + claves del .env)
python -m ai.router --triage [--save]         # priorización IA de las campañas new (--save persiste en SQLite)
# Los proveedores IA se editan en la consola: admin -> IA / APIs (o la semilla inicial de config/ai.yaml)
python -m reports.weekly                      # informe semanal (última semana completa) en reports/out/
python -m app.backup                          # copia de seguridad diaria de SQLite (data/backups/db/)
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

`install.sh` instala dependencias y ClickHouse, copia el proyecto a `/opt/siem`, crea el venv, genera los secretos que falten en `.env` (permisos 600, nunca los sobreescribe), aplica el esquema, habilita las unidades de `deploy/` (poller con timer cada hora —editable en Admin → Ajustes—, consola web y el servicio del actualizador) y crea el usuario administrador pidiendo usuario/contraseña por consola (si ya existe un admin, no lo modifica; en ejecuciones no interactivas lo omite y avisa). Para añadir otros usuarios o cambiar contraseñas: `/opt/siem/venv/bin/python -m app.create_admin --username admin` (upsert; `--role` y `--tenant` para analyst/client).

**Detección diaria:** el timer `siem-detect.timer` ejecuta `python -m detection.engine` a las 06:00 (feeds IoC + reglas + campañas). Se puede lanzar a mano con `systemctl start siem-detect.service` o `python -m detection.engine --dry-run`. Rellena `detection.whitelist` en `config/config.yaml` con la IP del origin y el UA legítimo de `wp-cron` para que esa infraestructura no cuente en las reglas.

**Actualizaciones posteriores:** desde la consola, como admin, en **Actualizaciones** → «Buscar actualizaciones» → «Actualizar a vX.Y.Z». No hace falta entrar por SSH: el actualizador descarga la última release de GitHub, hace backup, valida, reinicia y revierte solo si algo falla. La primera vez hay que instalar a mano una versión que incluya el actualizador (v0.0.0.3 o superior).

## Seguridad

- Los secretos (`CF_API_TOKEN`, `APP_SECRET_KEY`, `CH_PASSWORD`, claves IA) viven solo en `.env` / variables de entorno; `env/` está ignorado por git y nunca se versiona. `APP_SECRET_KEY` debe tener al menos 16 caracteres (el instalador genera 32 bytes en hex). Las claves API de los proveedores IA se guardan **cifradas con AES-256-GCM** (clave derivada de `APP_SECRET_KEY`) en SQLite y nunca se devuelven al navegador; rotar `APP_SECRET_KEY` obliga a reintroducirlas.
- Sesiones con cookie firmada `HttpOnly; SameSite=Lax` (opcional `COOKIE_SECURE=1` tras HTTPS), contraseñas bcrypt, `next` anti open-redirect, freno de fuerza bruta en el login (5 fallos por IP+usuario → 429 durante 5 min).
- CSRF: `SameSite=Lax` + comprobación de `Origin`/`Sec-Fetch-Site` en todo POST/PUT/PATCH/DELETE (si el navegador manda un origen ajeno se rechaza con 403, también en `/api`).
- Cabeceras: CSP (`script-src 'self' 'unsafe-eval'` por htmx), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Permissions-Policy`, `Cache-Control: no-store` fuera de `/static`.
- Hardening del LXC: unidades systemd con `UMask=0077`; `data/` con permisos 700; `.env` 600; ClickHouse solo en `127.0.0.1` con usuario dedicado `siem`; copia diaria de SQLite (`siem-backup.timer`, 03:30) en `data/backups/db/` con `integrity_check` y retención de 14; escucha de la consola configurable con `WEB_HOST`/`WEB_PORT` en `.env` (por defecto `0.0.0.0:8000`: solo LAN/Tailscale, nunca internet; pon `WEB_HOST=10.0.0.x` para restringir a la IP del LXC).
- Checklist operativa de seguridad (§13 y §16 de la especificación interna) y su estado (hecho en código / pendiente de validar en el LXC) en la documentación interna del proyecto (carpeta local `md/`, no versionada).

## Fases

| Fase | Estado |
|---|---|
| 1. Ingesta | Hecha y verificada contra la API real (dry-run) |
| 2. Consola v1 | Hecha, con actualizador desde la GUI, backups/restauración y página Sistema (91 tests) |
| 3. Detección (reglas, correlación, feeds) | Hecha en `main` (sin release): 36 tests nuevos, 127 en total; pendiente de estrenar en el LXC con ClickHouse real |
| 4. Análisis con IA | Hecha en `main` (sin release): 26 tests nuevos, 153 en total; pendiente de probar contra los proveedores reales (Unsloth/Mistral) en el LXC |
| 5. Informes | Hecha: 13 tests nuevos; PDF con weasyprint pendiente de validar en el LXC |
| 6. Validación / hardening | Hecho en código: CSRF por Origin, throttle de login, `APP_SECRET_KEY` mínima, `Cache-Control: no-store`, `Permissions-Policy`, `UMask=0077`, copia diaria de SQLite (`siem-backup.timer`), `WEB_HOST`/`WEB_PORT` configurables; 6 tests nuevos. Pendiente la validación con infraestructura real (LXC limpio, ClickHouse, proveedores IA, weasyprint, actualizador GUI) |
| IA ampliada (v0.0.0.5) | Consultas ad-hoc (`/consultas`, `/api/ai/ask`), triaje diario automático persistente (`siem-triage.timer` 06:15) y resumen ejecutivo IA del informe semanal; migración 2; 14 tests nuevos (186 en total) |
| IA configurable (v0.0.0.6) | Panel `/admin/ai` (perfiles con clave cifrada, probar/listar modelos/ventana, cadenas por tarea), proveedores del documento (OpenAI-compatible, Anthropic, Azure, Ollama nativo, Meta…), reintentos/adaptación/razonamiento, `window_fit` + pipeline map-reduce, trabajos en segundo plano y telemetría; migración 3; 24 tests nuevos (210 en total) |
| Ajustes y poller horario (v0.0.0.7) | Poller cada hora por defecto (`config.yaml` + `siem-poller.timer`); página `/admin/settings` con overrides en BD (`app_setting`, migración 4), validación, drop-in de systemd para el intervalo y estado de timers; `apply_overrides` en poller, detección e informe; el updater reinicia los timers tras actualizarlos; 10 tests nuevos (220 en total) |
| Interfaz OPNsense (v0.0.0.8) | Menú lateral izquierdo con iconos SVG, rail colapsable y grupos plegables (solo si tienen >1 opción), off-canvas en móvil; temas claro/oscuro con cookie `siem_theme` (sin parpadeo, CSP sin scripts inline); CSS reescrito estilo OPNsense; htmx solo en Eventos; gzip en HTML/CSS/JS; 7 tests nuevos (227 en total) |
| Agentes de campaña y chat (v0.0.0.9) | `ai/chunker.py` + `ai/agents.py`: extractor de indicadores troceado por ventana, correlación local/historial, OSINT con `web_search` de Unsloth (flag por perfil), informe ampliado (`CampaignAnalysis` extendido), botones de agentes sueltos + pipeline, guardado manual de IoCs (fuente `ai`), chat append-only con correcciones/matices en segundo plano; migración 5 (`agent_artifact`, `campaign_chat_message`, `llm_profile.web_search`); 16 tests nuevos (243 en total) |
| Robustez JSON para modelos locales (v0.0.0.10) | `extract_json_block` tolera texto alrededor, vallas, candidatos anidados, comas finales y listas; esquemas normalizan campos string/lista/dict (`framework_similarity` incluido); reintento correctivo único en `registry` para JSON inválido/ValidationError; extractor guarda artefacto `error` y OSINT `skipped` con motivo real; `warnings`/estados en el resultado del job; 5 tests nuevos (248 en total) |
