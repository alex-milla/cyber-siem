-- SIEM-LXC: esquema ClickHouse. Idempotente: se puede ejecutar varias veces.
--
-- Desviaciones respecto al borrador de la especificación (documentadas en md/estado.md):
--   * events.client_ip es String (no IPv4): Cloudflare devuelve clientes IPv4 e IPv6
--     (~6% IPv6 en los datos reales) y una columna IPv4 rechaza las IPv6.
--   * daily_stats usa ReplacingMergeTree(updated_at) en lugar de SummingMergeTree:
--     el poller recalcula (ayer, hoy) en cada pasada y reemplaza la fila completa;
--     las consultas deben leer daily_stats con FINAL.
--   * query_redacted tiene TTL de columna de 30 días (retención decidida); el resto
--     de siem.events conserva el TTL de tabla (90 días por defecto).
--   * siem.http_agg_hourly NO se crea aquí: es opcional y el poller solo la crea si
--     la matriz de campos (--probe-fields) confirma dimensiones útiles.

CREATE DATABASE IF NOT EXISTS siem;

CREATE TABLE IF NOT EXISTS siem.events (
    tenant_id    UInt32,
    zone_id      LowCardinality(String),
    datetime     DateTime64(3, 'UTC'),
    event_type   Enum8('firewall' = 1, 'http' = 2),
    client_ip    String,
    asn          UInt32 DEFAULT 0,
    asn_name     LowCardinality(String) DEFAULT '',
    country      LowCardinality(FixedString(2)) DEFAULT '',
    method       LowCardinality(String) DEFAULT '',
    path         String DEFAULT '',
    user_agent   String DEFAULT '',
    status       UInt16 DEFAULT 0,
    action       LowCardinality(String) DEFAULT '',
    rule_id      LowCardinality(String) DEFAULT '',
    cf_ray       String DEFAULT '',
    ingest_ts    DateTime DEFAULT now(),
    -- Ingesta v2 (aditivo; method y status ya existían y ahora se rellenan)
    host          LowCardinality(String) DEFAULT '',
    query_redacted String DEFAULT '' TTL toDateTime(datetime) + INTERVAL 30 DAY,
    query_hash    String DEFAULT '',
    query_keys    Array(String) DEFAULT [],
    protocol      LowCardinality(String) DEFAULT '',
    scheme        LowCardinality(String) DEFAULT '',
    origin_status UInt16 DEFAULT 0,
    source        LowCardinality(String) DEFAULT '',
    ruleset_id    LowCardinality(String) DEFAULT '',
    rule_description String DEFAULT '',
    referer_host  String DEFAULT '',
    referer_path  String DEFAULT '',
    ip_class      LowCardinality(String) DEFAULT '',
    colo          LowCardinality(String) DEFAULT '',
    sample_interval UInt32 DEFAULT 1,
    kind          LowCardinality(String) DEFAULT '',
    path_template String DEFAULT '',
    path_category LowCardinality(String) DEFAULT '',
    ua_family     LowCardinality(String) DEFAULT '',
    ua_tool       LowCardinality(String) DEFAULT '',
    ip_prefix     String DEFAULT '',
    payload_flags Array(String) DEFAULT [],
    event_hash    String DEFAULT ''
) ENGINE = MergeTree
PARTITION BY toDate(datetime)
ORDER BY (zone_id, tenant_id, datetime, client_ip)
TTL toDateTime(datetime) + INTERVAL 90 DAY;

-- Agregado diario para dashboards rápidos (se lee con FINAL).
--   requests   -> peticiones totales del día (httpRequestsAdaptiveGroups)
--   blocked    -> eventos de firewall con action IN ('block', 'connection_close')
--   unique_ips -> IPs únicas vistas en eventos de firewall del día
--   threats    -> total de eventos de firewall del día
CREATE TABLE IF NOT EXISTS siem.daily_stats (
    day          Date,
    tenant_id    UInt32,
    zone_id      LowCardinality(String),
    requests     UInt64,
    blocked      UInt64,
    unique_ips   UInt64,
    threats      UInt64,
    challenged   UInt64 DEFAULT 0,
    updated_at   DateTime DEFAULT now()
) ENGINE = ReplacingMergeTree(updated_at)
ORDER BY (day, zone_id, tenant_id);
