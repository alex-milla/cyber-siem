-- SIEM-LXC: esquema ClickHouse. Idempotente: se puede ejecutar varias veces.
--
-- Desviaciones respecto al borrador de la especificación (documentadas en md/estado.md):
--   * events.client_ip es String (no IPv4): Cloudflare devuelve clientes IPv4 e IPv6
--     (~6% IPv6 en los datos reales) y una columna IPv4 rechaza las IPv6.
--   * daily_stats usa ReplacingMergeTree(updated_at) en lugar de SummingMergeTree:
--     el poller recalcula (ayer, hoy) en cada pasada y reemplaza la fila completa;
--     las consultas deben leer daily_stats con FINAL.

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
    ingest_ts    DateTime DEFAULT now()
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
    updated_at   DateTime DEFAULT now()
) ENGINE = ReplacingMergeTree(updated_at)
ORDER BY (day, zone_id, tenant_id);
