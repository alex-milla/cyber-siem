"""Normalizadores por fuente de logs (Cloudflare ahora; nginx/apache/iis en fases futuras).

Todos deben producir filas con el mismo esquema común de `siem.events`
(ver EVENTS_COLUMNS en ingest/cf_poller.py).
"""
