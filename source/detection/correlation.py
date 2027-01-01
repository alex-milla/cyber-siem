"""Correlación determinista de detecciones en campañas y contexto para la IA.

- `correlate(detections)`: agrupa detecciones de la misma zona con ventanas a
  <= 24 h que comparten IP, ASN (no nulo) o la misma regla/patrón.
- `run_detection(...)`: evalúa reglas (engine) + correlaciona + persiste
  campañas nuevas (dedupe por `dedupe_key`, idempotente entre pasadas).
- `build_campaign_context(campaign_id)`: devuelve el JSON de contexto que
  consumirá la capa IA (top ASNs, paths, UAs, acciones WAF, geo, IoCs...).
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from collections import OrderedDict
from datetime import datetime, timedelta
from typing import Any

from sqlmodel import Session, select

from app.db import get_clickhouse_client, get_sqlite_session
from app.models import Campaign, Ioc, Tenant, Zone
from app.timeutils import ch_param, ensure_utc, iso_z, utcnow
from detection import engine

logger = logging.getLogger("siem.detect.correlation")

CORRELATION_WINDOW_HOURS = 24
CONTEXT_MAX_IPS = 5000
MAX_IOC_MATCHES = 20
MAX_UA_PATHS = 20
IOC_PREFIX = {"ip": "ip", "asn": "asn", "user_agent": "ua", "path_pattern": "path", "domain": "domain"}
# Máximo de puntos del timeline de una campaña; el bucket (minuto/hora/día) se
# adapta a la ventana para cubrir SIEMPRE la campaña completa (v0.0.0.18).
TIMELINE_MAX_POINTS = 240


# --------------------------------------------------------------------------- correlación pura


def _share_pivot(a: engine.Detection, b: engine.Detection) -> bool:
    ga, gb = a.group_values, b.group_values
    ip_a, ip_b = ga.get("client_ip"), gb.get("client_ip")
    if ip_a and ip_b and ip_a == ip_b:
        return True
    asn_a, asn_b = ga.get("asn"), gb.get("asn")
    if asn_a and asn_b and str(asn_a) == str(asn_b) and str(asn_a) != "0":
        return True
    # Mismo patrón (misma regla) en el mismo dominio dentro de la ventana
    return a.rule_id == b.rule_id


def _dedupe_key(detections: list[engine.Detection]) -> str:
    """Clave estable: mismas detecciones (regla+grupo+bucket) -> misma campaña."""
    items = sorted(
        (
            d.rule_id,
            d.zone_id,
            json.dumps(d.group_values, sort_keys=True, ensure_ascii=False, default=str),
            iso_z(d.bucket),
        )
        for d in detections
    )
    payload = json.dumps(items, ensure_ascii=False).encode("utf-8")
    return hashlib.sha1(payload).hexdigest()


def correlate(
    detections: list[engine.Detection], *, window_hours: float = CORRELATION_WINDOW_HOURS
) -> list[dict[str, Any]]:
    """Agrupa detecciones en clusters (futuras campañas). Función pura y determinista."""
    n = len(detections)
    if n == 0:
        return []
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    max_gap = timedelta(hours=window_hours)
    for i in range(n):
        a = detections[i]
        for j in range(i + 1, n):
            b = detections[j]
            if a.zone_id != b.zone_id:
                continue
            # Separación entre las ventanas [first_seen, last_seen]
            gap = max(a.first_seen, b.first_seen) - min(a.last_seen, b.last_seen)
            if gap > max_gap:
                continue
            if _share_pivot(a, b):
                union(i, j)

    clusters: dict[int, list[engine.Detection]] = {}
    for idx, det in enumerate(detections):
        clusters.setdefault(find(idx), []).append(det)

    out: list[dict[str, Any]] = []
    for dets in clusters.values():
        dets_sorted = sorted(dets, key=lambda d: (d.first_seen, d.rule_id, d.group_key))
        tenant_ids = [d.tenant_id for d in dets_sorted if d.tenant_id]
        started = min(d.first_seen for d in dets_sorted)
        ended = max(d.last_seen for d in dets_sorted)
        severity = max((d.severity for d in dets_sorted), key=lambda s: engine.SEVERITY_RANK.get(s, 0))
        rules_meta: "OrderedDict[str, dict[str, Any]]" = OrderedDict()
        for d in dets_sorted:
            entry = rules_meta.setdefault(
                d.rule_id,
                {
                    "rule_id": d.rule_id,
                    "name": d.rule_name,
                    "severity": d.severity,
                    "where": d.where,
                    "group_by": d.group_by,
                    "window_minutes": d.window_minutes,
                    "groups": [],
                },
            )
            entry["groups"].append(
                {
                    "values": d.group_values,
                    "bucket": iso_z(d.bucket),
                    "first_seen": iso_z(d.first_seen),
                    "last_seen": iso_z(d.last_seen),
                    "count": d.count,
                }
            )
        rule_ids = sorted(rules_meta.keys())
        rule_names = list(dict.fromkeys(str(meta.get("name") or rid) for rid, meta in rules_meta.items()))
        out.append(
            {
                "zone_id": sorted({d.zone_id for d in dets_sorted})[0],
                "tenant_id": int(tenant_ids[0]) if tenant_ids else None,
                "started_at": started,
                "ended_at": ended,
                "event_count": sum(d.count for d in dets_sorted),
                "severity": severity,
                "rule_ids": rule_ids,
                "rule_name": " · ".join(rule_names)[:300],
                "selector": {"version": 1, "rules": list(rules_meta.values())},
                "dedupe_key": _dedupe_key(dets_sorted),
                "detections": len(dets_sorted),
            }
        )
    out.sort(key=lambda c: (c["zone_id"], c["started_at"], c["dedupe_key"]))
    return out


# --------------------------------------------------------------------------- selector -> SQL


def selector_conditions(selector: Any) -> tuple[list[str], dict[str, Any]]:
    """Convierte el selector de una campaña en una cláusula OR parametrizada."""
    rules = selector.get("rules") if isinstance(selector, dict) else None
    if not isinstance(rules, list):
        return [], {}
    parts: list[str] = []
    params: dict[str, Any] = {}
    for i, entry in enumerate(rules):
        if not isinstance(entry, dict):
            continue
        where = entry.get("where") if isinstance(entry.get("where"), dict) else {}
        try:
            base_clauses, base_params = engine.where_clauses(where, None, prefix=f"s{i}")
        except Exception:  # noqa: BLE001 - selector corrupto: se ignora esa regla
            continue
        groups = entry.get("groups") if isinstance(entry.get("groups"), list) else []
        for j, group in enumerate(groups):
            values = group.get("values") if isinstance(group, dict) else None
            if not isinstance(values, dict):
                continue
            clauses = list(base_clauses)
            gp: dict[str, Any] = {}
            for col, val in values.items():
                if col not in engine.ALLOWED_GROUP_COLUMNS or val in (None, ""):
                    continue
                name = f"g{i}_{j}_{col}"
                if col == "asn":
                    try:
                        num = int(val)
                    except (TypeError, ValueError):
                        continue
                    clauses.append(f"asn = {{{name}:UInt32}}")
                    gp[name] = num
                else:
                    clauses.append(f"{col} = {{{name}:String}}")
                    gp[name] = str(val)
            if not clauses:
                continue
            params.update(base_params)
            params.update(gp)
            parts.append("(" + " AND ".join(clauses) + ")")
    if not parts:
        return [], {}
    return ["(" + " OR ".join(parts) + ")"], params


def _event_where(
    zone_id: str,
    started: datetime,
    ended: datetime,
    selector: Any = None,
) -> tuple[str, dict[str, Any]]:
    clauses = [
        "zone_id = {zone:String}",
        "datetime >= {ts_from:DateTime64(3,'UTC')}",
        "datetime <= {ts_to:DateTime64(3,'UTC')}",
    ]
    params: dict[str, Any] = {
        "zone": zone_id,
        "ts_from": ch_param(ensure_utc(started)),
        "ts_to": ch_param(ensure_utc(ended)),
    }
    sel_clauses, sel_params = selector_conditions(selector)
    clauses.extend(sel_clauses)
    params.update(sel_params)
    return " AND ".join(clauses), params


def count_selector_events(
    ch: Any, zone_id: str, started: datetime, ended: datetime, selector: Any = None
) -> int | None:
    """Cuenta exacta de eventos de una campaña en ClickHouse (None si falla)."""
    where, params = _event_where(zone_id, started, ended, selector)
    try:
        rows = ch.query(f"SELECT count() FROM siem.events WHERE {where}", parameters=params).result_rows or []
    except Exception:  # noqa: BLE001
        return None
    return int(rows[0][0] or 0) if rows else 0


# --------------------------------------------------------------------------- persistencia


def _new_campaign_id(session: Session, started_at: datetime) -> str:
    for _ in range(10):
        cid = f"cmp-{ensure_utc(started_at):%Y%m%d}-{uuid.uuid4().hex[:6]}"
        if session.get(Campaign, cid) is None:
            return cid
    return f"cmp-{ensure_utc(started_at):%Y%m%d}-{uuid.uuid4().hex[:10]}"


def create_campaigns(
    session: Session,
    clusters: list[dict[str, Any]],
    *,
    ch: Any = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Persiste los clusters como campañas nuevas (respeta `dedupe_key`)."""
    created_ids: list[str] = []
    created: list[dict[str, Any]] = []
    skipped = 0
    for cluster in clusters:
        dedupe_key = str(cluster.get("dedupe_key") or "")
        if dedupe_key and not dry_run:
            try:
                exists = session.exec(select(Campaign).where(Campaign.dedupe_key == dedupe_key)).first()
            except Exception:  # pragma: no cover - BD antigua sin columna
                exists = None
            if exists is not None:
                skipped += 1
                continue
        event_count = int(cluster.get("event_count") or 0)
        if ch is not None and not dry_run:
            exact = count_selector_events(
                ch, cluster["zone_id"], cluster["started_at"], cluster["ended_at"], cluster.get("selector")
            )
            if exact is not None:
                event_count = exact
        tenant_id = cluster.get("tenant_id")
        if not tenant_id:
            zone = session.get(Zone, cluster["zone_id"])
            tenant_id = zone.tenant_id if zone is not None else None
        info = {
            "id": None,
            "zone_id": cluster["zone_id"],
            "severity": cluster["severity"],
            "event_count": event_count,
            "rule_ids": list(cluster.get("rule_ids") or []),
            "rule_name": cluster.get("rule_name") or "",
        }
        if dry_run:
            created.append(info)
            continue
        cid = _new_campaign_id(session, cluster["started_at"])
        campaign = Campaign(
            id=cid,
            zone_id=cluster["zone_id"],
            started_at=ensure_utc(cluster["started_at"]),
            ended_at=ensure_utc(cluster["ended_at"]),
            event_count=event_count,
            status="new",
            severity=cluster["severity"],
            rule_id=",".join(cluster.get("rule_ids") or [])[:200] or None,
            rule_name=(cluster.get("rule_name") or "")[:300] or None,
            selector=json.dumps(cluster.get("selector") or {}, ensure_ascii=False),
            dedupe_key=dedupe_key or None,
            created_at=utcnow(),
        )
        session.add(campaign)
        info["id"] = cid
        created_ids.append(cid)
        created.append(info)
    if not dry_run and created_ids:
        session.commit()
    return {"created_ids": created_ids, "created": created, "skipped": skipped}


def run_detection(
    session: Session,
    ch: Any,
    rules: list[engine.Rule],
    since: datetime,
    until: datetime,
    *,
    whitelist: dict[str, list[str]] | None = None,
    dry_run: bool = False,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evalúa reglas, correlaciona y crea campañas. Devuelve un resumen."""
    detections, errors = engine.run_rules(ch, rules, since, until, whitelist=whitelist)
    clusters = correlate(detections)
    result = create_campaigns(session, clusters, ch=ch, dry_run=dry_run)
    created = result["created"]
    return {
        "detections": len(detections),
        "clusters": len(clusters),
        "created_ids": result["created_ids"],
        "created_count": len(created),
        "skipped_count": result["skipped"],
        "campaigns": created,
        "errors": errors,
        "since": iso_z(ensure_utc(since)),
        "until": iso_z(ensure_utc(until)),
    }


# --------------------------------------------------------------------------- IoC matching / contexto


def _text_matches(pattern: str, text: str) -> bool:
    """Coincidencia IoC de texto: regex si parece regex, si no subcadena sin distinguir mayúsculas."""
    pattern = (pattern or "").strip()
    if not pattern or not text:
        return False
    if "(?" in pattern or pattern.startswith("^") or pattern.endswith("$"):
        try:
            return re.search(pattern, text) is not None
        except re.error:
            pass
    return pattern.lower() in text.lower()


def match_iocs(
    iocs: list[Ioc],
    *,
    ips: list[str],
    user_agents: list[str],
    paths: list[str],
    asns: list[str],
) -> list[str]:
    """Cruza los agregados de una campaña con la tabla `Ioc`."""
    ip_map = {ip.lower(): ip for ip in ips}
    asn_set = {str(a).upper().lstrip("A").lstrip("S").strip() for a in asns}
    asn_set |= {str(a).upper() for a in asns}
    matches: list[str] = []
    seen: set[str] = set()
    for ioc in sorted(iocs, key=lambda i: (i.type, i.value)):
        kind = ioc.type
        value = (ioc.value or "").strip()
        if not value:
            continue
        hit = False
        if kind == "ip":
            hit = value.lower() in ip_map
        elif kind == "asn":
            norm = value.upper().replace("AS", "").strip()
            hit = bool(norm) and norm in asn_set
        elif kind == "user_agent":
            hit = any(_text_matches(value, ua) for ua in user_agents)
        elif kind == "path_pattern":
            hit = any(_text_matches(value, path) for path in paths)
        # domain: los eventos de firewall no guardan host, no se puede cruzar
        if hit:
            tag = f"{IOC_PREFIX.get(kind, kind)}:{value}"
            if tag not in seen:
                seen.add(tag)
                matches.append(tag)
                if len(matches) >= MAX_IOC_MATCHES:
                    break
    return matches


def classify_ips(unique_ips: int, top_asns: list[dict[str, Any]]) -> str:
    """Heurística determinista del tipo de origen de las IPs."""
    if unique_ips <= 0:
        return "unknown"
    if unique_ips == 1:
        return "single_ip"
    if top_asns:
        top_ips = int(top_asns[0].get("ips") or 0)
        if top_ips >= 0.8 * unique_ips:
            return "single_asn"
    if unique_ips >= 10 and len(top_asns) > 1:
        return "distributed_pools"
    return "multiple_ips"


def _rows(ch: Any, sql: str, params: dict[str, Any]) -> list[Any]:
    return ch.query(sql, parameters=params).result_rows or []


def build_campaign_context(
    campaign_id: str,
    *,
    session: Session | None = None,
    ch: Any = None,
) -> dict[str, Any]:
    """Contexto de una campaña para la IA (JSON de la spec §9)."""
    own_session = session is None
    session = session or get_sqlite_session()
    own_ch = ch is None
    try:
        campaign = session.get(Campaign, campaign_id)
        if campaign is None:
            raise ValueError(f"Campaña no encontrada: {campaign_id}")
        zone = session.get(Zone, campaign.zone_id)
        tenant = session.get(Tenant, zone.tenant_id) if zone is not None and zone.tenant_id else None
        domain = zone.domain if zone is not None else campaign.zone_id
        tenant_name = tenant.name if tenant is not None else ""

        started = ensure_utc(campaign.started_at)
        ended = ensure_utc(campaign.ended_at or campaign.started_at)
        selector: Any = None
        if campaign.selector:
            try:
                parsed = json.loads(campaign.selector)
                if isinstance(parsed, dict):
                    selector = parsed
            except (TypeError, ValueError):
                selector = None

        if ch is None:
            ch = get_clickhouse_client()

        where, params = _event_where(campaign.zone_id, started, ended, selector)

        count_rows = _rows(ch, f"SELECT count() FROM siem.events WHERE {where}", params)
        events_total = int(count_rows[0][0] or 0) if count_rows else 0

        ip_rows = _rows(
            ch,
            f"SELECT client_ip, count() AS n FROM siem.events WHERE {where} "
            f"GROUP BY client_ip ORDER BY n DESC LIMIT {CONTEXT_MAX_IPS}",
            params,
        )
        ips = [str(r[0]) for r in ip_rows if r[0]]
        unique_ips = len(ips)

        asn_rows = _rows(
            ch,
            f"SELECT asn, any(asn_name) AS name, uniqExact(client_ip) AS ips, count() AS n "
            f"FROM siem.events WHERE {where} GROUP BY asn ORDER BY ips DESC, n DESC LIMIT 5",
            params,
        )
        top_asns: list[dict[str, Any]] = []
        for r in asn_rows:
            try:
                asn_num = int(r[0] or 0)
            except (TypeError, ValueError):
                asn_num = 0
            if asn_num <= 0:
                continue
            top_asns.append({"asn": f"AS{asn_num}", "name": str(r[1] or ""), "ips": int(r[2] or 0)})

        path_rows = _rows(
            ch,
            f"SELECT path, count() AS n FROM siem.events WHERE {where} AND path != '' "
            f"GROUP BY path ORDER BY n DESC LIMIT 10",
            params,
        )
        paths = [str(r[0])[:300] for r in path_rows if r[0]]

        ua_rows = _rows(
            ch,
            f"SELECT user_agent, count() AS n FROM siem.events WHERE {where} AND user_agent != '' "
            f"GROUP BY user_agent ORDER BY n DESC LIMIT 10",
            params,
        )
        user_agents = [str(r[0])[:300] for r in ua_rows if r[0]]

        method_rows = _rows(
            ch,
            f"SELECT method, count() AS n FROM siem.events WHERE {where} AND method != '' "
            f"GROUP BY method ORDER BY n DESC LIMIT 10",
            params,
        )
        methods = [str(r[0])[:20] for r in method_rows if r[0]]

        action_rows = _rows(
            ch,
            f"SELECT action, count() AS n FROM siem.events WHERE {where} GROUP BY action ORDER BY n DESC LIMIT 20",
            params,
        )
        waf_actions = {str(r[0] or "unknown"): int(r[1] or 0) for r in action_rows}

        country_rows = _rows(
            ch,
            f"SELECT country, count() AS n FROM siem.events WHERE {where} GROUP BY country ORDER BY n DESC LIMIT 50",
            params,
        )
        geo = {str(r[0] or "XX"): int(r[1] or 0) for r in country_rows}

        # IoCs que coinciden (cruce con la tabla SQLite `ioc`)
        iocs = list(session.exec(select(Ioc)).all())
        ioc_matches = match_iocs(
            iocs,
            ips=ips,
            user_agents=user_agents,
            paths=paths,
            asns=[a["asn"] for a in top_asns],
        )

        # Mismas IPs en otras zonas del mismo tenant y misma ventana
        related: list[dict[str, Any]] = []
        if zone is not None and ips:
            other_ids = [
                str(z)
                for z in session.exec(
                    select(Zone.cf_zone_id).where(
                        Zone.tenant_id == zone.tenant_id, Zone.cf_zone_id != zone.cf_zone_id
                    )
                ).all()
            ]
            if other_ids:
                try:
                    rel_rows = _rows(
                        ch,
                        "SELECT zone_id, count() AS n FROM siem.events "
                        "WHERE datetime >= {ts_from:DateTime64(3,'UTC')} "
                        "AND datetime <= {ts_to:DateTime64(3,'UTC')} "
                        "AND zone_id IN {zones:Array(String)} AND client_ip IN {ips:Array(String)} "
                        "GROUP BY zone_id ORDER BY n DESC LIMIT 10",
                        {
                            "ts_from": ch_param(started),
                            "ts_to": ch_param(ended),
                            "zones": other_ids,
                            "ips": ips[:1000],
                        },
                    )
                    related = [{"zone_id": str(r[0]), "events": int(r[1] or 0)} for r in rel_rows]
                except Exception:  # noqa: BLE001 - información complementaria
                    logger.warning("contexto %s: fallo consultando zonas relacionadas", campaign_id)

        ordered = OrderedDict(
            [
                ("campaign_id", campaign.id),
                ("zone", domain),
                ("tenant", tenant_name),
                ("window", f"{started:%Y-%m-%d %H:%M} -> {ended:%Y-%m-%d %H:%M} UTC"),
                ("events", events_total),
                ("unique_ips", unique_ips),
                ("top_asns", top_asns),
                ("ips_type", classify_ips(unique_ips, top_asns)),
                ("paths", paths),
                ("user_agents", user_agents),
                ("methods", methods),
                ("waf_actions", waf_actions),
                ("ioc_matches", ioc_matches),
                ("geo", geo),
                ("related_events_same_tenant_other_zones", related),
            ]
        )
        return dict(ordered)
    finally:
        if ch is not None and own_ch:
            close = getattr(ch, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass
        if own_session and session is not None:
            try:
                session.close()
            except Exception:
                pass


def _iso_any(value: Any) -> str:
    if value is None or value == "":
        return ""
    try:
        if isinstance(value, datetime):
            return iso_z(ensure_utc(value))
        return str(value)
    except Exception:  # noqa: BLE001
        return str(value)


def build_campaign_evidence(
    campaign_id: str,
    *,
    session: Session | None = None,
    ch: Any = None,
    max_events: int = 600,
    max_ips: int = 200,
    baseline: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evidencia completa de una campaña para los agentes IA (v0.0.0.9).

    Parte del contexto agregado (`build_campaign_context`) y añade detalle de
    IPs/ASNs/paths/UAs con conteos, timeline con bucket adaptativo a la ventana,
    una muestra de eventos crudos de los logs e historial de indicadores en el
    mismo tenant. Las consultas complementarias degradan con `warnings` si
    fallan; las consultas base (conteo de eventos, etc.) sí propagan el error.

    v0.0.0.18: `baseline` permite reutilizar un contexto ya calculado (no se
    repiten sus consultas) y la muestra de eventos crudos pasa de «los primeros
    N por fecha» a un **muestreo equidistribuido** (1 de cada N a lo largo de la
    ventana) cuando la campaña tiene más eventos que `max_events`, con respaldo
    al comportamiento antiguo si ClickHouse no soporta window functions.
    """
    own_session = session is None
    session = session or get_sqlite_session()
    own_ch = ch is None
    try:
        campaign = session.get(Campaign, campaign_id)
        if campaign is None:
            raise ValueError(f"Campaña no encontrada: {campaign_id}")
        zone = session.get(Zone, campaign.zone_id)
        tenant = session.get(Tenant, zone.tenant_id) if zone is not None and zone.tenant_id else None
        if ch is None:
            ch = get_clickhouse_client()

        baseline = baseline if baseline is not None else build_campaign_context(campaign_id, session=session, ch=ch)
        started = ensure_utc(campaign.started_at)
        ended = ensure_utc(campaign.ended_at or campaign.started_at)
        selector: Any = None
        if campaign.selector:
            try:
                parsed = json.loads(campaign.selector)
                if isinstance(parsed, dict):
                    selector = parsed
            except (TypeError, ValueError):
                selector = None
        where, params = _event_where(campaign.zone_id, started, ended, selector)
        warnings: list[str] = []

        def q(sql: str, qparams: dict[str, Any] | None = None, label: str = "") -> list[Any]:
            try:
                rows = ch.query(sql, parameters=qparams if qparams is not None else params).result_rows or []
                return list(rows)
            except Exception as exc:  # noqa: BLE001 - dato complementario
                warnings.append(f"{label or 'consulta'}: {type(exc).__name__}: {exc}")
                return []

        # --- IPs con ASN/país/volumen/primera y última vez
        ips: list[dict[str, Any]] = []
        ip_rows = q(
            f"SELECT client_ip, any(asn) AS asn, any(asn_name) AS asn_name, any(country) AS country, "
            f"count() AS n, min(datetime) AS first_seen, max(datetime) AS last_seen "
            f"FROM siem.events WHERE {where} GROUP BY client_ip ORDER BY n DESC LIMIT {int(max_ips)}",
            label="ips",
        )
        for r in ip_rows:
            if not r or not r[0]:
                continue
            try:
                asn_num = int(r[1] or 0) if len(r) > 1 else 0
            except (TypeError, ValueError):
                asn_num = 0
            ips.append({
                "ip": str(r[0]),
                "asn": f"AS{asn_num}" if asn_num > 0 else "",
                "asn_name": str(r[2] or "") if len(r) > 2 else "",
                "country": str(r[3] or "") if len(r) > 3 else "",
                "count": int(r[4] or 0) if len(r) > 4 and r[4] is not None else int(r[1] or 0) if len(r) == 2 else 0,
                "first_seen": _iso_any(r[5]) if len(r) > 5 else "",
                "last_seen": _iso_any(r[6]) if len(r) > 6 else "",
            })
        unique_exact = baseline.get("unique_ips", len(ips))
        u_rows = q(f"SELECT uniqExact(client_ip) FROM siem.events WHERE {where}", label="unique_ips")
        if u_rows and u_rows[0]:
            try:
                unique_exact = int(u_rows[0][0] or 0)
            except (TypeError, ValueError):
                pass

        # --- ASNs con conteos
        asns: list[dict[str, Any]] = []
        for r in q(
            f"SELECT asn, any(asn_name) AS name, uniqExact(client_ip) AS ips, count() AS n "
            f"FROM siem.events WHERE {where} GROUP BY asn ORDER BY ips DESC, n DESC LIMIT 20",
            label="asns",
        ):
            try:
                asn_num = int(r[0] or 0)
            except (TypeError, ValueError):
                asn_num = 0
            if asn_num > 0:
                asns.append({
                    "asn": f"AS{asn_num}", "name": str(r[1] or ""),
                    "ips": int(r[2] or 0) if len(r) > 2 else 0,
                    "events": int(r[3] or 0) if len(r) > 3 else 0,
                })
        if not asns:
            asns = [{"asn": a.get("asn", ""), "name": a.get("name", ""), "ips": int(a.get("ips", 0)), "events": 0}
                    for a in baseline.get("top_asns", [])]

        # --- paths y user-agents con conteos
        paths_detail: list[dict[str, Any]] = []
        for r in q(
            f"SELECT path, count() AS n FROM siem.events WHERE {where} AND path != '' "
            f"GROUP BY path ORDER BY n DESC LIMIT 50", label="paths",
        ):
            if r and r[0]:
                paths_detail.append({"path": str(r[0])[:500], "count": int(r[1] or 0) if len(r) > 1 else 0})
        if not paths_detail:
            paths_detail = [{"path": p, "count": 0} for p in baseline.get("paths", [])]

        uas_detail: list[dict[str, Any]] = []
        for r in q(
            f"SELECT user_agent, count() AS n FROM siem.events WHERE {where} AND user_agent != '' "
            f"GROUP BY user_agent ORDER BY n DESC LIMIT 50", label="user_agents",
        ):
            if r and r[0]:
                uas_detail.append({"user_agent": str(r[0])[:500], "count": int(r[1] or 0) if len(r) > 1 else 0})
        if not uas_detail:
            uas_detail = [{"user_agent": u, "count": 0} for u in baseline.get("user_agents", [])]

        # --- timeline con bucket adaptativo a la ventana (v0.0.0.18)
        # Hasta 4 h -> minuto; hasta 10 días -> hora; más -> día. Así los
        # TIMELINE_MAX_POINTS puntos cubren la campaña completa en vez de
        # quedarse con las primeras 4 horas de una campaña larga.
        window_seconds = max(0.0, (ended - started).total_seconds())
        if window_seconds <= TIMELINE_MAX_POINTS * 60:
            bucket_fn, timeline_bucket = "toStartOfMinute", "minute"
        elif window_seconds <= TIMELINE_MAX_POINTS * 3600:
            bucket_fn, timeline_bucket = "toStartOfHour", "hour"
        else:
            bucket_fn, timeline_bucket = "toStartOfDay", "day"
        timeline: list[dict[str, Any]] = []
        for r in q(
            f"SELECT {bucket_fn}(datetime) AS bucket, count() AS n FROM siem.events "
            f"WHERE {where} GROUP BY bucket ORDER BY bucket LIMIT {TIMELINE_MAX_POINTS}", label="timeline",
        ):
            if r and r[0] is not None:
                timeline.append({"minute": _iso_any(r[0]), "count": int(r[1] or 0) if len(r) > 1 else 0})

        # --- muestra de eventos crudos (logs) para los agentes (v0.0.0.18)
        # Si la campaña tiene más eventos que `max_events`, se toma 1 de cada N
        # a lo largo de TODA la ventana (equidistribuido) en vez de los primeros
        # N por fecha, que sesgaban rutas de ataque y muestra al principio.
        max_events = max(1, min(int(max_events), 5000))
        raw_cols = ("datetime, client_ip, asn, asn_name, country, method, path, user_agent, "
                    "status, action, rule_id")
        events_total_now = int(baseline.get("events") or campaign.event_count or 0)
        sample_mode = "none"
        sample_step = 0
        raw_rows: list[Any] = []
        if events_total_now > max_events:
            sample_step = (events_total_now + max_events - 1) // max_events
            stride_rows = q(
                f"SELECT {raw_cols} FROM (SELECT {raw_cols}, "
                "row_number() OVER (ORDER BY datetime, client_ip, path) AS _rn "
                f"FROM siem.events WHERE {where}) WHERE modulo(_rn, {{step:UInt64}}) = 0 "
                f"ORDER BY datetime ASC LIMIT {max_events}",
                {**params, "step": sample_step},
                label="eventos_crudos_muestreo",
            )
            if stride_rows:
                raw_rows = stride_rows
                sample_mode = "stride"
        if not raw_rows:
            raw_rows = q(
                f"SELECT {raw_cols} FROM siem.events WHERE {where} ORDER BY datetime ASC "
                f"LIMIT {max_events}",
                label="eventos_crudos",
            )
            if raw_rows:
                sample_mode = "head" if events_total_now > max_events else "all"
        raw_events: list[dict[str, Any]] = []
        for r in raw_rows:
            if not r:
                continue
            raw_events.append({
                "datetime": _iso_any(r[0]),
                "ip": str(r[1] or "") if len(r) > 1 else "",
                "asn": int(r[2] or 0) if len(r) > 2 and str(r[2] or "").isdigit() else 0,
                "asn_name": str(r[3] or "") if len(r) > 3 else "",
                "country": str(r[4] or "") if len(r) > 4 else "",
                "method": str(r[5] or "") if len(r) > 5 else "",
                "path": str(r[6] or "")[:500] if len(r) > 6 else "",
                "user_agent": str(r[7] or "")[:500] if len(r) > 7 else "",
                "status": int(r[8] or 0) if len(r) > 8 and str(r[8] or "").isdigit() else 0,
                "action": str(r[9] or "") if len(r) > 9 else "",
                "rule_id": str(r[10] or "") if len(r) > 10 else "",
            })

        # --- reglas WAF disparadas dentro de la campaña (distribución de rule_id)
        rules_detail: list[dict[str, Any]] = []
        for r in q(
            f"SELECT rule_id, count() AS n FROM siem.events WHERE {where} "
            f"GROUP BY rule_id ORDER BY n DESC LIMIT 20",
            label="reglas",
        ):
            if not r:
                continue
            rid = str(r[0] or "")
            if not rid:
                continue
            rules_detail.append({"rule_id": rid, "count": int(r[1] or 0) if len(r) > 1 else 0})

        # --- historial de las top IPs en las zonas del mismo tenant (90 días)
        campaign_history: list[dict[str, Any]] = []
        top_ips = [item["ip"] for item in ips[:15] if item.get("ip")]
        if zone is not None and top_ips:
            tenant_zone_rows = session.exec(
                select(Zone.cf_zone_id, Zone.domain).where(Zone.tenant_id == zone.tenant_id)
            ).all()
            tenant_zones = [str(z) for z, _ in tenant_zone_rows]
            domain_by_zone = {str(z): str(d) for z, d in tenant_zone_rows}
            hist_from = started - timedelta(days=90)
            hist_to = ended + timedelta(seconds=1)
            hist_rows = q(
                "SELECT zone_id, client_ip, count() AS n, min(datetime) AS first_seen, max(datetime) AS last_seen "
                "FROM siem.events WHERE datetime >= {hist_from:DateTime64(3,'UTC')} "
                "AND datetime < {hist_to:DateTime64(3,'UTC')} AND zone_id IN {zones:Array(String)} "
                "AND client_ip IN {ips:Array(String)} GROUP BY zone_id, client_ip ORDER BY n DESC LIMIT 200",
                {"hist_from": ch_param(hist_from), "hist_to": ch_param(hist_to), "zones": tenant_zones, "ips": top_ips},
                label="historial",
            )
            for r in hist_rows:
                if len(r) >= 2 and r[0] and r[1]:
                    campaign_history.append({
                        "zone_id": str(r[0]), "domain": domain_by_zone.get(str(r[0]), str(r[0])),
                        "ip": str(r[1]), "count": int(r[2] or 0) if len(r) > 2 else 0,
                        "first_seen": _iso_any(r[3]) if len(r) > 3 else "",
                        "last_seen": _iso_any(r[4]) if len(r) > 4 else "",
                    })

        events_total = int(baseline.get("events") or campaign.event_count or 0)
        events_sampled = len(raw_events)
        if sample_mode == "stride":
            sample_strategy = (
                f"muestreo equidistribuido: {events_sampled} de {events_total} "
                f"(1 de cada {sample_step} a lo largo de la ventana)"
            )
        elif sample_mode == "head" and events_sampled:
            sample_strategy = f"primeros {events_sampled} de {events_total} por fecha"
        elif events_sampled:
            sample_strategy = "todos"
        else:
            sample_strategy = "solo agregados"
        has_method = any(str(ev.get("method") or "") for ev in raw_events) or bool(
            [m for m in (baseline.get("methods") or []) if m]
        )
        has_status = any(int(ev.get("status") or 0) for ev in raw_events)
        limitations: list[str] = []
        if not has_method or not has_status:
            missing_bits = []
            if not has_method:
                missing_bits.append("método HTTP (method)")
            if not has_status:
                missing_bits.append("status")
            limitations.append(
                "Los eventos de este periodo no incluyen " + " ni ".join(missing_bits)
                + " (ingesta v1 o campo ausente); no se pueden inferir. Tampoco incluyen cuerpo, "
                "cabeceras ni payload."
            )
        else:
            limitations.append(
                "Los logs de firewall de Cloudflare no incluyen cuerpo, cabeceras ni payload de la petición."
            )
        if events_sampled == 0 and events_total > 0:
            limitations.append("No se pudo obtener la muestra de eventos crudos; el análisis se basa en agregados.")
        elif events_total > events_sampled:
            if sample_mode == "stride":
                limitations.append(
                    f"Muestra de {events_sampled} eventos crudos de {events_total} totales, "
                    f"equidistribuidos a lo largo de la ventana (1 de cada {sample_step}); "
                    "el resto solo está representado en los agregados."
                )
            else:
                limitations.append(
                    f"Muestra de {events_sampled} eventos crudos de {events_total} totales "
                    f"(primeros por fecha); el resto solo está representado en los agregados."
                )
        coverage = {
            "events_total": events_total,
            "events_sampled": events_sampled,
            "sample_mode": sample_mode,
            "sample_step": sample_step,
            "sample_strategy": sample_strategy,
            "ips_listed": len(ips),
            "unique_ips_exact": unique_exact,
            "timeline_points": len(timeline),
            "timeline_bucket": timeline_bucket,
        }
        out: dict[str, Any] = dict(baseline)
        out.update({
            "campaign_id": campaign.id,
            "zone": baseline.get("zone", ""),
            "tenant": baseline.get("tenant", ""),
            "rules": [x for x in (campaign.rule_name, campaign.rule_id) if x],
            "window": baseline.get("window", ""),
            "events": events_total,
            "unique_ips": unique_exact,
            "ips": ips,
            "asns": asns,
            "paths_detail": paths_detail,
            "user_agents_detail": uas_detail,
            "timeline": timeline,
            "raw_events": raw_events,
            "rules_detail": rules_detail,
            "campaign_history": campaign_history,
            "events_total": events_total,
            "events_sampled": events_sampled,
            "sample_strategy": coverage["sample_strategy"],
            "coverage": coverage,
            "limitations": limitations,
            "warnings": warnings,
        })
        return out
    finally:
        if ch is not None and own_ch:
            close = getattr(ch, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass
        if own_session and session is not None:
            try:
                session.close()
            except Exception:
                pass


def derive_attack_routes(
    raw_events: list[dict[str, Any]] | None,
    *,
    limit_ips: int = 10,
    limit_steps: int = 12,
) -> list[dict[str, Any]]:
    """Deriva «rutas de ataque» de la muestra de eventos crudos (función pura).

    Por cada IP (las de más eventos, hasta `limit_ips`) devuelve la secuencia de
    paths distintos en orden de primera aparición (hasta `limit_steps`), con la
    hora del primer intento y el número de veces solicitado:

        [{"ip", "asn", "asn_name", "country", "events",
          "steps": [{"path", "first_seen", "count"}]}]
    """
    events = [e for e in (raw_events or []) if isinstance(e, dict) and e.get("ip")]
    if not events:
        return []
    ordered = sorted(events, key=lambda e: str(e.get("datetime") or ""))
    per_ip: dict[str, dict[str, Any]] = {}
    for ev in ordered:
        ip = str(ev.get("ip") or "")
        if not ip:
            continue
        entry = per_ip.get(ip)
        if entry is None:
            entry = {
                "ip": ip,
                "asn": ev.get("asn") or 0,
                "asn_name": str(ev.get("asn_name") or ""),
                "country": str(ev.get("country") or ""),
                "events": 0,
                "steps": OrderedDict(),
            }
            per_ip[ip] = entry
        entry["events"] += 1
        if not entry.get("asn") and ev.get("asn"):
            entry["asn"] = ev.get("asn")
        if not entry.get("asn_name") and ev.get("asn_name"):
            entry["asn_name"] = str(ev.get("asn_name") or "")
        if not entry.get("country") and ev.get("country"):
            entry["country"] = str(ev.get("country") or "")
        path = str(ev.get("path") or "")
        if not path:
            continue
        step = entry["steps"].get(path)
        if step is None:
            entry["steps"][path] = {
                "path": path[:300],
                "first_seen": ev.get("datetime") or "",
                "count": 1,
            }
        else:
            step["count"] += 1
    max_ips = max(1, int(limit_ips))
    max_steps = max(1, int(limit_steps))
    ranked = sorted(per_ip.values(), key=lambda e: (-e["events"], e["ip"]))[:max_ips]
    out: list[dict[str, Any]] = []
    for entry in ranked:
        steps = list(entry["steps"].values())[:max_steps]
        if not steps:
            continue
        out.append({
            "ip": entry["ip"],
            "asn": entry["asn"],
            "asn_name": entry["asn_name"],
            "country": entry["country"],
            "events": entry["events"],
            "steps": steps,
            "steps_total": len(entry["steps"]),
        })
    return out
