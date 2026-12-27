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
