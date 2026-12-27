"""Feeds públicos de IoC: descarga, parseo y upsert en la tabla `ioc` (SQLite).

Fuentes (públicas, sin API key):
  * tweetfeed  -> CSV diario de TweetFeed (ip, domain, url -> dominio/ip)
  * openphish  -> lista de URLs de phishing (-> dominio/ip)
  * artex      -> listas del repo ThreatDefence/agentic-attack-detections
                  (user_agents.txt, ipv4.txt, domains.txt -> user_agent/ip/domain)

Cada feed va aislado: si uno falla (red, formato...), los demás siguen.
El upsert es idempotente gracias a la restricción única (type, value, source).
Uso manual: `python -m detection.feeds`.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import logging
import re
import sys
from typing import Any, Callable
from urllib.parse import urlparse

import httpx
from sqlmodel import Session, select

from app.models import Ioc
from app.timeutils import utcnow

logger = logging.getLogger("siem.detect.feeds")

MAX_FEED_BYTES = 10 * 1024 * 1024
MAX_ITEMS_PER_FEED = 20000
ALLOWED_IOC_TYPES = {"ip", "domain", "user_agent", "path_pattern", "asn"}

FEEDS: dict[str, Any] = {
    "tweetfeed": "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/today.csv",
    "openphish": "https://openphish.com/feed.txt",
    # Repo de detecciones agenticas (ARTEX, Cairn, HexStrike, PentAGI...): listas de indicadores
    "artex": {
        "user_agent": "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/feeds/user_agents.txt",
        "ip": "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/feeds/ipv4.txt",
        "domain": "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/feeds/domains.txt",
    },
}

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")


# --------------------------------------------------------------------------- descarga


def _download_text(url: str, *, timeout: float = 25.0, max_bytes: int = MAX_FEED_BYTES) -> str:
    """Descarga texto de un feed con límite de tamano."""
    if not url.startswith("https://"):
        raise ValueError("URL de feed no permitida")
    with httpx.stream(
        "GET", url, follow_redirects=True, timeout=timeout, headers={"User-Agent": "siem-lxc-detect"}
    ) as resp:
        resp.raise_for_status()
        chunks: list[bytes] = []
        total = 0
        for chunk in resp.iter_bytes(65536):
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"El feed supera el tamano maximo ({max_bytes} bytes)")
            chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")


# --------------------------------------------------------------------------- normalización


def clean_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address((value or "").strip().strip("[]")))
    except ValueError:
        return None


def clean_domain(value: str) -> str | None:
    raw = (value or "").strip().lower().rstrip(".")
    if raw.startswith("*."):
        raw = raw[2:]
    if not raw or ":" in raw or "/" in raw or " " in raw:
        return None
    if clean_ip(raw) is not None:
        return None
    return raw if _DOMAIN_RE.match(raw) else None


def _host_to_ioc(host: str | None) -> tuple[str, str] | None:
    if not host:
        return None
    host = host.strip().strip("[]").lower().rstrip(".")
    ip = clean_ip(host)
    if ip is not None:
        return ("ip", ip)
    domain = clean_domain(host)
    if domain is not None:
        return ("domain", domain)
    return None


# --------------------------------------------------------------------------- parsers


def parse_tweetfeed(text: str) -> list[tuple[str, str]]:
    """TweetFeed `today.csv`: fecha,usuario,tipo,valor,tags,url."""
    out: set[tuple[str, str]] = set()
    for row in csv.reader(io.StringIO(text)):
        cells = [c.strip() for c in row]
        if not cells or not any(cells):
            continue
        if len(cells) >= 4 and cells[2].lower() in ("ip", "ipv4", "ipv6", "domain", "url"):
            kind, value = cells[2].lower(), cells[3]
        else:
            # Formato inesperado: busca un tipo conocido seguido de valor
            kind, value = "", ""
            for idx, cell in enumerate(cells[:-1]):
                if cell.lower() in ("ip", "ipv4", "ipv6", "domain", "url"):
                    kind, value = cell.lower(), cells[idx + 1]
                    break
            if not kind:
                continue
        item: tuple[str, str] | None = None
        if kind in ("ip", "ipv4", "ipv6"):
            ip = clean_ip(value)
            item = ("ip", ip) if ip else None
        elif kind == "domain":
            domain = clean_domain(value)
            item = ("domain", domain) if domain else None
        elif kind == "url":
            item = _host_to_ioc(urlparse(value).hostname)
        if item is not None and len(out) < MAX_ITEMS_PER_FEED:
            out.add(item)
    return sorted(out)


def parse_openphish(text: str) -> list[tuple[str, str]]:
    """OpenPhish: una URL por linea -> dominio o IP."""
    out: set[tuple[str, str]] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        item = _host_to_ioc(urlparse(line).hostname) if "://" in line else _host_to_ioc(line)
        if item is not None and len(out) < MAX_ITEMS_PER_FEED:
            out.add(item)
    return sorted(out)


def parse_artex_lists(
    user_agents_text: str, ips_text: str, domains_text: str
) -> list[tuple[str, str]]:
    """Listas de agentic-attack-detections: una entrada por linea."""
    out: set[tuple[str, str]] = set()
    for line in user_agents_text.splitlines():
        value = line.strip()
        if value and not value.startswith("#") and 2 <= len(value) <= 300:
            out.add(("user_agent", value))
    for line in ips_text.splitlines():
        ip = clean_ip(line)
        if ip:
            out.add(("ip", ip))
    for line in domains_text.splitlines():
        domain = clean_domain(line)
        if domain:
            out.add(("domain", domain))
    items = sorted(out)
    return items[:MAX_ITEMS_PER_FEED]


# --------------------------------------------------------------------------- fetchers


def fetch_tweetfeed() -> list[tuple[str, str]]:
    return parse_tweetfeed(_download_text(FEEDS["tweetfeed"]))


def fetch_openphish() -> list[tuple[str, str]]:
    return parse_openphish(_download_text(FEEDS["openphish"]))


def fetch_artex() -> list[tuple[str, str]]:
    urls = FEEDS["artex"]
    return parse_artex_lists(
        _download_text(urls["user_agent"]),
        _download_text(urls["ip"]),
        _download_text(urls["domain"]),
    )


DEFAULT_FETCHERS: dict[str, Callable[[], list[tuple[str, str]]]] = {
    "tweetfeed": fetch_tweetfeed,
    "openphish": fetch_openphish,
    "artex": fetch_artex,
}


# --------------------------------------------------------------------------- upsert


def upsert_iocs(session: Session, items: list[tuple[str, str]], source: str) -> tuple[int, int]:
    """Inserta los IoC nuevos de un feed. Devuelve (insertados, ya_existentes)."""
    existing: set[tuple[str, str]] = set()
    if callable(getattr(session, "exec", None)):
        try:
            existing = {(str(t), str(v)) for t, v in session.exec(
                select(Ioc.type, Ioc.value).where(Ioc.source == source)
            ).all()}
        except Exception:  # pragma: no cover - sesiones mínimas de tests
            existing = set()
    now = utcnow()
    inserted = skipped = 0
    seen: set[tuple[str, str]] = set()
    for ioc_type, value in items:
        if ioc_type not in ALLOWED_IOC_TYPES or not value:
            continue
        key = (ioc_type, value[:500])
        if key in existing or key in seen:
            skipped += 1
            continue
        seen.add(key)
        if inserted < MAX_ITEMS_PER_FEED:
            session.add(Ioc(type=key[0], value=key[1], source=source, created_at=now))
            inserted += 1
    return inserted, skipped


def run_feeds(
    session: Session,
    fetchers: dict[str, Callable[[], list[tuple[str, str]]]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Ejecuta todos los feeds; cada uno aislado. Devuelve resumen por fuente."""
    fns = fetchers if fetchers is not None else DEFAULT_FETCHERS
    summary: dict[str, dict[str, Any]] = {}
    for name, fetch in fns.items():
        try:
            items = list(fetch())
            inserted, skipped = upsert_iocs(session, items, name)
            session.commit()
            summary[name] = {"fetched": len(items), "inserted": inserted, "skipped": skipped, "error": None}
            logger.info("feed %s: %d IoCs, %d nuevos, %d ya existentes", name, len(items), inserted, skipped)
        except Exception as exc:  # noqa: BLE001 - un feed roto no para los demás
            try:
                session.rollback()
            except Exception:
                pass
            logger.warning("feed %s falló: %s: %s", name, type(exc).__name__, exc)
            summary[name] = {"fetched": 0, "inserted": 0, "skipped": 0, "error": f"{type(exc).__name__}: {exc}"}
    return summary


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    from app.db import get_sqlite_session
    from app.migrations import ensure_schema
    from config_loader import load_env

    load_env()
    ensure_schema()
    with get_sqlite_session() as session:
        summary = run_feeds(session)
    errors = [name for name, res in summary.items() if res.get("error")]
    for name, res in summary.items():
        print(f"{name}: {res}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
