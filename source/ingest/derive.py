"""Campos derivados deterministas de la ingesta v2 (funciones puras, sin red ni BD).

Todo lo que hay aquí trabaja sobre un único evento normalizado o un valor aislado:
redacción de query, plantilla/categoría de path, banderas de payload, clasificación
de User-Agent, prefijo de red y hash de deduplicación. No se guarda ni se registra
nunca la query original.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, quote, unquote

# Claves cuyo valor nunca debe persistirse (se sustituye por REDACTED).
_SENSITIVE_PARTS = {
    "token", "key", "apikey", "password", "passwd", "auth", "session",
    "code", "secret", "signature", "jwt", "csrf",
}
_SENSITIVE_EXACT = {
    "key", "api_key", "apikey", "token", "access_token", "id_token", "refresh_token",
    "password", "passwd", "pwd", "auth", "authorization", "session", "sessionid",
    "session_id", "code", "auth_code", "secret", "client_secret", "signature",
    "jwt", "csrf", "csrf_token", "_csrf", "xsrf",
}
_SENSITIVE_SUFFIXES = ("token", "key", "secret", "password", "passwd", "session", "signature", "jwt", "csrf")

_UUID_RE = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
)
_NUMERIC_SEGMENT_RE = re.compile(r"(?<=/)\d+(?=/|$)")

_TOOL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("artex", re.compile(r"\bartex\b|artex[-_/ ]?scanner", re.I)),
    ("hexstrike", re.compile(r"hexstrike", re.I)),
    ("cairn", re.compile(r"\bcairn\b", re.I)),
    ("pentagi", re.compile(r"pentagi", re.I)),
    ("agent-zero", re.compile(r"agent[-_ ]?zero", re.I)),
    ("nuclei", re.compile(r"\bnuclei\b", re.I)),
    ("sqlmap", re.compile(r"sqlmap", re.I)),
    ("nikto", re.compile(r"\bnikto\b", re.I)),
    ("gobuster", re.compile(r"gobuster", re.I)),
    ("feroxbuster", re.compile(r"feroxbuster", re.I)),
    ("masscan", re.compile(r"masscan", re.I)),
    ("zgrab", re.compile(r"\bzgrab\b", re.I)),
    ("nmap", re.compile(r"nmap|nmap-scripting", re.I)),
    ("hydra", re.compile(r"\bhydra\b", re.I)),
    ("wpscan", re.compile(r"wpscan", re.I)),
]

_PAYLOAD_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("sqli", re.compile(
        r"union\s+(?:all\s+)?select|'\s*or\s+'?\d|!\s*\d+\s*=\s*\d|\bor\s+1\s*=\s*1|"
        r"sleep\s*\(|benchmark\s*\(|information_schema|extractvalue\s*\(|updatexml\s*\(",
        re.I)),
    ("xss", re.compile(
        r"<\s*script|javascript\s*:|on(?:error|load|click|mouseover)\s*=|<svg|alert\s*\(|"
        r"document\.cookie|<\s*iframe",
        re.I)),
    ("traversal", re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)|\.\.%2f|%2e%2e|\.\.\\", re.I)),
    ("lfi", re.compile(
        r"php://|file://|/etc/passwd|/etc/shadow|boot\.ini|win\.ini|data://|expect://|zip://",
        re.I)),
    ("ssrf", re.compile(
        r"https?://(?:127\.|169\.254\.|0\.0\.0\.0|localhost|\[::1\])|metadata\.google|"
        r"169\.254\.169\.254",
        re.I)),
    ("cmd", re.compile(
        r"(?:;|\||&&|\$\()\s*(?:id|whoami|uname|cat|ls|dir|ipconfig|powershell|sh|bash)\b|"
        r"\bcmd\.exe\b|/bin/(?:sh|bash)|powershell(?:\.exe)?",
        re.I)),
    ("xxe", re.compile(r"<!\s*(?:entity|doctype)|system\s+[\"']file://", re.I)),
]

# Nombres y códigos alfa-3 frecuentes -> ISO-3166 alfa-2. Lo no listado cae a XX
# y se registra el valor crudo en la pasada (sin perder la incidencia).
_COUNTRY_ALIASES = {
    "NL": "NL", "NLD": "NL", "NETHERLANDS": "NL", "THE NETHERLANDS": "NL", "PAISES BAJOS": "NL",
    "ES": "ES", "ESP": "ES", "SPAIN": "ES", "ESPANA": "ES", "ESPAÑA": "ES",
    "US": "US", "USA": "US", "UNITED STATES": "US", "UNITED STATES OF AMERICA": "US",
    "GB": "GB", "GBR": "GB", "UNITED KINGDOM": "GB", "UK": "GB", "GREAT BRITAIN": "GB",
    "FR": "FR", "FRA": "FR", "FRANCE": "FR", "FRANCIA": "FR",
    "DE": "DE", "DEU": "DE", "GERMANY": "DE", "ALEMANIA": "DE",
    "IT": "IT", "ITA": "IT", "ITALY": "IT", "ITALIA": "IT",
    "PT": "PT", "PRT": "PT", "PORTUGAL": "PT",
    "RU": "RU", "RUS": "RU", "RUSSIA": "RU", "RUSSIAN FEDERATION": "RU", "RUSIA": "RU",
    "CN": "CN", "CHN": "CN", "CHINA": "CN",
    "IN": "IN", "IND": "IN", "INDIA": "IN",
    "BR": "BR", "BRA": "BR", "BRAZIL": "BR", "BRASIL": "BR",
    "CA": "CA", "CAN": "CA", "CANADA": "CA", "CANADA": "CA",
    "AU": "AU", "AUS": "AU", "AUSTRALIA": "AU",
    "JP": "JP", "JPN": "JP", "JAPAN": "JP", "JAPON": "JP",
    "KR": "KR", "KOR": "KR", "SOUTH KOREA": "KR",
    "SG": "SG", "SGP": "SG", "SINGAPORE": "SG", "SINGAPUR": "SG",
    "HK": "HK", "HKG": "HK", "HONG KONG": "HK",
    "MX": "MX", "MEX": "MX", "MEXICO": "MX", "MÉXICO": "MX",
    "AR": "AR", "ARG": "AR", "ARGENTINA": "AR",
    "CL": "CL", "CHL": "CL", "CHILE": "CL",
    "CO": "CO", "COL": "CO", "COLOMBIA": "CO",
    "PE": "PE", "PER": "PE", "PERU": "PE", "PERÚ": "PE",
    "PL": "PL", "POL": "PL", "POLAND": "PL", "POLONIA": "PL",
    "RO": "RO", "ROU": "RO", "ROMANIA": "RO", "RUMANIA": "RO",
    "UA": "UA", "UKR": "UA", "UKRAINE": "UA", "UCRANIA": "UA",
    "TR": "TR", "TUR": "TR", "TURKEY": "TR", "TURKIYE": "TR", "TURQUIA": "TR",
    "SE": "SE", "SWE": "SE", "SWEDEN": "SE", "SUECIA": "SE",
    "NO": "NO", "NOR": "NO", "NORWAY": "NO", "NORUEGA": "NO",
    "FI": "FI", "FIN": "FI", "FINLAND": "FI", "FINLANDIA": "FI",
    "DK": "DK", "DNK": "DK", "DENMARK": "DK", "DINAMARCA": "DK",
    "BE": "BE", "BEL": "BE", "BELGIUM": "BE", "BELGICA": "BE",
    "CH": "CH", "CHE": "CH", "SWITZERLAND": "CH", "SUIZA": "CH",
    "AT": "AT", "AUT": "AT", "AUSTRIA": "AT",
    "IE": "IE", "IRL": "IE", "IRELAND": "IE", "IRLANDA": "IE",
    "CZ": "CZ", "CZE": "CZ", "CZECHIA": "CZ", "CZECH REPUBLIC": "CZ",
    "GR": "GR", "GRC": "GR", "GREECE": "GR", "GRECIA": "GR",
    "IL": "IL", "ISR": "IL", "ISRAEL": "IL",
    "AE": "AE", "ARE": "AE", "UNITED ARAB EMIRATES": "AE",
    "SA": "SA", "SAU": "SA", "SAUDI ARABIA": "SA",
    "ZA": "ZA", "ZAF": "ZA", "SOUTH AFRICA": "ZA",
    "NG": "NG", "NGA": "NG", "NIGERIA": "NG",
    "EG": "EG", "EGY": "EG", "EGYPT": "EG", "EGIPTO": "EG",
    "VN": "VN", "VNM": "VN", "VIETNAM": "VN", "VIET NAM": "VN",
    "TH": "TH", "THA": "TH", "THAILAND": "TH", "TAILANDIA": "TH",
    "ID": "ID", "IDN": "ID", "INDONESIA": "ID",
    "PH": "PH", "PHL": "PH", "PHILIPPINES": "PH", "FILIPINAS": "PH",
    "MY": "MY", "MYS": "MY", "MALAYSIA": "MY", "MALASIA": "MY",
    "TW": "TW", "TWN": "TW", "TAIWAN": "TW",
    "IR": "IR", "IRN": "IR", "IRAN": "IR",
    "PK": "PK", "PAK": "PK", "PAKISTAN": "PK", "PAKISTAN": "PK",
    "BD": "BD", "BGD": "BD", "BANGLADESH": "BD",
    "KZ": "KZ", "KAZ": "KZ", "KAZAKHSTAN": "KZ",
    "NZ": "NZ", "NZL": "NZ", "NEW ZEALAND": "NZ", "NUEVA ZELANDA": "NZ",
    "XX": "XX", "UNKNOWN": "XX",
}


def _is_sensitive_key(key: str) -> bool:
    norm = re.sub(r"[^a-z0-9]", "", (key or "").lower())
    if not norm:
        return False
    if norm in _SENSITIVE_EXACT or norm in {re.sub(r"[^a-z0-9]", "", k) for k in _SENSITIVE_EXACT}:
        return True
    if norm in _SENSITIVE_PARTS:
        return True
    return any(norm.endswith(suffix) or norm.startswith(suffix) for suffix in _SENSITIVE_SUFFIXES)


def redact_query(query: str) -> tuple[str, str, list[str]]:
    """Devuelve (query_redactada, query_hash, claves ordenadas).

    - Valores de claves sensibles -> `REDACTED`.
    - Resto de valores -> truncados a 120 caracteres.
    - La forma canónica ordena por clave/valor para que el hash sea estable.
    - La query original nunca se devuelve ni se registra.
    """
    raw = str(query or "").strip()
    if raw.startswith("?"):
        raw = raw[1:]
    if not raw:
        return "", "", []
    try:
        pairs = parse_qsl(raw, keep_blank_values=True, strict_parsing=False)
    except ValueError:
        pairs = []
    items: list[tuple[str, str]] = []
    for key, value in pairs:
        k = str(key or "").strip()[:120]
        if not k:
            continue
        if _is_sensitive_key(k):
            v = "REDACTED"
        else:
            v = str(value or "")[:120]
        items.append((k, v))
    if not items:
        # Query no parseable: no se conserva el texto original.
        digest = hashlib.sha1(b"invalid-query").hexdigest()
        return "", digest, []
    items.sort(key=lambda kv: (kv[0].lower(), kv[1]))
    redacted = "&".join(
        f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in items
    )
    keys = sorted({k for k, _ in items}, key=lambda x: x.lower())
    digest = hashlib.sha1(redacted.encode("utf-8")).hexdigest()
    return redacted, digest, keys


def clean_path(path: str) -> str:
    """Ruta decodificada (hasta 3 pasadas), sin barras duplicadas ni barra final."""
    text = str(path or "").strip()
    if not text:
        return ""
    if "?" in text:
        text = text.split("?", 1)[0]
    for _ in range(3):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    text = re.sub(r"/{2,}", "/", text)
    if not text.startswith("/"):
        text = "/" + text
    if len(text) > 1 and text.endswith("/"):
        text = text.rstrip("/") or "/"
    return text[:2000]


def normalize_path(path: str) -> str:
    """Plantilla de path: ruta limpia + `{id}`/`{uuid}` en segmentos dinámicos."""
    text = clean_path(path)
    if not text:
        return ""
    text = _UUID_RE.sub("{uuid}", text)
    text = _NUMERIC_SEGMENT_RE.sub("{id}", text)
    return text


def classify_path(path_template: str, query_keys: list[str] | None = None) -> str:
    """Categoría auditable del path (reglas ordenadas, primera coincidencia)."""
    p = str(path_template or "").lower()
    keys = {str(k).lower() for k in (query_keys or [])}
    # 1) WordPress: login, xmlrpc, admin y enumeración (por path o por ?author=)
    if p in ("/wp-login.php", "/wp-login") or p.startswith("/wp-login.php"):
        return "wp-login"
    if p == "/xmlrpc.php" or p.startswith("/xmlrpc.php"):
        return "wp-xmlrpc"
    if (
        p.startswith("/wp-json/wp/v2/users")
        or p.startswith("/wp-json/wp/v2/comments")
        or "author" in keys
    ):
        return "wp-enumeration"
    if p.startswith("/wp-admin") or p.startswith("/wp-content/plugins") or p.startswith("/wp-includes"):
        return "wp-admin"
    # 2) Secretos y ficheros de configuración
    if re.search(r"(^|/)\.env(\.|$|/)|(^|/)env\.(bak|old|save)$", p):
        return "env-file"
    if "/(.git" in p or p.startswith("/.git"):
        return "git"
    if "/(.aws" in p or p.startswith("/.aws") or "aws/credentials" in p:
        return "aws-credentials"
    # 3) Backups y bases de datos
    if re.search(r"\.(sql|sql\.gz|bak|old|swp|tar|tar\.gz|zip|7z|rar)$|/backup|/dump|wp-config\.php\.bak", p):
        return "backup"
    # 4) Paneles y utilidades de administración
    if "phpmyadmin" in p or "/pma" in p:
        return "phpmyadmin"
    if re.search(r"^/(admin|administrator|manager|wp-admin|panel)(/|$)", p):
        return "admin-panel"
    # 5) APIs y subidas
    if p.startswith("/api/") or p == "/api" or p.startswith("/graphql"):
        return "api"
    if any(x in p for x in ("/upload", "/file-manager", "/elfinder", "/ckfinder")):
        return "upload"
    # 6) Webshell / ejecución remota
    if re.search(r"/(c99|r57|shell|cmd|webshell|eval|exec|phpinfo)\.?php?$|/(c99|r57)\.php", p):
        return "webshell-probe"
    return "other"


def payload_flags(path: str, query_redacted: str) -> list[str]:
    """Banderas de sospecha sobre path + query ya redactada (nunca veredictos)."""
    def _decode(text: str) -> str:
        out = str(text or "")
        for _ in range(3):
            dec = unquote(out)
            if dec == out:
                break
            out = dec
        return out

    combined = _decode(path) + "?" + _decode(query_redacted)
    flags: list[str] = []
    for name, pattern in _PAYLOAD_PATTERNS:
        if pattern.search(combined):
            flags.append(name)
    return flags


def classify_ua(user_agent: str) -> tuple[str, str]:
    """Devuelve (familia, herramienta). `tool` vacío si no es herramienta conocida."""
    ua = str(user_agent or "").strip()
    low = ua.lower()
    if not low:
        return "empty", ""
    for tool, pattern in _TOOL_PATTERNS:
        if pattern.search(ua):
            return "scanner", tool
    if any(x in low for x in ("mozilla/", "chrome/", "firefox/", "safari/", "edg/", "opera/", "applewebkit")):
        return "browser", ""
    if low.startswith("curl/") or " curl/" in low or low.startswith("wget/"):
        return "curl", ""
    if any(x in low for x in ("python-requests", "python-urllib", "aiohttp/", "httpx/", "python/", "urllib")):
        return "python", ""
    if "go-http-client" in low or low.startswith("go/"):
        return "go", ""
    if any(x in low for x in ("java/", "okhttp/", "apache-httpclient", "httpclient/")):
        return "java", ""
    if any(x in low for x in ("bot", "crawler", "spider", "wordpress/", "wp-cron", "facebookexternalhit", "slurp")):
        return "bot", ""
    if any(x in low for x in ("nikto", "sqlmap", "nuclei", "zgrab", "masscan", "nmap", "gobuster", "feroxbuster", "hydra", "wpscan")):
        return "scanner", ""
    return "other", ""


def ip_prefix(ip: str) -> str:
    """Prefijo /24 en IPv4 y /64 en IPv6; '' si no parsea."""
    try:
        addr = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return ""
    if isinstance(addr, ipaddress.IPv4Address):
        return str(ipaddress.ip_network(f"{addr}/24", strict=False))
    return str(ipaddress.ip_network(f"{addr}/64", strict=False))


def event_hash(
    zone_id: str,
    datetime_value: Any,
    ip: str,
    host: str,
    path: str,
    query_hash: str,
    action: str,
    rule_id: str,
) -> str:
    """SHA-1 de zona, fecha, IP, host, path, query_hash, acción y regla."""
    if isinstance(datetime_value, datetime):
        dt = datetime_value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        dt = str(datetime_value or "").strip().replace(" ", "T")
    parts = [zone_id, dt, ip, host, path, query_hash, action, rule_id]
    joined = "\x1f".join(str(p or "") for p in parts)
    return hashlib.sha1(joined.encode("utf-8")).hexdigest()


def normalize_country(raw: Any) -> tuple[str, str]:
    """Convierte código/nombre de país a ISO-3166 alfa-2.

    Devuelve `(codigo, crudo_si_desconocido)`. Un nombre o alfa-3 desconocido no
    se trunca: se usa XX y se devuelve el texto crudo para registrarlo en la pasada.
    """
    text = str(raw or "").strip()
    if not text:
        return "XX", ""
    up = text.upper()
    if up in _COUNTRY_ALIASES:
        return _COUNTRY_ALIASES[up], ""
    compact = re.sub(r"\s+", " ", up)
    if compact in _COUNTRY_ALIASES:
        return _COUNTRY_ALIASES[compact], ""
    return "XX", text[:120]
