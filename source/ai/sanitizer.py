"""Redacción mínima antes de mandar contexto a un proveedor público.

El contexto de campaña es agregado (no PII), pero se enmascaran las IPs por
prudencia: IPv4 conserva los dos primeros octetos (a.b.x.x) e IPv6 los dos
primeros grupos (h1:h2::x).
"""
from __future__ import annotations

import ipaddress
import re

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Candidatos a IPv6 (incluye forma comprimida "::"); se validan con ipaddress antes de enmascarar
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")


def sanitize_ip(ip: str) -> str:
    """Enmascara una IP. Devuelve 'invalid' si no es una IP válida."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return "invalid"
    if addr.version == 4:
        parts = str(addr).split(".")
        return f"{parts[0]}.{parts[1]}.x.x"
    groups = [g.lstrip("0") or "0" for g in addr.exploded.split(":")]
    return f"{groups[0]}:{groups[1]}::x"


def _mask_ipv4(match: re.Match[str]) -> str:
    return sanitize_ip(match.group(0))


def _mask_ipv6(match: re.Match[str]) -> str:
    candidate = match.group(0)
    try:
        ipaddress.IPv6Address(candidate)
    except ValueError:
        return candidate  # horas ("22:00:00") u otros textos con ":" que no son IPv6
    return sanitize_ip(candidate)


def sanitize(context_json: str | None) -> str:
    """Redacta IPv4 e IPv6 en un texto JSON antes de enviarlo a un proveedor público."""
    text = "" if context_json is None else str(context_json)
    text = _IPV4_RE.sub(_mask_ipv4, text)
    text = _IPV6_RE.sub(_mask_ipv6, text)
    return text
