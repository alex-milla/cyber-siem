"""Ámbito (tenant/zona) visible para el usuario en cada vista.

- admin: ve todos los tenants y zonas; puede filtrar por cualquiera.
- analyst y client: solo su tenant (y sus zonas). Cualquier parámetro de
  tenant/zone que no les pertenezca se ignora.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlencode

from sqlmodel import Session, select

from app.models import Tenant, User, Zone

ROLE_LABELS = {"admin": "Administrador", "analyst": "Analista", "client": "Cliente"}
# Número de colores disponibles para distinguir dominios (clases CSS dom-c0..dom-c7).
DOMAIN_COLOR_COUNT = 8


@dataclass
class Scope:
    user: User
    tenants: list[Tenant]        # tenants visibles
    zones: list[Zone]            # zonas visibles con el filtro de tenant actual
    all_zones: list[Zone]        # todas las zonas visibles (sin filtro de tenant)
    selected_tenant: Tenant | None
    selected_zone: Zone | None

    @property
    def zone_ids(self) -> list[str]:
        """Zonas efectivas del ámbito actual (para filtrar en ClickHouse/SQLite)."""
        if self.selected_zone is not None:
            return [self.selected_zone.cf_zone_id]
        return [z.cf_zone_id for z in self.zones]

    def zone_domains(self) -> dict[str, str]:
        return {z.cf_zone_id: z.domain for z in self.all_zones}

    def zone_meta(self) -> dict[str, dict[str, str]]:
        """Mapa zone_id -> {domain, tenant, color} para pintar dominio y propietario.

        `color` es estable para el usuario (orden alfabético de sus dominios).
        """
        tenant_names = {t.id: t.name for t in self.tenants}
        out: dict[str, dict[str, str]] = {}
        ordered = sorted(self.all_zones, key=lambda z: z.domain.lower())
        for idx, z in enumerate(ordered):
            out[z.cf_zone_id] = {
                "domain": z.domain,
                "tenant": tenant_names.get(z.tenant_id, ""),
                "color": f"dom-c{idx % DOMAIN_COLOR_COUNT}",
            }
        return out

    def scope_params(self) -> dict[str, str]:
        out: dict[str, str] = {}
        if self.selected_tenant is not None:
            out["tenant"] = str(self.selected_tenant.id)
        if self.selected_zone is not None:
            out["zone"] = self.selected_zone.cf_zone_id
        return out

    def qs(self, **extra: str | int | None) -> str:
        """Query string que conserva la selección de tenant/zone + extras."""
        params = self.scope_params()
        for key, value in extra.items():
            if value is None or value == "":
                params.pop(key, None)
            else:
                params[key] = str(value)
        return ("?" + urlencode(params)) if params else ""


def resolve_scope(
    session: Session,
    user: User,
    tenant_param: int | None = None,
    zone_param: str | None = None,
) -> Scope:
    all_tenants = list(session.exec(select(Tenant).order_by(Tenant.name)).all())
    all_zones = list(
        session.exec(select(Zone).where(Zone.active == True).order_by(Zone.domain)).all()  # noqa: E712
    )

    if user.role == "admin":
        tenants = all_tenants
        visible_zones = all_zones
        selected_tenant = (
            next((t for t in tenants if t.id == tenant_param), None)
            if tenant_param is not None
            else None
        )
    else:
        tenants = [t for t in all_tenants if t.id == user.tenant_id]
        visible_zones = [z for z in all_zones if z.tenant_id == user.tenant_id]
        selected_tenant = tenants[0] if tenants else None

    if selected_tenant is not None:
        zones = [z for z in visible_zones if z.tenant_id == selected_tenant.id]
    else:
        zones = visible_zones

    selected_zone = (
        next((z for z in zones if z.cf_zone_id == zone_param), None)
        if zone_param
        else None
    )

    return Scope(
        user=user,
        tenants=tenants,
        zones=zones,
        all_zones=visible_zones,
        selected_tenant=selected_tenant,
        selected_zone=selected_zone,
    )
