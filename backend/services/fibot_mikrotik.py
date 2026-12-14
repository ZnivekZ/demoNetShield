"""Bounded, typed MikroTik reads exposed to Fibot."""

from __future__ import annotations

from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from typing import Literal

from pydantic import Field, field_validator, model_validator

from services.fibot_queries import Arguments
from services.mikrotik_read_catalog import READ_CAPABILITIES_BY_NAME
from services.mikrotik_service import MikroTikUnavailable, get_mikrotik_service


RESOURCE = Literal["dhcp_leases", "arp", "interfaces", "routes", "system_resource", "logs",
                   "dhcp_clients", "pppoe_clients", "dns_settings", "firewall_connections"]
FILTERS = {
    "dhcp_leases": frozenset({"ip", "mac"}),
    "arp": frozenset({"ip", "mac"}),
    "interfaces": frozenset({"name"}),
    "routes": frozenset({"destination"}),
    "system_resource": frozenset(),
    "logs": frozenset(),
    "dhcp_clients": frozenset(),
    "pppoe_clients": frozenset(),
    "dns_settings": frozenset(),
    "firewall_connections": frozenset(),
}


class MikroTikRead(Arguments):
    resource: RESOURCE = Field(description="Lectura permitida del router configurado en NetShield.")
    ip: str | None = Field(None, description="IP IPv4 exacta; solo DHCP o ARP.")
    mac: str | None = Field(None, pattern=r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$",
                            description="MAC exacta; solo DHCP o ARP.")
    name: str | None = Field(None, min_length=1, max_length=80, description="Nombre exacto de interfaz.")
    destination: str | None = Field(None, description="Red de destino exacta, por ejemplo 0.0.0.0/0.")
    limit: int = Field(20, ge=1, le=50)

    @field_validator("ip")
    @classmethod
    def valid_ip(cls, value):
        if value is None:
            return None
        address = ip_address(value)
        if address.version != 4:
            raise ValueError("Esta lectura requiere una IP IPv4")
        return str(address)

    @field_validator("mac")
    @classmethod
    def normalize_mac(cls, value):
        return value.upper() if value else value

    @field_validator("destination")
    @classmethod
    def valid_destination(cls, value):
        if value is None:
            return None
        network = ip_network(value, strict=False)
        if network.version != 4:
            raise ValueError("Esta lectura requiere una red IPv4")
        return str(network)

    @model_validator(mode="after")
    def valid_filters(self):
        supplied = {key for key in ("ip", "mac", "name", "destination") if getattr(self, key) is not None}
        invalid = supplied - FILTERS[self.resource]
        if invalid:
            raise ValueError(f"Filtros no disponibles para {self.resource}: {', '.join(sorted(invalid))}")
        if self.resource in ("dhcp_leases", "arp") and not (self.ip or self.mac):
            raise ValueError("Para DHCP o ARP indicá una IP o MAC exacta")
        if self.resource == "routes" and not self.destination:
            raise ValueError("Para rutas indicá una red de destino exacta")
        return self


async def read_mikrotik(q: MikroTikRead) -> dict:
    """Use existing service methods; never accept arbitrary paths or commands."""
    capability = READ_CAPABILITIES_BY_NAME[q.resource]
    service = get_mikrotik_service()
    try:
        if q.resource == "dhcp_leases":
            rows = await service.get_dhcp_leases(ip=q.ip, mac=q.mac)
        elif q.resource == "arp":
            rows = await service.get_arp_table(ip=q.ip, mac=q.mac)
        elif q.resource == "interfaces":
            rows = await service.get_interfaces(name=q.name)
        elif q.resource == "routes":
            rows = await service.get_routes(destination=q.destination)
        elif q.resource == "system_resource":
            current = await service.get_system_health()
            rows = [current] if current else []
        elif q.resource == "dhcp_clients":
            rows = await service.get_dhcp_clients()
        elif q.resource == "pppoe_clients":
            rows = await service.get_pppoe_clients()
        elif q.resource == "dns_settings":
            current = await service.get_dns_settings()
            rows = [current] if current else []
        elif q.resource == "firewall_connections":
            rows = await service.get_connections()
        else:
            rows = await service.get_logs(limit=q.limit)
    except MikroTikUnavailable as exc:
        raise ValueError("MikroTik no está disponible; no se pudo verificar esta lectura") from exc

    total = len(rows)
    truncated = total > q.limit
    scope = (f"Últimos {total} eventos solicitados del búfer del router; no es un archivo histórico." if q.resource == "logs"
             else "Estado y configuración actuales del router; no reconstruye estados anteriores."
             if q.resource in ("dhcp_clients", "pppoe_clients", "dns_settings")
             else "Estado actual del router; no reconstruye estados anteriores.")
    if q.resource == "dns_settings":
        scope += " La configuración DNS no comprueba que una resolución funcione."
    if q.resource == "firewall_connections":
        scope = ("Entradas actuales de la tabla de seguimiento de conexiones (conntrack). "
                 "Es una lectura instantánea; no equivale a usuarios conectados ni a sesiones TCP establecidas.")
    if truncated:
        scope += f" Se muestran {q.limit} de {total} coincidencias."
    return {
        "source": "MikroTik", "resource": q.resource, "path": capability.path,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "filters": {key: getattr(q, key) for key in FILTERS[q.resource] if getattr(q, key) is not None},
        "scope": scope, "total_documents": total, "truncated": truncated,
        "rows": rows[:q.limit],
    }
