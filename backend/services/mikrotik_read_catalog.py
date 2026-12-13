"""RouterOS menus approved for read-only ``print`` queries.

The catalog describes backend capabilities; it does not grant Fibot access to
them. Each consumer must still enforce its own filters and result limits.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True, slots=True)
class ReadCapability:
    name: str
    path: str
    description: str
    data_kind: Literal["current", "recent_events"] = "current"


READ_CAPABILITIES: tuple[ReadCapability, ...] = (
    ReadCapability("ip_addresses", "/ip/address", "Direcciones IP de las interfaces"),
    ReadCapability("routes", "/ip/route", "Rutas y estado de sus puertas de enlace"),
    ReadCapability("arp", "/ip/arp", "Asociaciones IP y MAC visibles por el router"),
    ReadCapability("dhcp_clients", "/ip/dhcp-client", "Estado actual de clientes DHCP de salida"),
    ReadCapability("pppoe_clients", "/interface/pppoe-client", "Estado actual de clientes PPPoE"),
    ReadCapability("dns_settings", "/ip/dns", "Configuración y servidores DNS actuales"),
    ReadCapability("dns_static", "/ip/dns/static", "Entradas DNS estáticas"),
    ReadCapability("dns_cache", "/ip/dns/cache", "Entradas temporales de la caché DNS"),
    ReadCapability("firewall_filter", "/ip/firewall/filter", "Reglas de filtrado del firewall"),
    ReadCapability("firewall_nat", "/ip/firewall/nat", "Reglas de traducción de direcciones"),
    ReadCapability("firewall_mangle", "/ip/firewall/mangle", "Reglas mangle del firewall"),
    ReadCapability("firewall_address_list", "/ip/firewall/address-list", "Listas de direcciones del firewall"),
    ReadCapability("firewall_connections", "/ip/firewall/connection", "Conexiones que el router mantiene actualmente"),
    ReadCapability("dhcp_servers", "/ip/dhcp-server", "Servidores DHCP configurados"),
    ReadCapability("dhcp_leases", "/ip/dhcp-server/lease", "Concesiones DHCP actuales"),
    ReadCapability("dhcp_networks", "/ip/dhcp-server/network", "Redes anunciadas por DHCP"),
    ReadCapability("dhcp_alerts", "/ip/dhcp-server/alert", "Configuración de alertas DHCP"),
    ReadCapability("dhcp_options", "/ip/dhcp-server/option", "Opciones DHCP configuradas"),
    ReadCapability("ip_pools", "/ip/pool", "Rangos de direcciones IP"),
    ReadCapability("interfaces", "/interface", "Interfaces y su estado actual"),
    ReadCapability("vlans", "/interface/vlan", "Interfaces VLAN"),
    ReadCapability("bridges", "/interface/bridge", "Bridges configurados"),
    ReadCapability("bridge_ports", "/interface/bridge/port", "Puertos asociados a bridges"),
    ReadCapability("bridge_vlans", "/interface/bridge/vlan", "VLAN de los bridges"),
    ReadCapability("system_resource", "/system/resource", "Recursos y tiempo de actividad del router"),
    ReadCapability("system_identity", "/system/identity", "Nombre del router"),
    ReadCapability("system_clock", "/system/clock", "Reloj y zona horaria del router"),
    ReadCapability("system_routerboard", "/system/routerboard", "Datos de la placa RouterBOARD"),
    ReadCapability("logs", "/log", "Eventos presentes en el búfer de logs", "recent_events"),
    ReadCapability("simple_queues", "/queue/simple", "Colas simples configuradas"),
    ReadCapability("ospf_neighbors", "/routing/ospf/neighbor", "Vecinos OSPF actuales"),
)

READ_CAPABILITIES_BY_PATH = {capability.path: capability for capability in READ_CAPABILITIES}
READ_CAPABILITIES_BY_NAME = {capability.name: capability for capability in READ_CAPABILITIES}


def resolve_read_path(path: str) -> ReadCapability:
    """Normalize a RouterOS menu and reject anything outside the catalog."""
    clean_path = path.strip().rstrip("/")
    if not clean_path.startswith("/"):
        clean_path = f"/{clean_path}"
    capability = READ_CAPABILITIES_BY_PATH.get(clean_path)
    if capability is None:
        allowed = ", ".join(READ_CAPABILITIES_BY_PATH)
        raise ValueError(f"Path '{clean_path}' is not in the whitelist of allowed read-only commands. Allowed: {allowed}")
    return capability
