"""Catálogo de capacidades. La habilitación no garantiza conectividad ni cobertura."""
from dataclasses import dataclass
from typing import Literal

from pydantic import Field

from services.fibot_queries import Arguments, GROUPS_BY_SOURCE, Search
from services.fibot_mikrotik import MikroTikRead
from services.fibot_mikrotik_history import MikroTikLogSearch
from services.fibot_ip_correlation import IPInvestigation
from services.fibot_mikrotik_incident import MikroTikIncidentInvestigation
from services.fibot_memory import MemorySearch
from services.fibot_foreign_ips import ForeignIPs

HARNESS_VERSION = "6.0"

# Server-composed procedures. They do not expose new arbitrary query arguments to the model.
DIAGNOSTICS = {
    "mail": ("Correo", "Alertas y archivos Wazuh", "Agente de correo o equipo explícito", "Muestras por origen"),
    "proxy": ("Proxy web", "Archivos HTTP y alertas Wazuh", "Rol proxy o equipo explícito", "Accesos decodificados"),
    "server": ("Servidor", "Alertas Wazuh", "Agente habilitado", "Periodicidad de una regla por equipo"),
    "network": ("Red", "MikroTik y muestras WAN/DNS", "Router configurado", "Estado actual separado del histórico"),
    "suricata": ("Suricata", "Alertas Wazuh", "Agente habilitado", "Solo eventos identificados como Suricata"),
    "glpi": ("GLPI", "Inventario local", "Nombre de agente verificado", "Última sincronización de activos"),
    "crowdsec": ("CrowdSec", "Decisiones activas", "IP explícita", "Estado actual de esa IP"),
}


@dataclass(frozen=True)
class Tool:
    sources: tuple[str, ...]
    agent_scope: Literal["required", "optional", "independent"]
    requirements: str
    limits: str
    model: type[Arguments]
    description: str

    def definition(self, name):
        return {"name": name, "description": self.description, "parameters": self.model.model_json_schema()}


class IPs(Arguments):
    ips: list[str] = Field(min_length=1, max_length=10)


class Bulletin(Arguments):
    cve: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")


class WebBulletin(Arguments):
    product: Literal["PHP", "OpenJDK", "Nginx", "Linux", "Windows", "OpenSSL", "Apache HTTP Server"]
    days: int = Field(default=2, ge=1, le=14)


class Documentation(Arguments):
    question: str = Field(min_length=3, max_length=2000)
    product: str | None = Field(None, max_length=60)
    version: str | None = Field(None, max_length=80)
    topic: str | None = Field(None, max_length=120)
    limit: int = Field(5, ge=1, le=8)


TOOLS: dict[str, Tool] = {
    "consultar_historial": Tool(
        ('fibot_memory',), "optional",
        "Turnos indexados", "El historial no verifica hechos actuales.",
        MemorySearch, "Busca investigaciones previas de Fibot por tema o IP. Devuelve preguntas, referencias al turno y métricas guardadas; los hechos históricos requieren verificar cobertura y vigencia. Usar para '¿ya había pasado?' o comparaciones con la semana pasada."),
    "listar_ips_extranjeras": Tool(
        ('archives', 'geoip'), "required",
        "Accesos NPM y base GeoIP para clasificar", "Hasta 500 grupos por página.",
        ForeignIPs, "Lista IP públicas no pertenecientes al país de referencia que hicieron peticiones HTTP observadas en accesos NPM de Wazuh Archives. Por defecto últimos 10 minutos; start/end para intervalo explícito. Requiere agentes seleccionados. GeoIP desconocido se informa aparte. No equivale a conexiones activas."),
    "buscar_documentacion": Tool(
        ('documentation',), "independent",
        "Biblioteca indexada", "Hasta 8 extractos.",
        Documentation, "Busca procedimientos y referencias en la biblioteca RAG. No requiere agentes. Citá con el formato [D...] usando el valor exacto de citation_id; no escribas [citation_id: D...]."),
    "consultar_mikrotik": Tool(
        ('routeros',), "independent",
        "Router configurado y filtros según recurso", "Estado actual o búfer reciente, hasta 50 filas.",
        MikroTikRead, "Lee el MikroTik configurado, sin seleccionar agentes Wazuh. "
                          "Recursos: dhcp_leases y arp requieren ip o mac exacta; interfaces admite name exacto; "
                          "routes requiere destination exacta (por ejemplo 0.0.0.0/0); system_resource, "
                          "dhcp_clients, pppoe_clients, dns_settings, firewall_connections y logs no admiten filtros. "
                          "Para contar conexiones actuales usá firewall_connections; dhcp_leases no representa conexiones. "
                          "Todos muestran estado actual, salvo logs que muestra solo el búfer reciente. Máximo 50 filas."),
    "consultar_logs_mikrotik": Tool(
        ('mikrotik_logs',), "independent",
        "Histórico local del recolector", "Hasta 50 filas, sujeto a cobertura.",
        MikroTikLogSearch, "Consulta los logs históricos guardados localmente por NetShield; no llama al router ni requiere agentes Wazuh. "
                               "Filtra por period (5m, 15m, 1h, 24h, 7d, hoy, ayer), topic exacto e IP exacta presente en el mensaje. "
                               "Sin period usa 24h; start/end con zona horaria sirven para intervalos explícitos o seguimientos. "
                               "Distingue hora del evento y de recepción, estado del recolector y posibles huecos. Máximo 50 filas."),
    "investigar_ip": Tool(
        ('mikrotik_logs', 'routeros', 'alerts', 'archives', 'reputation'), "optional",
        "IP exacta, agentes para Wazuh", "Hasta 10 ejemplos por fuente. DHCP y ARP son actuales.",
        IPInvestigation, "Cruza una IP exacta entre logs locales de MikroTik, DHCP y ARP actuales, Wazuh Alerts y accesos NPM de Wazuh Archives. "
                     "Usá esta herramienta cuando la pregunta requiera relacionar fuentes o investigar una IP. "
                     "Logs y Wazuh usan la misma ventana (5m, 15m, 1h, 24h, 7d, hoy, ayer o start/end); DHCP/ARP son actuales. "
                     "Wazuh solo se consulta para agentes seleccionados. Cada fuente informa si respondió, no tuvo coincidencias o no pudo comprobarse."),
    "investigar_incidente_mikrotik": Tool(
        ('mikrotik_logs', 'wan_dns', 'routeros', 'alerts'), "optional",
        "Ventana común, agentes para Wazuh", "Hasta 20 evidencias por fuente.",
        MikroTikIncidentInvestigation,
        "Investiga un corte o incidente del router en una ventana común: logs y muestras WAN/DNS históricos locales, interfaces/ruta por defecto/recursos, "
        "clientes DHCP y PPPoE y DNS actuales "
        "y alertas Wazuh de las reglas MikroTik, si hay agentes seleccionados. Para 'hace N minutos' usá "
        "incident_minutes_ago=N y context_minutes para ampliar; para intervalos explícitos usá start/end con zona horaria. "
        "Devuelve transiciones WAN/DNS observadas entre dos muestras, con desde/hasta y cobertura. "
        "El estado actual no reconstruye el pasado. Devuelve evidencias y cobertura por fuente; no demuestra la causa."),
    "consultar_wazuh": Tool(
        ('alerts', 'archives', 'packages', 'cves'), "required",
        "Índice y agentes seleccionados", "Hasta 50 filas o grupos. Inventario actual sin ventana.",
        Search, "Consulta de solo lectura. archives=accesos NPM, alerts=reglas, packages y cves=inventario actual. "
                        "Agrupaciones por fuente: " + "; ".join(
                            f"{source}={', '.join(groups)}" for source, groups in GROUPS_BY_SOURCE.items()
                        ) + ". path filtra una ruta exacta. Para cves usá cve con el identificador exacto. "
                        "Para 'ayer' enviá period='ayer'. Reservá start/end para intervalos explícitos o seguimientos."),
    "reputacion_ip": Tool(
        ('abuseipdb', 'virustotal'), "independent",
        "IP conocida y pública para consulta externa", "Hasta 10 IP.",
        IPs, "Consultar AbuseIPDB y VirusTotal por IP públicas indicadas expresamente por el usuario o observadas en resultados. Indicar fecha y estado separados por proveedor."),
    "aviso_cve": Tool(
        ('advisories',), "independent",
        "Identificador CVE válido", "Un CVE por consulta.",
        Bulletin, "Buscar el aviso público de un CVE conocido en fuentes oficiales."),
    "buscar_aviso": Tool(
        ('browser_search', 'nvd'), "independent",
        "Búsqueda web habilitada y fecha verificable", "Hasta 14 días y 3 candidatos.",
        WebBulletin, "Buscar avisos públicos recientes del producto mediante browser_search."),
    "preparar_lista": Tool(
        ('blocklist',), "independent",
        "IP conocidas", "Vista previa sin escritura, hasta 10 IP.",
        IPs, "Preparar vista previa de estas IP del resultado para revisión humana. Sin escritura."),
}


def enabled(name: str, browser_search: bool) -> bool:
    return name in TOOLS and (name != "buscar_aviso" or browser_search)


def functions(browser_search: bool) -> list[dict]:
    return [{"type": "function", "function": tool.definition(name)}
            for name, tool in TOOLS.items() if enabled(name, browser_search)]


def capabilities(browser_search: bool) -> dict:
    diagnostics = [{"id": key, "label": label, "source": source, "requires": requires,
                    "coverage": coverage, "read_only": True}
                   for key, (label, source, requires, coverage) in DIAGNOSTICS.items()]
    return {"version": HARNESS_VERSION, "diagnostics": diagnostics, "tools": [
        {**tool.definition(name), "sources": tool.sources, "agent_scope": tool.agent_scope,
         "requirements": tool.requirements, "limits": tool.limits, "enabled": enabled(name, browser_search)}
        for name, tool in TOOLS.items()
    ]}


def for_task(question: str, browser_search: bool, incident=False):
    """Select a union of relevant families. Keep ambiguous queries open."""
    import re
    offered = functions(browser_search)
    if incident:
        return [t for t in offered if t["function"]["name"] == "investigar_incidente_mikrotik"]
    names = set()
    if re.search(r"wazuh|alert|regla|evento|archivo|404|peticion|trafico|acceso|agente|paquete|inventario", question):
        names.update(("consultar_wazuh", "buscar_documentacion", "investigar_ip", "listar_ips_extranjeras",
                      "reputacion_ip", "preparar_lista"))
    if re.search(r"mi[ck]rotik|router|interfaz|ether\d|dhcp|pppoe|\barp\b|\bwan\b", question):
        names.update(("consultar_mikrotik", "consultar_logs_mikrotik", "investigar_ip",
                      "investigar_incidente_mikrotik", "buscar_documentacion"))
    if re.search(r"\bips?\b|\d+\.\d+\.\d+\.\d+|extranjera|reputacion", question):
        names.update(("consultar_wazuh", "listar_ips_extranjeras", "investigar_ip", "reputacion_ip",
                      "preparar_lista", "consultar_mikrotik", "consultar_logs_mikrotik"))
    if re.search(r"cve|vulnerabil|aviso|boletin", question):
        names.update(("buscar_aviso", "aviso_cve", "consultar_wazuh", "buscar_documentacion"))
    if re.search(r"manual|documentacion|guia|configura|procedimiento", question):
        names.update(("buscar_documentacion", "consultar_historial"))
    if names:
        names.add("consultar_historial")
        return [t for t in offered if t["function"]["name"] in names]
    return offered


def normalize(name, args):
    if not isinstance(args, dict):
        raise ValueError("Los parámetros deben ser un objeto JSON")
    args = dict(args)
    for key in ("source", "group", "period", "resource"):
        if isinstance(args.get(key), str):
            args[key] = args[key].strip().lower()
    if name == "consultar_wazuh":
        if args.get("group") in ("rule", "agent") and "limit" not in args:
            args["limit"] = 50
        if isinstance(args.get("rule"), int) and not isinstance(args["rule"], bool):
            args["rule"] = str(args["rule"])
        if isinstance(args.get("cve"), str):
            args["cve"] = args["cve"].strip().upper()
    return args
