"""Resolve user text before reading attachments, calling a model or building any query."""
from datetime import datetime, timedelta
from difflib import get_close_matches
from ipaddress import ip_address
import re
import unicodedata

from services.fibot_queries import ART

MONTHS = "enero febrero marzo abril mayo junio julio agosto septiembre octubre noviembre diciembre".split()
STOP = set("el la los las un una de en por con sin del al mi esa ese este esta todos todas ambos otros demas mail correo proxy proxies wazuh mikrotik router hoy ayer horario hora horas minutos min alerta alertas logs eventos registros regla reglas ultimos ultimas ultimo ultima total cantidad general cada que cual como donde cuando estuvo hubo tengo hay son fue aparecen aparece activo conectado esta internet trafico produccion detalle tiempo real mis agentes servidores equipos servidor agente equipo actual argentina buenos aires esos estas mismos dos nombres semana pasada conjunto red grafico tabla dias grupo ip durante desde entre todo historial dia mas menos".split())


def norm(text):
    text = "".join(c for c in unicodedata.normalize("NFKD", text.lower()) if not unicodedata.combining(c))
    text = re.sub(r"\b(?:wazhu|wazu|wasuh|wazuhh)\b", "wazuh", text)
    text = re.sub(r"\b(?:alretas|alertsa|alerats)\b", "alertas", text)
    text = re.sub(r"\b(?:microtik|mikrotick)\b", "mikrotik", text)
    return " ".join(text.strip(" ¿?¡!.").split())


def interval(text, anchor):
    """Return an absolute half-open interval, or None to inherit a compatible previous one."""
    local = anchor.astimezone(ART)
    midnight = local.replace(hour=0, minute=0, second=0, microsecond=0)
    date = re.search(r"\b(\d{1,2}) de ([a-z]+) de (\d{4})\b", text)
    numeric = re.search(r"\b(\d{1,2})/(\d{1,2})/(\d{4})\b", text)
    iso = re.search(r"\b(\d{4})-(\d\d)-(\d\d)\b", text)
    relative = re.findall(r"\b(hoy|ayer|anteayer)\b", text)
    duration = re.search(r"\b(?:ultim[oa]s?|estos|estas)\s+(\d+)\s*(minutos?|mins?|m|horas?|hs?|dias?|d)\b", text)
    clock = re.search(r"\b(?:entre |de |desde )?(\d{1,2}):(\d\d)\s*(?:hasta|y|a|-)\s*(?:las )?(\d{1,2}):(\d\d)\b", text)
    if sum(bool(x) for x in (date, numeric, iso, relative, duration)) > 1 or len(set(relative)) > 1:
        raise ValueError("Hay más de un período. Indicá cuál querés consultar primero.")
    try:
        if duration:
            seconds = int(duration[1]) * {"m": 60, "h": 3600, "d": 86400}[duration[2][0]]
            if not 0 < seconds <= 31 * 86400 or clock:
                raise ValueError()
            start, end = local - timedelta(seconds=seconds), local
        elif re.search(r"\b(?:ultima media hora|ultim[oa] hora|ultima semana)\b", text):
            start, end = local - timedelta(minutes=30 if "media hora" in text else 10080 if "semana" in text else 60), local
        elif date or numeric or iso or relative or clock:
            if date:
                midnight = midnight.replace(year=int(date[3]), month=MONTHS.index(date[2])+1, day=int(date[1]))
            elif numeric:
                midnight = midnight.replace(year=int(numeric[3]), month=int(numeric[2]), day=int(numeric[1]))
            elif iso:
                midnight = midnight.replace(year=int(iso[1]), month=int(iso[2]), day=int(iso[3]))
            elif relative:
                midnight -= timedelta(days={"hoy": 0, "ayer": 1, "anteayer": 2}[relative[0]])
            else:
                raise ValueError()
            start, end = midnight, local if midnight.date() == local.date() else midnight + timedelta(days=1)
            if clock:
                start = midnight.replace(hour=int(clock[1]), minute=int(clock[2]))
                end = midnight.replace(hour=int(clock[3]), minute=int(clock[4]))
            elif re.search(r"\d{1,2}:\d\d", text):
                raise ValueError()
        elif re.search(r"\b(?:anoche|recien|hace un rato|mas temprano|esta manana|esta tarde|a las \d|\d{1,2}/\d{1,2})\b", text):
            raise ValueError()
        else:
            return None
        if end <= start:
            raise ValueError()
        return {"start": start.isoformat(), "end": end.isoformat()}
    except (ValueError, OverflowError):
        raise ValueError("Indicá día, hora de inicio y fin en Buenos Aires, o una duración de hasta 31 días.") from None


def identities(rows):
    names = {}
    for row in rows:
        for alias in [row["name"], *row.get("aliases", [])]:
            names.setdefault(norm(alias), set()).add(row["id"])
    return names


def investigation_request(q):
    if re.search(r"\b(?:ultimo log|conexion(?:es)? activas|inventario|paquetes?|cves?|vulnerabilidades?|"
                 r"documentacion|que significa|que es|como configur\w*|historial de consultas|reputacion|"
                 r"bloque\w*|extranjeras?|corte|caida|interfaz|interfaces|dhcp|arp|conntrack|pppoe|dns|"
                 r"imagen|captura|grafico|adjunto|autenticacion|sesion(?:es)?)\b", q):
        return False
    return bool(re.search(r"\b(?:investig\w*|averigua\w*|indaga\w*|analiza\w*|diagnostica\w*|"
                          r"que (?:anda |esta |estuvo )?(?:paso|pasando|sucede|sucedio|ocurrio)|"
                          r"que hay de nuevo|novedades|panorama|como (?:andamos|venimos)|"
                          r"por que|a que se debe|que (?:lo )?explica|posibles causas|busca patrones|"
                          r"profundiza\w*|llega al fondo|todo bien)\b", q))


def security_intent(q):
    """Detect evidence requests, leaving inventory, HTTP, outages and simple counts alone."""
    if re.search(r"\b(?:cves?|paquetes|inventario|archives|http|caida|corte|ultimo log|reputacion|bloquea\w*)\b", q):
        return None
    if re.search(r"\b(?:infrecuentes?|poco frecuentes?|algo raro|fuera de lo habitual|que cambio|inusual(?:es)?|anomalias?|anomalo|atipic\w*|habitual|fuera de lo normal|reglas? raras?|cambio de patron)\b", q):
        return "baseline"
    if re.search(r"\b(?:autenticaci(?:on|ones)|logins?|sesion(?:es)?|inicios? de sesion|accesos? fallidos?)\b", q) or (
            re.search(r"\b(?:fallos?|fallid\w*|intentos?)\b", q) and re.search(r"\b(?:exitos?|exitosos?|entro|ingreso|logro entrar)\b", q)):
        return "auth"
    if re.search(r"\b(?:cronologia|linea de tiempo|duplicad\w*|contradic\w*|coincidencias?|(?:ip|ips|usuarios?|origen(?:es)?) (?:en comun|comunes?|compartid\w*)|mism[oa]s? (?:ip|usuarios?|origen))\b", q):
        return "timeline"
    if re.search(r"\b(?:significa|explica\w*|definicion|documentacion|version|que es)\b", q) and re.search(
            r"\bregla\s*(?:id\s*)?#?\d+\b", q):
        return "timeline"
    if re.search(r"\bcompara\w*\b", q) and len(set(re.findall(r"\b0\d\d\b", q))) >= 2:
        return "timeline"
    if re.search(r"\b(?:compara\w*|correlacion\w*|cruza\w*|relacion\w*)\b", q) and re.search(
            r"\b(?:regla\s*(?:id\s*)?#?\d+|alertas?|eventos?|wazuh)\b", q):
        return "timeline"
    return None


def mail_components(q):
    return [label for label, pattern in (("Postfix", r"\b(?:postfix|smtp)\b"), ("Dovecot", r"\b(?:dovecot|imap|pop3)\b"),
                                         ("PAM", r"\bpam\b")) if re.search(pattern, q)]


def diagnostic_routes(q):
    """Recognise service questions without treating a host name as proof of a role."""
    if re.search(r"\b(?:que es|como configur\w*|manual|documentacion|que significa|instala\w*|elimina\w*|crea\w*|bloquea|desbloquea)\b", q):
        return []
    routes = []
    if re.search(r"\b(?:correos?|mail|smtp|postfix|dovecot|imap|pop3)\b", q):
        routes.append("mail")
    if re.search(r"\b(?:prox(?:y|ies)|npm|nginx|logs? web|registros? web|cobertura (?:web|http)|advertencias? web|accesos web|logs? http)\b", q):
        routes.append("proxy")
    if (re.search(r"\b(?:periodicidad|cada cuanto|intervalos?|frecuencia|se repite|compar[a-z]* estados?|patron de la regla)\b", q)
            and re.search(r"\b(?:regla|533)\b", q)) or re.search(
            r"\b(?:diagnostico (?:de |del )?|salud (?:de |del )?|como (?:anda|esta|viene) (?:el )?)servidor(?:es)?\b", q):
        routes.append("server")
    if re.search(r"\b(?:diagnostico (?:de |del )?(?:la )?(?:red|router|mikrotik)|(?:como (?:esta|viene|anda)|estado de) (?:la )?red|salud de (?:la )?red|y (?:la )?red)\b", q) or (
            routes and re.search(r"\by (?:el )?(?:router|mikrotik)\b", q)):
        routes.append("network")
    for key in ("glpi", "suricata", "crowdsec"):
        if re.search(rf"\b{key}\b", q):
            routes.append(key)
    return routes


def resolve(question, mode, manual, catalog, anchor, previous=(), *, export_enabled=False):
    q = norm(question)
    rows = {a["id"]: a for a in catalog["agents"]}
    names = identities(rows.values())
    base = set(rows)
    chosen = set(manual) if mode == "manual" else base.copy()
    prior = previous[0] if previous else {}
    follow = bool(prior and re.search(r"^(?:y\b|tambien\b|solo\b|ahora en\b|cuantas fueron|cuantas veces aparecio|compar[a-z]* esos|los demas|en ese|mismo periodo|desglosa|mostrame esas)", q))
    rule = re.search(r"\bregla\s*(?:id\s*)?#?(\d+)\b", q)
    security = security_intent(q)
    shared = security == "timeline" and re.search(r"\b(?:en comun|comunes?|compartid\w*|mism[oa]s? (?:ips?|usuarios?|origen))\b", q)
    if shared and len(prior.get("expected", [])) > 1:
        follow = True
    ip = next((v.strip("()[],;") for v in q.split() if re.fullmatch(r"(?:\d+\.){3}\d+", v.strip("()[],;"))), None)
    if not ip and not shared and re.search(r"\b(?:esa|esta|misma) ip\b", q):
        ip = prior.get("ip")
    carry_security = (not security and follow and prior.get("objective") in {"timeline", "baseline", "auth"}
                      and re.match(r"^(?:y|tambien|solo|ahora) (?:en |para |el |ayer|hoy|0\d\d)", q)
                      and not re.search(r"\b(?:cuantos?|cuantas?|paquetes|cves?|inventario|http|archives|router|mikrotik|correo|proxy)\b", q))
    if carry_security:
        security = prior["objective"]
    docs = bool(re.search(r"\b(que es|que significa|documentacion|manual|como configur\w*|explica\w* la regla|definicion)\b", q))
    router = bool(re.search(r"\b(mikrotik|router|routeros|conntrack|arp|dhcp|pppoe)\b", q))
    if carry_security and "router" in prior.get("sources", []):
        router = True
    routes = diagnostic_routes(q)
    if follow and not routes and prior.get("diagnostics") and not rule and not re.search(
            r"\b(?:alertas?|cves?|paquetes?|inventario|regla|ssh|autenticacion|cronologia|router|mikrotik)\b", q):
        routes = prior["diagnostics"]
    if "network" in routes:
        router = True
    services = [key for key in routes if key in {"mail", "proxy"}]
    service = services[0] if services else None
    if follow and not service and not re.search(r"\ben (?:el )?(?:agente |servidor )?\w+", q):
        service = prior.get("service")
    comparison = bool(re.search(r"\b(?:esos dos|ambos|los dos anteriores)\b", q))
    others = bool(re.search(r"\b(?:los demas|los otros|el resto)\b", q))
    historical = bool(re.search(r"\b(alertas?|eventos?|ocurrio|aparecio|hubo|registro|cuantas|cuantos|logs?|errores|accesos?|trafico|peticiones|404|ayer|hoy)\b", q))
    operational = historical or bool(service or ip or rule or follow or others or comparison or re.search(
        r"\b(?:wazuh|agentes?|servidor|equipos?|estado|actividad|andan?|viene|novedades|paso|raro|inventario|cves?|vulnerabilidades|paquetes|gestor|andamos|venimos|panorama|movimiento|anomalias|sospechoso|fallas|incidentes|algun problema|todo bien|0[0-9]{2})\b", q))
    investigating = investigation_request(q)
    operational = operational or bool(routes) or bool(security) or (investigating and bool(re.search(
        r"\b(?:investiga\w*|panorama|profundiza\w*|que (?:anda |esta )?pasando|http|archives|seguridad)\b", q)))
    named_host = bool(set(re.findall(r"[\w.-]+", q)).intersection(names))
    if router and not re.search(r"\b(?:wazuh|alertas?|agentes?|reglas?|0\d\d)\b", q) and not ip and not carry_security and not ((security or investigating or routes) and named_host) and not set(routes) - {"network"}:
        operational = False
    if routes == ["crowdsec"] and not named_host and not re.search(r"\b(?:agentes?|servidor|0\d\d)\b", q):
        operational = False
    if docs and not historical and not (security and (follow or re.search(r"\b(?:agentes?|servidores?|0\d\d)\b", q)
                                                     or set(q.split()).intersection(names))):
        operational, router = False, False
    sources = (["documentation"] if docs else []) + (["router"] if router else [])
    sources.extend(k for k in routes if k in {"glpi", "suricata", "crowdsec"})
    info = {"mode": mode, "manual": sorted(set(manual)) if mode == "manual" else [],
            "version": catalog.get("version"), "expected": [], "names": {}, "sources": sources,
            "reason": "", "warnings": [], "rule": rule[1] if rule else prior.get("rule") if follow else None,
            "ip": ip or (prior.get("ip") if follow else None), "service": service, "follow": follow,
            "diagnostics": routes, "objective": "documentation" if docs and not operational else "general",
            "reference": prior.get("turn_id") if follow else None, "window": None}
    def stop(message, retry=False):
        return {**info, "expected": [], "clarify": message, "reason": message, "retry_inventory": retry}
    if mode == "manual" and not manual:
        return stop("Seleccioná al menos un agente o cambiá el modo de alcance.")
    if ip:
        try:
            ip_address(ip)
        except ValueError:
            return stop("La dirección IP no es válida. Revisá sus cuatro números.")
    if re.search(r"\b(?:esa|esta|misma) ip\b", q) and not ip and not shared:
        return stop("Indicá la IP que querés investigar.")
    if operational and not router and re.search(r"\bhace \d+ (?:minutos?|horas?|dias?)\b", q):
        return stop("¿Querés el intervalo hasta ahora o una ventana alrededor de ese momento?")
    if operational or router or routes:
        try:
            info["window"] = interval(q, anchor) or (prior.get("window") if follow else None)
        except ValueError as exc:
            return stop(str(exc))
    if info.get("window") and re.search(r"\b(?:hoy|ayer|anteayer|ultim[oa]s?)\b", q) and not re.search(r"\d{1,2}:\d{2}", q):
        info["relative"] = q
    matches = set()
    tokens = set(re.findall(r"[\w.-]+", q))
    mentioned = tokens.intersection(names)
    mentioned.update(alias for alias in names if " " in alias and f" {alias} " in f" {q} ")
    for alias in sorted(mentioned):
        ids = names[alias]
        if len(ids) != 1:
            return stop("Nombre ambiguo. Indicá el ID de " + ", ".join(sorted(ids)) + ".")
        matches.update(ids)
    if not operational and not (matches and not docs and not router):
        info["reason"] = "Consulta independiente de los agentes Wazuh."
        return info
    if not routes or set(routes) - {"glpi", "crowdsec"}:
        sources.append("wazuh")
    if not rows or catalog.get("stale"):
        return stop("Inventario sin verificar. Actualizalo antes de consultar equipos.", True)
    info["warnings"].extend(catalog.get("warnings", []))
    if chosen - base:
        return stop("Hay agentes manuales fuera del inventario habilitado. Revisá la selección.", True)
    manager = bool(re.search(r"\b(?:gestor|manager|agente 000)\b", q))
    all_requested = mode == "all" or bool(re.search(r"\btodos? (?:los )?(?:agentes|equipos|servidores)\b", q))
    if manager:
        matches.add("000")
    if re.search(r"\b(?:agente|servidor|equipo) (?:inexistente|desconocido)\b", q):
        return stop("Indicá un equipo verificado antes de consultar.")
    # Explicit IDs, including lists. A rule ID, IP component or clock time is not a machine.
    for raw in re.findall(r"\b(?:agente(?: wazuh)?|servidor|equipo|id)\s*#?(\d{1,10})(?![\d.])", re.sub(r"regla\s+id\s+\d+", "", q)):
        matches.add(raw.zfill(3))
    for raw in re.findall(r"(?<![\w.:/-])0\d\d(?![\w.:/-])", re.sub(r"regla\s*#?\d+", "", q)):
        matches.add(raw)
    identifying = bool(re.search(r"\b(?:servidor|equipo|agente) (?:con (?:la |esta )?ip|con ip|de ip|con la direccion)\b", q))
    if identifying:
        ids = [k for k, row in rows.items() if ip and row.get("ip") == ip]
        if len(ids) != 1:
            return stop("No encontré un equipo único para esa IP. Indicá su ID.", True)
        matches.add(ids[0])
        info["ip"] = None
    if len(matches) > 1 and identifying:
        return stop("La IP y el nombre apuntan a equipos distintos. Aclará cuál querés consultar.")
    if matches - base:
        return stop("El ID indicado no pertenece al inventario habilitado.", True)
    if matches - chosen:
        return stop("El equipo mencionado queda fuera de Manual. Cambiá la selección para consultarlo.")
    destinations = re.findall(r"\b(?:agente(?: wazuh)?|servidor|equipo|en|alertas? de|eventos? de|logs? de|actividad de|tuvo)\s+([a-z][\w.-]*)", q)
    for token in destinations:
        if routes and token in {"web", "http", "nginx", "dovecot", "postfix", "pam", "glpi", "suricata", "crowdsec", "red"}:
            continue
        if (security and token in {"comun", "pam", "sshd", "postfix", "dovecot", "sesiones", "login", "logins"}) or any(alias.startswith(token + " ") for alias in mentioned):
            continue
        if token not in STOP and token not in names and token not in MONTHS and token not in {"cuanto", "promedio", "comparacion", "formato", "detalle", "seguridad", "nivel", "autenticacion", "error", "fallos", "acceso", "ssh", "riesgo", "tipo", "origen", "todos", "general", "mas", "datos", "venta", "linea"}:
            hints = get_close_matches(token, names, n=3, cutoff=.6)
            return stop("No identifiqué «" + token + "». Indicá un ID o nombre verificado." +
                        (" Posibles coincidencias: " + ", ".join(hints) if hints else ""), True)
    if "000" in chosen and mode == "auto" and not (all_requested or "000" in matches):
        chosen.remove("000")
        info["warnings"].append("El gestor 000 se incluye al pedirlo o elegir Todos.")
    if comparison and not matches and len(prior.get("expected", [])) == 2 and not others:
        targets, reason = set(prior["expected"]), "Comparación de los dos agentes anteriores."
        if not targets <= chosen:
            return stop("Los dos agentes anteriores no están dentro del alcance actual.")
    elif (comparison and not matches) or others:
        recent = []
        for item in previous:
            if item.get("expected") and len(item["expected"]) == 1 and item["expected"][0] not in recent:
                recent.append(item["expected"][0])
            if comparison and len(recent) == 2:
                break
            if not item.get("follow"):
                break
        if comparison:
            if len(recent) != 2 or not set(recent) <= chosen:
                return stop("Indicá los dos agentes que querés comparar dentro del alcance.")
            targets, reason = set(recent), "Comparación de los dos agentes anteriores."
        else:
            if not prior.get("expected"):
                return stop("Primero indicá qué equipos querés excluir.")
            targets, reason = chosen - set(recent) - set(prior["expected"]), "Se excluyeron los agentes ya consultados."
    elif matches:
        targets, reason = matches, "Identidad explícita verificada en el inventario."
    elif follow and prior.get("diagnostics") == routes and routes and prior.get("expected") and not all_requested:
        targets, reason = set(prior["expected"]), "Se conserva el alcance del diagnóstico anterior."
        if not targets <= chosen:
            return stop("El alcance anterior ya no está disponible. Elegí los agentes nuevamente.")
    elif service:
        targets = {k for k in chosen if set(services or [service]).intersection(rows[k].get("roles", []))}
        reason = "Servicio verificado por configuración o evidencia."
        if not targets:
            return stop("No hay un equipo verificado para ese servicio dentro del alcance.")
    elif follow and prior.get("expected") and not all_requested:
        targets, reason = set(prior["expected"]), "Se conserva el alcance de la investigación."
        if not targets <= chosen:
            return stop("El alcance anterior ya no está disponible. Elegí los agentes nuevamente.")
    elif router and "wazuh" in sources and not ip and not security and not investigating:
        targets = {k for k in chosen if "mikrotik_exporter" in rows[k].get("roles", [])}
        reason = "Agentes exportadores de MikroTik verificados."
        if not targets:
            return stop("Falta identificar el exportador de MikroTik a Wazuh.")
    else:
        targets, reason = chosen, "Todos los agentes habilitados." if all_requested else (
            "Restricción manual." if mode == "manual" else "Consulta general dentro del piloto.")
    if not targets:
        return stop("No quedan agentes habilitados en ese alcance.")
    if service and matches and any(service not in rows[k].get("roles", []) for k in targets):
        info["warnings"].append("El servicio solicitado no está verificado para todos los equipos mencionados.")
    if router and not export_enabled:
        info["warnings"].append("Exportación local de MikroTik inactiva. Cobertura histórica sin confirmar.")
    if any(rows[k].get("status") != "active" for k in targets):
        info["warnings"].append("Hay equipos sin conexión actual. Su histórico puede seguir disponible.")
    info.update(expected=sorted(targets), names={k: rows[k]["name"] for k in sorted(targets)}, reason=reason)
    if not routes and matches and not (rule or docs or router or ip) and re.search(
            r"\b(?:advertencias?|dominios?|archivos? de acceso|cobertura de accesos)\b", q) and any(
            "proxy" in rows[a].get("roles", []) for a in matches):
        routes = ["proxy"]
        info["diagnostics"] = routes
    if not routes and matches and not (rule or security or follow or docs or ip or router) and re.search(
            r"\b(?:como (?:esta|viene|anda)|diagnostico|salud de)\b", q):
        routes = [key for key in ("mail", "proxy", "server") if any(key in rows[a].get("roles", []) for a in targets)]
        info["diagnostics"] = routes
    if routes:
        if "mail" in routes:
            info["mail_components"] = mail_components(q) or (
                prior.get("mail_components", []) if follow and not diagnostic_routes(q) else [])
        info["diagnostic_targets"] = {
            key: sorted(a for a in targets if key not in {"mail", "proxy"} or key in rows[a].get("roles", [])
                        or (matches and len(services) == 1))
            for key in routes}
    count = bool(re.search(r"\b(cuantas?|cuantos?|cantidad|total|conta|numero de)\b", q))
    info["checks"] = []
    if re.search(r"\b(alertas?|reglas?)\b", q) and not docs:
        info["checks"].append("alerts")
    if re.search(r"\b(peticiones|404|accesos http|archives)\b", q):
        info["checks"].append("archives")
    if re.search(r"\b(por regla|que reglas|desglose de reglas)\b", q):
        info["checks"].append("rule_groups")
    if not (docs or router or info["ip"] or service or "archives" in info["checks"] or "rule_groups" in info["checks"]) and (
            comparison or (follow and prior.get("objective") in {"alerts", "compare"}) or
            (count and (info["rule"] or "alerta" in q))):
        if not re.search(r"\b(nivel|criticas?|por hora|por dia|severidad|filtra|grafico|desglosa|con origen|usuarios?|origen|por ip|ip origen|autenticacion|fallid\w*)\b", q):
            info["objective"] = "compare" if comparison else "alerts"
    elif service:
        info["objective"] = service
    if len(matches) >= 2 and not security and not service and (
            (re.search(r"\bcompara\w*\b", q) and not info["checks"]) or (rule and not count)):
        security = "timeline"
    if security:
        info["objective"] = security
        match = re.search(r"\b(ssh|sshd|dovecot|postfix|pam)\b", q)
        info["security_service"] = match[1] if match else prior.get("security_service") if carry_security else None
    return info


def context_hint(info):
    return {k: info.get(k) for k in ("objective", "sources", "window", "service", "ip", "rule", "reference", "preferences")}


def bind_parameters(name, args, info):
    """Pin entities and absolute dates independently of the wording generated by a model."""
    if not info:
        return args
    args = dict(args)
    event = name == "consultar_wazuh" and args.get("source") in {"alerts", "archives"}
    if info.get("window") and (event or name in {"investigar_ip", "consultar_logs_mikrotik",
                                                  "listar_ips_extranjeras", "investigar_incidente_mikrotik"}):
        for field in ("period", "minutes", "incident_minutes_ago", "context_minutes"):
            args.pop(field, None)
        args.update(info["window"])
    if info.get("rule") and event and args.get("source") == "alerts":
        args["rule"] = info["rule"]
    if info.get("ip"):
        if event:
            args["ips"] = [info["ip"]]
        if name in {"investigar_ip", "consultar_logs_mikrotik"}:
            args["ip"] = info["ip"]
    return args


def audit(info, results, steps):
    """Count scoped searches, not the number of examples kept or sent to a provider."""
    expected = set(info["expected"])
    checked, observed, failed, reached = set(), set(), set(), set()
    missing = []
    for data in results:
        source = data.get("source")
        meta = data.get("provenance", {})
        ids = set(meta.get("agents", [])) & expected
        if source in {"alerts", "archives", "packages", "cves"}:
            reached.add("wazuh")
            checked.update(ids)
            observed.update(k for k, n in data.get("agent_counts", {}).items() if n and k in ids)
        if source == "documentation" and data.get("rows"):
            reached.add("documentation")
        if str(source).startswith("MikroTik"):
            reached.add("router")
        if data.get("resource") == "service_diagnostic":
            service = data.get("service")
            if service == "glpi":
                checked.update(ids)
                if data.get("rows"):
                    observed.update(ids)
            if service in {"glpi", "crowdsec", "suricata"} and any(
                    s["status"] in {"observed", "no_matches"} for s in data.get("sources", [])):
                reached.add(service)
        for part in data.get("sources", []):
            if part["name"].startswith("Wazuh") and part["status"] not in {"not_checked", "not_applicable"}:
                checked.update(ids)
                if part["status"] == "error":
                    failed.update(ids)
                else:
                    reached.add("wazuh")
                observed.update(k for k, n in part.get("coverage", {}).get("agent_counts", {}).items() if n and k in ids)
            if part["name"].startswith("MikroTik") and part["status"] in {"observed", "no_matches", "partial"}:
                reached.add("router")
    for step in steps:
        event = step["data"]
        if step["label"] == "Fuente sin verificar" and event.get("tool") in {"consultar_wazuh", "listar_ips_extranjeras"}:
            ids = set(event.get("agents", [])) & expected
            checked.update(ids)
            failed.update(ids)
    labels = {"wazuh": "Wazuh", "router": "MikroTik", "documentation": "documentación"}
    labels.update(glpi="GLPI", crowdsec="CrowdSec", suricata="Suricata")
    missing.extend(labels.get(k, k) for k in info["sources"] if k not in reached)
    for key in info.get("diagnostics", []):
        if key == "network":
            continue
        matching = [r for r in results if r.get("service") == key and r.get("resource") == "service_diagnostic"]
        expected_for_service = set(info.get("diagnostic_targets", {}).get(key, [])) if key != "crowdsec" else set()
        covered = {a for r in matching for a in r.get("provenance", {}).get("agents", [])}
        if not matching or expected_for_service - covered:
            label = {"mail": "correo", "proxy": "proxy", "server": "servidor"}.get(key, labels.get(key, key))
            if label not in missing:
                missing.append(label)
    if expected - checked:
        missing.append("agentes sin consultar " + ", ".join(sorted(expected - checked)[:20]))
    for check in info.get("checks", []):
        if check == "rule_groups":
            if not any(r.get("group") == "rule" or r.get("changes") for r in results):
                missing.append("desglose por regla")
        elif not any(r.get("source") == check or any(
                s["name"].startswith("Wazuh · alertas" if check == "alerts" else "Wazuh · accesos")
                and s["status"] in {"observed", "no_matches"} for s in r.get("sources", [])) for r in results):
            missing.append("alertas" if check == "alerts" else "accesos HTTP")
    if info.get("rule") and "wazuh" in info["sources"] and not any(
            (r.get("query", {}).get("rule") or r.get("rule")) == info["rule"] for r in results):
        missing.append("regla " + info["rule"])
    if info.get("ip") and not any(info["ip"] == r.get("ip") or info["ip"] in r.get("query", {}).get("ips", [])
                                  for r in results):
        missing.append("IP solicitada")
    if info.get("window"):
        wanted = tuple(datetime.fromisoformat(info["window"][k]) for k in ("start", "end"))
        windows = [next(iter(r["window"].values())) for r in results if r.get("window")]
        if not windows or any(tuple(datetime.fromisoformat(w[k]) for k in ("gte", "lt")) != wanted for w in windows):
            missing.append("intervalo solicitado")
    return {**info, "consulted": sorted(checked), "observed": sorted(observed), "failed": sorted(failed),
            "skipped": sorted(expected - checked), "pending": missing}
