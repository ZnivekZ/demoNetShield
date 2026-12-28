"""Read-only service diagnostics with explicit scope and independent source coverage."""
import asyncio
from collections import Counter
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import re
from statistics import median

import httpx

from services import fibot_catalog, fibot_evidence, fibot_scope, fibot_security as security
from services import mail_observability as mail, proxy_observability as proxy
from services.crowdsec_service import CrowdSecUnavailable, get_crowdsec_service
from services.fibot_queries import ART, Search, ServiceRead, bounds, clean, compile_service, flatten, index_calls
from services.glpi_collector import get_glpi_collector

CHANNELS = {"mail": ("mail_alerts", "mail_logs"), "proxy": ("web_access", "web_alerts"),
            "server": ("server",), "suricata": ("suricata",)}
LABELS = {"mail_alerts": "Wazuh · alertas de correo", "mail_logs": "Wazuh · archivos de correo",
          "web_access": "Wazuh · accesos HTTP", "web_alerts": "Wazuh · alertas web",
          "server": "Wazuh · alertas de servidor", "suricata": "Wazuh · alertas de Suricata"}
ERRORS = (ValueError, KeyError, TypeError, RuntimeError, OSError, httpx.HTTPError, CrowdSecUnavailable)


def mail_row(hit, field, channel):
    source = hit["_source"]
    flat = flatten(source)
    raw = str(source.get("full_log", ""))[:4096]
    groups = (source.get("rule") or {}).get("groups", [])
    groups = groups if isinstance(groups, list) else [groups]
    program = str(flat.get("predecoder.program_name", ""))
    decoder = str(flat.get("decoder.name", ""))
    rule = str(flat.get("rule.id", ""))
    # Generic PAM (notably sshd) on a mail host does not establish a mail login.
    marker = re.search(r"(?:^|\s)(postfix|dovecot)(?:[/:(\[])|pam_\w+\((postfix|dovecot):", raw, re.I)
    service = mail.infer_mail_service(rule if rule in mail.KNOWN_MAIL_RULES else "", groups, decoder, program)
    if service == "Mail" and marker:
        service = (marker[1] or marker[2]).title()
    if service == "Mail":
        return None
    row = security.alert(hit, field)
    row.update(canal=channel, servicio=service,
               usuario=mail.clean_srcuser(row["usuario"]) or mail.extract_user_from_log(raw) or None,
               IP=row["IP"] or mail.extract_rip(raw) or None,
               mecanismo="PAM" if "pam" in (raw + program + decoder + " ".join(groups)).lower() else service)
    kind = security.auth_kind(groups, (row["descripción"] + " " + raw).lower(), "")
    if kind == "alerta":
        if rule in mail.AUTH_FAILURE_RULES:
            kind = "fallo"
        elif rule == mail.SUCCESS_RULE:
            kind = "éxito"
        elif rule == "9706":
            kind = "cierre"
        elif channel == "mail_logs":
            kind = "registro"
    row["tipo"] = kind
    return row


def mail_summary(rows, issues):
    links, _ = security.relations(rows)
    counts = Counter(r["tipo"] for r in rows)
    services = sorted({r["servicio"] for r in rows})
    if not rows:
        issues.append("No se identificaron registros de Postfix o Dovecot. PAM genérico no confirma correo.")
        return [], links
    lines = ["Muestra de " + " y ".join(services) + " · " + ", ".join(
        f"{key} {counts[key]}" for key in ("fallo", "éxito", "apertura", "cierre", "alerta", "registro", "contradicción")
        if counts[key]) + "."]
    if len(services) > 1:
        for service in services:
            kinds = Counter(r["tipo"] for r in rows if r["servicio"] == service)
            lines.append(service + " · " + ", ".join(f"{k} {v}" for k, v in sorted(kinds.items())) + ".")
    if any(r["mecanismo"] == "PAM" for r in rows):
        lines.append("Hay registros PAM asociados al correo.")
    if links:
        lines.append("Vínculos en la muestra · " + ", ".join(
            f"{k} ({n})" for k, n in Counter(link["relación"] for link in links).items()) + ".")
    lines.append("Alertas y archivos pueden reflejar el mismo hecho. Una sesión no demuestra entrega de correo.")
    return lines, links


def web_row(hit, field, channel):
    source = hit["_source"]
    f = flatten(source)
    fields = proxy.detect_fields(source)
    location = str(f.get("location", ""))
    decoder = str(f.get("decoder.name", "")).lower()
    status = str(f.get(fields.get("status"), ""))
    domain = proxy.domain_name(str(f.get(fields.get("domain"), "")))
    if not re.fullmatch(r"[a-z0-9.-]{1,253}", domain):
        domain = ""
    if channel == "web_access":
        explicit = decoder in {"npm-proxy-access", "web-accesslog", "nginx-access", "zoraxy-access"}
        if not re.fullmatch(r"[1-5]\d\d", status) or not (
                explicit or proxy.is_proxy_access(decoder, location) or f.get("data.http_method") or f.get("data.http_status")):
            return None
    elif not (domain or re.search(r"nginx|apache|httpd|proxy-host-|zoraxy|web-access", location + " " + decoder, re.I)
              or set((source.get("rule") or {}).get("groups", [])) & {"web", "nginx", "apache", "proxy", "zoraxy"}):
        return None
    match = re.search(r"(?:^|/)(proxy-host-\d+)_(?:access|error)\.log(?:\.\d+)?$", location)
    return {"tipo": "acceso" if channel == "web_access" else "alerta", "archivo": location,
            "dominio": domain, "sitio": match[1] if match else None, "HTTP": status or None,
            "IP": security.address(f.get(fields.get("ip"))), "regla": f.get("rule.id"),
            "evento": security.instant(f.get(field)), "descripción": f.get("rule.description")}


def web_summary(rows, issues, unavailable):
    access = [r for r in rows if r["tipo"] == "acceso"]
    warnings = [r for r in rows if r["tipo"] == "alerta"]
    if not access:
        issues.append("Sin accesos HTTP decodificados verificables. Las alertas SSH no acreditan cobertura web.")
    domains = sorted({r["dominio"] for r in access if r["dominio"]})
    links = []
    for alert in warnings:
        candidates = []
        for row in access:
            same_site = bool(alert["sitio"] and alert["sitio"] == row["sitio"])
            same_domain = bool(alert["dominio"] and alert["dominio"] == row["dominio"])
            if alert["dominio"] and row["dominio"] and not same_domain:
                continue
            if alert["sitio"] and row["sitio"] and not same_site:
                continue
            if same_site or same_domain:
                candidates.append((row, same_site))
        if candidates:
            options = sorted({r["dominio"] for r, _ in candidates if r["dominio"]})
            links.append({"alerta": alert["fila"], "accesos": [r["fila"] for r, _ in candidates],
                          "dominios posibles": options,
                          "vínculo": "mismo sitio NPM" if all(s for _, s in candidates) else "mismo dominio"})
    parts = []
    if "web_access" not in unavailable:
        parts.append(f"{len(access)} accesos HTTP decodificados")
    if "web_alerts" not in unavailable:
        parts.append(f"{len(warnings)} alertas web")
    lines = ["Muestra web · " + " y ".join(parts) + "."] if parts else []
    if domains:
        lines.append("Dominios observados · " + ", ".join(domains[:8]) + ".")
    if access:
        statuses = Counter(r["HTTP"] for r in access)
        lines.append("Estados HTTP en la muestra · " + ", ".join(f"{k} ({v})" for k, v in sorted(statuses.items())) + ".")
    if links:
        lines.append(f"{len(links)} alertas coinciden por sitio o dominio con accesos del período. "
                     "La coincidencia no identifica una petición concreta.")
    elif warnings:
        lines.append("Sin correspondencia verificable entre alertas y accesos de la muestra.")
    return lines, links


def server_rows(hits, field, rule, issues):
    """Keep only state equivalence labels. Raw command output never leaves the reader."""
    rows, states, bases = [], {}, set()
    for hit in hits:
        source = hit["_source"]
        flat = flatten(source)
        when = security.instant(flat.get(field))
        data = source.get("data", {})
        key = next((k for k in ("state", "status", "output") if data.get(k) not in ("", None)), None)
        state = data.get(key) if key else None
        # Compare only a structured state or the payload of explicitly labelled command output.
        output = re.search(r"^ossec: output: '([^'\n]+)':\s*(.+)$", str(source.get("full_log", "")), re.S)
        if state is None and output:
            key, state = ("output", output[1]), output[2].strip()
        bases.add((flat.get("location"), key))
        label = states.setdefault(str(state), len(states) + 1) if state is not None else None
        rows.append({"evento": when, "regla": flat.get("rule.id"), "registro": flat.get("location"),
                     "estado": f"Estado {label}" if label else None})
    rows.sort(key=lambda row: row["evento"] or "~")
    if not rule:
        return rows, ["Reglas observadas en la muestra · " + ", ".join(sorted(
            {str(row["regla"]) for row in rows if row["regla"]})[:12]) + "."] if rows else []
    instants = [datetime.fromisoformat(r["evento"]) for r in rows if r["evento"]]
    lines = []
    if len(instants) >= 3 and len(set(instants)) == len(rows):
        gaps = [(b - a).total_seconds() for a, b in zip(instants, instants[1:])]
        middle = median(gaps)
        regular = all(abs(g - middle) <= max(1, middle * .1) for g in gaps)
        lines.append(f"Regla {rule} · {len(gaps)} intervalos, mediana {middle:g} s, "
                     f"mínimo {min(gaps):g} s y máximo {max(gaps):g} s. "
                     + ("Cadencia regular en la muestra." if regular else "Intervalos variables en la muestra."))
    else:
        issues.append("La periodicidad requiere tres registros con horas distintas y verificables.")
    if len(bases) == 1 and len(instants) >= 2 and len(set(instants)) == len(rows) and all(r["estado"] for r in rows):
        changes = sum(a["estado"] != b["estado"] for a, b in zip(rows, rows[1:]))
        lines.append(f"Cambios de estado observados entre registros consecutivos · {changes}.")
    else:
        issues.append("Faltan estados comparables o tiempos inequívocos. La repetición de la regla no prueba un cambio.")
    return rows, lines


def suricata_row(hit, field):
    src = hit["_source"]
    f = flatten(src)
    if not ("suricata" in (src.get("rule") or {}).get("groups", [])
            or str(f.get("decoder.name", "")).startswith("suricata")
            or str(f.get("location", "")).endswith("/suricata/eve.json")):
        return None
    return {"evento": security.instant(f.get(field)), "regla": f.get("rule.id"),
            "firma": f.get("data.alert.signature") or f.get("rule.description"),
            "severidad": f.get("data.alert.severity"),
            "origen": security.address(f.get("data.src_ip") or f.get("data.srcip")),
            "destino": security.address(f.get("data.dest_ip") or f.get("data.dstip"))}


async def indexed(route, agent, name, args, anchor, alert_field, reader, step, components=()):
    rows, sources, issues, lines, links = [], [], [], [], []
    counter = {"requests": 0}
    truncated = False
    unavailable = set()
    for channel in CHANNELS[route]:
        label = LABELS[channel]
        field = "timestamp" if channel in {"mail_logs", "web_access"} else alert_field
        query = ServiceRead(channel=channel, agent=agent, **args)
        index, body = compile_service(query, [agent], anchor, alert_field)
        await step("Lectura de servicio", {"agent": agent, "channel": channel, "index": index, "body": body})
        token = index_calls.set(counter)
        try:
            raw = await asyncio.wait_for(reader(index, body), timeout=15)
            hits = raw["hits"]["hits"]
            total = raw["hits"]["total"]
            if isinstance(total, dict):
                if total.get("relation", "eq") != "eq":
                    raise ValueError("Total inexacto")
                total = total["value"]
            if not isinstance(total, int) or len(hits) != min(total, body["size"]):
                raise ValueError("Muestra incompleta")
            for hit in hits:
                flat = flatten(hit["_source"])
                if str(flat.get("agent.id")) != agent or (query.rule and str(flat.get("rule.id")) != query.rule):
                    raise ValueError("Alcance incompatible")
                observed = security.instant(flat.get(field))
                if observed and not query.start <= datetime.fromisoformat(observed) < query.end:
                    raise ValueError("Fecha fuera del intervalo")
                if query.ip and not any(security.address(flat.get(k)) == query.ip for k in
                        ("data.srcip", "data.src_ip", "data.dest_ip", "data.dstip", "data.remote_addr", "data.client_ip")):
                    raise ValueError("IP incompatible")
            if route == "server":
                batch, comments = server_rows(hits, field, query.rule, issues)
                lines.extend(comments)
            elif route == "suricata":
                batch = [suricata_row(h, field) for h in hits]
            else:
                convert = mail_row if route == "mail" else web_row
                batch = [convert(h, field, channel) for h in hits]
            selected = [r for r in batch if r is not None]
            if route == "mail" and components:
                selected = [r for r in selected if r["servicio"] in components or r["mecanismo"] in components]
            if channel == "web_access" and query.status:
                selected = [r for r in selected if r["HTTP"] == query.status]
            rows.extend(selected)
            truncated |= total > len(hits)
            note = f"{total} registros candidatos, {len(hits)} revisados y {len(selected)} identificados en la muestra."
            if total and not selected:
                note += " Sin evidencia específica del servicio en esas filas."
                issues.append(label + " · faltan campos o registros específicos en la muestra.")
            sources.append({"name": label, "status": "observed" if selected else "partial" if total else "no_matches",
                            "total_documents": total, "shown": len(selected), "note": note,
                            "coverage": {"agent_counts": {agent: len(selected)}, "candidates": total}})
            await step("Cobertura de servicio", {"channel": channel, "agent": agent, "total": total,
                                                  "sample": len(hits), "matched": len(selected)})
        except ERRORS:
            unavailable.add(channel)
            note = f"{label} sin verificar por error de lectura o datos incompatibles."
            issues.append(note)
            sources.append({"name": label, "status": "error", "total_documents": None,
                            "shown": 0, "note": note, "coverage": {}})
        finally:
            index_calls.reset(token)
    if counter["requests"]:
        await step("Consultas al Indexer", {"tool": "diagnostico_servicio", "index_requests": counter["requests"]})
    for i, row in enumerate(rows, 1):
        row["fila"] = i
    if route == "mail":
        lines, links = mail_summary(rows, issues)
        for component in components:
            if not any(component in {r["servicio"], r["mecanismo"]} for r in rows):
                issues.append(f"{component} sin verificar en las filas recuperadas.")
    elif route == "proxy":
        lines, links = web_summary(rows, issues, unavailable)
    elif route == "suricata":
        if rows:
            lines.append(f"Suricata · {len(rows)} alertas identificadas en la muestra de Wazuh.")
        else:
            issues.append("Sin evidencia de Suricata indexada. La cobertura del sensor no está comprobada.")
    if not rows and not issues:
        issues.append("No hay evidencia suficiente para describir el estado de este equipo.")
    if truncated:
        lines.append("La interpretación se limita a las últimas 50 filas candidatas de cada fuente.")
    if route == "server" and sources[0]["total_documents"] is not None:
        lines.insert(0, f"{sources[0]['total_documents']} alertas en el intervalo.")
    title = fibot_catalog.DIAGNOSTICS[route][0] + " · " + agent + (f" ({name})" if name else "")
    data = {"source": title, "resource": "service_diagnostic", "service": route, "group": "documents",
            "rule": args["rule"], "ip": args["ip"], "sources": sources, "truncated": truncated,
            "window": {"event_at": {"gte": args["start"], "lt": args["end"]}},
            "links": links, "rows": [{"fila": r["fila"], **r} for r in rows],
            "scope": "Los totales por fuente cuentan candidatos. Las filas muestran únicamente coincidencias verificadas."}
    if issues:
        data["error_parcial"] = " ".join(issues)
    data = fibot_evidence.describe(data, "diagnostico_servicio", {"service": route, "components": list(components), **args},
                                   [agent], counter["requests"])
    return data, " ".join([title + ".", *lines, *issues])


def asset_rows(name):
    collector = get_glpi_collector()
    synced = security.instant(collector.get_last_sync())
    if not synced or not name:
        return [], "not_checked", "Falta una sincronización o un nombre de agente verificado.", synced
    matches = [item for item in collector.get_cached_assets()
               if str(item.get("name", "")).strip().casefold() == name.casefold()]
    if len(matches) != 1:
        note = "Nombre ambiguo en GLPI." if matches else "Sin nombre coincidente en la caché. Inventario completo sin verificar."
        return [], "partial", note, synced
    age = datetime.now(timezone.utc) - datetime.fromisoformat(synced)
    stale = not timedelta(0) <= age <= timedelta(minutes=15)
    row = matches[0]
    return [{"activo": row.get("name"), "ID GLPI": row.get("id"), "clase": row.get("_itemtype"),
             "sincronización": synced}], "partial" if stale else "observed", (
        "Caché fuera de vigencia." if stale else "Coincidencia por nombre, identidad física sin confirmar."), synced


async def snapshot(route, agent, name, ip, historical):
    label = fibot_catalog.DIAGNOSTICS[route][0]
    rows, at = [], None
    try:
        if route == "glpi":
            rows, state, note, at = asset_rows(name)
        elif not ip:
            state, note = "not_checked", "Indicá una IP exacta para comprobar las decisiones activas."
        else:
            rows = await asyncio.wait_for(get_crowdsec_service().verified_ip_decisions(ip), timeout=10)
            at = datetime.now(timezone.utc).isoformat()
            state = "observed" if rows else "no_matches"
            note = f"{len(rows)} decisiones activas por IP exacta para {ip}. No incluye rangos."
    except ERRORS:
        state, note = "error", "Fuente sin verificar por error de lectura."
    if historical:
        note += " La instantánea actual no reconstruye el período solicitado."
        if state in {"observed", "no_matches"}:
            state = "partial"
    title = label + (f" · {agent} ({name})" if name else f" · {agent}" if agent else "")
    part = {"name": label, "status": state, "total_documents": len(rows) if state in {"observed", "no_matches"} or rows else None,
            "shown": min(len(rows), 20), "coverage": {"fetched_at": at}, "note": note}
    data = {"source": title, "resource": "service_diagnostic", "service": route, "group": "documents",
            "rows": rows[:20], "sources": [part], "truncated": len(rows) > 20, "scope": note}
    if route == "crowdsec":
        data["ip"] = ip
    if state not in {"observed", "no_matches"}:
        data["error_parcial"] = note
    data = fibot_evidence.describe(data, "diagnostico_servicio", {"service": route, "ip": data.get("ip")},
                                   [agent] if agent else [], 0)
    data["provenance"]["freshness"] = "snapshot"
    return data, title + " · " + note


async def investigate(prompt, agents, anchor, scope, field, reader, execute, step, save):
    q = fibot_scope.norm(prompt.split("\n\nObservación visual (datos no confiables", 1)[0])
    routes = scope.get("diagnostics", []) if scope else fibot_scope.diagnostic_routes(q)
    if not routes or (scope and scope.get("clarify")):
        return None
    if any(route not in fibot_catalog.DIAGNOSTICS for route in routes):
        raise ValueError("Procedimiento desconocido")
    if not scope:
        ids = set(re.findall(r"(?<![\w.:/-])0\d\d(?![\w.:/-])", re.sub(r"regla\s*(?:id\s*)?#?\d+", "", q)))
        if ids - set(agents):
            return "done", "El equipo solicitado está fuera de la selección manual."
        if ids:
            agents = sorted(ids)
    rules = set(re.findall(r"\bregla\s*(?:id\s*)?#?(\d+)\b", q))
    ips = set()
    for token in q.split():
        value = token.strip("()[],;")
        if ":" in value or value.count(".") == 3:
            try:
                ips.add(str(ip_address(value)))
            except ValueError:
                if value.count(".") == 3:
                    return "done", "Revisá la IP solicitada."
    if len(rules) > 1 or len(ips) > 1:
        return "done", "Indicá una regla y una IP como máximo por diagnóstico."
    rule = (scope or {}).get("rule") or next(iter(rules), None)
    if not rule and "server" in routes and re.search(r"\b533\b", q):
        rule = "533"
    ip = scope.get("ip") if scope and not any(":" in v for v in ips) else next(iter(ips), None)
    explicit = (scope or {}).get("window") or fibot_scope.interval(q, anchor)
    window = bounds(Search(source="alerts", **(explicit or {})), anchor)
    dates = {"start": window["gte"], "end": window["lt"]}
    codes = set(re.findall(r"\b[1-5]\d\d\b", re.sub(r"regla\s*(?:id\s*)?#?\d+", "", q))) if "proxy" in routes else set()
    if len(codes) > 1:
        return "done", "Elegí un solo estado HTTP para el diagnóstico."
    args = {**dates, "ip": ip, "rule": rule, "status": next(iter(codes), None)}
    jobs = []
    missing = []
    for route in routes:
        targets = (scope or {}).get("diagnostic_targets", {}).get(route, agents)
        if not set(targets) <= set(agents):
            return "done", "El diagnóstico excede el alcance permitido."
        if route in {"network", "crowdsec"}:
            jobs.append((route, None))
        elif targets:
            jobs.extend((route, a) for a in targets)
        else:
            missing.append(f"{fibot_catalog.DIAGNOSTICS[route][0]} · falta un equipo habilitado para esta comprobación.")
    if not jobs or len(jobs) > 12:
        return "done", " ".join(missing) if not jobs else "Acotá la selección a 12 combinaciones de equipo y servicio."
    await step("Procedimientos de diagnóstico", {"jobs": jobs, "window": dates, "missing": missing})
    lines = []
    if any(route in CHANNELS or route == "network" for route in routes):
        local = [datetime.fromisoformat(t).astimezone(ART).strftime("%d/%m/%Y %H:%M:%S") for t in dates.values()]
        lines.append(f"{local[0]} a {local[1]} ART · fin excluido.")
    partial = bool(missing)
    for route, agent in jobs:
        name = (scope or {}).get("names", {}).get(agent)
        if route in CHANNELS:
            components = (scope or {}).get("mail_components", fibot_scope.mail_components(q)) if route == "mail" else []
            data, text = await indexed(route, agent, name, args, anchor, field, reader, step, components)
        elif route in {"glpi", "crowdsec"}:
            data, text = await snapshot(route, agent, name, ip, bool(explicit))
        else:
            try:
                data = await execute("investigar_incidente_mikrotik", dates)
            except ERRORS:
                missing.append("Red · no se pudo verificar el histórico de MikroTik.")
                partial = True
                continue
            signals = list(dict.fromkeys(s["señal"] for s in data["signals"]))
            text = ("Red · señales históricas WAN/DNS y registros · " + (", ".join(signals[:6]) or "sin señales verificables")
                    + ". El estado actual de RouterOS no demuestra continuidad ni confirma la causa de un corte.")
            current = [r["datos"]["active"] for r in data["rows"] if r.get("tipo_hora") == "consulta actual"
                       and "ruta IPv4 por defecto" in r["fuente"] and isinstance(r["datos"].get("active"), bool)]
            if current:
                text += f" Rutas por defecto activas en la muestra actual · {sum(current)} de {len(current)}."
            if data.get("error_parcial"):
                text += " " + data["error_parcial"]
            elif data["provenance"]["status"] == "partial":
                text += " Cobertura incompleta · " + ", ".join(s["name"] for s in data["sources"]
                    if s["status"] in {"partial", "not_checked", "error"}) + "."
        await save(clean(data))
        partial |= data["provenance"]["status"] == "partial"
        lines.append(text)
    return "partial" if partial else "done", clean("\n\n".join(lines + missing))
