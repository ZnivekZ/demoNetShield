"""Read-only evidence correlation. Links refer to rows, never to inferred identities."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import re
from statistics import median

import httpx

from services import fibot_evidence, fibot_scope
from services.fibot_queries import (
    ART, Search, agent_counts, baseline_search, bounds, clean, flatten, index_calls, security_search,
)

WAZUH = "Wazuh · alertas"
ROUTER = "MikroTik · histórico local"
ERRORS = (ValueError, httpx.HTTPError, OSError, TimeoutError)


def instant(value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo:
            return parsed.astimezone(timezone.utc).isoformat()
    except ValueError:
        pass
    return None


def address(value):
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def identity(value):
    return str(value) if value and str(value).lower() not in {"-", "unknown", "n/a", "0x0", "null"} else None


def auth_kind(groups, description, code):
    flags = set(groups if isinstance(groups, list) else [groups])
    fail = bool(flags & {"authentication_failed", "authentication_failures"} or code == "4625" or
                re.search(r"\b(authentication fail(?:ure|ed)|failed (?:password|login)|login failed)\b", description))
    success = bool("authentication_success" in flags or code == "4624" or
                   re.search(r"\b(accepted (?:password|publickey)|login successful|authentication success(?:ful)?)\b", description))
    if fail and success:
        return "contradicción"
    if "session closed" in description or code == "4634":
        return "cierre"
    if "session opened" in description:
        return "apertura"
    return "fallo" if fail else "éxito" if success else "alerta"


def alert(hit, field):
    source = hit["_source"]
    flat = flatten(source)
    get = flat.get
    win = "data.win.eventdata."
    event = instant(get("timestamp")) or instant(get(field))
    received = instant(get("event.ingested")) or instant(get("received_at"))
    description = str(get("rule.description", ""))
    user = identity(get(win + "targetUserName") or get("data.dstuser") or get("data.user") or get("data.srcuser"))
    domain = identity(get(win + "targetDomainName"))
    code = str(get("data.win.system.eventID", ""))
    service = get("predecoder.program_name") or get("decoder.name") or ("windows" if code else None)
    return {"evento": event, "recepción": received, "fuente": WAZUH, "agente": str(get("agent.id")),
            "equipo": get("agent.name"), "registro": get("location"), "regla": str(get("rule.id") or ""),
            "usuario": f"{domain}\\{user}" if user and domain else user,
            "IP": address(get("data.srcip") or get(win + "ipAddress")), "servicio": service,
            "sesión": identity(get("data.session_id") or get(win + "targetLogonId")),
            "tipo": auth_kind((source.get("rule") or {}).get("groups", []), description.lower(), code),
            "descripción": description, "versión regla": get("rule.version"),
            "documento": f"{hit['_index']}/{hit['_id']}" if hit.get("_index") and hit.get("_id") else None,
            "id evento": get("id"), "gestor": get("manager.name"), "puerto": get("data.srcport")}


def router_event(row):
    return {"evento": None if row.get("time_basis") == "received_at" else instant(row.get("event_at")),
            "recepción": instant(row.get("received_at")), "fuente": ROUTER, "agente": None,
            "IP": address(row.get("srcip")), "tipo": "log", "registro": row.get("topics"),
            "descripción": str(row.get("message", ""))[:500], "documento": row.get("sequence")}


def relations(rows):
    """Keep every observation. A link is never evidence of a shared cause."""
    rows.sort(key=lambda r: r["evento"] or r["recepción"] or "~")
    links, docs, events = [], {}, {}
    shared = defaultdict(set)
    for i, row in enumerate(rows):
        row["fila"] = i + 1
        for key in ("IP", "usuario"):
            if row.get(key):
                shared[key, row[key]].add(row["agente"] or ROUTER)
        def link(other, kind):
            links.append({"desde": other["fila"], "hasta": i + 1, "relación": kind})
        if row["tipo"] == "contradicción":
            link(row, "resultado contradictorio")
        if row.get("documento"):
            doc = row["fuente"], row["documento"]
            if doc in docs:
                link(docs[doc], "mismo documento")
                continue
            docs[doc] = row
        if row.get("id evento") and row.get("gestor"):
            event = row["gestor"], row["agente"], row["id evento"]
            if event in events:
                other = events[event]
                conflict = any(other.get(k) and row.get(k) and other[k] != row[k]
                               for k in ("IP", "usuario", "tipo", "regla"))
                link(other, "datos contradictorios" if conflict else "mismo ID de evento")
                continue
            events[event] = row
        if not row["evento"]:
            continue
        linked = set()
        for other in reversed(rows[:i]):
            if not other["evento"]:
                continue
            delta = datetime.fromisoformat(row["evento"]) - datetime.fromisoformat(other["evento"])
            if delta > timedelta(minutes=15):
                break
            same_ip = bool(row["IP"] and row["IP"] == other["IP"])
            if row["fuente"] != other["fuente"]:
                if same_ip and delta <= timedelta(minutes=2) and "router" not in linked:
                    link(other, "misma IP de origen en ambas fuentes")
                    linked.add("router")
                continue
            if not row["agente"] or row["agente"] != other["agente"]:
                continue
            if any(row[k] and other[k] and row[k] != other[k] for k in ("IP", "usuario", "sesión")):
                continue
            same_user = bool(row["usuario"] and row["usuario"] == other["usuario"])
            session = bool(row["sesión"] and row["sesión"] == other["sesión"])
            if (same_user and same_ip and row["regla"] and row["regla"] == other["regla"]
                    and row["tipo"] == other["tipo"] and delta <= timedelta(seconds=2)
                    and row["registro"] and other["registro"] and row["registro"] != other["registro"]
                    and "dup" not in linked):
                link(other, "posible duplicado entre registros")
                linked.add("dup")
            if not delta or not (session or (same_ip and same_user)) or "auth" in linked:
                continue
            if not row["servicio"] or row["servicio"] != other["servicio"]:
                continue
            pair = other["tipo"], row["tipo"]
            if pair in {("fallo", "éxito"), ("fallo", "apertura"), ("éxito", "apertura"), ("apertura", "cierre")}:
                link(other, " → ".join(pair) + (" · misma sesión" if session else " · posible por usuario e IP"))
                linked.add("auth")
            elif other["tipo"] in {"cierre", "éxito", "apertura", "contradicción"}:
                linked.add("auth")
    common = [{"campo": k, "valor": v, "observado en": ", ".join(sorted(hosts))}
              for (k, v), hosts in shared.items() if len(hosts) > 1]
    return links, common


async def compare_history(plan, agents, anchor, field, search, issues, service):
    after, active, output = None, {}, []
    if (plan.end or anchor) > anchor:
        issues.append("El período aún no terminó. No se compara con períodos completos.")
        return output
    for _ in range(4):
        index, body = baseline_search(plan, agents, anchor, field, after, service)
        result = (await search(index, body))["aggregations"]
        if not after:
            for item in result["activity"]["buckets"]:
                halves = item["halves"]["buckets"]
                active[str(item["key"])] = len(halves) == 8 and all(b["doc_count"] for b in halves)
            missing = [a for a in agents if not active.get(a)]
            if missing:
                issues.append("Histórico insuficiente o discontinuo en " + ", ".join(missing) + ".")
        for item in result["pairs"]["buckets"]:
            agent, rule = str(item["key"]["agent"]), str(item["key"]["rule"])
            if agent not in agents or (plan.rule and plan.rule != rule):
                continue
            now, *previous = [b["doc_count"] for b in item["counts"]["buckets"]]
            if not now and not any(previous):
                continue
            if len(previous) != 3:
                raise ValueError("Histórico incompleto")
            base = median(previous) if active.get(agent) else None
            label = "sin referencia" if base is None else "sin cambio destacado"
            if base is not None:
                if now > 0 and not any(previous):
                    label = "sin registros en las tres anteriores"
                elif now >= 2 * base and now - base >= 5:
                    label = "aumento"
                elif now * 2 <= base and base - now >= 5:
                    label = "descenso"
            output.append({"agente": agent, "regla": rule, "actual": now, "anteriores": previous,
                           "mediana": base, "variación": label, "baja frecuencia": 0 < now <= 2})
        after = result["pairs"].get("after_key")
        if not after or not result["pairs"]["buckets"]:
            break
    else:
        issues.append("Se alcanzó el límite de 600 combinaciones de agente y regla. Desglose parcial.")
    return sorted(output, key=lambda x: (not x["baja frecuencia"], x["variación"].startswith("sin cambio"), -x["actual"]))


async def definition(rule, rows, execute, save, issues):
    observed = [r for r in rows if r.get("regla") == rule]
    versions = {str(r["versión regla"]) for r in observed if r.get("versión regla")}
    version = next(iter(versions)) if len(versions) == 1 else None
    if len(versions) > 1:
        issues.append("Se observaron versiones distintas de la regla. Revisá cada registro.")
    args = {"question": "Regla " + rule, "product": "wazuh", "version": version, "limit": 5}
    try:
        docs = await execute("buscar_documentacion", args)
    except ERRORS:
        issues.append(f"Biblioteca sin verificar para la regla {rule}.")
        return ""
    pattern = re.compile(rf"\bregla\s+{re.escape(rule)}\s*:\s*(.*)", re.I)
    exact = [r for r in docs["rows"] if pattern.search(r["section"]) and r["product"].lower() == "wazuh"]
    if not exact:
        issues.append(f"Sin definición documental exacta de la regla {rule}.")
        return ""
    docs["rows"] = exact
    docs["total_documents"] = len(exact)
    docs["provenance"].update(retrieved_rows=len(exact), total=len(exact))
    await save(clean(docs))
    chosen = next((r for r in exact if version and r.get("version") == version), exact[0])
    label = pattern.search(chosen["section"])[1][:200] or chosen["excerpt"][:200]
    text = f"Biblioteca Wazuh · versión {chosen.get('version') or 'sin identificar'} · regla {rule} · {label} [{chosen['citation_id']}]"
    if not observed:
        text += " Sin muestra de esa regla en el período."
    elif not version:
        text += " La versión aplicable al registro no está confirmada."
    elif version != chosen.get("version"):
        issues.append(f"La referencia no coincide con la versión observada {version}.")
    else:
        text += f" Coincide con la versión {version} indicada en la muestra."
    return text


def summary(data, issues, doc, intent):
    window = next(iter(data["window"].values()))
    times = [datetime.fromisoformat(window[k]).astimezone(ART).strftime("%d/%m/%Y %H:%M:%S") for k in ("gte", "lt")]
    lines = [f"{times[0]} a {times[1]} ART · fin excluido."]
    wazuh = data["sources"][0]
    if wazuh["status"] != "error":
        title = "Alertas candidatas de autenticación" if intent == "auth" else "Alertas Wazuh"
        if data["rule"]:
            title += " · regla " + data["rule"]
        lines.append(f"{title} · {wazuh['total_documents']} en total, {wazuh['shown']} en la cronología.")
    for item in data["hosts"][:12]:
        name = " (" + item["equipo"] + ")" if item["equipo"] else ""
        lines.append(f"• {item['agente']}{name} · {item['total']} alertas · {item['muestra']} en la muestra · "
                     + (item["registros"] or "sin origen verificado"))
    if len(data["sources"]) > 1:
        part = data["sources"][1]
        if part["status"] not in {"error", "not_checked"}:
            prefix = "al menos " if not part["coverage"].get("count_is_exact", True) else ""
            lines.append(f"MikroTik · {prefix}{part['total_documents']} registros, {part['shown']} en la cronología.")
    if data["truncated"]:
        lines.append("Las coincidencias y los vínculos solo cubren la muestra. Los totales conservan los originales.")
    if len(data["hosts"]) > 1 or len(data["sources"]) > 1:
        matches = [f"{r['campo']} {r['valor']} ({r['observado en']})" for r in data["common"][:5]]
        lines.append("Coincidencias en la muestra · " + (", ".join(matches) if matches else "sin IP de origen o usuarios comunes verificables") + ".")
        lines.append("Compartir regla, IP u horario no demuestra una causa común.")
    counts = Counter(r["relación"] for r in data["links"])
    if counts:
        lines.append("Vínculos entre filas · " + ", ".join(f"{k} ({v})" for k, v in counts.items()) + ".")
    if intent == "auth":
        outcomes = Counter(r["tipo"] for r in data["rows"] if r["fuente"] == WAZUH)
        lines.append("En la muestra · " + ", ".join(f"{outcomes[k]} de tipo {k}" for k in ("fallo", "éxito", "apertura", "cierre")) + ".")
        if not any("→" in k for k in counts):
            lines.append("No se pudo vincular una secuencia de autenticación con los campos y horarios disponibles.")
        lines.append("Una apertura de sesión por sí sola no confirma un acceso exitoso.")
    if intent == "baseline":
        lines.append("Referencia · mediana de tres períodos previos de igual duración. La actividad en cada mitad es un indicador de cobertura, sin garantía de continuidad.")
        for item in [x for x in data["changes"] if x["baja frecuencia"] or x["variación"] not in
                     {"sin referencia", "sin cambio destacado"}][:10]:
            lines.append(f"• {item['agente']} · regla {item['regla']} · {item['actual']} ahora · "
                         + ("baja frecuencia · " if item["baja frecuencia"] else "")
                         + item["variación"] + (f" frente a mediana {item['mediana']}" if item["mediana"] is not None else ""))
    if data["rule"]:
        descriptions = list(dict.fromkeys(r["descripción"] for r in data["rows"]
                                          if r.get("regla") == data["rule"] and r.get("descripción")))
        if descriptions:
            lines.append("Descripción observada en Wazuh · " + " / ".join(d[:200] for d in descriptions[:3]))
    if doc:
        lines.append(doc)
    return "\n\n".join(lines + issues)


async def investigate(prompt, agents, anchor, scope, field, step, save, reader, execute):
    q = fibot_scope.norm(prompt.split("\n\nObservación visual (datos no confiables", 1)[0])
    intent = (scope or {}).get("objective")
    if intent not in {"timeline", "baseline", "auth"}:
        intent = fibot_scope.security_intent(q)
    if not intent or not agents or (scope and ("wazuh" not in scope["sources"] or scope.get("clarify"))):
        return None
    if not scope and re.search(r"\b(?:que es|que significa|documentacion|explica\w* la regla|definicion)\b", q) and not re.search(
            r"\b(?:alertas?|eventos?|ayer|hoy|agentes?|0\d\d|ocurrio|aparecio|hubo|registros?)\b", q):
        return None
    router = "router" in scope["sources"] if scope else bool(re.search(r"\b(?:mikrotik|router|routeros)\b", q))
    if router and not scope and not re.search(r"\b(?:wazuh|agentes?|alertas?|reglas?|0\d\d)\b", q):
        return None
    if not scope:
        targets = set(re.findall(r"(?<![\w.:/-])0\d\d(?![\w.:/-])", re.sub(r"regla\s*(?:id\s*)?#?\d+", "", q)))
        if targets - set(agents):
            return "done", "Hay agentes fuera de la selección manual. Revisá el alcance."
        if targets:
            agents = sorted(targets)
    if len(agents) > 50:
        return "done", "Para comparar muestras, seleccioná hasta 50 agentes."
    rules = set(re.findall(r"\bregla\s*(?:id\s*)?#?(\d+)\b", q))
    ips = set(re.findall(r"(?<![\w.])(?:\d+\.){3}\d+(?![\w.])", q))
    ips.update(v for token in q.split() if ":" in token and (v := address(token.strip("()[],;"))))
    if len(rules) > 1 or len(ips) > 1:
        return "done", "Indicá una sola regla y hasta una IP para este cruce."
    rule = scope.get("rule") if scope else next(iter(rules), None)
    ip = scope.get("ip") if scope and not any(":" in v for v in ips) else next(iter(ips), None)
    window = scope.get("window") if scope else fibot_scope.interval(q, anchor)
    plan = Search(source="alerts", rule=rule, ips=[ip] if ip else [], **(window or {}))
    span = bounds(plan, anchor)
    service = re.search(r"\b(ssh|sshd|dovecot|postfix|pam)\b", q)
    service = service[1] if service else (scope or {}).get("security_service")
    if service == "ssh":
        service = "sshd"
    filters = {"intent": intent, "rule": rule, "ip": ip, "service": service, "router": router}
    data = {"source": "Correlación de seguridad", "resource": "security_timeline", "group": "documents",
            "window": {field: span}, "rule": rule, "ip": ip, "rows": [], "hosts": [], "changes": [],
            "sources": [], "truncated": False}
    rows, issues = data["rows"], []
    counter = {"requests": 0}

    async def search(index, body):
        await step("Consulta a Wazuh", {"index": index, "body": body, "analysis": intent})
        return await reader(index, body)

    token = index_calls.set(counter)
    try:
        index, body = security_search(plan, agents, anchor, field, auth=intent == "auth", service=service)
        raw = await search(index, body)
        counts = agent_counts(raw, agents)
        total_hits = raw["hits"]["total"]
        if None in counts.values() or (isinstance(total_hits, dict) and total_hits.get("relation", "eq") != "eq"):
            raise ValueError("Desglose incompleto")
        samples = {str(b["key"]): b["sample"]["hits"]["hits"] for b in raw["aggregations"]["agent_counts"]["buckets"]}
        if not samples.keys() <= counts.keys() or any(len(samples.get(a, [])) > counts[a] for a in agents):
            raise ValueError("Muestras incompatibles con los conteos")
        for agent in agents:
            events = [alert(hit, field) for hit in samples.get(agent, [])]
            if any(r["agente"] != agent or (rule and r["regla"] != rule) or (ip and r["IP"] != ip) for r in events):
                raise ValueError("Muestra fuera del alcance")
            rows.extend(events)
            name = (scope or {}).get("names", {}).get(agent) or next((r["equipo"] for r in events if r["equipo"]), None)
            data["hosts"].append({"agente": agent, "equipo": name, "total": counts[agent], "muestra": len(events),
                                  "registros": ", ".join(sorted({str(r["registro"]) for r in events if r["registro"]}))})
        total = sum(counts.values())
        data["truncated"] = len(rows) < total
        if any(counts[a] and not samples.get(a) for a in agents):
            issues.append("Faltan muestras de agentes con alertas. No se verificaron todos los orígenes.")
        data["sources"].append({"name": WAZUH, "status": "observed" if total else "no_matches",
                                "total_documents": total, "shown": len(rows), "coverage": {"agent_counts": counts},
                                "note": "Conteo original por agente. Las relaciones usan las filas recuperadas."})
    except ERRORS + (KeyError, TypeError):
        rows.clear()
        data["hosts"].clear()
        issues.append("No se pudo verificar la muestra y el desglose de Wazuh.")
        data["sources"].append({"name": WAZUH, "status": "error", "total_documents": None,
                                "shown": 0, "coverage": {}, "note": issues[-1]})
    finally:
        index_calls.reset(token)
    if intent == "baseline" and data["hosts"]:
        token = index_calls.set(counter)
        try:
            if datetime.fromisoformat(span["lt"]) - datetime.fromisoformat(span["gte"]) > timedelta(days=31) / 4:
                issues.append("El histórico requiere cuatro períodos dentro de 31 días. Elegí hasta 7 días.")
            else:
                data["changes"] = await compare_history(plan, agents, anchor, field, search, issues, service)
                by_agent = Counter()
                for change in data["changes"]:
                    by_agent[change["agente"]] += change["actual"]
                if any(by_agent[a] != counts[a] for a in agents):
                    issues.append("El desglose por regla no coincide con los totales por agente. Revisá la cobertura y las fechas.")
                    for change in data["changes"]:
                        if by_agent[change["agente"]] != counts[change["agente"]]:
                            change.update(mediana=None, variación="sin referencia")
        except ERRORS + (KeyError, TypeError):
            issues.append("No se pudo verificar el histórico por agente y regla.")
        finally:
            index_calls.reset(token)
    if router:
        try:
            logs = await execute("consultar_logs_mikrotik", {"start": span["gte"], "end": span["lt"], "ip": ip, "limit": 50})
            status = logs["provenance"]["status"]
            if status in {"partial", "not_checked"}:
                issues.append("Histórico MikroTik incompleto o sin verificar. " + logs.get("scope", ""))
            data["sources"].append({"name": ROUTER, "status": status, "shown": len(logs["rows"]),
                                    "total_documents": logs["total_documents"], "coverage": logs["coverage"],
                                    "note": logs.get("scope", "")})
            data["truncated"] |= logs["truncated"]
            rows.extend(router_event(r) for r in logs["rows"])
        except ERRORS:
            issues.append("No se pudo consultar el histórico local de MikroTik.")
            data["sources"].append({"name": ROUTER, "status": "error", "total_documents": None,
                                    "shown": 0, "coverage": {}, "note": issues[-1]})
    data["links"], data["common"] = relations(rows)
    data["rows"] = [{"fila": r["fila"], **r} for r in rows]
    if intent == "auth" and any(r["fuente"] == WAZUH and r["tipo"] in {"fallo", "éxito", "apertura", "cierre"}
                                and (not r["servicio"] or not (r["sesión"] or (r["IP"] and r["usuario"]))) for r in rows):
        issues.append("Hay registros sin servicio o sin identificadores suficientes para vincular la sesión.")
    if any(not r["evento"] for r in rows):
        issues.append("Faltan horas de evento. La recepción sirve para ordenar, no para vincular secuencias.")
    doc = await definition(rule, rows, execute, save, issues) if rule else ""
    if issues:
        data["error_parcial"] = " ".join(issues)
    if counter["requests"]:
        await step("Consultas al Indexer", {"tool": "consultar_wazuh", "index_requests": counter["requests"]})
    await step("Correlación de seguridad", {**filters, "agentes": agents, "index_requests": counter["requests"],
                                           "filas": len(rows), "vínculos": len(data["links"]), "límites": issues})
    await save(clean(fibot_evidence.describe(data, "consultar_wazuh", filters, agents, counter["requests"])))
    return "partial" if issues else "done", clean(summary(data, issues, doc, intent))
