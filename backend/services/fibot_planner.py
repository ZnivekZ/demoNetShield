"""Bounded, read-only investigations. Only the server builds and executes operations."""
import asyncio
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from itertools import combinations
import json
import re
from time import monotonic
from uuid import uuid4
from weakref import WeakKeyDictionary

import httpx

from services import fibot_catalog, fibot_scope
from services.fibot_queries import ART, Search, bounds, clean, compile_search

VERSION = 1
MAX_OPERATIONS = 6
TOTAL_SECONDS = 90
READ_SECONDS = 30
REUSE_AGE = timedelta(minutes=15)
REVIEW_AGE = timedelta(days=30)
LABELS = {"agents": "Alertas por agente", "rules": "Alertas por regla",
          "origins": "IP de origen de las alertas", "web": "Accesos HTTP por estado",
          "web_origins": "IP de origen de los accesos HTTP", "router": "Histórico de MikroTik"}
GROUPS = {"agents": ("alerts", "agent"), "rules": ("alerts", "rule"), "origins": ("alerts", "ip"),
          "web": ("archives", "status"), "web_origins": ("archives", "ip")}
# Each worker shares its provider limits across chats. Indexer keeps its own global request lock.
_LIMITS = WeakKeyDictionary()


def prepare(prompt, agents, anchor, scope, proposal=None):
    """Compose goals from the requested entities. Leave specialised questions to their handlers."""
    q = fibot_scope.norm(prompt)
    if (not agents or not (proposal or fibot_scope.investigation_request(q)) or fibot_scope.security_intent(q)
            or (scope and (scope.get("clarify") or "wazuh" not in scope["sources"]))):
        return None
    if scope and sorted(agents) != sorted(scope["expected"]):
        return None
    if re.search(r"\b(?:investigacion(?:es)? (?:anteriores?|previas?)|historial|procedimiento|anteriormente|ya habia pasado)\b", q):
        return None
    if re.search(r"\b(?:desde hace|hace \d+|semana pasada|mes pasado|nivel|severidad|criticas?|usuario|dominio|ruta)\b", q):
        return None
    router = "router" in scope["sources"] if scope else bool(re.search(r"\b(?:mikrotik|router|routeros)\b", q))
    without_rules = re.sub(r"regla\s*(?:id\s*)?#?\d+|\b\d{4}-\d\d-\d\d\b", "", q)
    web = bool(re.search(r"\b(?:archives|http|accesos web|peticiones|proxy|npm|[45]\d\d|[45]xx)\b", without_rules))
    alerts = bool(re.search(r"\b(?:alertas?|wazuh|reglas?|seguridad)\b", q)) or not web
    if router and not scope and not re.search(r"\b(?:wazuh|alertas?|agentes?|reglas?|0\d\d)\b", q):
        return None
    if not proposal and not scope and not re.search(r"\b(?:wazuh|agentes?|servidores?|alertas?|eventos?|reglas?|logs?|0\d\d|equipos?|actividad|seguridad|panorama|andamos|venimos|novedades|todo bien)\b", q) and not web:
        return None
    rules = set(re.findall(r"\bregla\s*(?:id\s*)?#?(\d+)\b", q))
    codes = set(re.findall(r"\b[45](?:\d\d|xx)\b", without_rules))
    ips = set()
    for token in q.split():
        value = token.strip("()[],;")
        if ":" in value or value.count(".") == 3:
            try:
                ips.add(str(ip_address(value)))
            except ValueError:
                if value.count(".") == 3:
                    return None
    if any(len(values) > 1 for values in (rules, codes, ips)):
        return None
    if not scope:
        ids = set(re.findall(r"(?<![\w.:/-])0\d\d(?![\w.:/-])", without_rules))
        if ids - set(agents):
            raise ValueError("Hay equipos fuera del alcance manual. Revisá la selección antes de investigar.")
        if ids:
            agents = sorted(ids)
    window = (scope or {}).get("window") or fibot_scope.interval(q, anchor) or {}
    span = bounds(Search(source="alerts", **window), anchor)
    rule = scope.get("rule") if scope else next(iter(rules), None)
    ip = (scope or {}).get("ip") if scope and not any(":" in x for x in ips) else next(iter(ips), None)
    goals = (["agents"] if alerts or rule else []) + (["web"] if web else []) + (["router"] if router else [])
    if "agents" in goals and re.search(r"\b(?:por regla|que reglas|desglose de reglas)\b", q):
        goals.append("rules")
    if re.search(r"\b(?:origen(?:es)?|ips?|direcciones)\b", q) and not ip:
        goals.append("origins" if "agents" in goals else "web_origins")
    if proposal:
        allowed = ({"agents", "rules", "origins"} if "agents" in goals else set())
        if web:
            allowed.update(("web", "web_origins"))
        if router:
            allowed.add("router")
        if not set(proposal) <= allowed or not 2 <= len(set(proposal)) <= 3:
            return None
        goals = list(dict.fromkeys([*goals, *proposal]))
    return {"version": VERSION, "harness": fibot_catalog.HARNESS_VERSION, "agents": sorted(agents),
            "proposal": proposal,
            "window": {"start": span["gte"], "end": span["lt"]}, "rule": rule, "ip": ip,
            "status": next(iter(codes), None), "goals": goals,
            "depth": "deep" if re.search(r"\b(?:profundiza\w*|a fondo|exhaustiv\w*|en detalle)\b", q) else "normal"}


def operation(plan, key, anchor, field):
    """Recompile even on resume. Never execute arguments stored in a trace or feedback."""
    if key == "router":
        name = "consultar_logs_mikrotik"
        args = {**plan["window"], "limit": 20, "ip": plan["ip"]}
    else:
        source, group = GROUPS[key]
        name = "consultar_wazuh"
        args = {"source": source, "group": group, "limit": 50 if group in {"agent", "rule"} else 10,
                **plan["window"], "ips": [plan["ip"]] if plan["ip"] else [],
                "rule": plan["rule"] if source == "alerts" else None,
                "status": plan["status"] if source == "archives" else None}
    parsed = fibot_catalog.TOOLS[name].model.model_validate(args)
    if name == "consultar_wazuh":
        compile_search(parsed, plan["agents"], anchor, field)
    return name, parsed.model_dump(mode="json", exclude_none=True)


def proposed_plan(prompt, agents, anchor, scope, calls, available, field):
    """Accept a model-composed first round only if it matches server-compiled reads exactly."""
    if not 2 <= len(calls) <= 3 or "Observación visual (datos no confiables" in prompt:
        return None
    permitted = {t["function"]["name"] for t in available}
    proposal, supplied = [], []
    try:
        for call in calls:
            fn = call["function"]
            name = fn["name"]
            if name not in permitted or name not in {"consultar_wazuh", "consultar_logs_mikrotik"}:
                return None
            raw = fn["arguments"]
            args = fibot_catalog.normalize(name, json.loads(raw) if isinstance(raw, str) else raw)
            args = fibot_scope.bind_parameters(name, args, scope)
            parsed = fibot_catalog.TOOLS[name].model.model_validate(args)
            if name == "consultar_wazuh":
                key = next(k for k, shape in GROUPS.items() if shape == (parsed.source, parsed.group))
                if parsed.period and (parsed.start or parsed.end):
                    return None
                span = bounds(parsed, anchor)
                parsed = parsed.model_copy(update={"period": None, "start": datetime.fromisoformat(span["gte"]),
                                                   "end": datetime.fromisoformat(span["lt"])})
            else:
                key = "router"
            proposal.append(key)
            supplied.append((name, parsed.model_dump(mode="json", exclude_none=True)))
        plan = prepare(prompt, agents, anchor, scope, proposal)
        if plan and len(set(proposal)) == len(calls) and all(
                operation(plan, k, anchor, field) == args for k, args in zip(proposal, supplied)):
            return plan
    except (KeyError, TypeError, ValueError, StopIteration):
        return None
    return None


def compatible(left, right):
    if not left or not right:
        return False
    keys = ("version", "harness", "agents", "rule", "ip", "status", "goals", "depth")
    if any(left.get(key) != right.get(key) for key in keys):
        return False
    def duration(p):
        return datetime.fromisoformat(p["window"]["end"]) - datetime.fromisoformat(p["window"]["start"])
    return duration(left) == duration(right)


def evidence_issue(plan, key, data, name, args, field):
    info = data.get("provenance", {})
    expected = [] if key == "router" else plan["agents"]
    if info.get("tool") != name or info.get("agents") != expected or info.get("filters") != args:
        return "alcance o filtros incompatibles"
    source = "event_at" if key == "router" else field if GROUPS[key][0] == "alerts" else "timestamp"
    span = (data.get("window") or {}).get(source, {})
    if any(not span.get(k) or datetime.fromisoformat(span[k]) != datetime.fromisoformat(plan["window"][p])
           for k, p in (("gte", "start"), ("lt", "end"))):
        return "intervalo incompatible"
    if key == "router":
        if data.get("resource") != "stored_logs":
            return "histórico no verificado"
    elif (data.get("source"), data.get("group")) != GROUPS[key]:
        return "agrupación incompatible"
    if key != "router":
        if any(str(row.get("agent.id")) not in expected for row in data.get("evidence", []) if row.get("agent.id")):
            return "muestra fuera del alcance"
        if key == "agents" and any(str(r.get("agent")) not in expected for r in data["rows"]):
            return "grupo fuera del alcance"
        if key == "rules" and plan["rule"] and any(str(r["rule"]) != plan["rule"] for r in data["rows"]):
            return "regla incompatible"
    if info.get("status") not in {"observed", "no_matches"} or data.get("error_parcial"):
        return "cobertura incompleta o sin verificar"
    if data.get("count_error_bound"):
        return "conteos de grupos aproximados"
    if key == "agents":
        counts = data.get("agent_counts", {})
        if (any(counts.get(a) is None for a in expected) or
                any(counts.get(str(r["agent"])) != r["cantidad"] for r in data["rows"])):
            return "desglose por agente incompleto"
    if key != "router" and sum(r["cantidad"] for r in data["rows"]) > data["total_documents"]:
        return "grupos incompatibles con el total"
    if data.get("total_documents") and not data.get("rows"):
        return "sin valores para agrupar"
    return None


def usable(plan, key, saved, name, args, field, now):
    try:
        if evidence_issue(plan, key, saved, name, args, field):
            return False
        age = now - datetime.fromisoformat(saved["provenance"]["queried_at"])
        return timedelta(0) <= age <= REUSE_AGE
    except (KeyError, ValueError, TypeError):
        return False


def deepen(plan, verified, previous):
    """A reviewed procedure can prioritise a dimension only when current evidence permits it."""
    additions = {}
    for key, item in verified.items():
        if not item.get("total_documents"):
            continue
        if key == "agents" and not plan["rule"]:
            additions["rules"] = "Hay alertas. Comprobar si predomina una regla o intervienen varias."
        if key == "web" and not plan["ip"]:
            additions["web_origins"] = "Hay accesos. Verificar su distribución por IP de origen."
        if key in {"agents", "rules"} and not plan["ip"] and (
                plan["depth"] == "deep" or "router" in plan["goals"] or "web" in plan["goals"]
                or plan["rule"] or key == "rules" and len(item["rows"]) == 1 or "origins" in previous):
            additions["origins"] = "Contrastar la concentración por IP con la distribución de alertas."
    return {k: additions[k] for k in dict.fromkeys([*previous, *additions]) if k in additions}


def assess(plan, verified):
    findings = []
    for key, dimension in (("agents", "agente"), ("rules", "regla"), ("origins", "IP de alertas"),
                           ("web", "estado HTTP"), ("web_origins", "IP de accesos")):
        item = verified.get(key)
        if not item:
            continue
        total = item["total_documents"]
        if not total:
            findings.append(f"{LABELS[key]} · sin coincidencias en el intervalo. La ingesta no está confirmada.")
            continue
        group = item["group"]
        top = max(item["rows"], key=lambda r: r["cantidad"])
        count = top["cantidad"]
        detail = f"{dimension} {top[group]} · {count} de {total}"
        if (key == "web" and plan["status"]) or (key == "rules" and plan["rule"]) or (
                key == "agents" and len(plan["agents"]) == 1):
            conclusion = "alcance solicitado"
        elif count > total / 2:
            conclusion = "mayoría en un solo grupo"
        elif item.get("other_documents") or sum(r["cantidad"] for r in item["rows"]) != total:
            conclusion = "distribución incompleta"
        else:
            conclusion = "ningún grupo concentra la mayoría"
        findings.append(f"{detail} · {conclusion}.")
    if "router" in verified:
        findings.append(f"MikroTik · {verified['router']['total_documents']} registros del histórico local.")
    sets = {}
    for key in ("origins", "web_origins", "router"):
        if key in verified:
            column = "srcip" if key == "router" else "ip"
            sets[key] = {str(row[column]) for row in verified[key]["rows"] if row.get(column)}
    if len(sets) > 1:
        for a, b in combinations(sets, 2):
            shared = sorted(sets[a] & sets[b])
            findings.append(f"{LABELS[a]} y {LABELS[b]} · " + ("orígenes comunes en la muestra " +
                            ", ".join(shared[:5]) if shared else "sin orígenes comunes verificables en la muestra") + ".")
    return findings


async def run(plan, anchor, field, execute, step, save, context, preferences):
    """Workers only read. One coordinator writes the trace, results and progress serially."""
    started = monotonic()
    loop = asyncio.get_running_loop()
    limits = _LIMITS.setdefault(loop, {"index": asyncio.Semaphore(1), "history": asyncio.Semaphore(2)})
    context = await context(plan) if context else {}
    cached = {item.get("operation"): item for item in context.get("saved", [])}
    previous = context.get("procedure", [])
    tasks, verified, findings = {}, {}, []
    report = {"spec": plan, "anchor": anchor.isoformat(), "tasks": tasks, "findings": findings, "resume_of": context.get("resume_of"),
              "antecedent": context.get("antecedent"), "reviewed": context.get("reviewed"),
              "hypotheses": ["Actividad concentrada frente a actividad distribuida"],
              "limits": {"rounds": 3, "operations": MAX_OPERATIONS, "seconds": TOTAL_SECONDS}}
    if "agents" in plan["goals"] and not plan["rule"]:
        report["hypotheses"].append("Una regla dominante frente a varias reglas")
    if len({"agents", "web", "router"}.intersection(plan["goals"])) > 1 and not plan["ip"]:
        report["hypotheses"].append("Orígenes compartidos frente a orígenes distintos")

    async def checkpoint():
        await step("Plan de investigación", clean(report))

    async def read(key):
        trace = []

        async def collect(label, detail):
            trace.append((label, detail))

        try:
            name, args = operation(plan, key, anchor, field)
            saved = cached.get(key)
            if saved and usable(plan, key, saved, name, args, field, datetime.now(timezone.utc)):
                info = saved["provenance"]
                data = {**saved, "provenance": {**info, "id": str(uuid4()), "model_rows": 0,
                        "index_requests": 0, "reused_from": info["id"],
                        "query_origin": info.get("query_origin") or context["resume_of"]}}
                return key, data, trace, None
            remaining = TOTAL_SECONDS - (monotonic() - started)
            async with asyncio.timeout(remaining):
                async with limits["history" if key == "router" else "index"]:
                    async with asyncio.timeout(READ_SECONDS):
                        data = clean(await execute(name, args, plan["agents"], anchor, collect, set()))
            issue = evidence_issue(plan, key, data, name, args, field)
            if issue and issue != "cobertura incompleta o sin verificar" and issue != "conteos de grupos aproximados":
                return key, None, trace, issue
            return key, data, trace, issue
        except TimeoutError:
            return key, None, trace, "tiempo de consulta agotado"
        except (ValueError, httpx.HTTPError, OSError, KeyError, TypeError, RuntimeError):
            return key, None, trace, "la fuente no devolvió evidencia verificable"

    pending = {key: "Objetivo de la consulta" for key in plan["goals"]}
    for number in range(1, 4):
        if not pending:
            break
        for key, reason in pending.items():
            tasks[key] = {"label": LABELS[key], "status": "pending", "reason": reason, "round": number,
                          "procedure": key in previous}
        await checkpoint()
        if len(tasks) > MAX_OPERATIONS or monotonic() - started >= TOTAL_SECONDS:
            break
        workers = [asyncio.create_task(read(key)) for key in pending]
        try:
            for finished in asyncio.as_completed(workers):
                key, item, trace, issue = await finished
                for label, detail in trace:
                    await step(label, detail)
                task = tasks[key]
                if item:
                    item["operation"] = key
                    await save(item)
                    meta = item["provenance"]
                    task.update(evidence=meta["id"], reused=bool(meta.get("reused_from")),
                                refreshed=(key in cached or key in context.get("rejected", [])) and not meta.get("reused_from"),
                                queried_at=meta["queried_at"])
                if issue:
                    task["issue"] = issue
                else:
                    task["status"] = "verified"
                    verified[key] = item
                await checkpoint()
        finally:
            for worker in workers:
                worker.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
        pending = {k: v for k, v in deepen(plan, verified, previous).items() if k not in tasks}

    for key, reason in pending.items():
        tasks.setdefault(key, {"label": LABELS[key], "reason": reason, "status": "pending",
                               "issue": "límite de rondas alcanzado", "round": 3})
    for key, parent in (("rules", "agents"), ("origins", "agents"), ("web_origins", "web")):
        if key in verified and parent in verified and verified[key]["total_documents"] != verified[parent]["total_documents"]:
            tasks[key].update(status="pending", issue="el total cambió entre lecturas")
            del verified[key]
    findings.extend(assess(plan, verified))
    report["totals"] = {k: verified[k]["total_documents"] for k in ("agents", "web", "router") if k in verified}
    missing = [t["label"] + " · " + t.get("issue", "límite de tiempo u operaciones")
               for t in tasks.values() if t["status"] != "verified"]
    report["pending"] = missing
    await checkpoint()
    times = [datetime.fromisoformat(plan["window"][k]).astimezone(ART).strftime("%d/%m/%Y %H:%M:%S")
             for k in ("start", "end")]
    lines = [f"{times[0]} a {times[1]} ART · fin excluido."]
    constraints = [f"{label} {plan[key]}" for key, label in (("ip", "IP"), ("rule", "regla"), ("status", "HTTP"))
                   if plan.get(key)]
    if constraints:
        lines.append("Filtros aplicados · " + " · ".join(constraints) + ".")
    for key, label in (("agents", "alertas Wazuh"), ("web", "accesos HTTP")):
        if key in verified:
            lines.append(f"{verified[key]['total_documents']} {label}.")
    lines.extend(findings[:2] if preferences.get("detail") == "brief" else findings)
    if verified:
        lines.append("Los grupos describen los registros observados. La causa sigue sin confirmar.")
    if context.get("reviewed") and any(t.get("procedure") for t in tasks.values()):
        lines.append(f"Se reutilizó el procedimiento reevaluado del turno {context['reviewed']} con lecturas nuevas.")
    reused = sum(bool(t.get("reused")) for t in tasks.values())
    if reused:
        lines.append(f"Consultas recuperadas del turno {context['resume_of']} · {reused}.")
    if any(t.get("refreshed") for t in tasks.values()):
        lines.append("Se actualizaron lecturas vencidas o incompletas del intervalo original.")
    if preferences.get("detail") == "technical":
        lines.extend(f"{t['label']} · {t['reason']}" for t in tasks.values())
    if missing:
        lines.append("Pendiente de verificar · " + " · ".join(missing))
    return "partial" if missing else "done", clean("\n\n".join(lines))
