"""Provenance and arithmetic are produced from the complete result, before model sampling."""
import re
from datetime import datetime, timezone
from uuid import uuid4

from services.fibot_incident_policy import has_unqualified_cause
from services.fibot_queries import ART, EVENT_SOURCES

LABELS = {"alerts": "alertas", "archives": "accesos", "packages": "paquetes", "cves": "hallazgos"}


def describe(data, name, args, agents, requests):
    rows = data.get("rows", [])
    total = data.get("total_documents")
    window = data.get("window")
    group = data.get("group")
    truncated = bool(data.get("truncated") or data.get("other_documents") or data.get("count_error_bound"))
    if group == "documents" and total is not None and not data.get("sources"):
        truncated |= len(rows) < total
    status = "partial" if data.get("error_parcial") else "no_matches" if total == 0 else "observed"
    if data.get("resource") == "stored_logs":
        coverage = data.get("coverage", {})
        if not coverage.get("last_success_at") and not total:
            status = "not_checked"
        elif (coverage.get("gaps_in_window") or not coverage.get("collector_enabled", True)
              or not coverage.get("within_retention", True)):
            status = "partial"
    if data.get("resource") == "foreign_ips":
        truncated = bool(data.get("truncated"))
    if data.get("geoip_available") is False:
        status = "partial"
    info = {
        "id": str(uuid4()), "tool": name, "source": data["source"], "agents": agents,
        "filters": args, "window": window, "queried_at": datetime.now(timezone.utc).isoformat(),
        "freshness": "interval" if window else "snapshot", "status": status,
        "total": total, "retrieved_rows": len(rows), "model_rows": 0,
        "truncated": truncated, "error": data.get("error_parcial"), "index_requests": requests,
    }
    if data.get("geoip_available") is False:
        info["error"] = "GeoIP no disponible"
    if status == "not_checked":
        info["total"] = None
    if data.get("sources"):
        info["freshness"] = "mixed"
        info["total"] = None
        if any(s["status"] in {"error", "not_checked", "partial"} for s in data["sources"]):
            info["status"] = "partial"
        # Keep the original raw record count for audit, including empty local tables.
        for source in data["sources"]:
            source["verified_total"] = (None if source.get("status") in {"not_checked", "error", "not_applicable"}
                                        else source.get("total_documents"))
    if window:
        bounds = next(iter(window.values()))
        start, end = (datetime.fromisoformat(bounds[key]) for key in ("gte", "lt"))
        info["seconds"] = int((end - start).total_seconds())
    if group in {"agent", "rule"} and total and not data.get("count_error_bound"):
        for row in rows:
            row["porcentaje"] = round(row["cantidad"] * 100 / total, 2)
        if len(rows) == 2:
            info["difference"] = rows[0]["cantidad"] - rows[1]["cantidad"]
    data["provenance"] = info
    return data


def effective_agents(data, selected):
    saved = data.get("provenance", {}).get("agents", selected)
    return [agent for agent in saved if agent in selected]


def model_sample(data):
    """Exclude dashboard-only metadata and keep IDs for the submitted subset."""
    sample = {k: v for k, v in data.items() if k not in {"provenance", "agent_samples", "agent_counts"}}
    if data.get("provenance"):
        info = data["provenance"]
        sample["sample"] = {"truncated": info["truncated"], "agents": info["agents"][:30],
                            "total_agents": len(info["agents"]), "status": info["status"]}
    if data.get("provenance", {}).get("status") == "not_checked":
        sample["total_documents"] = None
    if data.get("sources"):
        sample.pop("total_documents", None)
        sample["sources"] = [{**s, "total_documents": s.get("verified_total", s.get("total_documents")),
                              "coverage": {k: v for k, v in s.get("coverage", {}).items()
                                                 if k != "agent_counts"}} for s in data["sources"]]
    return sample


def calculated(results):
    lines = []
    for item in results:
        info = item.get("provenance", {})
        source = item.get("source")
        if item.get("sources"):
            for part in item["sources"]:
                state = part["status"]
                count = part.get("total_documents")
                text = {"not_checked": "sin verificar", "error": "fuente no disponible",
                        "not_applicable": "no aplica", "partial": "cobertura parcial"}.get(state)
                lines.append(f"{part['name']} · {text or str(count)}")
            continue
        total = item.get("total_documents")
        if total is None or source == "documentation":
            continue
        if info.get("status") == "not_checked":
            lines.append(f"{source} · sin verificar")
            continue
        agents = info.get("agents", [])
        scope = ", ".join(agents[:8]) if len(agents) <= 8 else f"{len(agents)} agentes"
        label = LABELS.get(source, "registros")
        line = f"{source} · {total} {label}"
        if scope:
            line += f" · agentes {scope}"
        if item.get("query", {}).get("rule"):
            line += f" · regla {item['query']['rule']}"
        if item.get("window"):
            bounds = next(iter(item["window"].values()))
            times = [datetime.fromisoformat(bounds[k]).astimezone(ART).strftime("%d/%m/%Y %H:%M:%S")
                     for k in ("gte", "lt")]
            line += f" · {times[0]} a {times[1]} ART (fin excluido)"
        if total == 0:
            line += " · sin coincidencias, ingesta sin verificar"
        if info.get("truncated"):
            line += " · muestra parcial"
        lines.append(line)
        if item.get("count_error_bound"):
            lines.append("El desglose por grupo es aproximado.")
        if item.get("group") in {"agent", "rule"}:
            group = item["group"]
            label = "Agente" if group == "agent" else "Regla"
            for row in item["rows"]:
                pct = f" ({row['porcentaje']} %)" if "porcentaje" in row else ""
                lines.append(f"{label} {row[group]} · {row['cantidad']}{pct}")
                if group == "agent":
                    sample = item.get("agent_samples", {}).get(str(row[group]), {})
                    origin = sample.get("location")
                    if origin in {"/var/log/auth.log", "journald"}:
                        lines.append(f"Origen de la muestra del agente {row[group]} · {origin}")
            if "difference" in info:
                lines.append(f"Diferencia entre los dos grupos mostrados · {info['difference']}")
    if len(results) == 2:
        a, b = results
        left, right = a.get("provenance", {}), b.get("provenance", {})
        if (a.get("source") in EVENT_SOURCES and a["source"] == b.get("source")
                and left.get("seconds") and left["seconds"] == right.get("seconds")
                and left["agents"] == right["agents"] and left["window"] != right["window"]
                and all(left["filters"].get(k) == right["filters"].get(k)
                        for k in (left["filters"].keys() | right["filters"].keys()) - {"start", "end", "period", "limit"})):
            lines.append(f"Diferencia (segunda consulta menos primera) · {b['total_documents'] - a['total_documents']:+d}")
    return "\n\n".join(lines)


def verify(content, results):
    """Use authoritative output for quantitative claims and unverifiable attribution."""
    docs = [r for result in results if result.get("source") == "documentation" for r in result["rows"]]
    commands = re.findall(r"```[^\n]*\n(.*?)```", content, re.S)
    commands.extend(re.findall(r"`((?:sudo |systemctl |/ip |/system |curl |wget |ssh |iptables |wazuh-control )[^`\n]+)`", content))
    commands.extend(re.findall(r"(?im)^(?:\s*[$#]\s*)?((?:sudo |systemctl |/ip |/system |curl |wget |ssh |iptables |wazuh-control )[^\n]+)", content))
    if any(not any(cmd.strip() in d.get("excerpt", "") and f"[{d.get('citation_id')}]" in content
                   for d in docs) for cmd in commands):
        return "No pude verificar el comando propuesto en las fuentes documentales."
    operational = [r for r in results if r.get("source") in LABELS or r.get("resource") == "ip_correlation"]
    if not operational:
        if any(r.get("provenance", {}).get("status") == "not_checked" for r in results):
            return calculated(results)
        return None
    summary = calculated(operational)
    if not summary:
        return None
    if "Diferencia (segunda consulta" in summary:
        return summary
    if has_unqualified_cause(content) or re.search(
            r"\b(?:demuestra que|confirma que|provoc[oó]|caus[oó]|mismo incidente|sin riesgo|sin ataques)\b", content, re.I):
        return summary + "\n\nLa evidencia no permite confirmar esa conclusión."
    # Avoid accepting a correct number assigned to the wrong group, host, log or time.
    if any(r.get("group") in {"agent", "rule"} for r in operational) or re.search(
            r"\b(?:agente|host|servidor)\s+[\w.-]+|auth\.log|journald|\d+\s*%|"
            r"\b(?:ning[uú]n[ao]?|sin|cero)\s+(?:alertas?|accesos?|eventos?)", content, re.I):
        return summary
    for number, noun in re.findall(r"([\d.,]+)\s+(alertas?|accesos?|hallazgos?|paquetes?|eventos?|incidentes?)\b", content, re.I):
        noun = noun.lower().rstrip("s") + "s"
        matching = [r["total_documents"] for r in operational if LABELS.get(r["source"]) == noun]
        if noun in {"alertas", "accesos"}:
            source = "Wazuh · alertas" if noun == "alertas" else "Wazuh · accesos NPM"
            matching.extend(s["total_documents"] for r in operational for s in r.get("sources", [])
                            if s["name"] == source and s["status"] in {"observed", "no_matches"})
        if len(matching) != 1 or number != str(matching[0]):
            return summary + "\n\nSe muestran los cálculos verificados. La cifra propuesta no coincidía con la evidencia."
    if re.search(r"\b(?:total|alertas?|accesos?|eventos?|hallazgos?)\s*(?:de|son|fueron|[:=])?\s*\d", content, re.I):
        return summary
    return None
