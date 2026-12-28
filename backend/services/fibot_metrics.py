"""Aggregate only server-generated trace metadata. Never return prompts, replies or evidence."""
from collections import Counter, defaultdict
from datetime import datetime
from math import ceil


def turn_metrics(created, status, steps):
    version = "sin versión"
    elapsed = None
    tokens = calls = missing = errors = requests = 0
    index_requests = 0
    providers = Counter()
    for entry in steps:
        label, data = entry["label"], entry["data"]
        if not isinstance(data, dict):
            continue
        if label in {"Consultas al Indexer", "Fuente sin verificar"}:
            index_requests += data.get("index_requests", 0)
        if "messages" in data and "model" in data:
            requests += 1
        if label == "Perfil de consulta":
            version = data.get("harness_version", version)
        elif label == "Fin del turno":
            try:
                duration = datetime.fromisoformat(entry["at"]) - datetime.fromisoformat(created)
                if duration.total_seconds() >= 0:
                    elapsed = round(duration.total_seconds() * 1000)
            except (KeyError, TypeError, ValueError):
                pass
        elif data.get("event") == "model_error" or label in {"Error de groq", "Error de cloudflare"}:
            errors += 1
            providers[data.get("provider", label.split()[-1])] += 1
        elif data.get("event") == "model_response" or (
                "message" in data and data.get("provider") in {"groq", "cloudflare"} and "ms" in data):
            calls += 1
            if isinstance(data.get("tokens"), int):
                tokens += data["tokens"]
            else:
                missing += 1
    # A cancelled or timed-out request can leave no provider response to account for.
    missing += max(0, requests - calls - errors)
    return {"index_requests": index_requests, "version": version, "status": status, "elapsed_ms": elapsed, "tokens": tokens,
            "responses": calls, "missing_usage": missing, "errors": errors, "provider_errors": providers}


def summarize(turns):
    durations = sorted(t["elapsed_ms"] for t in turns if t["elapsed_ms"] is not None)
    providers = Counter()
    for turn in turns:
        providers.update(turn["provider_errors"])
    totals = {key: sum(t[key] for t in turns) for key in ("tokens", "responses", "missing_usage", "errors", "index_requests")}
    return {**totals, "turns": len(turns), "statuses": dict(Counter(t["status"] for t in turns)),
            "provider_errors": dict(providers), "timed_turns": len(durations),
            "p95_ms": durations[ceil(.95 * len(durations)) - 1] if durations else None,
            "tokens_per_turn": round(totals["tokens"] / len(turns), 1)
            if turns and not totals["missing_usage"] and not totals["errors"] else None}


def report(turns, feedback):
    versions = defaultdict(list)
    for turn in turns:
        versions[turn["version"]].append(turn)
    return {**summarize(turns), "versions": {key: summarize(items) for key, items in versions.items()},
            "ratings": dict(Counter(row.rating for row in feedback)),
            "issues": dict(Counter(row.reason or "sin_motivo" for row in feedback if row.rating == "down")),
            "pending_reviews": sum(row.review_status == "pendiente" for row in feedback)}
