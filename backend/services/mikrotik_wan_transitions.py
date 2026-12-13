"""Describe observed changes between sanitized WAN/DNS snapshots.

These signals bound a change between two observations. They do not establish
the instant of change, Internet reachability, or the cause of an incident.
"""

from __future__ import annotations

from datetime import datetime, timezone


def _identified(rows: list[dict], key: str) -> dict[str, dict]:
    result = {}
    for row in rows:
        value = row.get(key)
        if isinstance(value, str) and value and value not in result:
            result[value] = row
    return result


def _changes(resource: str, before: list[dict], after: list[dict]) -> list[dict]:
    changes = []
    if resource == "dhcp_clients":
        old, new = _identified(before, "interface"), _identified(after, "interface")
        for interface in sorted(old.keys() & new.keys()):
            previous, current = old[interface], new[interface]
            old_status, new_status = previous.get("status"), current.get("status")
            if isinstance(old_status, str) and isinstance(new_status, str) and old_status and new_status:
                was_bound, is_bound = old_status.lower() == "bound", new_status.lower() == "bound"
                if was_bound != is_bound:
                    changes.append({"señal": "dhcp_bound_recuperado" if is_bound else "dhcp_dejo_de_estar_bound",
                                    "identificador": interface, "anterior": {"status": old_status},
                                    "actual": {"status": new_status}})
            if old_status == new_status == "bound":
                changed = {field: (previous[field], current[field]) for field in ("address", "gateway")
                           if field in previous and field in current and previous[field] != current[field]}
                if changed:
                    changes.append({"señal": "dhcp_asignacion_modificada", "identificador": interface,
                                    "anterior": {field: values[0] for field, values in changed.items()},
                                    "actual": {field: values[1] for field, values in changed.items()}})
    elif resource == "pppoe_clients":
        old, new = _identified(before, "name"), _identified(after, "name")
        for name in sorted(old.keys() & new.keys()):
            previous, current = old[name].get("running"), new[name].get("running")
            if isinstance(previous, bool) and isinstance(current, bool) and previous != current:
                changes.append({"señal": "pppoe_activo" if current else "pppoe_dejo_de_estar_activo",
                                "identificador": name, "anterior": {"running": previous},
                                "actual": {"running": current}})
    elif resource == "routes":
        if not all(row.get("dst_address") == "0.0.0.0/0" and isinstance(row.get("active"), bool)
                   for row in before + after):
            return []
        was_active, is_active = any(row["active"] for row in before), any(row["active"] for row in after)
        if before and not after:
            changes.append({"señal": "ruta_por_defecto_ausente", "anterior": {"rutas": len(before),
                              "activa": was_active}, "actual": {"rutas": 0, "activa": False}})
        elif was_active and not is_active:
            changes.append({"señal": "ruta_por_defecto_inactiva", "anterior": {"activa": True},
                            "actual": {"activa": False, "rutas": len(after)}})
        elif not was_active and is_active:
            changes.append({"señal": "ruta_por_defecto_activa", "anterior": {"activa": False},
                            "actual": {"activa": True, "rutas": len(after)}})
        elif was_active and is_active:
            old_gateways = sorted({str(row.get("gateway") or "") for row in before if row["active"]})
            new_gateways = sorted({str(row.get("gateway") or "") for row in after if row["active"]})
            if old_gateways != new_gateways:
                changes.append({"señal": "gateway_por_defecto_modificado",
                                "anterior": {"gateways": old_gateways}, "actual": {"gateways": new_gateways}})
    elif resource == "dns_settings" and len(before) == len(after) == 1:
        old, new = before[0], after[0]
        changed = {field: (old[field], new[field])
                   for field in ("servers", "dynamic_servers", "doh_enabled")
                   if field in old and field in new and old[field] != new[field]}
        if changed:
            changes.append({"señal": "configuracion_dns_modificada",
                            "anterior": {field: values[0] for field, values in changed.items()},
                            "actual": {field: values[1] for field, values in changed.items()}})
    return changes


def detect_wan_transitions(resource: str, samples: list[dict], *, start: datetime,
                           limit: int) -> tuple[list[dict], int]:
    """Return recent transitions whose second observation falls inside ``start``."""
    transitions = []
    previous = None
    interrupted = False
    start_utc = start.replace(tzinfo=timezone.utc)
    for sample in samples:
        if sample["read_status"] == "error":
            interrupted = True
            continue
        sampled_at = datetime.fromisoformat(sample["sampled_at"].replace("Z", "+00:00"))
        if previous is not None and sampled_at >= start_utc and not (
                previous["truncated"] or sample["truncated"]):
            for change in _changes(resource, previous["rows"], sample["rows"]):
                transitions.append({**change, "desde": previous["sampled_at"], "hasta": sample["sampled_at"],
                                    "cobertura_incompleta": bool(interrupted or sample["gap_seconds"])})
        previous = sample
        interrupted = False
    return transitions[-limit:], len(transitions)
