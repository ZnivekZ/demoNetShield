"""Synthetic local benchmark comparing full vs incremental candidate refresh.

Uses a temporary SQLite database (WAL mode) so it never touches netshield.db.
Example:
    cd backend && .venv/bin/python scripts/bench_candidates.py --ips 4000 --obs 150000
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import os
import shutil
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from time import monotonic
from unittest.mock import AsyncMock, patch

os.environ.setdefault("JWT_SECRET_KEY", "bench-secret-for-candidates-32-chars-long")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import event as sa_event, select  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402

from database import Base  # noqa: E402
from models.block_candidate import BlockCandidate, CandidateConfig, CandidateRule  # noqa: E402
from services import block_candidate_service as service  # noqa: E402


def _make_ip(index: int) -> str:
    return f"45.33.{(index // 250) % 256}.{(index % 250) + 1}"


async def _populate_db(
    db_path: Path,
    total_ips: int,
    total_obs: int,
    active_ips: int,
    now: datetime,
) -> tuple[list[service.Event], list[service.Event]]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    factory = async_sessionmaker(engine, expire_on_commit=False)
    prev_factory = service.async_session_factory
    service.async_session_factory = factory
    try:
        await service.seed()
        async with factory() as db:
            rules = (await db.scalars(
                select(CandidateRule).where(CandidateRule.enabled == True).order_by(CandidateRule.id)  # noqa: E712
            )).all()
            cfg = await db.get(CandidateConfig, 1)
            fp = service._refresh_fingerprint(rules, cfg.excluded_ips_json)
            t_prev = now - timedelta(seconds=60)
            cfg.cursor_at = t_prev
            cfg.last_run_at = t_prev
            cfg.last_run_json = service.dumps({
                "scheduled": True,
                "refresh_at_utc": t_prev.isoformat() + "Z",
                "refresh_day": str(service.art_today(now)),
                "refresh_fingerprint": fp,
                "refresh_boot_id": service._PROCESS_BOOT_ID,
            })
            await db.commit()
    finally:
        service.async_session_factory = prev_factory
        await engine.dispose()

    day_str = str(service.art_today(now))
    obs_per_ip = max(1, total_obs // total_ips)
    log_pad = "x" * 600
    overlap_events: list[service.Event] = []
    new_events: list[service.Event] = []

    con = sqlite3.connect(db_path)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=OFF")
    obs_rows: list[tuple] = []
    cand_rows: list[tuple] = []

    for idx in range(total_ips):
        ip = _make_ip(idx)
        is_active = idx < active_ips
        last_at = (
            now - timedelta(minutes=2, seconds=idx % 60)
            if is_active
            else now - timedelta(hours=1 + (idx % 7), minutes=idx % 55)
        )
        first_at = last_at - timedelta(minutes=min(30, obs_per_ip))
        is_ssh = (idx % 5 == 0)
        desc = "sshd Failed password" if is_ssh else "web access notice"
        rule_id = "5710" if is_ssh else "1001"
        level = 5 if is_ssh else 3
        groups_json = '["sshd"]' if is_ssh else '["web"]'
        for j in range(obs_per_ip):
            at = min(last_at, first_at + timedelta(seconds=j * 30))
            ref = f"hist-{idx}-{j}"
            key = hashlib.sha256(service.dumps([ref, "001", ip]).encode()).hexdigest()
            log_text = (
                f"sshd[{1000 + j}] Failed password for invalid user admin from {ip} {log_pad}"
                if is_ssh
                else f"nginx request from {ip} {log_pad}"
            )
            obs_rows.append((
                key, day_str, ip, at.isoformat(sep=" "), "001", "srv-lab",
                rule_id, level, desc, groups_json, log_text, ref,
            ))
            if is_active and j == obs_per_ip - 1:
                overlap_events.append(service.Event(
                    ref, ip, at, "001", "srv-lab", "alerts",
                    rule_id, level, desc, ["sshd"] if is_ssh else ["web"], log_text, ("alerts",),
                ))
        cand_rows.append((
            day_str, ip, first_at.isoformat(sep=" "), last_at.isoformat(sep=" "),
            last_at.isoformat(sep=" "), "[]", "[]", '["001"]', '["srv-lab"]',
            '["alerts"]', "[]", obs_per_ip, "observation",
            "bajo_umbral" if is_ssh else "sin_regla", level, obs_per_ip,
            None, None,
            "Actividad fuera de la ventana actual" if is_ssh else "Sin regla aplicable", 0,
        ))

    con.executemany(
        """INSERT INTO candidate_observations
           (event_key, day, ip, at, agent_id, agent_name, rule_id, level, description, groups_json, log, ref)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        obs_rows,
    )
    con.executemany(
        """INSERT INTO block_candidates
           (day, ip, first_seen, last_seen, decided_at, reasons_json, categories_json,
            agent_ids_json, agent_names_json, source_types_json, evaluation_ids_json,
            event_count, decision_source, status, max_level, observed_count,
            attempt_count, threshold_count, status_reason, legacy_coverage)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        cand_rows,
    )
    con.commit()
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.close()

    for idx in range(min(15, active_ips)):
        ip = _make_ip(idx)
        at = now - timedelta(seconds=10 + idx)
        new_events.append(service.Event(
            f"new-{idx}", ip, at, "001", "srv-lab", "alerts",
            "5710", 5, "sshd Failed password", ["sshd"],
            f"sshd[{9000 + idx}] Failed password for root from {ip} {log_pad}", ("alerts",),
        ))
    return overlap_events, new_events


async def _measure_pass(
    db_path: Path,
    events: list[service.Event],
    *,
    incremental: bool,
    now: datetime,
) -> tuple[dict, int, list[tuple]]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")

    @sa_event.listens_for(engine.sync_engine, "connect")
    def _pragmas(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.close()

    query_count = 0

    @sa_event.listens_for(engine.sync_engine, "before_cursor_execute")
    def _count_queries(*_args):
        nonlocal query_count
        query_count += 1

    factory = async_sessionmaker(engine, expire_on_commit=False)
    prev_factory = service.async_session_factory
    service.async_session_factory = factory
    try:
        query_count = 0
        t0 = monotonic()
        with patch.object(service, "_incremental_refresh_enabled", return_value=incremental), \
             patch.object(service, "utc_now", return_value=now), \
             patch.object(service, "fetch_events", new=AsyncMock(return_value=(events, [], []))):
            result = await service.scan(service.art_today(now), scheduled=True)
        result["wall_ms"] = round((monotonic() - t0) * 1000, 1)

        async with factory() as db:
            rows = (await db.scalars(
                select(BlockCandidate).order_by(BlockCandidate.day, BlockCandidate.ip)
            )).all()
            snapshot = [
                (r.day, r.ip, r.status, r.status_reason, r.attempt_count, r.threshold_count,
                 r.observed_count, r.max_level)
                for r in rows
            ]
        return result, query_count, snapshot
    finally:
        service.async_session_factory = prev_factory
        await engine.dispose()


async def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark candidate full vs incremental refresh")
    parser.add_argument("--ips", type=int, default=4000, help="Total IPs observed today")
    parser.add_argument("--obs", type=int, default=150000, help="Total CandidateObservation rows today")
    parser.add_argument("--active", type=int, default=60, help="IPs active within the recent window")
    args = parser.parse_args()

    now = datetime(2026, 12, 16, 17, 0)  # 14:00 ART
    with tempfile.TemporaryDirectory(prefix="netshield_bench_") as tmp:
        full_db = Path(tmp) / "full.db"
        inc_db = Path(tmp) / "inc.db"
        t_pop = monotonic()
        overlap, new_ev = await _populate_db(full_db, args.ips, args.obs, args.active, now)
        shutil.copy2(full_db, inc_db)
        print(
            f"Populated {args.ips} IPs / {args.obs} obs ({args.active} active, "
            f"{len(overlap)} overlap + {len(new_ev)} new alerts) in {monotonic() - t_pop:.2f}s"
        )

        full_res, full_q, full_snap = await _measure_pass(full_db, overlap + new_ev, incremental=False, now=now)
        inc_res, inc_q, inc_snap = await _measure_pass(inc_db, overlap + new_ev, incremental=True, now=now)

        assert full_snap == inc_snap, "State mismatch between full and incremental refresh!"
        speedup = full_res["total_ms"] / max(inc_res["total_ms"], 0.1)
        print("\n=== Synthetic Benchmark Results (steady-state 60s poll) ===")
        for label, res, q in (("FULL (before) ", full_res, full_q), ("INCR (after)  ", inc_res, inc_q)):
            print(
                f"{label} | total={res['total_ms']:8.1f} ms | persist={res['persist_ms']:7.1f} ms "
                f"| refresh={res['refresh_ms']:8.1f} ms | queries={q:6d} "
                f"| persist_ips={res['persist_ips']:4d} | refresh_ips={res['refresh_ips']:4d} "
                f"| rows_loaded={res['refresh_rows_loaded']:6d}"
            )
        print(f"\nEquivalence check: OK ({len(inc_snap)} IPs identical) | Speedup: {speedup:.1f}x")


if __name__ == "__main__":
    asyncio.run(main())
