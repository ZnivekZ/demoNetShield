"""Behavior checks for visual input, historical deletion and IP lists."""

import asyncio
import io
import os
import unittest
from uuid import uuid4
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

from fastapi import BackgroundTasks, HTTPException, UploadFile
from PIL import Image
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-fibot-evolution-32-chars")

from database import Base
from models.fibot import (FibotAttachment, FibotChat, FibotFeedback, FibotMemory,
                          FibotProviderUsage, FibotTurn, FibotView)
from models.user import User
from routers.fibot import _delete_chats, validate_image
from services.fibot_foreign_ips import ForeignIPs, list_foreign_ips
from services.fibot_intents import profiles
from services.fibot_memory import MemorySearch, index_turn, search as search_memory


class EvolutionPureTests(unittest.TestCase):
    def test_image_validation_checks_content_not_filename(self):
        stream = io.BytesIO()
        Image.new("RGB", (20, 20), "red").save(stream, format="PNG")
        self.assertEqual(validate_image(stream.getvalue()), "image/png")
        with self.assertRaises(HTTPException):
            validate_image(b"not an image")

    def test_profiles_combine_ip_history_and_operations(self):
        result = profiles("¿Esta IP 8.8.8.8 hizo lo mismo la semana pasada en Wazuh?")
        self.assertIn("ip", result)
        self.assertIn("history", result)
        self.assertIn("operations", result)

    def test_memory_index_keeps_numeric_facts_and_scope(self):
        turn = FibotTurn(id=10, chat_id=2, created="2026-11-11T12:00:00+00:00",
                         prompt="Cuántas alertas de 8.8.8.8", agents=["001"], status="done",
                         results=[{"source":"alerts", "group":"ip", "total_documents":7,
                                   "query":{"source":"alerts", "group":"ip", "period":"ayer"}}])
        row = index_turn(turn)
        self.assertEqual(row.ip_refs, ["8.8.8.8"])
        self.assertEqual(row.facts[0]["total_documents"], 7)
        self.assertEqual(row.agents, ["001"])


class EvolutionDatabaseTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        async def wake_loop():
            while True:
                await asyncio.sleep(0.01)
        self.waker = asyncio.create_task(wake_loop())
        self.engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with self.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)

    async def asyncTearDown(self):
        await self.engine.dispose()
        self.waker.cancel()

    async def test_delete_rejects_running_and_removes_all_derived_records(self):
        async with self.sessions() as db:
            user = User(username="operator", hashed_password="hash")
            db.add(user)
            await db.flush()
            chat = FibotChat(owner_id=user.id, title="investigation")
            db.add(chat)
            await db.flush()
            turn = FibotTurn(chat_id=chat.id, request_id="req", prompt="IP 8.8.8.8",
                             agents=["001"], status="running", results=[], steps=[])
            db.add(turn)
            await db.flush()
            db.add_all([FibotAttachment(turn_id=turn.id, filename="x.png", mime="image/png", content=b"image"),
                        FibotFeedback(turn_id=turn.id, user_id=user.id, rating="up"),
                        FibotView(turn_id=turn.id, owner_id=user.id, result_index=0, title="view"),
                        FibotMemory(turn_id=turn.id, chat_id=chat.id, created=turn.created,
                                    question_normalized="ip", agents=["001"], ip_refs=["8.8.8.8"],
                                    facts=[], status="done"),
                        FibotProviderUsage(day="2026-12-13", model="model", purpose="chat",
                                           reserved_neurons=10, status="completado")])
            await db.commit()
            chat_id, turn_id = chat.id, turn.id
        async with self.sessions() as db:
            with self.assertRaises(HTTPException) as error:
                await _delete_chats(db, [chat_id])
            self.assertEqual(error.exception.status_code, 409)
            await db.rollback()
        async with self.sessions() as db:
            turn = await db.get(FibotTurn, turn_id)
            turn.status = "done"
            await db.commit()
        async with self.sessions() as db:
            await _delete_chats(db, [chat_id])
            await db.commit()
        async with self.sessions() as db:
            for model in (FibotChat, FibotTurn, FibotAttachment, FibotFeedback, FibotView, FibotMemory):
                self.assertEqual(await db.scalar(select(func.count()).select_from(model)), 0)
            self.assertEqual(await db.scalar(select(func.count()).select_from(FibotProviderUsage)), 1)

    async def test_image_turn_is_saved_and_can_be_reopened(self):
        from routers import fibot as router
        previous = router.async_session_factory
        router.async_session_factory = self.sessions
        try:
            async with self.sessions() as db:
                user = User(username="viewer", hashed_password="hash")
                db.add(user)
                await db.flush()
                chat = FibotChat(owner_id=user.id, title="Nueva investigación")
                db.add(chat)
                await db.commit()
            stream = io.BytesIO()
            Image.new("RGB", (20,20), "red").save(stream, format="PNG")
            content = stream.getvalue()
            result = await router.send_with_images(chat.id, BackgroundTasks(), user,
                request_id=uuid4(), prompt="¿Qué muestra?", agents_json="[]",
                images=[UploadFile(file=io.BytesIO(content), filename="captura.png")])
            async with self.sessions() as db:
                attachment = await db.scalar(select(FibotAttachment))
                self.assertEqual(attachment.turn_id, result["id"])
                response = await router.read_attachment(chat.id, attachment.id, user)
                self.assertEqual(response.body, content)
        finally:
            router.async_session_factory = previous

    async def test_foreign_ip_list_scans_all_aggregation_pages(self):
        pages = [
            {"hits":{"total":{"value":3}}, "aggregations":{"groups":{"buckets":[
                {"key":{"ip":"8.8.8.8","agent":"001","host":"a.example"}, "doc_count":2,
                 "first":{"value_as_string":"2026-12-13T12:00:00Z"},"last":{"value_as_string":"2026-12-13T12:01:00Z"}}],
                 "after_key":{"ip":"8.8.8.8","agent":"001","host":"a.example"}}}},
            {"hits":{"total":{"value":3}}, "aggregations":{"groups":{"buckets":[
                {"key":{"ip":"1.1.1.1","agent":"001","host":"b.example"}, "doc_count":1,
                 "first":{},"last":{}}]}}},
        ]
        with patch("services.fibot_foreign_ips.index_search", new=AsyncMock(side_effect=pages)) as search, \
             patch("services.fibot_foreign_ips.GeoIPService.lookup", side_effect=lambda ip: {
                 "country_code": "US" if ip == "8.8.8.8" else "AR", "country_name": "United States"}), \
             patch("services.fibot_foreign_ips.GeoIPService.get_db_status", return_value={"city_db":{"loaded":True}}):
            data = await list_foreign_ips(ForeignIPs(minutes=10), ["001"], datetime(2026,12,13,12,tzinfo=timezone.utc))
        self.assertEqual(search.await_count, 2)
        self.assertEqual(data["foreign_groups"], 1)
        self.assertEqual(data["rows"][0]["peticiones"], 2)
        self.assertFalse(data["truncated"])

    async def test_history_comparison_requires_same_metric_scope_and_window(self):
        from services import fibot_memory
        previous = fibot_memory.async_session_factory
        fibot_memory.async_session_factory = self.sessions
        try:
            async with self.sessions() as db:
                for turn_id, created, start, total in (
                    (1, "2026-11-02T12:00:00+00:00", "2026-11-01T00:00:00+00:00", 5),
                    (2, "2026-11-09T12:00:00+00:00", "2026-11-08T00:00:00+00:00", 7)):
                    end = "2026-11-02T00:00:00+00:00" if turn_id == 1 else "2026-11-09T00:00:00+00:00"
                    db.add(FibotMemory(turn_id=turn_id, chat_id=1, created=created,
                        question_normalized="fallos ssh de 8.8.8.8", agents=["001"], ip_refs=["8.8.8.8"],
                        status="done", facts=[{"source":"alerts", "group":"ip", "total_documents":total,
                            "query":{"source":"alerts", "group":"ip", "ips":["8.8.8.8"],
                                     "start":start,"end":end},
                            "window":{"timestamp":{"gte":start,"lt":end}}}]))
                await db.commit()
            data = await search_memory(MemorySearch(query="fallos ssh", ip="8.8.8.8"), ["001"],
                                       datetime(2026,12,13,tzinfo=timezone.utc))
            self.assertEqual(data["comparaciones_compatibles"][0]["diferencia"], 2)
        finally:
            fibot_memory.async_session_factory = previous
