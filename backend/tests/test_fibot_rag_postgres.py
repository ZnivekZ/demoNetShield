"""Real PostgreSQL integration; only a disposable *_test database is accepted."""
import os
import asyncio
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase, skipUnless
from unittest.mock import AsyncMock, patch
from uuid import uuid4
from sqlalchemy import text
from sqlalchemy.engine import make_url

os.environ.setdefault('JWT_SECRET_KEY', 'local-test-fibot-32-characters-long')
import rag_database as store
from services import rag
from services.rag_documents import parse, DIMENSIONS
from test_fibot_rag import DOCUMENT


@skipUnless(os.environ.get('TEST_RAG_DATABASE_URL'), 'Requiere PostgreSQL de prueba; no valida integración sin base real.')
class PostgreSQL(IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        url = os.environ['TEST_RAG_DATABASE_URL']
        if not (make_url(url).database or '').endswith('_test'):
            raise ValueError('Usá exclusivamente una base descartable terminada en _test.')
        settings = SimpleNamespace(rag_enabled=True, rag_database_url=url, rag_max_bytes=524288, rag_context_tokens=2800)
        self.enterContext(patch.object(store, 'get_settings', return_value=settings))
        self.enterContext(patch.object(rag, 'get_settings', return_value=settings))
        self.addAsyncCleanup(store.close)
        await store.migrate()
        async with store.session() as db:
            await db.execute(text('TRUNCATE rag_jobs,rag_chunks,rag_documents CASCADE'))
            await db.commit()
        self.embed = self.enterContext(patch.object(rag.cloudflare, 'embed', new_callable=AsyncMock,
            return_value=[[1.0] + [0.0] * (DIMENSIONS-1)]))

    async def publish(self, content=DOCUMENT, document_id=None):
        result = await rag.submit(content, uuid4(), 1, document_id)
        job = (await rag.rows('SELECT * FROM rag_jobs WHERE id=:id', id=result['id']))[0]
        await rag.process(job)
        return result

    async def test_publish_retrieve_duplicate_and_incremental_replace(self):
        first = await self.publish()
        self.assertEqual(self.embed.await_count, 3)
        result = await rag.search('TEST-1234', product='wazuh')
        self.assertTrue(any('TEST-1234' in row['excerpt'] for row in result['rows']))
        broad_topic = await rag.search('TEST-1234', product='Wazuh', topic='API')
        self.assertTrue(any('TEST-1234' in row['excerpt'] for row in broad_topic['rows']))
        self.assertIn('todos los temas', broad_topic['notice'])
        self.assertEqual((await rag.search('TEST-1234', product='netbox'))['rows'], [])
        before = self.embed.await_count
        duplicate = await rag.submit(DOCUMENT, uuid4(), 1, first['document_id'])
        self.assertEqual(duplicate['status'], 'sin_cambios')
        self.assertEqual(self.embed.await_count, before)
        await self.publish(DOCUMENT.replace('TEST-1234','TEST-9999'), first['document_id'])
        self.assertEqual(self.embed.await_count, before + 1)
        chunks = await rag.rows('SELECT content FROM rag_chunks')
        self.assertEqual(len(chunks), 3)
        self.assertNotIn('TEST-1234', str(chunks))

    async def test_failed_replacement_preserves_published_source(self):
        first = await self.publish()
        result = await rag.submit(DOCUMENT.replace('TEST-1234','TEST-9999'),uuid4(),1,first['document_id'])
        job = (await rag.rows('SELECT * FROM rag_jobs WHERE id=:id',id=result['id']))[0]
        self.embed.side_effect = ValueError('Proveedor de prueba no disponible')
        with self.assertRaises(ValueError):
            await rag.process(job)
        docs = await rag.rows('SELECT markdown FROM rag_documents')
        self.assertIn('TEST-1234',docs[0]['markdown'])
        result = await rag.search('TEST-1234')  # text-only retrieval still works
        self.assertEqual(result['retrieval'],'textual')
        self.assertTrue(result['rows'])

    async def test_idempotency_conflicting_request_withdrawal_and_retries(self):
        request_id = uuid4()
        first = await rag.submit(DOCUMENT,request_id,1)
        repeated = await rag.submit(DOCUMENT,request_id,1)
        self.assertEqual(str(first['document_id']),str(repeated['document_id']))
        with self.assertRaises(ValueError):
            await rag.submit(DOCUMENT.replace('TEST-1234','TEST-9999'),request_id,1)
        with self.assertRaises(ValueError):
            await rag.withdraw(first['document_id'])
        job = (await rag.rows('SELECT * FROM rag_jobs WHERE id=:id',id=request_id))[0]
        await rag.process(job)
        await rag.withdraw(first['document_id'])
        self.assertEqual((await rag.search('TEST-1234'))['rows'],[])
        await self.publish(DOCUMENT, first['document_id'])
        self.assertTrue((await rag.search('TEST-1234'))['rows'])

    async def test_migrations_are_repeatable(self):
        await store.migrate()
        self.assertEqual((await rag.rows('SELECT count(*) AS n FROM rag_schema'))[0]['n'],1)

    async def test_empty_or_mismatched_corpus_does_not_consume_embeddings(self):
        self.assertEqual((await rag.search('Wazuh'))['rows'], [])
        self.embed.assert_not_awaited()
        await self.publish()
        self.embed.reset_mock()
        self.assertEqual((await rag.search('Wazuh', product='netbox'))['rows'], [])
        self.assertEqual((await rag.search('Wazuh', version='unknown'))['rows'], [])
        self.embed.assert_not_awaited()
        # A similar vector alone cannot justify an answer about an identifier
        # that does not occur in the published source.
        self.assertEqual((await rag.search('Qué controla <log_alert_level>'))['rows'], [])

    async def test_worker_restart_quota_wait_and_safe_retry(self):
        result = await rag.submit(DOCUMENT, uuid4(), 1)
        async with store.session() as db:
            await db.execute(text("UPDATE rag_jobs SET status='procesando' WHERE id=:id"), {'id': result['id']})
            await db.commit()
        self.enterContext(patch.object(rag, '_wake', asyncio.Event()))
        self.addAsyncCleanup(rag.stop)
        rag.start()
        async def state(expected):
            async def poll():
                while True:
                    row = (await rag.rows('SELECT status FROM rag_jobs WHERE id=:id', id=result['id']))[0]
                    if row['status'] == expected:
                        return
                    await asyncio.sleep(.02)
            await asyncio.wait_for(poll(), 10)
        await state('interrumpido')
        self.embed.side_effect = rag.cloudflare.QuotaUnavailable('Cuota de prueba')
        await rag.retry(result['id'])
        await state('esperando_cuota')
        self.assertFalse((await rag.rows('SELECT active_generation FROM rag_documents'))[0]['active_generation'])
        self.embed.side_effect = None
        await rag.retry(result['id'])
        await state('listo')
        self.assertEqual(len(await rag.rows('SELECT id FROM rag_chunks')), 3)
