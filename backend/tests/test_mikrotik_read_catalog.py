"""Regression checks for the MikroTik read-only menu boundary."""

import unittest
from unittest.mock import AsyncMock

from services.mikrotik_read_catalog import (
    READ_CAPABILITIES,
    READ_CAPABILITIES_BY_NAME,
    READ_CAPABILITIES_BY_PATH,
    resolve_read_path,
)
from services.mikrotik_service import MikroTikService


class ReadCatalogTests(unittest.TestCase):
    def test_names_and_paths_are_unique(self):
        self.assertEqual(len(READ_CAPABILITIES), len(READ_CAPABILITIES_BY_NAME))
        self.assertEqual(len(READ_CAPABILITIES), len(READ_CAPABILITIES_BY_PATH))
        self.assertEqual(READ_CAPABILITIES_BY_NAME["logs"].data_kind, "recent_events")
        self.assertEqual(resolve_read_path("/ip/dhcp-client").name, "dhcp_clients")
        self.assertEqual(resolve_read_path("/interface/pppoe-client").name, "pppoe_clients")
        self.assertEqual(resolve_read_path("/ip/dns").name, "dns_settings")

    def test_normalizes_known_path_and_rejects_commands(self):
        self.assertEqual(resolve_read_path(" ip/arp/ ").path, "/ip/arp")
        with self.assertRaises(ValueError):
            resolve_read_path("/ip/arp/remove")
        with self.assertRaises(ValueError):
            resolve_read_path("/system/user")


class ReadCommandTests(unittest.IsolatedAsyncioTestCase):
    async def test_catalog_path_uses_print_only(self):
        service = object.__new__(MikroTikService)
        service._api_call = AsyncMock(return_value=[{"address": "192.0.2.1"}])

        result = await service.execute_readonly_command("ip/arp/")

        self.assertEqual(result, [{"address": "192.0.2.1"}])
        service._api_call.assert_awaited_once_with("/ip/arp", command="print")

    async def test_rejected_path_never_reaches_router(self):
        service = object.__new__(MikroTikService)
        service._api_call = AsyncMock()

        with self.assertRaises(ValueError):
            await service.execute_readonly_command("/ip/arp/remove")

        service._api_call.assert_not_awaited()
