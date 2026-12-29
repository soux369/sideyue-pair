"""Unit tests for WinRT helper functions and additional controller edge cases."""

from __future__ import annotations

import asyncio
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from dive_yue_pair.ble_winrt import (
    _client_id_from_session,
    _max_payload_from_session,
    bytes_to_ibuffer,
    ibuffer_to_bytes,
)
from dive_yue_pair.controller import MusePairingController
from dive_yue_pair.protocol import MuseBLEFraming, MusePairingSession
from dive_yue_pair.verify import VerifyResult

try:
    from test_controller import FakeBLETransport, SimulatedMobileClient
except ImportError:
    from tests.test_controller import FakeBLETransport, SimulatedMobileClient


class _FakeDataReaderInPlace:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self.unconsumed_buffer_length = len(data)

    @classmethod
    def from_buffer(cls, buf: Any) -> _FakeDataReaderInPlace:
        return cls(buf.raw)

    def read_bytes(self, target: bytearray) -> None:
        if not isinstance(target, bytearray):
            raise TypeError("expected mutable bytearray")
        target[:] = self._data


class _FakeDataReaderReturnsBytes:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self.unconsumed_buffer_length = len(data)

    @classmethod
    def from_buffer(cls, buf: Any) -> _FakeDataReaderReturnsBytes:
        return cls(buf.raw)

    def read_bytes(self, length: int) -> bytes:
        if not isinstance(length, int):
            raise TypeError("expected int")
        return self._data[:length]


class _FakeOpaqueBuf:
    def __init__(self, raw: bytes) -> None:
        self.raw = raw


class _FakeDataWriter:
    def __init__(self) -> None:
        self._buf = bytearray()

    def write_bytes(self, data: bytes) -> None:
        self._buf.extend(data)

    def detach_buffer(self) -> bytes:
        return bytes(self._buf)


class TestWinRTHelpers(unittest.TestCase):
    def test_ibuffer_to_bytes_variants(self) -> None:
        # 1. Buffer protocol (memoryview)
        self.assertEqual(ibuffer_to_bytes(b"hello", _FakeDataReaderInPlace), b"hello")
        # 2. PyWinRT 2.x/3.x DataReader.read_bytes(bytearray)
        self.assertEqual(
            ibuffer_to_bytes(_FakeOpaqueBuf(b"\xfe\x00\x01abc"), _FakeDataReaderInPlace),
            b"\xfe\x00\x01abc",
        )
        # 3. Legacy DataReader.read_bytes(int)
        self.assertEqual(
            ibuffer_to_bytes(_FakeOpaqueBuf(b"xyz"), _FakeDataReaderReturnsBytes),
            b"xyz",
        )
        self.assertEqual(ibuffer_to_bytes(None, _FakeDataReaderInPlace), b"")

    def test_bytes_to_ibuffer_and_session_helpers(self) -> None:
        self.assertEqual(bytes_to_ibuffer(b"abc", _FakeDataWriter), b"abc")

        class _DevId:
            id = "BluetoothLE#dev-01"

        class _Sess:
            device_id = _DevId()
            max_pdu_size = 185

        self.assertEqual(_client_id_from_session(_Sess(), object()), "BluetoothLE#dev-01")
        self.assertEqual(_max_payload_from_session(_Sess()), 160)

        class _SmallSess:
            max_pdu_size = 23

        self.assertEqual(_max_payload_from_session(_SmallSess()), 20)


class TestControllerEdgeCases(unittest.IsolatedAsyncioTestCase):
    async def _send(self, controller: MusePairingController, obj: dict[str, Any]) -> None:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        for chunk in MuseBLEFraming.encode_chunks(raw, mtu=160):
            self.assertIsNone(controller.handle_rx_write("iphone-1", chunk))

    async def test_plaintext_gating_and_read_tx_offset_and_verify_failure(self) -> None:
        transport = FakeBLETransport()
        stdout = io.StringIO()
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "pairing.json"
            controller = MusePairingController(
                sdk_token="mgst_testtoken1234",
                out_path=out_path,
                transport=transport,
                chunk_stagger_seconds=0.0,
                rx_dispatch_delay_seconds=0.0,
                verify_fn=lambda rec: VerifyResult(ok=False, status_code=401, reason="HTTP 401"),
                stdout=stdout,
                stderr=stderr,
            )
            controller.on_central_subscribed("iphone-1", max_payload=157)

            # Sensitive plaintext action before hello -> error_encryption_required
            await self._send(controller, {"action": "wifi_scan"})
            msg = await asyncio.wait_for(transport.messages.get(), 2.0)
            self.assertEqual(msg, b"error_encryption_required")

            # TX read offset check
            data, err = controller.handle_read_tx("iphone-1", 6)
            self.assertIsNone(err)
            self.assertEqual(data, b"encryption_required")
            _, err_oob = controller.handle_read_tx("iphone-1", 999)
            self.assertEqual(err_oob, "invalid_offset")
            _, err_other = controller.handle_read_tx("iphone-other", 0)
            self.assertEqual(err_other, "insufficient_authorization")

            # Complete handshake
            mobile = SimulatedMobileClient()
            await self._send(controller, mobile.make_hello())
            ready = json.loads((await asyncio.wait_for(transport.messages.get(), 2.0)).decode())
            mobile.process_ready(ready)

            # Encrypted sensitive action before pairing_client_finished -> error_pairing_confirm_required
            await self._send(controller, mobile.encrypt_command({"action": "wifi_scan"}))
            env = json.loads((await asyncio.wait_for(transport.messages.get(), 2.0)).decode())
            self.assertEqual(
                mobile.decrypt_envelope(env)["status"], "error_pairing_confirm_required"
            )

            # Reset and run full flow where /fetch_vms returns 401 -> error_auth_failed, no file saved
            mobile2 = SimulatedMobileClient()
            await self._send(controller, mobile2.make_hello())
            ready2 = json.loads((await asyncio.wait_for(transport.messages.get(), 2.0)).decode())
            mobile2.process_ready(ready2)

            await self._send(
                controller, mobile2.encrypt_command({"action": "pairing_client_finished"})
            )
            mobile2.decrypt_envelope(
                json.loads((await asyncio.wait_for(transport.messages.get(), 2.0)).decode())
            )

            await self._send(
                controller,
                mobile2.encrypt_command(
                    {
                        "action": "provision_v2",
                        "ssid": "Use current connection",
                        "password": "",
                        "access_token": "tok_denied",
                        "refresh_token": "ref_denied",
                        "token_type": "device",
                    }
                ),
            )
            statuses = []
            for _ in range(3):
                e = json.loads((await asyncio.wait_for(transport.messages.get(), 2.0)).decode())
                statuses.append(mobile2.decrypt_envelope(e)["status"])
            self.assertEqual(statuses, ["wifi_connecting", "wifi_connected", "error_auth_failed"])
            self.assertFalse(out_path.exists())
            controller.cancel_background_tasks()

    async def test_confirm_press_policy(self) -> None:
        transport = FakeBLETransport()
        with tempfile.TemporaryDirectory() as tmpdir:
            controller = MusePairingController(
                sdk_token="mgst_testtoken1234",
                out_path=Path(tmpdir) / "pairing.json",
                transport=transport,
                pairing_policy=MusePairingSession.POLICY_BUTTON,
                chunk_stagger_seconds=0.0,
                rx_dispatch_delay_seconds=0.0,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            controller.on_central_subscribed("iphone-1", max_payload=157)
            mobile = SimulatedMobileClient()
            await self._send(controller, mobile.make_hello(policy="confirm_press"))
            ready = json.loads((await asyncio.wait_for(transport.messages.get(), 2.0)).decode())
            self.assertEqual(ready["confirm_timeout_seconds"], 60)
            mobile.process_ready(ready)

            await self._send(
                controller, mobile.encrypt_command({"action": "pairing_client_finished"})
            )
            s1 = mobile.decrypt_envelope(
                json.loads((await asyncio.wait_for(transport.messages.get(), 2.0)).decode())
            )
            s2 = mobile.decrypt_envelope(
                json.loads((await asyncio.wait_for(transport.messages.get(), 2.0)).decode())
            )
            self.assertEqual(s1["status"], "pairing_confirm_required")
            self.assertEqual(s2["status"], "pairing_confirmed")
            controller.cancel_background_tasks()


if __name__ == "__main__":
    unittest.main()
