"""End-to-end simulated BLE pairing controller tests (no real BLE hardware required)."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from dive_yue_pair.controller import MusePairingController
from dive_yue_pair.protocol import (
    MuseBLEChunkAssembler,
    MuseBLEFraming,
    MuseBase64URL,
    MusePairingRecord,
    MusePairingSession,
    PairingState,
)
from dive_yue_pair.verify import VerifyResult


class FakeBLETransport:
    """In-memory BLE transport collecting outgoing notification packets."""

    def __init__(self) -> None:
        self.sent_packets: list[bytes] = []
        self.stopped = False
        self._assembler = MuseBLEChunkAssembler()
        self.messages: asyncio.Queue[bytes] = asyncio.Queue()

    async def send_notification(self, data: bytes, client_id: str) -> bool:
        self.sent_packets.append(data)
        assembled = self._assembler.feed(data)
        if assembled is not None:
            await self.messages.put(assembled)
        return True

    async def stop_advertising(self) -> None:
        self.stopped = True


class SimulatedMobileClient:
    """Simulates the iPhone Muse app side of Community Pairing v5."""

    def __init__(self) -> None:
        self.priv = ec.generate_private_key(ec.SECP256R1())
        self.pub_bytes = self.priv.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        self.nonce = b"\x11" * 16
        self.tx_key = b""
        self.rx_key = b""
        self.session_id_b64 = ""
        self.tx_counter = 0
        self.rx_counter = 0

    def make_hello(self, policy: str = "confirm_app") -> dict[str, Any]:
        return {
            "action": "pairing_client_hello",
            "version": 5,
            "pairing_auth": "none",
            "pairing_policy": policy,
            "mobile_pub": MuseBase64URL.encode(self.pub_bytes),
            "mobile_nonce": MuseBase64URL.encode(self.nonce),
        }

    def process_ready(self, ready: dict[str, Any]) -> None:
        dev_pub_bytes = MuseBase64URL.decode(ready["device_pub"])
        dev_nonce = MuseBase64URL.decode(ready["device_nonce"])
        dev_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), dev_pub_bytes)
        ecdh_secret = self.priv.exchange(ec.ECDH(), dev_pub)
        transcript = MusePairingSession.build_transcript(
            community=True,
            auth_epoch=0,
            policy=ready["pairing_policy"],
            device_id=ready["device_id"],
            node_id=ready["node_id"],
            mac=ready["mac"],
            firmware_version=ready["firmware_version"],
            mobile_pub=MuseBase64URL.encode(self.pub_bytes),
            device_pub=ready["device_pub"],
            mobile_nonce=MuseBase64URL.encode(self.nonce),
            device_nonce=ready["device_nonce"],
        )
        transcript_hash = hashlib.sha256(transcript.encode("utf-8")).digest()
        assert MuseBase64URL.encode(transcript_hash) == ready["transcript_hash"]
        mobile_tx, mobile_rx, sid = MusePairingSession.derive_session_keys(
            ecdh_secret=ecdh_secret,
            mobile_nonce=self.nonce,
            device_nonce=dev_nonce,
            transcript_hash=transcript_hash,
        )
        self.tx_key = mobile_tx
        self.rx_key = mobile_rx
        self.session_id_b64 = MuseBase64URL.encode(sid)
        assert self.session_id_b64 == ready["session_id"]

    def encrypt_command(self, cmd: dict[str, Any]) -> dict[str, Any]:
        plaintext = json.dumps(cmd, separators=(",", ":")).encode("utf-8")
        counter = self.tx_counter
        nonce = MusePairingSession.record_nonce(direction=0, counter=counter)
        aad = MusePairingSession.record_aad(self.session_id_b64, direction=0, counter=counter)
        sealed = AESGCM(self.tx_key).encrypt(nonce, plaintext, aad)
        self.tx_counter += 1
        return {
            "action": "pairing_encrypted",
            "session_id": self.session_id_b64,
            "counter": str(counter),
            "ciphertext": MuseBase64URL.encode(sealed[:-16]),
            "tag": MuseBase64URL.encode(sealed[-16:]),
        }

    def decrypt_envelope(self, env: dict[str, Any]) -> dict[str, Any]:
        assert env["type"] == "pairing_encrypted"
        assert env["session_id"] == self.session_id_b64
        counter = int(env["counter"])
        assert counter == self.rx_counter
        ct = MuseBase64URL.decode(env["ciphertext"])
        tag = MuseBase64URL.decode(env["tag"])
        nonce = MusePairingSession.record_nonce(direction=1, counter=counter)
        aad = MusePairingSession.record_aad(self.session_id_b64, direction=1, counter=counter)
        plain = AESGCM(self.rx_key).decrypt(nonce, ct + tag, aad)
        self.rx_counter += 1
        return json.loads(plain.decode("utf-8"))


class TestMusePairingController(unittest.IsolatedAsyncioTestCase):
    async def _send_from_mobile(
        self,
        controller: MusePairingController,
        client_id: str,
        obj: dict[str, Any],
        mtu: int = 23,
    ) -> None:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        for chunk in MuseBLEFraming.encode_chunks(raw, mtu=mtu):
            err = controller.handle_rx_write(client_id, chunk)
            self.assertIsNone(err)

    async def test_full_pairing_flow_and_no_secret_leak_in_logs(self) -> None:
        sdk_token = "mgst_super_secret_sdk_token_999"
        access_token = "eyJ_super_secret_access_token_123"
        refresh_token = "rt_super_secret_refresh_token_456"
        wifi_password = "super_secret_wifi_password_789"

        transport = FakeBLETransport()
        stdout = io.StringIO()
        stderr = io.StringIO()
        copied_clipboard: list[str] = []

        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "nested" / "muse-pairing.json"
            controller = MusePairingController(
                sdk_token=sdk_token,
                out_path=out_path,
                transport=transport,
                copy_clipboard=True,
                chunk_stagger_seconds=0.0,
                rx_dispatch_delay_seconds=0.0,
                completion_grace_seconds=0.01,
                verify_fn=lambda rec: VerifyResult(ok=True, status_code=200, reason="ok"),
                clipboard_fn=lambda text: (copied_clipboard.append(text), True)[1],
                stdout=stdout,
                stderr=stderr,
                identity=("a1b2c3", "02:ad:70:a1:b2:c3", "gadget-a1b2c3", "hatch-link:02:ad:70:a1:b2:c3"),
            )

            # Write before subscribe is rejected
            self.assertEqual(
                controller.handle_rx_write("iphone-1", b"hi"), "insufficient_authorization"
            )

            # Subscribe first central; second central rejected
            self.assertTrue(controller.on_central_subscribed("iphone-1", max_payload=20))
            self.assertFalse(controller.on_central_subscribed("iphone-2", max_payload=20))

            mobile = SimulatedMobileClient()

            # 1. get_device_info
            await self._send_from_mobile(controller, "iphone-1", {"action": "get_device_info"})
            info = json.loads((await asyncio.wait_for(transport.messages.get(), 2.0)).decode())
            self.assertEqual(info["type"], "device_info")
            self.assertEqual(info["node_id"], "gadget-a1b2c3")
            self.assertEqual(info["pairing_protocol"], 5)

            # 2. pairing_client_hello -> pairing_ready
            await self._send_from_mobile(controller, "iphone-1", mobile.make_hello())
            ready = json.loads((await asyncio.wait_for(transport.messages.get(), 2.0)).decode())
            self.assertEqual(ready["type"], "pairing_ready")
            mobile.process_ready(ready)

            # 3. encrypted pairing_client_finished -> encrypted pairing_confirmed (with sdk_token)
            await self._send_from_mobile(
                controller,
                "iphone-1",
                mobile.encrypt_command({"action": "pairing_client_finished"}),
            )
            confirmed_env = json.loads(
                (await asyncio.wait_for(transport.messages.get(), 2.0)).decode()
            )
            confirmed = mobile.decrypt_envelope(confirmed_env)
            self.assertEqual(confirmed["status"], "pairing_confirmed")
            self.assertEqual(confirmed["sdk_token"], sdk_token)

            # 4. encrypted wifi_scan -> encrypted wifi_scan_result
            await self._send_from_mobile(
                controller,
                "iphone-1",
                mobile.encrypt_command({"action": "wifi_scan"}),
            )
            scan_env = json.loads((await asyncio.wait_for(transport.messages.get(), 2.0)).decode())
            scan = mobile.decrypt_envelope(scan_env)
            self.assertEqual(scan["type"], "wifi_scan_result")
            self.assertEqual(scan["networks"][0]["ssid"], "Use current connection")

            # 5. encrypted provision_v2 -> wifi_connecting, wifi_connected, auth_ok
            await self._send_from_mobile(
                controller,
                "iphone-1",
                mobile.encrypt_command(
                    {
                        "action": "provision_v2",
                        "ssid": "Use current connection",
                        "password": wifi_password,
                        "access_token": access_token,
                        "refresh_token": refresh_token,
                        "token_type": "device",
                        "username": "mono",
                        "api_url": "https://api.muse.ai",
                        "api_url_v2": "https://api.muse.ai",
                        "noise_host": "hatch.metaaivm.com",
                        "preferred_vm_id": "vm-main",
                    }
                ),
            )

            statuses = []
            for _ in range(3):
                env = json.loads((await asyncio.wait_for(transport.messages.get(), 2.0)).decode())
                statuses.append(mobile.decrypt_envelope(env)["status"])
            self.assertEqual(statuses, ["wifi_connecting", "wifi_connected", "auth_ok"])

            await asyncio.wait_for(controller.done_event.wait(), 2.0)
            self.assertTrue(controller.completed)
            self.assertTrue(transport.stopped)

            # Verify saved file contents & 0600 permissions
            self.assertTrue(out_path.exists())
            if os.name != "nt":
                mode = stat.S_IMODE(out_path.stat().st_mode)
                self.assertEqual(mode, 0o600)
            saved = MusePairingRecord.from_dict(json.loads(out_path.read_text(encoding="utf-8")))
            self.assertEqual(saved.node_id, "gadget-a1b2c3")
            self.assertEqual(saved.access_token, access_token)
            self.assertEqual(saved.refresh_token, refresh_token)
            self.assertEqual(saved.sdk_token, sdk_token)
            self.assertEqual(saved.preferred_vm_id, "vm-main")

            # Verify clipboard received exact JSON silently
            self.assertEqual(len(copied_clipboard), 1)
            self.assertEqual(json.loads(copied_clipboard[0])["node_id"], "gadget-a1b2c3")

            # Critical security check: NO secrets in stdout or stderr!
            all_logs = stdout.getvalue() + "\n" + stderr.getvalue()
            for secret in (sdk_token, access_token, refresh_token, wifi_password):
                self.assertNotIn(secret, all_logs)
            self.assertIn(f"PAIRED_OK saved={out_path} node_id=gadget-a1b2c3 clipboard=copied", all_logs)

    async def test_rejects_disallowed_api_host(self) -> None:
        transport = FakeBLETransport()
        stdout = io.StringIO()
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as tmpdir:
            controller = MusePairingController(
                sdk_token="mgst_testtoken1234",
                out_path=Path(tmpdir) / "out.json",
                transport=transport,
                chunk_stagger_seconds=0.0,
                rx_dispatch_delay_seconds=0.0,
                stdout=stdout,
                stderr=stderr,
            )
            controller.on_central_subscribed("iphone-1", max_payload=157)
            mobile = SimulatedMobileClient()
            await self._send_from_mobile(controller, "iphone-1", mobile.make_hello(), mtu=160)
            ready = json.loads((await asyncio.wait_for(transport.messages.get(), 2.0)).decode())
            mobile.process_ready(ready)

            await self._send_from_mobile(
                controller,
                "iphone-1",
                mobile.encrypt_command({"action": "pairing_client_finished"}),
                mtu=160,
            )
            mobile.decrypt_envelope(
                json.loads((await asyncio.wait_for(transport.messages.get(), 2.0)).decode())
            )

            await self._send_from_mobile(
                controller,
                "iphone-1",
                mobile.encrypt_command(
                    {
                        "action": "provision_v2",
                        "ssid": "x",
                        "password": "",
                        "access_token": "tok",
                        "refresh_token": "ref",
                        "token_type": "device",
                        "api_url_v2": "https://attacker.example",
                    }
                ),
                mtu=160,
            )
            resp = mobile.decrypt_envelope(
                json.loads((await asyncio.wait_for(transport.messages.get(), 2.0)).decode())
            )
            self.assertEqual(resp["status"], "error_invalid_host")
            controller.cancel_background_tasks()

    async def test_unsubscribe_before_completion_resets_session(self) -> None:
        transport = FakeBLETransport()
        with tempfile.TemporaryDirectory() as tmpdir:
            controller = MusePairingController(
                sdk_token="mgst_testtoken1234",
                out_path=Path(tmpdir) / "out.json",
                transport=transport,
                chunk_stagger_seconds=0.0,
                rx_dispatch_delay_seconds=0.0,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            controller.on_central_subscribed("iphone-1", max_payload=157)
            mobile = SimulatedMobileClient()
            await self._send_from_mobile(controller, "iphone-1", mobile.make_hello(), mtu=160)
            await asyncio.wait_for(transport.messages.get(), 2.0)
            self.assertEqual(controller.session.current_state, PairingState.WAIT_CLIENT_FINISHED)

            controller.on_central_unsubscribed("iphone-1")
            self.assertEqual(controller.session.current_state, PairingState.IDLE)
            controller.cancel_background_tasks()


if __name__ == "__main__":
    unittest.main()
