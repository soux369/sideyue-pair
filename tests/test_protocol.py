"""Unit tests for Muse Community Pairing v5 protocol, framing, host rules, and JSON schema."""

from __future__ import annotations

import json
import unittest

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from dive_yue_pair.protocol import (
    AdvertisementMode,
    MuseBLEAdvertisement,
    MuseBLEChunkAssembler,
    MuseBLEConstants,
    MuseBLEFraming,
    MuseBase64URL,
    MusePairingError,
    MusePairingRecord,
    MusePairingSession,
    MuseServerHosts,
    MuseVM,
    MuseVMSelector,
    PairingState,
    generate_device_identity,
    validate_sdk_token,
)


class TestOfficialPairingV5Vector(unittest.TestCase):
    """Official link_pairing_v5.json `community_app_v5` test vector from MuseProtocolTests.swift."""

    def test_community_app_v5_vector(self) -> None:
        device_priv = ec.derive_private_key(2, ec.SECP256R1())
        session = MusePairingSession(
            node_id="homelink-000001",
            device_id="hatch-link:02:00:00:00:00:01",
            mac="02:00:00:00:00:01",
            firmware_version="1.0.0",
            sdk_token="mgst_testtoken",
        )
        mobile_pub = (
            "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
        )
        mobile_nonce = "AAECAwQFBgcICQoLDA0ODw"
        device_nonce = MuseBase64URL.decode("EBESExQVFhcYGRobHB0eHw")

        ready = session.handle_hello(
            {
                "action": "pairing_client_hello",
                "version": 5,
                "pairing_auth": "none",
                "pairing_policy": "confirm_app",
                "mobile_pub": mobile_pub,
                "mobile_nonce": mobile_nonce,
            },
            device_private_key=device_priv,
            device_nonce=device_nonce,
        )

        self.assertEqual(
            ready["device_pub"],
            "BHzyexiNA09-ilI4AwS1GsPAiWnid_IbNaYLSPxHZpl4B3dVENuO0EApPZrGn3Qw27p9reY86YIpngS3nSJ4c9E",
        )
        self.assertEqual(
            ready["transcript_hash"],
            "18Rs196tzddPGuj18pZ8rWObWYpwoDUIwocjnUASj_0",
        )
        self.assertEqual(ready["session_id"], "z0eNLGw5mczvD4a1F2ubSQ")
        self.assertEqual(session.current_state, PairingState.WAIT_CLIENT_FINISHED)

        # Verify exact session keys against vector
        mobile_tx, mobile_rx, session_id = MusePairingSession.derive_session_keys(
            ecdh_secret=bytes.fromhex(
                "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
            ),
            mobile_nonce=MuseBase64URL.decode(mobile_nonce),
            device_nonce=device_nonce,
            transcript_hash=MuseBase64URL.decode("18Rs196tzddPGuj18pZ8rWObWYpwoDUIwocjnUASj_0"),
        )
        self.assertEqual(
            mobile_tx.hex(),
            "ee25e7f1eb3c05cc8465634e5f634deed858862b1c4c35fa434dc926f7facaeb",
        )
        self.assertEqual(
            mobile_rx.hex(),
            "9abb2954b05e2f5f7112e9bfd41fd970602e27ed07453c1cff51f575de5d0b4e",
        )
        self.assertEqual(MuseBase64URL.encode(session_id), "z0eNLGw5mczvD4a1F2ubSQ")

        # Decrypt exact client_finished vector
        decrypted = session.decrypt(
            {
                "type": "pairing_encrypted",
                "session_id": "z0eNLGw5mczvD4a1F2ubSQ",
                "counter": "0",
                "ciphertext": "uwNX3KEkix5T6nWce3s2SKPPh-5E31x-UIHFSK6MpMUg562B",
                "tag": "zT4kU6XK-rM7rvt3VEITLg",
            }
        )
        self.assertEqual(decrypted, '{"action":"pairing_client_finished"}')
        parsed_cmd = json.loads(decrypted)
        self.assertTrue(session.handle_client_finished(parsed_cmd))
        self.assertTrue(session.is_confirmed)
        self.assertEqual(session.current_state, PairingState.READY)

        # Encrypt pairing_confirmed with sdk_token and verify mobile can decrypt with mobile_rx
        confirmed = session.encrypt_status("pairing_confirmed")
        self.assertIsNotNone(confirmed)
        assert confirmed is not None
        ct = MuseBase64URL.decode(confirmed["ciphertext"])
        tag = MuseBase64URL.decode(confirmed["tag"])
        nonce = MusePairingSession.record_nonce(direction=1, counter=0)
        aad = MusePairingSession.record_aad("z0eNLGw5mczvD4a1F2ubSQ", direction=1, counter=0)
        plain = AESGCM(mobile_rx).decrypt(nonce, ct + tag, aad)
        obj = json.loads(plain.decode("utf-8"))
        self.assertEqual(obj["status"], "pairing_confirmed")
        self.assertEqual(obj["sdk_token"], "mgst_testtoken")

    def test_hello_rejects_boolean_version_and_invalid_inputs(self) -> None:
        session = MusePairingSession(
            node_id="gadget-000001",
            device_id="hatch-link:02:ad:70:00:00:01",
            mac="02:ad:70:00:00:01",
            firmware_version="1.0.0",
            sdk_token="mgst_testtoken",
        )
        with self.assertRaises(MusePairingError) as ctx:
            session.handle_hello(
                {
                    "version": True,
                    "pairing_auth": "none",
                    "pairing_policy": "confirm_app",
                }
            )
        self.assertEqual(ctx.exception.status, "error_pairing_invalid_hello")

    def test_decrypt_rejects_counter_replay_and_resets_session(self) -> None:
        device_priv = ec.derive_private_key(2, ec.SECP256R1())
        session = MusePairingSession(
            node_id="homelink-000001",
            device_id="hatch-link:02:00:00:00:00:01",
            mac="02:00:00:00:00:01",
            firmware_version="1.0.0",
            sdk_token="mgst_testtoken",
        )
        session.handle_hello(
            {
                "version": 5,
                "pairing_auth": "none",
                "pairing_policy": "confirm_app",
                "mobile_pub": "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
                "mobile_nonce": "AAECAwQFBgcICQoLDA0ODw",
            },
            device_private_key=device_priv,
            device_nonce=MuseBase64URL.decode("EBESExQVFhcYGRobHB0eHw"),
        )
        envelope = {
            "type": "pairing_encrypted",
            "session_id": "z0eNLGw5mczvD4a1F2ubSQ",
            "counter": "0",
            "ciphertext": "uwNX3KEkix5T6nWce3s2SKPPh-5E31x-UIHFSK6MpMUg562B",
            "tag": "zT4kU6XK-rM7rvt3VEITLg",
        }
        session.decrypt(envelope)
        # Replaying counter "0" must fail and reset session to IDLE
        with self.assertRaises(MusePairingError) as ctx:
            session.decrypt(envelope)
        self.assertEqual(ctx.exception.status, "error_pairing_decrypt")
        self.assertEqual(session.current_state, PairingState.IDLE)


class TestBLEChunkFraming(unittest.TestCase):
    def test_roundtrip_mtu_23(self) -> None:
        payload = bytes(i & 0xFF for i in range(400))
        chunks = MuseBLEFraming.encode_chunks(payload, mtu=23)
        self.assertGreater(len(chunks), 10)
        self.assertTrue(all(len(c) <= 20 for c in chunks))
        asm = MuseBLEChunkAssembler()
        result: bytes | None = None
        for pkt in chunks:
            result = asm.feed(pkt)
        self.assertEqual(result, payload)

    def test_empty_payload_chunk(self) -> None:
        chunks = MuseBLEFraming.encode_chunks(b"", mtu=23)
        self.assertEqual(chunks, [bytes([0xFE, 0, 1])])
        asm = MuseBLEChunkAssembler()
        self.assertEqual(asm.feed(chunks[0]), b"")

    def test_unframed_passthrough(self) -> None:
        asm = MuseBLEChunkAssembler()
        raw = b'{"action":"get_device_info"}'
        self.assertEqual(asm.feed(raw), raw)

    def test_out_of_order_and_oversize_reset(self) -> None:
        asm = MuseBLEChunkAssembler(max_bytes=10)
        # Out-of-order chunk 1 before chunk 0
        self.assertIsNone(asm.feed(bytes([0xFE, 1, 2]) + b"abc"))
        # Total == 0 rejected
        self.assertIsNone(asm.feed(bytes([0xFE, 0, 0]) + b"abc"))
        # Exceeding max_bytes resets
        self.assertIsNone(asm.feed(bytes([0xFE, 0, 2]) + b"123456"))
        self.assertIsNone(asm.feed(bytes([0xFE, 1, 2]) + b"78901"))

    def test_payload_too_large_for_255_chunks(self) -> None:
        # At mtu=23, usable=17, 255*17 = 4335 bytes max
        with self.assertRaises(MusePairingError) as ctx:
            MuseBLEFraming.encode_chunks(b"A" * 5000, mtu=23)
        self.assertEqual(ctx.exception.status, "error_payload_too_large")


class TestBase64URLAndModels(unittest.TestCase):
    def test_base64url_roundtrip_and_strict_validation(self) -> None:
        raw = b"\x00\x01\x02\xfb\xff\xfe"
        enc = MuseBase64URL.encode(raw)
        self.assertNotIn("=", enc)
        self.assertNotIn("+", enc)
        self.assertNotIn("/", enc)
        self.assertEqual(MuseBase64URL.decode(enc), raw)

        for bad in ["", "a", "abc=", "ab+c", "ab/c", 123, None]:
            with self.assertRaises(MusePairingError):
                MuseBase64URL.decode(bad)

    def test_advertisement_defaults_and_semver(self) -> None:
        default_adv = MuseBLEAdvertisement.create(suffix_hex6="a1b2c3")
        self.assertEqual(default_adv.mode, AdvertisementMode.NAME_AND_SERVICE)
        self.assertEqual(default_adv.local_name, "MG-win")
        self.assertEqual(default_adv.service_uuids, (MuseBLEConstants.SERVICE_UUID,))
        self.assertTrue(default_adv.fits_advertisement_with_service_uuid)

        name_only = MuseBLEAdvertisement.create(
            suffix_hex6="a1b2c3", mode=AdvertisementMode.NAME_ONLY
        )
        self.assertEqual(name_only.local_name, "MuseGadgetA1B2C3")
        self.assertEqual(name_only.service_uuids, ())
        self.assertFalse(name_only.fits_advertisement_with_service_uuid)

        self.assertTrue(MuseBLEAdvertisement.is_semantic_firmware_version("1.0.0"))
        self.assertTrue(MuseBLEAdvertisement.is_semantic_firmware_version("1.0"))
        for bad_ver in ["unknown", "win-1.0.0", "1.0.0-beta", ""]:
            self.assertFalse(MuseBLEAdvertisement.is_semantic_firmware_version(bad_ver))

    def test_server_hosts_and_vm_selector(self) -> None:
        self.assertTrue(MuseServerHosts.api_allowed("https://api.muse.ai"))
        self.assertTrue(MuseServerHosts.api_allowed("https://hatch-api.meta.ai"))
        self.assertTrue(MuseServerHosts.api_allowed(""))
        self.assertFalse(MuseServerHosts.api_allowed("https://evil.example"))
        self.assertTrue(MuseServerHosts.noise_allowed("hatch.metaaivm.com"))
        self.assertFalse(MuseServerHosts.noise_allowed("evil.example"))
        self.assertEqual(MuseServerHosts.api_root(""), "https://api.muse.ai")
        self.assertEqual(MuseServerHosts.api_root("https://evil.example"), "https://api.muse.ai")

        vms = [
            MuseVM("default", "Primary", "wss://default.example/", "t1", True),
            MuseVM("", "Kitchen", "wss://vm-two.example/", "t2", False),
        ]
        sel1 = MuseVMSelector.select(vms, "vm-two")
        assert sel1 is not None
        self.assertEqual((sel1[0].vm_name, sel1[1]), ("Kitchen", "vm-two"))
        sel2 = MuseVMSelector.select(vms, "Kitchen")
        assert sel2 is not None
        self.assertEqual((sel2[0].vm_name, sel2[1]), ("Primary", "default"))
        sel3 = MuseVMSelector.select(vms, "gone")
        assert sel3 is not None
        self.assertEqual((sel3[0].vm_name, sel3[1]), ("Primary", "default"))

        self.assertEqual(MuseVMSelector.sanitize_preferred_vm("vm-123"), "vm-123")
        self.assertEqual(MuseVMSelector.sanitize_preferred_vm("bad space"), "")
        self.assertEqual(MuseVMSelector.sanitize_preferred_vm("x" * 65), "")

    def test_pairing_record_json_keys_and_redacted_repr(self) -> None:
        rec = MusePairingRecord(
            node_id="gadget-a1b2c3",
            access_token="secret_access_tok",
            refresh_token="secret_refresh_tok",
            username="mono",
            api_url="https://api.muse.ai",
            api_url_v2="https://api.muse.ai",
            noise_host="hatch.metaaivm.com",
            preferred_vm_id="vm-01",
            sdk_token="mgst_secret_sdk_token",
        )
        parsed = json.loads(rec.to_json())
        self.assertEqual(
            set(parsed.keys()),
            {
                "node_id",
                "access_token",
                "refresh_token",
                "username",
                "api_url",
                "api_url_v2",
                "noise_host",
                "preferred_vm_id",
                "sdk_token",
            },
        )
        self.assertEqual(MusePairingRecord.from_dict(parsed), rec)
        r = repr(rec)
        self.assertNotIn("secret_access_tok", r)
        self.assertNotIn("secret_refresh_tok", r)
        self.assertNotIn("mgst_secret_sdk_token", r)

    def test_identity_and_sdk_token_validation(self) -> None:
        hex6, mac, node_id, device_id = generate_device_identity()
        self.assertEqual(len(hex6), 6)
        self.assertTrue(mac.startswith("02:ad:70:"))
        self.assertEqual(node_id, f"gadget-{hex6}")
        self.assertEqual(device_id, f"hatch-link:{mac}")

        self.assertEqual(validate_sdk_token("  mgst_1234567890 \n"), "mgst_1234567890")
        with self.assertRaises(ValueError):
            validate_sdk_token("bad_token")
        with self.assertRaises(ValueError):
            validate_sdk_token("mgst_short")


if __name__ == "__main__":
    unittest.main()
