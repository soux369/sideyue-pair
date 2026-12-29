"""Muse Gadget BLE pairing protocol v5, chunk framing, host rules, and record model.

Faithfully ported from `Sources/Core/MusePairing.swift` (and `Scripts/muse-pair.swift`).
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct
from dataclasses import dataclass
from enum import Enum
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand


class MuseBLEConstants:
    """Service/characteristic UUIDs and official Muse API host allowlists."""

    SERVICE_UUID = "7fdd3d1c-38ea-46cf-8b46-314ecf5f240c"
    RX_UUID = "4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01"
    TX_UUID = "d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c"
    DEFAULT_API_BASE = "https://api.muse.ai"
    DEFAULT_NOISE_HOST = "hatch.metaaivm.com"
    ALLOWED_API_URLS: frozenset[str] = frozenset(
        {"https://api.muse.ai", "https://hatch-api.meta.ai"}
    )
    ALLOWED_NOISE_HOSTS: frozenset[str] = frozenset({"hatch.metaaivm.com"})


class AdvertisementMode(str, Enum):
    NAME_AND_SERVICE = "name-and-service"
    NAME_ONLY = "name-only"


@dataclass(frozen=True)
class MuseBLEAdvertisement:
    """BLE advertisement configuration following `muse-pair.swift` (`MG-win` convention)."""

    DEFAULT_MODE = AdvertisementMode.NAME_AND_SERVICE
    WIN_SHORT_NAME = "MG-win"
    MAX_NAME_BYTES_WITH_128BIT_UUID = 8
    DEFAULT_FIRMWARE_VERSION = "1.0.0"

    mode: AdvertisementMode
    local_name: str
    service_uuids: tuple[str, ...]

    @classmethod
    def create(
        cls,
        suffix_hex6: str,
        mode: AdvertisementMode = AdvertisementMode.NAME_AND_SERVICE,
        short_name: str = WIN_SHORT_NAME,
    ) -> MuseBLEAdvertisement:
        if mode == AdvertisementMode.NAME_AND_SERVICE:
            return cls(
                mode=mode,
                local_name=short_name,
                service_uuids=(MuseBLEConstants.SERVICE_UUID,),
            )
        return cls(
            mode=mode,
            local_name=f"MuseGadget{suffix_hex6.upper()}",
            service_uuids=(),
        )

    @property
    def fits_advertisement_with_service_uuid(self) -> bool:
        return len(self.local_name.encode("utf-8")) <= self.MAX_NAME_BYTES_WITH_128BIT_UUID

    @staticmethod
    def is_semantic_firmware_version(version: str) -> bool:
        parts = version.split(".")
        if len(parts) not in (2, 3):
            return False
        return all(bool(p) and p.isascii() and p.isdigit() for p in parts)


class MuseServerHosts:
    """Host allowlist checks matching `MuseServerHosts` in `MusePairing.swift`."""

    @staticmethod
    def api_allowed(url: str | None) -> bool:
        if not url:
            return True
        return url in MuseBLEConstants.ALLOWED_API_URLS

    @staticmethod
    def noise_allowed(host: str | None) -> bool:
        if not host:
            return True
        return host in MuseBLEConstants.ALLOWED_NOISE_HOSTS

    @staticmethod
    def api_root(api_url_v2: str | None) -> str:
        chosen = api_url_v2 if (api_url_v2 and MuseServerHosts.api_allowed(api_url_v2)) else ""
        base = chosen if chosen else MuseBLEConstants.DEFAULT_API_BASE
        return base[:-1] if base.endswith("/") else base

    @staticmethod
    def noise_host(saved: str | None) -> str:
        if saved and MuseServerHosts.noise_allowed(saved):
            return saved
        return MuseBLEConstants.DEFAULT_NOISE_HOST


@dataclass(frozen=True)
class MusePairingRecord:
    """Pairing credentials JSON model matching Swift `MusePairingRecord`."""

    node_id: str
    access_token: str
    refresh_token: str
    username: str = ""
    api_url: str = ""
    api_url_v2: str = MuseBLEConstants.DEFAULT_API_BASE
    noise_host: str = MuseBLEConstants.DEFAULT_NOISE_HOST
    preferred_vm_id: str = ""
    sdk_token: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "node_id": self.node_id,
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "username": self.username,
            "api_url": self.api_url,
            "api_url_v2": self.api_url_v2,
            "noise_host": self.noise_host,
            "preferred_vm_id": self.preferred_vm_id,
        }
        if self.sdk_token is not None:
            payload["sdk_token"] = self.sdk_token
        return payload

    def to_json(self, *, indent: int | None = None) -> str:
        if indent is None:
            return json.dumps(self.to_dict(), separators=(",", ":"), ensure_ascii=False)
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MusePairingRecord:
        node_id = data.get("node_id")
        access_token = data.get("access_token")
        refresh_token = data.get("refresh_token")
        if (
            not isinstance(node_id, str)
            or not isinstance(access_token, str)
            or not isinstance(refresh_token, str)
        ):
            raise ValueError("Missing required string fields in MusePairingRecord")
        return cls(
            node_id=node_id,
            access_token=access_token,
            refresh_token=refresh_token,
            username=data["username"] if isinstance(data.get("username"), str) else "",
            api_url=data["api_url"] if isinstance(data.get("api_url"), str) else "",
            api_url_v2=(
                data["api_url_v2"]
                if isinstance(data.get("api_url_v2"), str)
                else MuseBLEConstants.DEFAULT_API_BASE
            ),
            noise_host=(
                data["noise_host"]
                if isinstance(data.get("noise_host"), str)
                else MuseBLEConstants.DEFAULT_NOISE_HOST
            ),
            preferred_vm_id=(
                data["preferred_vm_id"] if isinstance(data.get("preferred_vm_id"), str) else ""
            ),
            sdk_token=data["sdk_token"] if isinstance(data.get("sdk_token"), str) else None,
        )

    def __repr__(self) -> str:
        # Never expose tokens in repr/tracebacks.
        return (
            f"MusePairingRecord(node_id={self.node_id!r}, username={self.username!r}, "
            f"api_url_v2={self.api_url_v2!r}, noise_host={self.noise_host!r}, "
            f"preferred_vm_id={self.preferred_vm_id!r}, access_token='***', "
            f"refresh_token='***', sdk_token={'***' if self.sdk_token else None!r})"
        )


@dataclass(frozen=True)
class MuseVM:
    vm_id: str
    vm_name: str
    vm_url: str
    vm_auth_token: str
    is_default: bool

    def __repr__(self) -> str:
        return (
            f"MuseVM(vm_id={self.vm_id!r}, vm_name={self.vm_name!r}, "
            f"vm_url={self.vm_url!r}, is_default={self.is_default!r}, vm_auth_token='***')"
        )


class MuseVMSelector:
    """VM session ID extraction and selection matching `MuseVMSelector`."""

    @staticmethod
    def session_id(vm: MuseVM) -> str:
        if vm.vm_id:
            return vm.vm_id
        sep = vm.vm_url.find("://")
        if sep == -1:
            return ""
        host = vm.vm_url[sep + 3 :]
        dot = host.find(".")
        if dot == -1:
            return ""
        label = host[:dot]
        if not label:
            return ""
        if not all(c.isascii() and (c.isalnum() or c == "-") for c in label):
            return ""
        return label

    @staticmethod
    def select(vms: list[MuseVM], preferred: str) -> tuple[MuseVM, str] | None:
        valid = [(vm, sid) for vm in vms if (sid := MuseVMSelector.session_id(vm))]
        if not valid:
            return None
        if preferred:
            for vm, sid in valid:
                if sid == preferred:
                    return (vm, sid)
        for vm, sid in valid:
            if vm.is_default:
                return (vm, sid)
        return valid[0]

    @staticmethod
    def sanitize_preferred_vm(value: Any) -> str:
        if not isinstance(value, str) or not value or len(value) > 64:
            return ""
        if not all(0x21 <= ord(ch) <= 0x7E for ch in value):
            return ""
        return value


class MusePairingError(Exception):
    """Protocol error carrying the exact wire status string."""

    def __init__(self, status: str) -> None:
        super().__init__(status)
        self.status = status


class MuseBLEFraming:
    """BLE chunk framing (`0xFE | index | total | fragment`) matching `MuseBLEFraming`."""

    CHUNK_MAGIC = 0xFE
    HEADER_BYTES = 3
    MAX_PACKET_BYTES = 160
    MAX_CHUNKS = 255
    MAX_MESSAGE_BYTES = 8192

    @classmethod
    def encode_chunks(cls, data: bytes, mtu: int = 23) -> list[bytes]:
        notify_max = min(mtu - 3 if mtu > 3 else 20, cls.MAX_PACKET_BYTES)
        usable = max(1, notify_max - cls.HEADER_BYTES)
        if not data:
            return [bytes([cls.CHUNK_MAGIC, 0, 1])]
        total = (len(data) + usable - 1) // usable
        if total > cls.MAX_CHUNKS:
            raise MusePairingError("error_payload_too_large")
        packets: list[bytes] = []
        for i in range(total):
            start = i * usable
            end = min(start + usable, len(data))
            packets.append(bytes([cls.CHUNK_MAGIC, i, total]) + data[start:end])
        return packets


class MuseBLEChunkAssembler:
    """BLE chunk reassembler matching `MuseBLEChunkAssembler`."""

    def __init__(self, max_bytes: int = MuseBLEFraming.MAX_MESSAGE_BYTES) -> None:
        self._max_bytes = max_bytes
        self._buf = bytearray()
        self._total = 0
        self._next = 0

    def reset(self) -> None:
        self._buf.clear()
        self._total = 0
        self._next = 0

    def feed(self, packet: bytes) -> bytes | None:
        if len(packet) < MuseBLEFraming.HEADER_BYTES or packet[0] != MuseBLEFraming.CHUNK_MAGIC:
            return bytes(packet)
        index = packet[1]
        tot = packet[2]
        fragment = packet[MuseBLEFraming.HEADER_BYTES :]
        if tot == 0:
            self.reset()
            return None
        if index == 0 or tot != self._total:
            self.reset()
            self._total = tot
        if index != self._next or index >= self._total:
            self.reset()
            return None
        if len(self._buf) + len(fragment) > self._max_bytes:
            self.reset()
            return None
        self._buf.extend(fragment)
        self._next = index + 1
        if self._next < self._total:
            return None
        message = bytes(self._buf)
        self.reset()
        return message


class MuseBase64URL:
    """Strict unpadded Base64URL codec matching `MuseBase64URL` in `MusePairing.swift`."""

    @staticmethod
    def encode(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

    @staticmethod
    def decode(text: Any, max_chars: int = 4096) -> bytes:
        if not isinstance(text, str) or not text or len(text) > max_chars or len(text) % 4 == 1:
            raise MusePairingError("error_pairing_invalid_hello")
        for ch in text:
            code = ord(ch)
            if not (
                (0x41 <= code <= 0x5A)
                or (0x61 <= code <= 0x7A)
                or (0x30 <= code <= 0x39)
                or ch in ("-", "_")
            ):
                raise MusePairingError("error_pairing_invalid_hello")
        rem = len(text) % 4
        padded = text + ("=" * (4 - rem) if rem else "")
        try:
            return base64.urlsafe_b64decode(padded.encode("ascii"))
        except Exception as exc:
            raise MusePairingError("error_pairing_invalid_hello") from exc


def generate_device_identity() -> tuple[str, str, str, str]:
    """Generate `(suffix_hex6, mac, node_id, device_id)` matching `muse-pair.swift`."""
    suffix_hex6 = f"{secrets.randbelow(0x1000000):06x}"
    mac = f"02:ad:70:{suffix_hex6[0:2]}:{suffix_hex6[2:4]}:{suffix_hex6[4:6]}"
    node_id = f"gadget-{suffix_hex6}"
    device_id = f"hatch-link:{mac}"
    return suffix_hex6, mac, node_id, device_id


def validate_sdk_token(raw_token: str) -> str:
    """Validate and strip SDK token without echoing its value in error messages."""
    token = raw_token.strip()
    if not token.startswith("mgst_") or len(token) < 12:
        raise ValueError("SDK token must start with mgst_ and be at least 12 characters")
    return token


class PairingState(str, Enum):
    IDLE = "idle"
    WAIT_CLIENT_FINISHED = "waitClientFinished"
    READY = "ready"
    PROVISIONING = "provisioning"


class MusePairingSession:
    """Community Pairing v5 state machine and crypto, faithful to `MusePairingSession`."""

    VERSION = 5
    MODEL = "hatch_link"
    CIPHER_SUITE = "p256-hkdf-sha256-aes-gcm-v1"
    POLICY_APP = "confirm_app"
    POLICY_BUTTON = "confirm_press"
    AUTH_COMMUNITY = "none"
    AUTH_OFFICIAL = "fleet_ecdsa_p256_v1"
    RECORD_LABEL = "hatch-link ble setup v1"
    SESSION_ID_LABEL = b"hatch-link session id v1"

    def __init__(
        self,
        node_id: str,
        device_id: str,
        mac: str,
        firmware_version: str,
        sdk_token: str | None,
        pairing_policy: str = POLICY_APP,
    ) -> None:
        self.node_id = node_id
        self.device_id = device_id
        self.mac = mac
        self.firmware_version = firmware_version if firmware_version else "unknown"
        self.sdk_token = sdk_token
        self.pairing_policy = pairing_policy

        self._state = PairingState.IDLE
        self._rx_key: bytes | None = None
        self._tx_key: bytes | None = None
        self._session_id_b64 = ""
        self._rx_counter = 0
        self._tx_counter = 0
        self._generation = 0

    @property
    def current_state(self) -> PairingState:
        return self._state

    @property
    def is_confirmed(self) -> bool:
        return self._state in (PairingState.READY, PairingState.PROVISIONING)

    def reset(self) -> None:
        self._generation += 1
        self._state = PairingState.IDLE
        self._rx_key = None
        self._tx_key = None
        self._session_id_b64 = ""
        self._rx_counter = 0
        self._tx_counter = 0

    def device_info(self, network_ready: bool = True) -> dict[str, Any]:
        return {
            "type": "device_info",
            "node_id": self.node_id,
            "version": self.firmware_version,
            "firmware_version": self.firmware_version,
            "device_id": self.device_id,
            "mac": self.mac,
            "model": self.MODEL,
            "pairing_protocol": self.VERSION,
            "pairing_auth": self.AUTH_COMMUNITY,
            "pairing_auth_epoch": 0,
            "pairing_policy": self.pairing_policy,
            "build_sha": "",
            "network_ready": network_ready,
        }

    @classmethod
    def build_transcript(
        cls,
        *,
        community: bool,
        auth_epoch: int,
        policy: str,
        device_id: str,
        node_id: str,
        mac: str,
        firmware_version: str,
        mobile_pub: str,
        device_pub: str,
        mobile_nonce: str,
        device_nonce: str,
    ) -> str:
        timeout = 60 if policy == cls.POLICY_BUTTON else 0
        return "\n".join(
            [
                f"hatch-link-pairing-v{cls.VERSION}",
                f"version={cls.VERSION}",
                "initiator_role=mobile",
                "responder_role=link",
                f"device_id={device_id}",
                f"node_id={node_id}",
                f"mac={mac}",
                f"model={cls.MODEL}",
                f"firmware_version={firmware_version}",
                f"selected_cipher_suite={cls.CIPHER_SUITE}",
                f"pairing_auth={cls.AUTH_COMMUNITY if community else cls.AUTH_OFFICIAL}",
                f"pairing_auth_epoch={auth_epoch}",
                f"pairing_policy={policy}",
                f"confirm_timeout_seconds={timeout}",
                f"mobile_pub={mobile_pub}",
                f"device_pub={device_pub}",
                f"mobile_nonce={mobile_nonce}",
                f"device_nonce={device_nonce}",
            ]
        )

    @classmethod
    def derive_session_keys(
        cls,
        *,
        ecdh_secret: bytes,
        mobile_nonce: bytes,
        device_nonce: bytes,
        transcript_hash: bytes,
    ) -> tuple[bytes, bytes, bytes]:
        salt = hashlib.sha256(mobile_nonce + device_nonce + transcript_hash).digest()
        session_secret = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=cls.RECORD_LABEL.encode("utf-8"),
        ).derive(ecdh_secret)
        mobile_tx = HKDFExpand(
            algorithm=hashes.SHA256(),
            length=32,
            info=b"mobile->device",
        ).derive(session_secret)
        mobile_rx = HKDFExpand(
            algorithm=hashes.SHA256(),
            length=32,
            info=b"device->mobile",
        ).derive(session_secret)
        session_id = hashlib.sha256(
            cls.SESSION_ID_LABEL + transcript_hash + ecdh_secret
        ).digest()[:16]
        return mobile_tx, mobile_rx, session_id

    @staticmethod
    def record_nonce(direction: int, counter: int) -> bytes:
        return struct.pack(">B3xQ", direction, counter)

    @classmethod
    def record_aad(cls, session_id_b64: str, direction: int, counter: int) -> bytes:
        arrow = "m2d" if direction == 0 else "d2m"
        return f"{cls.RECORD_LABEL}|{session_id_b64}|{arrow}|{counter}".encode("utf-8")

    def handle_hello(
        self,
        message: dict[str, Any],
        *,
        device_private_key: ec.EllipticCurvePrivateKey | None = None,
        device_nonce: bytes | None = None,
    ) -> dict[str, Any]:
        ver = message.get("version")
        valid_ver = isinstance(ver, int) and not isinstance(ver, bool) and ver == self.VERSION
        if (
            not valid_ver
            or message.get("pairing_auth") != self.AUTH_COMMUNITY
            or message.get("pairing_policy") != self.pairing_policy
        ):
            raise MusePairingError("error_pairing_invalid_hello")

        self.reset()
        try:
            mobile_pub_data = MuseBase64URL.decode(message.get("mobile_pub"))
            mobile_nonce_data = MuseBase64URL.decode(message.get("mobile_nonce"))
            if (
                len(mobile_pub_data) != 65
                or mobile_pub_data[0] != 0x04
                or len(mobile_nonce_data) != 16
            ):
                raise MusePairingError("error_pairing_invalid_hello")
            peer_pub = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), mobile_pub_data
            )
        except Exception as exc:
            self.reset()
            raise MusePairingError("error_pairing_invalid_hello") from exc

        priv_key = (
            device_private_key
            if device_private_key is not None
            else ec.generate_private_key(ec.SECP256R1())
        )
        dev_pub_data = priv_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        dev_nonce_data = device_nonce if device_nonce is not None else secrets.token_bytes(16)
        if len(dev_nonce_data) != 16:
            self.reset()
            raise MusePairingError("error_pairing_invalid_hello")

        transcript = self.build_transcript(
            community=True,
            auth_epoch=0,
            policy=self.pairing_policy,
            device_id=self.device_id,
            node_id=self.node_id,
            mac=self.mac,
            firmware_version=self.firmware_version,
            mobile_pub=MuseBase64URL.encode(mobile_pub_data),
            device_pub=MuseBase64URL.encode(dev_pub_data),
            mobile_nonce=MuseBase64URL.encode(mobile_nonce_data),
            device_nonce=MuseBase64URL.encode(dev_nonce_data),
        )
        transcript_hash = hashlib.sha256(transcript.encode("utf-8")).digest()

        try:
            ecdh_secret = priv_key.exchange(ec.ECDH(), peer_pub)
        except Exception as exc:
            self.reset()
            raise MusePairingError("error_pairing_invalid_hello") from exc

        mobile_tx, mobile_rx, session_id = self.derive_session_keys(
            ecdh_secret=ecdh_secret,
            mobile_nonce=mobile_nonce_data,
            device_nonce=dev_nonce_data,
            transcript_hash=transcript_hash,
        )
        self._rx_key = mobile_tx
        self._tx_key = mobile_rx
        self._session_id_b64 = MuseBase64URL.encode(session_id)
        self._rx_counter = 0
        self._tx_counter = 0
        self._state = PairingState.WAIT_CLIENT_FINISHED

        reply: dict[str, Any] = {
            "type": "pairing_ready",
            "version": self.VERSION,
            "device_id": self.device_id,
            "node_id": self.node_id,
            "mac": self.mac,
            "model": self.MODEL,
            "firmware_version": self.firmware_version,
            "pairing_auth": self.AUTH_COMMUNITY,
            "pairing_auth_epoch": 0,
            "pairing_policy": self.pairing_policy,
            "device_pub": MuseBase64URL.encode(dev_pub_data),
            "device_nonce": MuseBase64URL.encode(dev_nonce_data),
            "transcript_hash": MuseBase64URL.encode(transcript_hash),
            "session_id": self._session_id_b64,
        }
        if self.pairing_policy == self.POLICY_BUTTON:
            reply["confirm_timeout_seconds"] = 60
        return reply

    def decrypt(self, envelope: dict[str, Any]) -> str:
        if self._state == PairingState.IDLE or self._rx_key is None:
            self.reset()
            raise MusePairingError("error_pairing_decrypt")
        try:
            if envelope.get("session_id") != self._session_id_b64:
                raise MusePairingError("error_pairing_decrypt")
            counter_str = envelope.get("counter")
            if (
                not isinstance(counter_str, str)
                or not counter_str
                or not counter_str.isascii()
                or not counter_str.isdigit()
            ):
                raise MusePairingError("error_pairing_decrypt")
            counter = int(counter_str)
            if counter < 0 or counter > 0xFFFFFFFFFFFFFFFF or counter != self._rx_counter:
                raise MusePairingError("error_pairing_decrypt")

            ct = MuseBase64URL.decode(envelope.get("ciphertext"), max_chars=16384)
            tag = MuseBase64URL.decode(envelope.get("tag"))
            if len(tag) != 16:
                raise MusePairingError("error_pairing_decrypt")

            nonce = self.record_nonce(direction=0, counter=counter)
            aad = self.record_aad(self._session_id_b64, direction=0, counter=counter)
            plain = AESGCM(self._rx_key).decrypt(nonce, ct + tag, aad)
            text = plain.decode("utf-8")
            self._rx_counter += 1
            return text
        except Exception as exc:
            self.reset()
            raise MusePairingError("error_pairing_decrypt") from exc

    def handle_client_finished(self, command: dict[str, Any]) -> bool:
        if (
            not isinstance(command, dict)
            or len(command) != 1
            or command.get("action") != "pairing_client_finished"
            or self._state != PairingState.WAIT_CLIENT_FINISHED
            or self._rx_counter != 1
        ):
            self.reset()
            return False
        self._generation += 1
        self._state = PairingState.READY
        return True

    def mark_provisioning(self) -> bool:
        if self._state == PairingState.READY:
            self._generation += 1
            self._state = PairingState.PROVISIONING
        return self._state == PairingState.PROVISIONING

    def encrypt_json(self, plaintext: str) -> dict[str, Any] | None:
        if self._state == PairingState.IDLE or self._tx_key is None:
            return None
        counter = self._tx_counter
        nonce = self.record_nonce(direction=1, counter=counter)
        aad = self.record_aad(self._session_id_b64, direction=1, counter=counter)
        try:
            sealed = AESGCM(self._tx_key).encrypt(nonce, plaintext.encode("utf-8"), aad)
        except Exception:
            return None
        ct, tag = sealed[:-16], sealed[-16:]
        self._tx_counter += 1
        return {
            "type": "pairing_encrypted",
            "session_id": self._session_id_b64,
            "counter": str(counter),
            "ciphertext": MuseBase64URL.encode(ct),
            "tag": MuseBase64URL.encode(tag),
        }

    def encrypt_status(self, status: str) -> dict[str, Any] | None:
        msg: dict[str, Any] = {"type": "status", "status": status}
        if self.sdk_token and status == "pairing_confirmed":
            msg["sdk_token"] = self.sdk_token
        text = json.dumps(msg, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return self.encrypt_json(text)
