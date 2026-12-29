"""Transport-independent BLE pairing protocol controller.

Faithfully mirrors `MuseBLEPairer` protocol handling in `Scripts/muse-pair.swift`.
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable, Protocol, TextIO

from .protocol import (
    AdvertisementMode,
    MuseBLEAdvertisement,
    MuseBLEChunkAssembler,
    MuseBLEConstants,
    MuseBLEFraming,
    MusePairingError,
    MusePairingRecord,
    MusePairingSession,
    MuseServerHosts,
    MuseVMSelector,
    generate_device_identity,
)
from .storage import copy_text_to_clipboard, save_pairing_record
from .verify import VerifyResult, verify_fetch_vms

SENSITIVE_ACTIONS: frozenset[str] = frozenset(
    {
        "provision",
        "provision_v2",
        "wifi_scan",
        "ota",
        "device.ota",
        "unpair",
        "set_wifi",
        "set_auth",
    }
)

PLAINTEXT_STATUSES: frozenset[str] = frozenset(
    {
        "error_encryption_required",
        "error_pairing_invalid_hello",
        "error_pairing_unavailable",
        "error_pairing_decrypt",
    }
)


class BLETransport(Protocol):
    """Minimal BLE peripheral transport interface used by `MusePairingController`."""

    async def send_notification(self, data: bytes, client_id: str) -> bool: ...

    async def stop_advertising(self) -> None: ...


class MusePairingController:
    """Handles BLE GATT events, Community Pairing v5, `/fetch_vms`, and 0600 file save."""

    def __init__(
        self,
        *,
        sdk_token: str,
        out_path: str | Path,
        transport: BLETransport,
        advertisement_mode: AdvertisementMode = MuseBLEAdvertisement.DEFAULT_MODE,
        pairing_policy: str = MusePairingSession.POLICY_APP,
        short_name: str = MuseBLEAdvertisement.WIN_SHORT_NAME,
        copy_clipboard: bool = False,
        save_file: bool = True,
        chunk_stagger_seconds: float = 0.05,
        rx_dispatch_delay_seconds: float = 0.02,
        completion_grace_seconds: float = 1.5,
        verify_fn: Callable[[MusePairingRecord], VerifyResult] = verify_fetch_vms,
        clipboard_fn: Callable[[str], bool] = copy_text_to_clipboard,
        stdout: TextIO | None = None,
        stderr: TextIO | None = None,
        identity: tuple[str, str, str, str] | None = None,
    ) -> None:
        self._sdk_token = sdk_token
        self.out_path = Path(out_path)
        self._transport = transport
        self._copy_clipboard = copy_clipboard
        self._save_file = save_file
        self._chunk_stagger_seconds = chunk_stagger_seconds
        self._rx_dispatch_delay_seconds = rx_dispatch_delay_seconds
        self._completion_grace_seconds = completion_grace_seconds
        self._verify_fn = verify_fn
        self._clipboard_fn = clipboard_fn
        self._stdout = stdout if stdout is not None else sys.stdout
        self._stderr = stderr if stderr is not None else sys.stderr

        suffix_hex6, mac, node_id, device_id = (
            identity if identity is not None else generate_device_identity()
        )
        self.advertisement = MuseBLEAdvertisement.create(
            suffix_hex6=suffix_hex6,
            mode=advertisement_mode,
            short_name=short_name,
        )
        self.session = MusePairingSession(
            node_id=node_id,
            device_id=device_id,
            mac=mac,
            firmware_version=MuseBLEAdvertisement.DEFAULT_FIRMWARE_VERSION,
            sdk_token=sdk_token,
            pairing_policy=pairing_policy,
        )
        self._assembler = MuseBLEChunkAssembler()
        self._plaintext_blocked = False
        self._subscribed_client_id: str | None = None
        self._max_payload = 157
        self._tx_queue: deque[bytes] = deque()
        self._tx_drain_task: asyncio.Task[None] | None = None
        self._last_tx_value = b""
        self.completed = False
        self.did_ever_subscribe = False
        self._connection_generation = 0
        self._active_verify_task: asyncio.Task[None] | None = None
        self._pending_tasks: set[asyncio.Task[None]] = set()
        self._started_at = time.monotonic()
        self.done_event = asyncio.Event()
        self.saved_record: MusePairingRecord | None = None

    def _emit_out(self, text: str) -> None:
        self._stdout.write(text + "\n")
        self._stdout.flush()

    def _emit_err(self, text: str) -> None:
        self._stderr.write(text + "\n")
        self._stderr.flush()

    def log_event(self, msg: str) -> None:
        ms = int((time.monotonic() - self._started_at) * 1000)
        self._emit_out(f"[{ms}ms] {msg}")

    def _track_task(self, coro: Any) -> asyncio.Task[Any]:
        task = asyncio.create_task(coro)
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)
        return task

    def cancel_background_tasks(self) -> None:
        if self._tx_drain_task is not None and not self._tx_drain_task.done():
            self._tx_drain_task.cancel()
        self._tx_drain_task = None
        if self._active_verify_task is not None and not self._active_verify_task.done():
            self._active_verify_task.cancel()
        self._active_verify_task = None
        for task in list(self._pending_tasks):
            if not task.done():
                task.cancel()
        self._pending_tasks.clear()

    # MARK: - BLE transport events

    def on_central_subscribed(self, client_id: str, max_payload: int = 157) -> bool:
        if self._subscribed_client_id is not None and self._subscribed_client_id != client_id:
            self.log_event("Rejected second central subscription")
            return False
        self.did_ever_subscribe = True
        self._subscribed_client_id = client_id
        self._max_payload = max(20, int(max_payload))
        self._connection_generation += 1
        self.log_event(
            f"BLE central subscribed (gen={self._connection_generation} maxUpdateValueLength={self._max_payload})"
        )
        self._ensure_drain_tx()
        return True

    def on_central_max_payload_changed(self, client_id: str, max_payload: int) -> None:
        if self._subscribed_client_id == client_id:
            self._max_payload = max(20, int(max_payload))

    def on_central_unsubscribed(self, client_id: str) -> None:
        if self._subscribed_client_id != client_id:
            return
        gen = self._connection_generation
        self._connection_generation += 1
        self._subscribed_client_id = None
        self._tx_queue.clear()
        if self._tx_drain_task is not None and not self._tx_drain_task.done():
            self._tx_drain_task.cancel()
        self._tx_drain_task = None
        self._last_tx_value = b""
        if self._active_verify_task is not None and not self._active_verify_task.done():
            self._active_verify_task.cancel()
        self._active_verify_task = None
        if not self.completed:
            self._assembler.reset()
            self._plaintext_blocked = False
            self.session.reset()
            self.log_event(
                f"BLE central disconnected before completion (gen={gen}); still advertising..."
            )

    def handle_read_tx(self, client_id: str | None, offset: int) -> tuple[bytes | None, str | None]:
        if (
            self._subscribed_client_id is not None
            and client_id is not None
            and client_id != self._subscribed_client_id
        ):
            return None, "insufficient_authorization"
        self.log_event(f"BLE central read TX offset={offset}")
        if offset < 0 or offset > len(self._last_tx_value):
            return None, "invalid_offset"
        return self._last_tx_value[offset:], None

    def handle_rx_write(self, client_id: str | None, value: bytes) -> str | None:
        if self._subscribed_client_id is None:
            self.log_event("Rejected write before subscribe")
            return "insufficient_authorization"
        if client_id is not None and client_id != self._subscribed_client_id:
            return "write_not_permitted"

        gen = self._connection_generation
        self.log_event(f"RX write bytes={len(value)}")
        message = self._assembler.feed(value)
        if message is not None:
            self._track_task(self._dispatch_rx_message(gen, message))
        return None

    async def _dispatch_rx_message(self, gen: int, message: bytes) -> None:
        if self._rx_dispatch_delay_seconds > 0:
            await asyncio.sleep(self._rx_dispatch_delay_seconds)
        if self._connection_generation != gen:
            return
        self.handle_message(message, decrypted=False)

    # MARK: - Protocol handling

    def handle_message(self, raw: bytes, *, decrypted: bool) -> None:
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            self.send_status("error_invalid_command")
            return
        if not isinstance(obj, dict):
            self.send_status("error_invalid_command")
            return

        action = obj.get("action") if isinstance(obj.get("action"), str) else ""
        # Log action name only; never log raw message bodies, tokens, or keys.
        self._emit_out(f"RX action={action} decrypted={str(decrypted).lower()}")

        if not decrypted and action == "pairing_client_hello":
            try:
                ready = self.session.handle_hello(obj)
                self._plaintext_blocked = True
                self.send_json(ready)
            except MusePairingError as exc:
                self.send_status(exc.status)
            except Exception:
                self.send_status("error_pairing_invalid_hello")
        elif not decrypted and action == "pairing_encrypted":
            try:
                plain = self.session.decrypt(obj)
                self.handle_message(plain.encode("utf-8"), decrypted=True)
            except MusePairingError as exc:
                self.send_status(exc.status)
            except Exception:
                self.send_status("error_pairing_decrypt")
        elif action == "get_device_info":
            self.send_json(self.session.device_info(network_ready=True))
        elif not decrypted and self._plaintext_blocked:
            # Ignore plaintext after pairing started.
            return
        elif not decrypted and action in SENSITIVE_ACTIONS:
            self.send_status("error_encryption_required")
        elif decrypted and action == "pairing_client_finished":
            if self.session.handle_client_finished(obj):
                self._emit_out("Pairing confirmed by Muse app!")
                if self.session.pairing_policy == MusePairingSession.POLICY_BUTTON:
                    self.send_status("pairing_confirm_required")
                    gen = self._connection_generation
                    self._track_task(self._send_delayed_confirm(gen))
                else:
                    self.send_status("pairing_confirmed")
            else:
                self.send_status("error_pairing_decrypt")
        elif decrypted and action in SENSITIVE_ACTIONS and not self.session.is_confirmed:
            self.send_status("error_pairing_confirm_required")
        elif decrypted and action == "wifi_scan":
            self.send_encrypted_json(
                {
                    "type": "wifi_scan_result",
                    "networks": [
                        {"ssid": "Use current connection", "rssi": -40, "secure": False}
                    ],
                }
            )
        elif decrypted and action == "provision_v2":
            self._handle_provision(obj)
        else:
            self.send_status("error_unknown_action")

    async def _send_delayed_confirm(self, gen: int) -> None:
        await asyncio.sleep(0.25)
        if self._connection_generation != gen:
            return
        self.send_status("pairing_confirmed")

    def _handle_provision(self, cmd: dict[str, Any]) -> None:
        def get_str(key: str) -> str:
            val = cmd.get(key)
            return val if isinstance(val, str) else ""

        if (
            not isinstance(cmd.get("ssid"), str)
            or not isinstance(cmd.get("password"), str)
            or not get_str("access_token")
            or not get_str("refresh_token")
            or get_str("token_type") != "device"
        ):
            self.send_status("error_missing_credentials")
            return

        api_url = get_str("api_url")
        api_url_v2 = get_str("api_url_v2")
        noise_host = get_str("noise_host")
        if (
            not MuseServerHosts.api_allowed(api_url)
            or not MuseServerHosts.api_allowed(api_url_v2)
            or not MuseServerHosts.noise_allowed(noise_host)
        ):
            self.send_status("error_invalid_host")
            return

        if self._active_verify_task is not None and not self._active_verify_task.done():
            self.send_status("error_operation_in_progress")
            return

        if not self.session.mark_provisioning():
            self.send_status("error_pairing_confirm_required")
            return

        record = MusePairingRecord(
            node_id=self.session.node_id,
            access_token=get_str("access_token"),
            refresh_token=get_str("refresh_token"),
            username=get_str("username"),
            api_url=api_url,
            api_url_v2=api_url_v2 if api_url_v2 else MuseBLEConstants.DEFAULT_API_BASE,
            noise_host=noise_host if noise_host else MuseBLEConstants.DEFAULT_NOISE_HOST,
            preferred_vm_id=MuseVMSelector.sanitize_preferred_vm(cmd.get("preferred_vm_id")),
            sdk_token=self._sdk_token,
        )

        self.send_status("wifi_connecting")
        self.send_status("wifi_connected")

        gen = self._connection_generation
        self._active_verify_task = self._track_task(self._verify_and_save(gen, record))

    async def _verify_and_save(self, gen: int, record: MusePairingRecord) -> None:
        try:
            result = await asyncio.to_thread(self._verify_fn, record)
        except asyncio.CancelledError:
            return
        except Exception as exc:
            result = VerifyResult(ok=False, status_code=0, reason=type(exc).__name__)

        if self._connection_generation != gen or self.session.current_state.value != "provisioning":
            return
        self._active_verify_task = None

        if not result.ok:
            self._emit_err(f"VM verify failed: {result.reason}")
            self.send_status("error_auth_failed")
            return

        saved_path = None
        if self._save_file:
            try:
                saved_path, restricted = save_pairing_record(record, self.out_path)
            except Exception as exc:
                self._emit_err(f"Failed to save pairing: {type(exc).__name__}")
                self.send_status("error_storage")
                return
            if not restricted:
                self._emit_err(
                    f"WARNING: Could not restrict NTFS ACL on {saved_path}; verify file permissions manually."
                )

        copied = False
        if self._copy_clipboard:
            copied = self._clipboard_fn(record.to_json())

        self.saved_record = record
        self.completed = True
        self.send_status("auth_ok")
        # Completion message only; never output pairing JSON, tokens, or keys to stdout.
        suffix = " clipboard=copied" if copied else ""
        self._emit_out(f"PAIRED_OK saved={saved_path if saved_path else 'none'} node_id={record.node_id}{suffix}")

        self._track_task(self._finish_after_grace())

    async def _finish_after_grace(self) -> None:
        if self._completion_grace_seconds > 0:
            await asyncio.sleep(self._completion_grace_seconds)
        try:
            await self._transport.stop_advertising()
        finally:
            self.done_event.set()

    # MARK: - TX helpers

    def send_json(self, obj: dict[str, Any]) -> None:
        raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        self._enqueue_chunked(raw)

    def send_encrypted_json(self, obj: dict[str, Any]) -> None:
        text = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        env = self.session.encrypt_json(text)
        if env is not None:
            self.send_json(env)

    def send_status(self, status: str) -> None:
        env = self.session.encrypt_status(status)
        if env is not None:
            self.send_json(env)
        elif not self._plaintext_blocked and status in PLAINTEXT_STATUSES:
            self._enqueue_raw([status.encode("utf-8")])
        else:
            self.log_event(f"TX status suppressed: {status}")

    def _enqueue_chunked(self, data: bytes) -> None:
        mtu = max(23, min(self._max_payload, 160) + 3)
        try:
            chunks = MuseBLEFraming.encode_chunks(data, mtu=mtu)
        except MusePairingError:
            return
        self.log_event(f"TX {len(data)}B -> {len(chunks)} chunk(s) (mtu={mtu})")
        self._enqueue_raw(chunks)

    def _enqueue_raw(self, packets: list[bytes]) -> None:
        self._tx_queue.extend(packets)
        self._ensure_drain_tx()

    def _ensure_drain_tx(self) -> None:
        if (
            self._tx_drain_task is not None
            and not self._tx_drain_task.done()
        ):
            return
        if not self._tx_queue or self._subscribed_client_id is None:
            return
        gen = self._connection_generation
        self._tx_drain_task = asyncio.create_task(self._drain_tx_loop(gen))

    async def _drain_tx_loop(self, gen: int) -> None:
        try:
            while self._tx_queue and self._subscribed_client_id is not None:
                if self._connection_generation != gen:
                    return
                client_id = self._subscribed_client_id
                packet = self._tx_queue[0]
                self._last_tx_value = packet
                sent = await self._transport.send_notification(packet, client_id)
                if self._connection_generation != gen:
                    return
                if sent:
                    self._tx_queue.popleft()
                    idx = (
                        f"{packet[1]}/{packet[2]}"
                        if len(packet) >= 3 and packet[0] == MuseBLEFraming.CHUNK_MAGIC
                        else "raw"
                    )
                    self.log_event(
                        f"TX sent {len(packet)}B (chunk={idx} remaining={len(self._tx_queue)})"
                    )
                    if self._tx_queue and self._chunk_stagger_seconds > 0:
                        await asyncio.sleep(self._chunk_stagger_seconds)
                else:
                    self.log_event(f"TX backpressure (remaining={len(self._tx_queue)})")
                    await asyncio.sleep(0.05)
        except asyncio.CancelledError:
            return
        finally:
            self._tx_drain_task = None
            if (
                self._tx_queue
                and self._subscribed_client_id is not None
                and self._connection_generation == gen
            ):
                self._ensure_drain_tx()
