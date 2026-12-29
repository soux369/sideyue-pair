"""Windows WinRT BLE GATT Server + Advertisement implementation (`winrt-*` PyWinRT)."""

from __future__ import annotations

import asyncio
import platform
import sys
import uuid
from typing import Any

from .controller import MusePairingController
from .protocol import AdvertisementMode, MuseBLEAdvertisement, MuseBLEConstants, MusePairingSession


def _import_winrt() -> dict[str, Any]:
    """Import modular PyWinRT Bluetooth/GATT/Streams namespaces on Windows."""
    if sys.platform != "win32":
        raise RuntimeError(
            "WinRT BLE ペリフェラルは Windows 10/11 環境でのみ動作します。"
        )
    try:
        from winrt.windows.devices.bluetooth import BluetoothAdapter, BluetoothError
        from winrt.windows.devices.bluetooth.genericattributeprofile import (
            GattCharacteristicProperties,
            GattCommunicationStatus,
            GattLocalCharacteristicParameters,
            GattProtectionLevel,
            GattProtocolError,
            GattServiceProvider,
            GattServiceProviderAdvertisingParameters,
            GattWriteOption,
        )
        from winrt.windows.storage.streams import DataReader, DataWriter
    except ImportError as exc:
        raise RuntimeError(
            "Windows WinRT パッケージが不足しています。以下を実行してください:\n"
            "  pip install -r requirements.txt"
        ) from exc

    return {
        "BluetoothAdapter": BluetoothAdapter,
        "BluetoothError": BluetoothError,
        "GattCharacteristicProperties": GattCharacteristicProperties,
        "GattCommunicationStatus": GattCommunicationStatus,
        "GattLocalCharacteristicParameters": GattLocalCharacteristicParameters,
        "GattProtectionLevel": GattProtectionLevel,
        "GattProtocolError": GattProtocolError,
        "GattServiceProvider": GattServiceProvider,
        "GattServiceProviderAdvertisingParameters": GattServiceProviderAdvertisingParameters,
        "GattWriteOption": GattWriteOption,
        "DataReader": DataReader,
        "DataWriter": DataWriter,
    }


def ibuffer_to_bytes(buf: Any, data_reader_cls: Any) -> bytes:
    """Convert a WinRT IBuffer into Python bytes across PyWinRT 2.x/3.x projections."""
    if buf is None:
        return b""
    try:
        return bytes(memoryview(buf))
    except TypeError:
        pass

    reader = data_reader_cls.from_buffer(buf)
    length = int(reader.unconsumed_buffer_length)
    if length <= 0:
        return b""
    out = bytearray(length)
    try:
        reader.read_bytes(out)
        return bytes(out)
    except TypeError:
        return bytes(reader.read_bytes(length))


def bytes_to_ibuffer(data: bytes, data_writer_cls: Any) -> Any:
    """Convert Python bytes into a WinRT IBuffer."""
    writer = data_writer_cls()
    if data:
        writer.write_bytes(data)
    return writer.detach_buffer()


_ADV_STATUS_NAMES: dict[int, str] = {
    0: "Created",
    1: "Stopped",
    2: "Started",
    3: "Aborted",
    4: "StartedWithoutAllAdvertisementData",
}


def format_adv_status(status: Any) -> str:
    """Format a WinRT GattServiceProviderAdvertisementStatus value with its label."""
    try:
        code = int(status)
    except (TypeError, ValueError):
        return str(status)
    label = _ADV_STATUS_NAMES.get(code)
    return f"{code} ({label})" if label is not None else str(code)


def is_muse_compatible_bt_name(
    name: str,
    mode: AdvertisementMode = AdvertisementMode.NAME_AND_SERVICE,
) -> bool:
    """Return whether a Windows PC/Bluetooth name matches Muse discovery prefixes.

    WinRT `GattServiceProviderAdvertisingParameters` only exposes `is_discoverable`
    and `is_connectable`; it cannot set a custom BLE Local Name. Windows advertises
    the PC's Bluetooth/host name instead, and `BluetoothLEAdvertisementPublisher`
    blocks reserved AD types `0x08`/`0x09` (Shortened/Complete Local Name).
    """
    if not name:
        return False
    if mode == AdvertisementMode.NAME_ONLY:
        return name.startswith("MuseGadget")
    return name.startswith("MG-")


def build_pc_name_warning(
    pc_name: str,
    expected_name: str,
    mode: AdvertisementMode = AdvertisementMode.NAME_AND_SERVICE,
) -> str | None:
    """Return a warning message when the PC name does not match the Muse prefix."""
    if is_muse_compatible_bt_name(pc_name, mode):
        return None
    target_hint = (
        expected_name if mode == AdvertisementMode.NAME_AND_SERVICE else "MuseGadgetXXXXXX"
    )
    return (
        f"WARNING: PC名「{pc_name}」は Muse 検出プレフィックスに一致しません（期待: {target_hint}）。\n"
        "  Windows WinRT の仕様上、GattServiceProvider はカスタム Local Name を広告できず、\n"
        "  BluetoothLEAdvertisementPublisher でも AD type 0x08/0x09 (Local Name) は OS 予約で設定不可です。\n"
        "  そのため iPhone Muse アプリの一覧に表示されない可能性があります。\n"
        f"  確実な対処: Windows の設定 > システム > バージョン情報 > 「この PC の名前を変更」で一時的に "
        f"「{target_hint}」へ変更して再起動し、ペアリング完了後に「{pc_name}」へ戻してください（管理者権限が必要）。"
    )


def _client_id_from_session(session: Any, fallback_obj: Any) -> str:
    try:
        device_id = getattr(session, "device_id", None)
        if device_id is not None and getattr(device_id, "id", None):
            return str(device_id.id)
    except Exception:
        pass
    return f"client-{id(fallback_obj)}"


def _max_payload_from_session(session: Any) -> int:
    try:
        pdu = int(session.max_pdu_size)
        return max(20, min(pdu - 3, 160))
    except Exception:
        return 157


class WinRTBLETransport:
    """Windows WinRT GATT Server transport implementing `BLETransport`."""

    def __init__(self, winrt_api: dict[str, Any]) -> None:
        self._api = winrt_api
        self._provider: Any = None
        self._rx_char: Any = None
        self._tx_char: Any = None
        self._clients_by_id: dict[str, Any] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._controller: MusePairingController | None = None
        self._advertising = False
        self._write_buf_by_client: dict[str, bytearray] = {}

    async def start(self, controller: MusePairingController) -> None:
        self._loop = asyncio.get_running_loop()
        self._controller = controller
        api = self._api

        adapter = await api["BluetoothAdapter"].get_default_async()
        if adapter is None:
            raise RuntimeError(
                "Bluetooth アダプターが見つかりません。Windows の設定で Bluetooth をオンにしてください。"
            )
        if not adapter.is_peripheral_role_supported:
            raise RuntimeError(
                "この PC の Bluetooth アダプターは BLE ペリフェラルロール（GATT サーバー）に対応していません。"
            )

        service_uuid = uuid.UUID(MuseBLEConstants.SERVICE_UUID)
        rx_uuid = uuid.UUID(MuseBLEConstants.RX_UUID)
        tx_uuid = uuid.UUID(MuseBLEConstants.TX_UUID)

        provider_result = await api["GattServiceProvider"].create_async(service_uuid)
        if provider_result.error != api["BluetoothError"].SUCCESS:
            raise RuntimeError(
                f"GattServiceProvider の作成に失敗しました (BluetoothError={provider_result.error})"
            )
        self._provider = provider_result.service_provider

        rx_params = api["GattLocalCharacteristicParameters"]()
        rx_params.characteristic_properties = (
            api["GattCharacteristicProperties"].WRITE
            | api["GattCharacteristicProperties"].WRITE_WITHOUT_RESPONSE
        )
        rx_params.write_protection_level = api["GattProtectionLevel"].PLAIN

        rx_result = await self._provider.service.create_characteristic_async(rx_uuid, rx_params)
        if rx_result.error != api["BluetoothError"].SUCCESS:
            raise RuntimeError(f"RX Characteristic の作成に失敗しました ({rx_result.error})")
        self._rx_char = rx_result.characteristic

        tx_params = api["GattLocalCharacteristicParameters"]()
        tx_params.characteristic_properties = (
            api["GattCharacteristicProperties"].READ
            | api["GattCharacteristicProperties"].NOTIFY
        )
        tx_params.read_protection_level = api["GattProtectionLevel"].PLAIN

        tx_result = await self._provider.service.create_characteristic_async(tx_uuid, tx_params)
        if tx_result.error != api["BluetoothError"].SUCCESS:
            raise RuntimeError(f"TX Characteristic の作成に失敗しました ({tx_result.error})")
        self._tx_char = tx_result.characteristic

        self._rx_char.add_write_requested(self._on_write_requested_thread)
        self._tx_char.add_read_requested(self._on_read_requested_thread)
        self._tx_char.add_subscribed_clients_changed(self._on_subscribed_clients_changed_thread)
        if hasattr(self._provider, "add_advertisement_status_changed"):
            self._provider.add_advertisement_status_changed(self._on_adv_status_changed_thread)

        # Note: WinRT `GattServiceProviderAdvertisingParameters` only supports
        # `is_discoverable` and `is_connectable` (no Local Name override).
        # Windows automatically advertises the PC name as the BLE Local Name.
        # `BluetoothLEAdvertisementPublisher` cannot work around this because
        # AD types 0x08/0x09 (Local Name) are reserved by Windows and it is
        # non-connectable.
        adv_params = api["GattServiceProviderAdvertisingParameters"]()
        adv_params.is_discoverable = bool(controller.advertisement.service_uuids)
        adv_params.is_connectable = True
        if hasattr(self._provider, "start_advertising_with_parameters"):
            self._provider.start_advertising_with_parameters(adv_params)
        else:
            self._provider.start_advertising(adv_params)
        self._advertising = True

    async def stop_advertising(self) -> None:
        if self._provider is not None and self._advertising:
            try:
                self._provider.stop_advertising()
            except Exception:
                pass
            self._advertising = False

    async def send_notification(self, data: bytes, client_id: str) -> bool:
        if self._tx_char is None:
            return False
        client = self._clients_by_id.get(client_id)
        if client is None:
            return False
        api = self._api
        buf = bytes_to_ibuffer(data, api["DataWriter"])
        try:
            if hasattr(self._tx_char, "notify_value_for_subscribed_client_async"):
                res = await self._tx_char.notify_value_for_subscribed_client_async(buf, client)
            else:
                res = await self._tx_char.notify_value_async(buf, client)
        except Exception:
            return False

        status = getattr(res, "status", None)
        return status == api["GattCommunicationStatus"].SUCCESS

    # MARK: - WinRT callbacks (invoked on WinRT worker threads)

    def _on_adv_status_changed_thread(self, sender: Any, args: Any) -> None:
        if self._loop is None or self._controller is None:
            return
        status = getattr(args, "status", "unknown")
        self._loop.call_soon_threadsafe(
            self._controller.log_event,
            f"BLE advertisement status={format_adv_status(status)}",
        )

    def _on_subscribed_clients_changed_thread(self, sender: Any, args: Any) -> None:
        if self._loop is None:
            return
        self._loop.call_soon_threadsafe(self._sync_subscribed_clients)

    def _sync_subscribed_clients(self) -> None:
        if self._tx_char is None or self._controller is None:
            return
        current_clients = list(self._tx_char.subscribed_clients)
        current_map: dict[str, Any] = {}
        for client in current_clients:
            cid = _client_id_from_session(getattr(client, "session", None), client)
            current_map[cid] = client

        # Detect unsubscribed clients.
        for old_cid in list(self._clients_by_id.keys()):
            if old_cid not in current_map:
                self._clients_by_id.pop(old_cid, None)
                self._write_buf_by_client.pop(old_cid, None)
                self._controller.on_central_unsubscribed(old_cid)

        # Detect newly subscribed clients.
        for cid, client in current_map.items():
            if cid in self._clients_by_id:
                continue
            session = getattr(client, "session", None)
            max_payload = _max_payload_from_session(session)
            accepted = self._controller.on_central_subscribed(cid, max_payload=max_payload)
            if accepted:
                self._clients_by_id[cid] = client
                if session is not None and hasattr(session, "add_max_pdu_size_changed"):
                    session.add_max_pdu_size_changed(
                        lambda s, _a, _cid=cid: self._on_max_pdu_changed_thread(_cid, s)
                    )

    def _on_max_pdu_changed_thread(self, client_id: str, session: Any) -> None:
        if self._loop is None or self._controller is None:
            return
        max_payload = _max_payload_from_session(session)
        self._loop.call_soon_threadsafe(
            self._controller.on_central_max_payload_changed, client_id, max_payload
        )

    def _on_read_requested_thread(self, sender: Any, args: Any) -> None:
        if self._loop is None:
            return
        deferral = args.get_deferral()
        self._loop.call_soon_threadsafe(
            lambda: asyncio.create_task(self._handle_read_requested(args, deferral))
        )

    async def _handle_read_requested(self, args: Any, deferral: Any) -> None:
        api = self._api
        try:
            if self._controller is None:
                return
            request = await args.get_request_async()
            if request is None:
                return
            session = getattr(args, "session", None)
            client_id = _client_id_from_session(session, args) if session is not None else None
            offset = int(getattr(request, "offset", 0))
            payload, err = self._controller.handle_read_tx(client_id, offset)
            if err == "insufficient_authorization":
                request.respond_with_protocol_error(
                    api["GattProtocolError"].insufficient_authorization
                )
            elif err == "invalid_offset":
                request.respond_with_protocol_error(api["GattProtocolError"].invalid_offset)
            elif payload is not None:
                request.respond_with_value(bytes_to_ibuffer(payload, api["DataWriter"]))
        except Exception:
            pass
        finally:
            deferral.complete()

    def _on_write_requested_thread(self, sender: Any, args: Any) -> None:
        if self._loop is None:
            return
        deferral = args.get_deferral()
        self._loop.call_soon_threadsafe(
            lambda: asyncio.create_task(self._handle_write_requested(args, deferral))
        )

    async def _handle_write_requested(self, args: Any, deferral: Any) -> None:
        api = self._api
        try:
            if self._controller is None:
                return
            request = await args.get_request_async()
            if request is None:
                return

            session = getattr(args, "session", None)
            client_id = _client_id_from_session(session, args) if session is not None else None
            offset = int(getattr(request, "offset", 0))
            raw = ibuffer_to_bytes(request.value, api["DataReader"])
            needs_response = request.option == api["GattWriteOption"].WRITE_WITH_RESPONSE

            if offset != 0:
                if needs_response:
                    request.respond_with_protocol_error(api["GattProtocolError"].invalid_offset)
                return

            err = self._controller.handle_rx_write(client_id, raw)
            if err == "insufficient_authorization":
                if needs_response:
                    request.respond_with_protocol_error(
                        api["GattProtocolError"].insufficient_authorization
                    )
            elif err == "write_not_permitted":
                if needs_response:
                    request.respond_with_protocol_error(
                        api["GattProtocolError"].write_not_permitted
                    )
            else:
                if needs_response:
                    request.respond()
        except Exception:
            pass
        finally:
            deferral.complete()


async def run_winrt_pairer(
    *,
    sdk_token: str,
    out_path: str,
    advertisement_mode: AdvertisementMode = MuseBLEAdvertisement.DEFAULT_MODE,
    pairing_policy: str = MusePairingSession.POLICY_APP,
    short_name: str = MuseBLEAdvertisement.WIN_SHORT_NAME,
    timeout_seconds: float = 600.0,
    copy_clipboard: bool = False,
    save_file: bool = True,
    result_holder: dict | None = None,
) -> int:
    """Start the Windows WinRT BLE pairing server and wait until pairing finishes or times out."""
    winrt_api = _import_winrt()
    transport = WinRTBLETransport(winrt_api)
    controller = MusePairingController(
        sdk_token=sdk_token,
        out_path=out_path,
        transport=transport,
        advertisement_mode=advertisement_mode,
        pairing_policy=pairing_policy,
        short_name=short_name,
        copy_clipboard=copy_clipboard,
        save_file=save_file,
    )

    await transport.start(controller)
    advertised_services = (
        ",".join(controller.advertisement.service_uuids)
        if controller.advertisement.service_uuids
        else "none"
    )
    pc_name = platform.node() or "Windows PC"
    print(
        f"READY name={controller.advertisement.local_name} node_id={controller.session.node_id} "
        f"advertisement={controller.advertisement.mode.value} service_uuid={advertised_services}",
        flush=True,
    )
    if controller.advertisement.mode == AdvertisementMode.NAME_ONLY:
        print(
            "WARNING: name-only mode omits the Link setup service UUID; current iOS Muse builds reject it with a firmware-update error.",
            file=sys.stderr,
            flush=True,
        )
    pc_name_warning = build_pc_name_warning(
        pc_name,
        controller.advertisement.local_name,
        controller.advertisement.mode,
    )
    if pc_name_warning is not None:
        print(pc_name_warning, file=sys.stderr, flush=True)
    print(
        f"In the iPhone Muse app: Settings > Devices > Developer mode > Allow community devices -> Add Device -> select {controller.advertisement.local_name} (Windows PC名: {pc_name})",
        flush=True,
    )
    print(
        "※ Windows WinRT の仕様上、BLE アドバタイズ名には PC の Bluetooth デバイス名が表示される場合があります。"
        f"一覧に {controller.advertisement.local_name} が見えない場合は「{pc_name}」を選択してください。",
        flush=True,
    )
    print(
        'When prompted to choose Wi-Fi, tap "Use current connection" (no Wi-Fi password needed).',
        flush=True,
    )
    print(
        "（Wi-Fi選択画面が出たら「Use current connection」をそのままタップしてください・パスワード不要）",
        flush=True,
    )

    async def _hint_after_20s() -> None:
        await asyncio.sleep(20.0)
        if not controller.did_ever_subscribe and not controller.completed:
            name_hint = (
                f"  2) Rename this PC temporarily to {controller.advertisement.local_name} (current: {pc_name}) and reboot, then rename it back after pairing\n"
                if pc_name_warning is not None
                else f"  2) Look for {controller.advertisement.local_name} or this PC's Bluetooth name ({pc_name})\n"
            )
            print(
                f"HINT: Still waiting for the Muse app to subscribe.\n"
                f"  1) Confirm \"Allow community devices\" is enabled in the iPhone Muse app (Settings > Devices > Developer mode)\n"
                f"{name_hint}"
                f"  3) If your iPhone fails to connect, open iPhone Settings > Bluetooth, forget any old entry for this PC, toggle Bluetooth off/on on iPhone & Windows, and retry",
                flush=True,
            )

    hint_task = asyncio.create_task(_hint_after_20s())
    try:
        await asyncio.wait_for(controller.done_event.wait(), timeout=timeout_seconds)
        if result_holder is not None:
            result_holder["record"] = controller.saved_record
        return 0 if controller.completed else 1
    except asyncio.TimeoutError:
        print(f"Pairing timed out after {int(timeout_seconds)}s", file=sys.stderr, flush=True)
        return 1
    finally:
        hint_task.cancel()
        controller.cancel_background_tasks()
        await transport.stop_advertising()
