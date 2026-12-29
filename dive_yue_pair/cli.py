"""CLI entry point for Side Yue Windows BLE pairing tool.

Distribution (exe) flow: double-click -> paste SDK token -> pair in the
iPhone Muse app -> QR code opens in the browser -> scan with Side Yue.
The pairing JSON is not saved to disk in QR mode (deleted after scan).
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from typing import Sequence

from .ble_winrt import run_winrt_pairer
from .pc_rename import (
    apply_pc_name_direct,
    maybe_prompt_pc_rename,
    maybe_prompt_restore_after_pairing,
    run_restore_pc_name_flow,
)
from .protocol import (
    AdvertisementMode,
    MuseBLEAdvertisement,
    MusePairingSession,
    validate_sdk_token,
)
from .storage import read_sdk_token_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sideyue-pair",
        description=(
            "Side Yue Windows BLE pairing helper (Muse Community Pairing v5). "
            "The SDK token is never printed to stdout/logs and never saved."
        ),
    )
    parser.add_argument(
        "--token-file",
        default=None,
        help="Path to a UTF-8 file containing the Muse SDK token (mgst_...). "
             "If omitted, you will be prompted to paste it.",
    )
    parser.add_argument(
        "--out",
        default="muse-pairing.json",
        help="Output path for the pairing JSON file (only with --save-file).",
    )
    parser.add_argument(
        "--qr",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Show the pairing JSON as a QR code in the browser (default: on).",
    )
    parser.add_argument(
        "--save-file",
        action="store_true",
        help="Also save the pairing JSON to --out (default: QR only, nothing saved).",
    )
    parser.add_argument(
        "--advertisement",
        default=MuseBLEAdvertisement.DEFAULT_MODE.value,
        choices=[m.value for m in AdvertisementMode],
        help="BLE advertisement mode (default: name-and-service).",
    )
    parser.add_argument(
        "--policy",
        default=MusePairingSession.POLICY_APP,
        choices=[MusePairingSession.POLICY_APP, MusePairingSession.POLICY_BUTTON],
        help="Community pairing policy (default: confirm_app).",
    )
    parser.add_argument(
        "--name",
        default=MuseBLEAdvertisement.WIN_SHORT_NAME,
        help="Logical short advertisement name (default: MG-win).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=600.0,
        help="Pairing timeout in seconds (default: 600).",
    )
    parser.add_argument(
        "--copy-clipboard",
        action="store_true",
        help="Copy pairing JSON directly to the Windows clipboard without printing it.",
    )
    parser.add_argument(
        "--restore-name",
        action="store_true",
        help="Restore the original Windows PC/Bluetooth name from the backup file.",
    )
    parser.add_argument(
        "--skip-rename-prompt",
        action="store_true",
        help="Skip the startup PC/Bluetooth name change confirmation prompt.",
    )
    parser.add_argument(
        "--apply-pc-name",
        default=None,
        help=argparse.SUPPRESS,
    )
    return parser


def _prompt_token() -> str:
    print("Side Yue ペアリングツール")
    print("Muse SDKトークン（mgst_ で始まる文字列）を貼り付けてEnterを押してください。")
    print("トークンは保存されません。取得先: https://gadgets.muse.ai")
    return validate_sdk_token(input("SDKトークン: "))


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.apply_pc_name is not None:
        return apply_pc_name_direct(args.apply_pc_name)

    if args.restore_name:
        return run_restore_pc_name_flow()

    if args.timeout <= 0:
        print("--timeout must be greater than 0", file=sys.stderr)
        return 2

    adv_mode = AdvertisementMode(args.advertisement)

    sdk_token: str | None = None
    if args.token_file:
        try:
            sdk_token = read_sdk_token_file(args.token_file)
        except OSError:
            print(f"Could not read SDK token file: {args.token_file}", file=sys.stderr)
            return 2
        except (ValueError, EOFError, KeyboardInterrupt) as exc:
            print(str(exc) or "cancelled", file=sys.stderr)
            return 2

    try:
        interactive = sys.stdin.isatty()
    except Exception:
        interactive = False

    if not args.skip_rename_prompt and interactive:
        renamed = maybe_prompt_pc_rename(
            requested_name=args.name,
            mode=adv_mode,
            pause_on_success=True,
        )
        if renamed:
            return 0

    if sdk_token is None:
        try:
            sdk_token = _prompt_token()
        except (ValueError, EOFError, KeyboardInterrupt) as exc:
            print(str(exc) or "cancelled", file=sys.stderr)
            return 2

    holder: dict = {}
    # QR mode without --save-file: nothing is written to disk.
    save_file = args.save_file or not args.qr

    try:
        code = asyncio.run(
            run_winrt_pairer(
                sdk_token=sdk_token,
                out_path=args.out,
                advertisement_mode=adv_mode,
                pairing_policy=args.policy,
                short_name=args.name,
                timeout_seconds=args.timeout,
                copy_clipboard=args.copy_clipboard,
                save_file=save_file,
                result_holder=holder,
            )
        )
    except KeyboardInterrupt:
        print("Pairing cancelled.", file=sys.stderr)
        return 130
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if code != 0:
        return code
    record = holder.get("record")
    if args.qr and record is not None:
        from .qr import show_pairing_qr

        show_pairing_qr(record.to_json())
        print("完了しました。このウィンドウを閉じてください。")
    if not args.skip_rename_prompt and interactive:
        maybe_prompt_restore_after_pairing()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
