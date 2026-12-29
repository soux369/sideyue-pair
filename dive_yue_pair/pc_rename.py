"""Windows PC/Bluetooth name change & restore helpers with explicit user consent."""

from __future__ import annotations

import ctypes
import json
import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import Callable

from .ble_winrt import is_muse_compatible_bt_name
from .protocol import AdvertisementMode

DEFAULT_TARGET_PC_NAME = "MG-win"
BACKUP_FILENAME = "original-pc-name.json"

# Win32 COMPUTER_NAME_FORMAT enum values
_COMPUTER_NAME_PHYSICAL_NETBIOS = 4
_COMPUTER_NAME_PHYSICAL_DNS_HOSTNAME = 5

# ShellExecuteExW constants
_SEE_MASK_NOCLOSEPROCESS = 0x00000040
_SW_SHOWNORMAL = 1
_WAIT_TIMEOUT = 0x00000102
_ELEVATED_WAIT_MS = 60_000


def get_current_pc_name() -> str:
    """Return the current Windows PC / hostname."""
    return (platform.node() or os.environ.get("COMPUTERNAME") or "").strip()


def default_backup_path() -> Path:
    """Return the path used to back up the original PC name."""
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "sideyue-pair" / BACKUP_FILENAME
    return Path.home() / ".sideyue-pair" / BACKUP_FILENAME


def resolve_target_pc_name(
    requested_name: str,
    mode: AdvertisementMode = AdvertisementMode.NAME_AND_SERVICE,
) -> str:
    """Choose a Muse-compatible target PC name (default: MG-win)."""
    candidate = (requested_name or "").strip()
    if mode == AdvertisementMode.NAME_AND_SERVICE and is_muse_compatible_bt_name(candidate, mode):
        return candidate
    if mode == AdvertisementMode.NAME_ONLY and is_muse_compatible_bt_name(candidate, mode):
        return candidate
    return DEFAULT_TARGET_PC_NAME


def save_original_pc_name(
    original_name: str,
    target_name: str,
    backup_path: Path | None = None,
) -> Path:
    """Persist the original PC name so the user can restore it later.

    If a valid backup already exists, it is preserved rather than overwritten
    so the true original PC name is not lost.
    """
    path = backup_path or default_backup_path()
    existing = load_original_pc_name(path)
    if existing is not None and existing.get("original_name"):
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "original_name": original_name,
        "renamed_to": target_name,
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def load_original_pc_name(backup_path: Path | None = None) -> dict[str, str] | None:
    """Load the saved original PC name backup, or None if missing/invalid."""
    path = backup_path or default_backup_path()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    orig = raw.get("original_name")
    if not isinstance(orig, str) or not orig.strip():
        return None
    renamed = raw.get("renamed_to")
    return {
        "original_name": orig.strip(),
        "renamed_to": renamed.strip() if isinstance(renamed, str) else "",
    }


def delete_original_pc_name_backup(backup_path: Path | None = None) -> None:
    """Remove the backup file after restoring the original PC name."""
    path = backup_path or default_backup_path()
    try:
        path.unlink()
    except OSError:
        pass


def build_manual_rename_guide(current_name: str, target_name: str) -> str:
    """Return manual instructions to rename the Windows PC."""
    return (
        "手動で変更する手順:\n"
        "  1) Windows の「設定」>「システム」>「バージョン情報」>「この PC の名前を変更」を開く\n"
        f"  2) 「{target_name}」に変更して PC を再起動する\n"
        f"  3) ペアリング完了後、同じ画面から「{current_name}」へ戻して再起動する"
    )


def build_manual_restore_guide(original_name: str) -> str:
    """Return manual instructions to restore the original Windows PC name."""
    return (
        "手動で元のPC名へ戻す手順:\n"
        "  1) Windows の「設定」>「システム」>「バージョン情報」>「この PC の名前を変更」を開く\n"
        f"  2) 「{original_name}」に戻して PC を再起動する"
    )


def is_admin() -> bool:
    """Return True if the current Windows process has administrator privileges."""
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def set_computer_name_win32(new_name: str) -> tuple[bool, str]:
    """Call Win32 SetComputerNameExW to rename this PC (requires admin + reboot)."""
    name = (new_name or "").strip()
    if not name:
        return False, "PC名が空です。"
    if os.name != "nt":
        return False, "Windows 環境でのみ実行できます。"

    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.SetComputerNameExW.argtypes = [ctypes.c_int, ctypes.c_wchar_p]
        kernel32.SetComputerNameExW.restype = ctypes.c_int

        ok_dns = bool(
            kernel32.SetComputerNameExW(_COMPUTER_NAME_PHYSICAL_DNS_HOSTNAME, name)
        )
        dns_err = ctypes.get_last_error() if not ok_dns else 0
        if not ok_dns:
            return False, f"SetComputerNameExW (DNS) failed (error={dns_err})"

        # Best-effort NetBIOS update so Bluetooth/legacy discovery stays consistent.
        ok_netbios = bool(
            kernel32.SetComputerNameExW(_COMPUTER_NAME_PHYSICAL_NETBIOS, name[:15])
        )
        if not ok_netbios:
            netbios_err = ctypes.get_last_error()
            return True, f"DNS名は変更しましたが NetBIOS 更新に失敗しました (error={netbios_err})"
        return True, ""
    except Exception as exc:
        return False, str(exc)


def build_elevated_args(
    target_name: str,
    *,
    frozen: bool | None = None,
    executable: str | None = None,
) -> tuple[str, str]:
    """Build (executable, command_line_params) for UAC-elevated rename helper."""
    is_frozen = bool(getattr(sys, "frozen", False)) if frozen is None else frozen
    exe = executable or sys.executable
    if is_frozen:
        args = ["--apply-pc-name", target_name]
    else:
        args = ["-m", "dive_yue_pair", "--apply-pc-name", target_name]
    return exe, subprocess.list2cmdline(args)


def run_elevated_apply(target_name: str) -> tuple[bool, str]:
    """Elevate via UAC (ShellExecuteExW runas) and execute --apply-pc-name."""
    if os.name != "nt":
        return False, "Windows 環境でのみ UAC 昇格できます。"

    exe, params = build_elevated_args(target_name)

    class _SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.c_uint32),
            ("fMask", ctypes.c_uint32),
            ("hwnd", ctypes.c_void_p),
            ("lpVerb", ctypes.c_wchar_p),
            ("lpFile", ctypes.c_wchar_p),
            ("lpParameters", ctypes.c_wchar_p),
            ("lpDirectory", ctypes.c_wchar_p),
            ("nShow", ctypes.c_int),
            ("hInstApp", ctypes.c_void_p),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", ctypes.c_wchar_p),
            ("hkeyClass", ctypes.c_void_p),
            ("dwHotKey", ctypes.c_uint32),
            ("hIcon", ctypes.c_void_p),
            ("hProcess", ctypes.c_void_p),
        ]

    try:
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        sei = _SHELLEXECUTEINFOW()
        sei.cbSize = ctypes.sizeof(_SHELLEXECUTEINFOW)
        sei.fMask = _SEE_MASK_NOCLOSEPROCESS
        sei.lpVerb = "runas"
        sei.lpFile = exe
        sei.lpParameters = params
        sei.nShow = _SW_SHOWNORMAL

        if not shell32.ShellExecuteExW(ctypes.byref(sei)):
            err = ctypes.get_last_error()
            if err == 1223:  # ERROR_CANCELLED
                return False, "UAC 昇格がキャンセルされました。"
            return False, f"UAC 昇格に失敗しました (error={err})"

        if not sei.hProcess:
            return False, "昇格プロセスのハンドルを取得できませんでした。"

        try:
            wait_res = kernel32.WaitForSingleObject(sei.hProcess, _ELEVATED_WAIT_MS)
            if wait_res == _WAIT_TIMEOUT:
                return False, "昇格処理がタイムアウトしました。"
            exit_code = ctypes.c_uint32(1)
            if not kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(exit_code)):
                return False, "昇格処理の結果を取得できませんでした。"
            if exit_code.value != 0:
                return False, f"管理者権限での PC 名変更に失敗しました (exit={exit_code.value})"
            return True, ""
        finally:
            kernel32.CloseHandle(sei.hProcess)
    except Exception as exc:
        return False, str(exc)


def apply_pc_name_direct(
    target_name: str,
    *,
    admin_check: Callable[[], bool] = is_admin,
    rename_fn: Callable[[str], tuple[bool, str]] = set_computer_name_win32,
    stdout: Callable[[str], None] = print,
    stderr: Callable[[str], None] | None = None,
) -> int:
    """Internal entry point for the UAC-elevated `--apply-pc-name` helper."""
    err_print = stderr or (lambda msg: print(msg, file=sys.stderr))
    if not admin_check():
        err_print("管理者権限が必要です。")
        return 1
    ok, detail = rename_fn(target_name)
    if not ok:
        err_print(f"PC名の変更に失敗しました: {detail}")
        return 1
    if detail:
        stdout(detail)
    stdout(f"PC名を「{target_name}」へ変更しました。再起動後に反映されます。")
    return 0


def prompt_yes_no(prompt: str, input_fn: Callable[[str], str] = input) -> bool:
    """Ask a strict yes/no confirmation (defaults to False / no change)."""
    try:
        answer = input_fn(prompt).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in ("y", "yes")


def _apply_name_with_elevation(
    target_name: str,
    *,
    admin_check: Callable[[], bool],
    rename_fn: Callable[[str], tuple[bool, str]],
    elevate_fn: Callable[[str], tuple[bool, str]],
) -> tuple[bool, str]:
    if admin_check():
        return rename_fn(target_name)
    return elevate_fn(target_name)


def maybe_prompt_pc_rename(
    *,
    requested_name: str = DEFAULT_TARGET_PC_NAME,
    mode: AdvertisementMode = AdvertisementMode.NAME_AND_SERVICE,
    backup_path: Path | None = None,
    get_pc_name_fn: Callable[[], str] = get_current_pc_name,
    admin_check: Callable[[], bool] = is_admin,
    rename_fn: Callable[[str], tuple[bool, str]] = set_computer_name_win32,
    elevate_fn: Callable[[str], tuple[bool, str]] = run_elevated_apply,
    input_fn: Callable[[str], str] = input,
    printer: Callable[[str], None] = print,
    pause_on_success: bool = False,
) -> bool:
    """Prompt to rename PC to MG-win if it does not match the Muse prefix.

    Returns True if the PC name was changed successfully and the caller should
    stop so the user can reboot. Never modifies the PC name without explicit
    consent (`y` / `yes`).
    """
    current_name = get_pc_name_fn()
    path = backup_path or default_backup_path()

    if not current_name:
        return False

    if is_muse_compatible_bt_name(current_name, mode):
        backup = load_original_pc_name(path)
        if backup is not None:
            printer(
                f"※ 元のPC名「{backup['original_name']}」の退避データがあります。"
                "ペアリング後に元へ戻すには: sideyue-pair --restore-name"
            )
        return False

    target_name = resolve_target_pc_name(requested_name, mode)
    printer("")
    printer(
        f"現在のPC名(Bluetooth名)「{current_name}」は Muse 検出プレフィックス (MG-) で始まっていません。"
    )
    printer(
        f"一時的に「{target_name}」へ変更すると、iPhone の Muse アプリ一覧に出やすくなります。"
    )
    printer(f"※ 変更には管理者権限 (UAC) と PC の再起動が必要です。元の名前は {path} に退避されます。")

    if not prompt_yes_no(
        f"今すぐPC名を「{target_name}」に変更しますか？ [y/N]: ",
        input_fn=input_fn,
    ):
        printer("PC名は変更しませんでした（無断変更は行いません）。")
        printer(build_manual_rename_guide(current_name, target_name))
        printer("")
        return False

    had_backup = load_original_pc_name(path) is not None
    saved_path = save_original_pc_name(current_name, target_name, path)

    ok, detail = _apply_name_with_elevation(
        target_name,
        admin_check=admin_check,
        rename_fn=rename_fn,
        elevate_fn=elevate_fn,
    )
    if not ok:
        if not had_backup:
            delete_original_pc_name_backup(saved_path)
        printer(f"PC名の自動変更に失敗しました: {detail}")
        printer(build_manual_rename_guide(current_name, target_name))
        printer("")
        return False

    printer("")
    printer(f"PC名を「{current_name}」→「{target_name}」に変更しました。")
    if detail:
        printer(f"  ※ {detail}")
    printer(f"  元のPC名の退避ファイル: {saved_path}")
    printer("  1) PC を再起動してください（再起動後に Bluetooth 名へ反映されます）。")
    printer("  2) 再起動後、sideyue-pair をもう一度起動してペアリングしてください。")
    printer("  3) ペアリング完了後、元に戻すには: sideyue-pair --restore-name")
    if pause_on_success:
        try:
            input_fn("Enterを押すと閉じます: ")
        except (EOFError, KeyboardInterrupt):
            pass
    return True


def run_restore_pc_name_flow(
    *,
    backup_path: Path | None = None,
    admin_check: Callable[[], bool] = is_admin,
    rename_fn: Callable[[str], tuple[bool, str]] = set_computer_name_win32,
    elevate_fn: Callable[[str], tuple[bool, str]] = run_elevated_apply,
    input_fn: Callable[[str], str] = input,
    printer: Callable[[str], None] = print,
) -> int:
    """Interactively restore the original PC name from the backup file."""
    path = backup_path or default_backup_path()
    backup = load_original_pc_name(path)
    if backup is None:
        printer(f"退避されたPC名が見つかりません: {path}")
        return 1

    original_name = backup["original_name"]
    printer(f"退避された元のPC名: 「{original_name}」 ({path})")
    if not prompt_yes_no(
        f"PC名を「{original_name}」に戻しますか？ [y/N]: ",
        input_fn=input_fn,
    ):
        printer("復元をキャンセルしました。")
        return 0

    ok, detail = _apply_name_with_elevation(
        original_name,
        admin_check=admin_check,
        rename_fn=rename_fn,
        elevate_fn=elevate_fn,
    )
    if not ok:
        printer(f"PC名の自動復元に失敗しました: {detail}")
        printer(build_manual_restore_guide(original_name))
        return 1

    delete_original_pc_name_backup(path)
    printer(f"PC名を「{original_name}」に戻しました。")
    if detail:
        printer(f"  ※ {detail}")
    printer("反映するには PC を再起動してください。")
    return 0


def maybe_prompt_restore_after_pairing(
    *,
    backup_path: Path | None = None,
    admin_check: Callable[[], bool] = is_admin,
    rename_fn: Callable[[str], tuple[bool, str]] = set_computer_name_win32,
    elevate_fn: Callable[[str], tuple[bool, str]] = run_elevated_apply,
    input_fn: Callable[[str], str] = input,
    printer: Callable[[str], None] = print,
) -> None:
    """After pairing completes, offer to restore the original PC name if backed up."""
    path = backup_path or default_backup_path()
    backup = load_original_pc_name(path)
    if backup is None:
        return
    original_name = backup["original_name"]
    printer("")
    printer(f"元のPC名「{original_name}」が退避されています。")
    if prompt_yes_no(
        f"今すぐ元のPC名「{original_name}」へ戻しますか？ [y/N]: ",
        input_fn=input_fn,
    ):
        run_restore_pc_name_flow(
            backup_path=path,
            admin_check=admin_check,
            rename_fn=rename_fn,
            elevate_fn=elevate_fn,
            input_fn=lambda _p: "y",
            printer=printer,
        )
    else:
        printer("後で元に戻すには次を実行してください: sideyue-pair --restore-name")
