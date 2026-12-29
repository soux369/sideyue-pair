"""Unit tests for Windows PC/Bluetooth name change & restore helpers."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from dive_yue_pair.cli import build_parser
from dive_yue_pair.pc_rename import (
    DEFAULT_TARGET_PC_NAME,
    apply_pc_name_direct,
    build_elevated_args,
    delete_original_pc_name_backup,
    load_original_pc_name,
    maybe_prompt_pc_rename,
    maybe_prompt_restore_after_pairing,
    prompt_yes_no,
    resolve_target_pc_name,
    run_restore_pc_name_flow,
    save_original_pc_name,
)


class TestPCRenameHelpers(unittest.TestCase):
    def test_backup_save_load_preserve_and_delete(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "nested" / "original-pc-name.json"
            self.assertIsNone(load_original_pc_name(path))

            save_original_pc_name("DESKTOP-ORIG", "MG-win", path)
            loaded = load_original_pc_name(path)
            self.assertEqual(
                loaded,
                {"original_name": "DESKTOP-ORIG", "renamed_to": "MG-win"},
            )

            # Second save must preserve the true original name.
            save_original_pc_name("MG-temp", "MG-win2", path)
            self.assertEqual(
                load_original_pc_name(path),
                {"original_name": "DESKTOP-ORIG", "renamed_to": "MG-win"},
            )

            delete_original_pc_name_backup(path)
            self.assertIsNone(load_original_pc_name(path))

    def test_resolve_target_pc_name(self) -> None:
        self.assertEqual(resolve_target_pc_name("MG-win"), "MG-win")
        self.assertEqual(resolve_target_pc_name("MG-dive"), "MG-dive")
        self.assertEqual(resolve_target_pc_name("DESKTOP-123"), DEFAULT_TARGET_PC_NAME)
        self.assertEqual(resolve_target_pc_name(""), DEFAULT_TARGET_PC_NAME)

    def test_build_elevated_args(self) -> None:
        exe, params = build_elevated_args("MG-win", frozen=True, executable="sideyue-pair.exe")
        self.assertEqual(exe, "sideyue-pair.exe")
        self.assertIn("--apply-pc-name", params)
        self.assertIn("MG-win", params)

        exe2, params2 = build_elevated_args("MG-win", frozen=False, executable="python.exe")
        self.assertEqual(exe2, "python.exe")
        self.assertIn("-m dive_yue_pair --apply-pc-name MG-win", params2)

    def test_prompt_yes_no_strict_consent(self) -> None:
        for ans in ("", "n", "N", "no", "maybe"):
            self.assertFalse(prompt_yes_no("q? ", input_fn=lambda _p, a=ans: a))
        for ans in ("y", "Y", "yes", " YES "):
            self.assertTrue(prompt_yes_no("q? ", input_fn=lambda _p, a=ans: a))

        def _raise_eof(_p: str) -> str:
            raise EOFError

        self.assertFalse(prompt_yes_no("q? ", input_fn=_raise_eof))

    def test_maybe_prompt_pc_rename_already_mg(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "orig.json"
            save_original_pc_name("MY-PC", "MG-win", path)
            out: list[str] = []
            called = False

            def _should_not_prompt(_p: str) -> str:
                nonlocal called
                called = True
                return "y"

            renamed = maybe_prompt_pc_rename(
                backup_path=path,
                get_pc_name_fn=lambda: "MG-win",
                input_fn=_should_not_prompt,
                printer=out.append,
            )
            self.assertFalse(renamed)
            self.assertFalse(called)
            self.assertTrue(any("--restore-name" in line and "MY-PC" in line for line in out))

    def test_maybe_prompt_pc_rename_declined_no_change(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "orig.json"
            out: list[str] = []
            elevated: list[str] = []
            direct: list[str] = []

            renamed = maybe_prompt_pc_rename(
                backup_path=path,
                get_pc_name_fn=lambda: "DESKTOP-USER",
                admin_check=lambda: False,
                rename_fn=lambda n: (direct.append(n), (True, ""))[1],
                elevate_fn=lambda n: (elevated.append(n), (True, ""))[1],
                input_fn=lambda _p: "n",
                printer=out.append,
            )
            self.assertFalse(renamed)
            self.assertEqual(elevated, [])
            self.assertEqual(direct, [])
            self.assertIsNone(load_original_pc_name(path))
            self.assertTrue(any("手動で変更する手順" in line for line in out))

    def test_maybe_prompt_pc_rename_consent_elevates_and_backs_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "orig.json"
            out: list[str] = []
            elevated: list[str] = []
            direct: list[str] = []

            renamed = maybe_prompt_pc_rename(
                backup_path=path,
                get_pc_name_fn=lambda: "DESKTOP-USER",
                admin_check=lambda: False,
                rename_fn=lambda n: (direct.append(n), (True, ""))[1],
                elevate_fn=lambda n: (elevated.append(n), (True, ""))[1],
                input_fn=lambda _p: "y",
                printer=out.append,
            )
            self.assertTrue(renamed)
            self.assertEqual(elevated, ["MG-win"])
            self.assertEqual(direct, [])
            self.assertEqual(
                load_original_pc_name(path),
                {"original_name": "DESKTOP-USER", "renamed_to": "MG-win"},
            )
            joined = "\n".join(out)
            self.assertIn("再起動", joined)
            self.assertIn("--restore-name", joined)

    def test_maybe_prompt_pc_rename_consent_admin_direct(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "orig.json"
            direct: list[str] = []
            elevated: list[str] = []

            renamed = maybe_prompt_pc_rename(
                backup_path=path,
                get_pc_name_fn=lambda: "PCさん",
                admin_check=lambda: True,
                rename_fn=lambda n: (direct.append(n), (True, ""))[1],
                elevate_fn=lambda n: (elevated.append(n), (True, ""))[1],
                input_fn=lambda _p: "yes",
                printer=lambda _m: None,
            )
            self.assertTrue(renamed)
            self.assertEqual(direct, ["MG-win"])
            self.assertEqual(elevated, [])

    def test_maybe_prompt_pc_rename_failure_rolls_back_backup_and_falls_back(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "orig.json"
            out: list[str] = []

            renamed = maybe_prompt_pc_rename(
                backup_path=path,
                get_pc_name_fn=lambda: "DESKTOP-USER",
                admin_check=lambda: False,
                elevate_fn=lambda _n: (False, "UAC 昇格がキャンセルされました。"),
                input_fn=lambda _p: "y",
                printer=out.append,
            )
            self.assertFalse(renamed)
            self.assertIsNone(load_original_pc_name(path))
            joined = "\n".join(out)
            self.assertIn("失敗", joined)
            self.assertIn("手動で変更する手順", joined)

    def test_apply_pc_name_direct(self) -> None:
        errs: list[str] = []
        outs: list[str] = []

        self.assertEqual(
            apply_pc_name_direct(
                "MG-win",
                admin_check=lambda: False,
                rename_fn=lambda _n: (True, ""),
                stdout=outs.append,
                stderr=errs.append,
            ),
            1,
        )
        self.assertTrue(any("管理者権限" in e for e in errs))

        self.assertEqual(
            apply_pc_name_direct(
                "MG-win",
                admin_check=lambda: True,
                rename_fn=lambda _n: (True, ""),
                stdout=outs.append,
                stderr=errs.append,
            ),
            0,
        )
        self.assertTrue(any("再起動" in o for o in outs))

        self.assertEqual(
            apply_pc_name_direct(
                "MG-win",
                admin_check=lambda: True,
                rename_fn=lambda _n: (False, "boom"),
                stdout=outs.append,
                stderr=errs.append,
            ),
            1,
        )

    def test_restore_flow_variants(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "orig.json"
            out: list[str] = []

            # Missing backup
            self.assertEqual(run_restore_pc_name_flow(backup_path=path, printer=out.append), 1)

            save_original_pc_name("DESKTOP-ORIG", "MG-win", path)

            # Declined -> backup kept, no call
            elevated: list[str] = []
            code = run_restore_pc_name_flow(
                backup_path=path,
                admin_check=lambda: False,
                elevate_fn=lambda n: (elevated.append(n), (True, ""))[1],
                input_fn=lambda _p: "n",
                printer=out.append,
            )
            self.assertEqual(code, 0)
            self.assertEqual(elevated, [])
            self.assertIsNotNone(load_original_pc_name(path))

            # Failure -> backup kept, manual guide printed
            out.clear()
            code = run_restore_pc_name_flow(
                backup_path=path,
                admin_check=lambda: False,
                elevate_fn=lambda _n: (False, "error=5"),
                input_fn=lambda _p: "y",
                printer=out.append,
            )
            self.assertEqual(code, 1)
            self.assertIsNotNone(load_original_pc_name(path))
            self.assertTrue(any("手動で元のPC名へ戻す手順" in line for line in out))

            # Success -> backup removed, reboot guidance printed
            out.clear()
            code = run_restore_pc_name_flow(
                backup_path=path,
                admin_check=lambda: False,
                elevate_fn=lambda n: (elevated.append(n), (True, ""))[1],
                input_fn=lambda _p: "y",
                printer=out.append,
            )
            self.assertEqual(code, 0)
            self.assertEqual(elevated, ["DESKTOP-ORIG"])
            self.assertIsNone(load_original_pc_name(path))
            self.assertTrue(any("再起動" in line for line in out))

    def test_maybe_prompt_restore_after_pairing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "orig.json"
            save_original_pc_name("DESKTOP-ORIG", "MG-win", path)
            out: list[str] = []

            # Decline keeps backup and prints command hint
            maybe_prompt_restore_after_pairing(
                backup_path=path,
                admin_check=lambda: True,
                rename_fn=lambda _n: (True, ""),
                input_fn=lambda _p: "n",
                printer=out.append,
            )
            self.assertIsNotNone(load_original_pc_name(path))
            self.assertTrue(any("--restore-name" in line for line in out))

            # Accept restores and deletes backup
            restored: list[str] = []
            maybe_prompt_restore_after_pairing(
                backup_path=path,
                admin_check=lambda: True,
                rename_fn=lambda n: (restored.append(n), (True, ""))[1],
                input_fn=lambda _p: "y",
                printer=out.append,
            )
            self.assertEqual(restored, ["DESKTOP-ORIG"])
            self.assertIsNone(load_original_pc_name(path))

    def test_cli_rename_flags(self) -> None:
        args = build_parser().parse_args([])
        self.assertFalse(args.restore_name)
        self.assertFalse(args.skip_rename_prompt)
        self.assertIsNone(args.apply_pc_name)

        args2 = build_parser().parse_args(["--restore-name"])
        self.assertTrue(args2.restore_name)

        args3 = build_parser().parse_args(["--skip-rename-prompt", "--apply-pc-name", "MG-win"])
        self.assertTrue(args3.skip_rename_prompt)
        self.assertEqual(args3.apply_pc_name, "MG-win")


if __name__ == "__main__":
    unittest.main()
