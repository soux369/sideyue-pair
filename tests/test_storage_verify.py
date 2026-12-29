"""Unit tests for storage (0600 permissions), `/fetch_vms` HTTP verification, and CLI checks."""

from __future__ import annotations

import http.server
import io
import json
import os
import stat
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from dive_yue_pair.cli import main as cli_main
from dive_yue_pair.protocol import MusePairingRecord
from dive_yue_pair.storage import read_sdk_token_file, save_pairing_record
from dive_yue_pair.verify import verify_fetch_vms


class _MockMuseAPIHandler(http.server.BaseHTTPRequestHandler):
    expected_token = "tok_valid_123"
    mode = "ok"

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        if self.path != "/fetch_vms":
            self.send_response(404)
            self.end_headers()
            return
        auth = self.headers.get("Authorization", "")
        api_ver = self.headers.get("X-API-Version", "")
        if auth != f"Bearer {self.expected_token}" or api_ver != "1.0.0":
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"error":"unauthorized"}')
            return
        if self.mode == "missing_vm_list":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"vm_list":[{"vm_id":"vm-1","is_default":true}]}')


class TestStorageAndVerify(unittest.TestCase):
    def test_save_pairing_record_permissions_0600(self) -> None:
        rec = MusePairingRecord(
            node_id="gadget-112233",
            access_token="acc",
            refresh_token="ref",
            sdk_token="mgst_12345678",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "sub" / "pairing.json"
            saved_path, restricted = save_pairing_record(rec, out_path)
            self.assertEqual(saved_path, out_path)
            self.assertTrue(restricted)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)
            data = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(data["node_id"], "gadget-112233")
            self.assertEqual(data["sdk_token"], "mgst_12345678")

    def test_read_sdk_token_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tok_file = Path(tmpdir) / "sdk.token"
            tok_file.write_text("mgst_abcdefghijk\n", encoding="utf-8")
            self.assertEqual(read_sdk_token_file(tok_file), "mgst_abcdefghijk")

            bad_file = Path(tmpdir) / "bad.token"
            bad_file.write_text("not_a_token", encoding="utf-8")
            with self.assertRaises(ValueError):
                read_sdk_token_file(bad_file)

    def test_verify_fetch_vms_mock_server(self) -> None:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockMuseAPIHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            good_rec = MusePairingRecord(
                node_id="gadget-112233",
                access_token="tok_valid_123",
                refresh_token="ref",
                api_url_v2="https://api.muse.ai",
            )
            _MockMuseAPIHandler.mode = "ok"
            res = verify_fetch_vms(good_rec, api_root_override=base)
            self.assertTrue(res.ok)
            self.assertEqual(res.status_code, 200)

            _MockMuseAPIHandler.mode = "missing_vm_list"
            res_missing = verify_fetch_vms(good_rec, api_root_override=base)
            self.assertFalse(res_missing.ok)
            self.assertEqual(res_missing.reason, "missing_vm_list")

            bad_tok_rec = MusePairingRecord(
                node_id="gadget-112233",
                access_token="tok_wrong_secret_xyz",
                refresh_token="ref",
                api_url_v2="https://api.muse.ai",
            )
            _MockMuseAPIHandler.mode = "ok"
            res_401 = verify_fetch_vms(bad_tok_rec, api_root_override=base)
            self.assertFalse(res_401.ok)
            self.assertEqual(res_401.status_code, 401)
            self.assertNotIn("tok_wrong_secret_xyz", res_401.reason)

            # Production path rejects non-Muse hosts without hitting network
            evil_rec = MusePairingRecord(
                node_id="gadget-112233",
                access_token="tok",
                refresh_token="ref",
                api_url_v2="https://evil.example",
            )
            res_evil = verify_fetch_vms(evil_rec)
            self.assertFalse(res_evil.ok)
            self.assertEqual(res_evil.reason, "invalid_host")
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_validation_never_echoes_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_tok = Path(tmpdir) / "bad.txt"
            bad_tok.write_text("secret_invalid_value_999", encoding="utf-8")
            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = cli_main(["--token-file", str(bad_tok)])
            self.assertEqual(code, 2)
            self.assertNotIn("secret_invalid_value_999", out.getvalue() + err.getvalue())


if __name__ == "__main__":
    unittest.main()
