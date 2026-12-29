"""QR display + CLI default tests (distribution build)."""
import os

from dive_yue_pair.cli import build_parser
from dive_yue_pair.qr import make_qr_svg, show_pairing_qr

PAYLOAD = '{"node_id":"n1","access_token":"a","refresh_token":"r"}'


def test_qr_svg_contains_svg():
    svg = make_qr_svg(PAYLOAD)
    assert "<svg" in svg


def test_show_pairing_qr_deletes_temp_file():
    opened = []
    path = show_pairing_qr(PAYLOAD, opener=lambda uri: opened.append(uri),
                           input_fn=lambda prompt="": "")
    assert opened and opened[0].startswith("file://")
    assert not os.path.exists(path)


def test_cli_defaults_qr_on_token_optional():
    args = build_parser().parse_args([])
    assert args.qr is True
    assert args.token_file is None
    assert args.save_file is False


def test_cli_no_qr():
    args = build_parser().parse_args(["--no-qr", "--token-file", "t.txt"])
    assert args.qr is False
    assert args.token_file == "t.txt"
