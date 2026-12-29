"""QR display for pairing JSON: local HTML page, opened in the default browser.

Security design (distribution build):
- The pairing JSON is never written to a permanent file in QR mode.
- The QR page is a temp HTML file with an inline SVG; it is deleted as soon
  as the user confirms the scan (Enter) or the wait times out.
- Nothing is sent over the network; the page is file:// only.
"""

from __future__ import annotations

import os
import tempfile
import webbrowser
from pathlib import Path

import segno

_PAGE = """<!DOCTYPE html>
<html lang="ja">
<head><meta charset="utf-8">
<title>Side Yue ペアリングQR</title>
<style>
body {{ font-family: sans-serif; text-align: center; margin: 2em; color: #222; }}
.qr {{ width: min(92vmin, 900px); margin: 1em auto; background:#fff; padding:16px; }}
.qr svg {{ width: 100%; height: auto; aspect-ratio: 1 / 1; display:block; shape-rendering: crispEdges; }}
.warn {{ color: #a33; font-weight: bold; }}
</style></head>
<body>
<h1>Side Yue ペアリングQR</h1>
<p>iPhoneのSide Yueアプリで、このQRコードを読み取ってください。</p>
<div class="qr">{svg}</div>
<p class="warn">このQRにはペアリング情報が含まれます。他人に見せたり、スクリーンショットを共有したりしないでください。</p>
<p>読み取りが終わったら、このタブを閉じて、ツールの画面でEnterを押してください（QRページは自動で削除されます）。</p>
</body></html>
"""


def make_qr_svg(payload: str) -> str:
    """Return an inline SVG string encoding payload (pairing JSON text)."""
    qr = segno.make(payload, error="l", boost_error=False)
    import io

    buf = io.BytesIO()
    qr.save(buf, kind="svg", scale=10, border=4, xmldecl=False, svgns=True)
    svg = buf.getvalue().decode("utf-8")
    # segno SVG has width/height but no viewBox; CSS width:100% then
    # stretches it vertically in browsers. Add viewBox to keep square.
    import re
    m = re.search(r'width="(\d+)" height="(\d+)"', svg)
    if m and "viewBox" not in svg:
        svg = svg.replace(m.group(0), f'{m.group(0)} viewBox="0 0 {m.group(1)} {m.group(2)}"', 1)
    return svg


def show_pairing_qr(payload: str, *, wait_for_enter: bool = True,
                    opener=webbrowser.open, input_fn=input) -> Path:
    """Write a temp QR page, open it, wait, then delete it. Returns the path used."""
    svg = make_qr_svg(payload)
    page = _PAGE.format(svg=svg)
    fd, name = tempfile.mkstemp(prefix="sideyue-pair-qr-", suffix=".html")
    path = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(page)
        opener(path.as_uri())
        print("QRコードをブラウザに表示しました。Side Yueアプリで読み取ってください。")
        if wait_for_enter:
            try:
                input_fn("読み取りが終わったらEnterを押してください（QRページを削除します）: ")
            except (EOFError, KeyboardInterrupt):
                pass
    finally:
        try:
            path.unlink()
        except OSError:
            pass
    return path
