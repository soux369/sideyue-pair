"""PyInstaller entry point: double-click friendly (keeps window open on error)."""
import sys
import traceback

from dive_yue_pair.cli import main

if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        traceback.print_exc()
        code = 1
    if code != 0:
        try:
            input("エラーが発生しました。Enterを押すと閉じます: ")
        except (EOFError, KeyboardInterrupt):
            pass
    sys.exit(code)
