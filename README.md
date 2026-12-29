# Side Yue Pair (Windows)

[Side Yue](https://sideyue.yuechan.moe/) を、基板なしで自分の Muse とペアリングするための Windows 用ツールです。
配布ページ: https://sideyue.yuechan.moe/pair

Windows PC（Bluetooth LE 対応）を Muse 公式アプリ（iPhone）からコミュニティデバイスとしてペアリングし、
ペアリング情報を QR コードで表示します。Side Yue アプリで QR を読み取ると連携完了です。ペアリングは初回1回だけです。

このリポジトリは、配布している `sideyue-pair.exe` のソースコードを公開し、
「何をしているツールか」を誰でも確認できるようにするためのものです。

## セキュリティ設計

- **SDK トークン（`mgst_...`）は保存しません。** 起動時に貼り付けてもらうか `--token-file` で読み込むだけで、
  画面・ログにも出力しません。
- **ペアリング情報は PC に残しません（既定）。** QR コードは一時 HTML ファイルとしてブラウザに表示され、
  読み取り後に Enter を押すと自動で削除されます。ファイル保存は `--save-file` を付けたときだけです。
- **外部送信は Muse 公式 API の検証（`/fetch_vms`）だけです。** それ以外のネットワーク通信はありません。
  QR ページは `file://` のローカル表示のみです。
- ペアリング自体は Muse Community Pairing v5（P-256 ECDH + HKDF-SHA256 + AES-256-GCM）です。

## exe の検証

配布ページの `sideyue-pair.exe` は、このリポジトリのコードから PyInstaller でビルドしています。

- SHA-256: `d183ff4ea47601d781864729d7ff83f7b0848fe13b63419d53039b70b683fce4`
- 自分でビルドする場合（Windows / Python 3.11+）:

```powershell
powershell -ExecutionPolicy Bypass -File build-exe.ps1
# dist\sideyue-pair.exe が生成されます
```

PyInstaller のビルドは環境によりバイナリが完全一致しない場合があります。
不安な場合は、ソースから直接実行してください（下記）。

## ソースから実行

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m dive_yue_pair
```

起動すると SDK トークンの貼り付けを求められます。取得先: https://gadgets.muse.ai

主なオプション:

| オプション | 説明 |
|---|---|
| `--token-file <path>` | トークンをファイルから読む |
| `--no-qr` | QR を出さず、ペアリング JSON をファイルに保存する（従来動作） |
| `--save-file` | QR 表示に加えて JSON ファイルも保存する |
| `--copy-clipboard` | ペアリング JSON をクリップボードにコピーする |

## 使い方

1. PC の Bluetooth をオンにしてツールを起動し、SDK トークンを貼り付けます。
2. iPhone の Muse アプリで「設定 → デバイス → 開発者モード → コミュニティデバイスを許可」をオンにし、
   「デバイス追加」からこの PC（`MG-win` または PC 名）を選びます。
   Wi-Fi を聞かれたら「Use current connection」をタップします（パスワード不要）。
3. PC のブラウザに QR コードが表示されたら、Side Yue アプリで読み取ります。
4. 読み取り後、ツールの画面で Enter を押すと QR ページが削除されます。

## 技術メモ

- Windows の BLE ペリフェラル（GATT サーバー＋アドバタイズ）には PyWinRT（`winrt-*`）を使っています。
- Windows WinRT の仕様上、BLE アドバタイズ名は PC の Bluetooth デバイス名になる場合があります。
  iPhone 側はサービス UUID で検出するため、一覧には `MG-win` または PC 名で表示されます。
- テスト: `python -m pytest tests -q`（28件）

## ライセンス

Apache License 2.0（[LICENSE](LICENSE)）

Side Yue 本体とは別リポジトリです。本ツールは Muse の公式ツールではありません。

## リンク

- Side Yue公式サイト: https://sideyue.yuechan.moe/
- セットアップガイド（動画付き）: https://sideyue.yuechan.moe/guide.html
- App Store: https://apps.apple.com/jp/app/side-yue/id6850306166
- 基板ファームウェア: https://github.com/soux369/sideyue-firmware
- PCペアリングツール: https://github.com/soux369/sideyue-pair
- X記事「Side Yue セットアップガイド」: https://x.com/mono0261_app/status/2137904382335418616
