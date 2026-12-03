# API Security Scanner（API セキュリティスキャナー）

[![self-test](https://github.com/Taicho-Burns/api-security-scanner/actions/workflows/self-test.yml/badge.svg)](https://github.com/Taicho-Burns/api-security-scanner/actions/workflows/self-test.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

[English](README.md) · **日本語**

`git push` のたびに REST API の代表的な 4 つのセキュリティ上の弱点を自動で検査し、
直し方まで表示する Web サービスです。**自分が管理していない API には使えない設計**に
なっており、スキャンは必ず API の所有者側で実行され、プラットフォームのサーバーからは
一切スキャンしません。

個人開発の学習プロジェクトです。検査結果は「確認が必要な指摘」であり、専門家による
脆弱性診断の代わりになるものではありません。

![ダッシュボード](docs/images/dashboard-overview.png)

---

## 検査項目

| 検査 | OWASP の分類 | 方法 |
|---|---|---|
| 認証 | API2:2023 Broken Authentication | ログインが必要なエンドポイントに、認証情報なしでアクセスする |
| SQL インジェクション | A05:2025 Injection | **データを変更しない** 3 種類の検査用入力を送り、DB エラーの漏えいと、条件の真偽による応答の差を調べる |
| オブジェクト単位のアクセス制御（BOLA/IDOR） | API1:2023 Broken Object Level Authorization | テストユーザー A のトークンで、ユーザー B のデータを要求する |
| レート制限 | API4:2023 Unrestricted Resource Consumption | 短時間に少数のリクエスト（上限 100）を送り、HTTP 429 が返るか調べる |
| OpenAPI 文書（静的検査） | A01 / A04:2025 | セキュリティ定義の漏れ、HTTP（非暗号化）のサーバー URL。通信は一切しない |

各指摘には、重要度（high / medium / low / pass / info）、確信度、根拠
（ステータスコードや応答の一部）、具体的な修正方法が付きます。

## 2 つの実行方式

```mermaid
flowchart LR
  subgraph P1["フェーズ1・CI モード（メイン）"]
    dev[開発者] -- git push --> gh[GitHub]
    gh -- 起動 --> runner
    subgraph runner[GitHub Actions ランナー]
      api1[localhost 上の API] <-- 4 つの検査 --> sc[スキャナー]
    end
  end
  subgraph P2["フェーズ2・エージェントモード"]
    agent[所有者のマシン上のエージェント] -- スキャン --> api2[所有者の公開中の API]
  end
  sc -- 結果 --> platform[(プラットフォーム: ダッシュボード + DB)]
  agent -- HTTPS でジョブを問い合わせ --> platform
  platform -. DNS TXT の確認 .-> dns[(DNS)]
```

**フェーズ1・CI モード：** スキャナーは GitHub Action として動きます。push のたびに、
一時的な CI ランナーの中で API を `localhost` で起動し、そのコピーを検査します。
重大な指摘があるとジョブが失敗し、プルリクエストに ❌ が付きます。スキャンの通信は
ランナーの外に出ません。

**フェーズ2・エージェントモード：** すでに公開している API 向けです。DNS TXT レコードで
ドメインを管理していることを証明し（Let's Encrypt の DNS-01 と同じ考え方）、自分のマシンで
小さなエージェントを動かします。エージェントは HTTPS でプラットフォームにジョブを問い合わせ、
自分のネットワークからスキャンします。プラットフォームはスキャンのたびに TXT レコードを
再確認します。

![エージェントモード](docs/images/agent-mode.png)

## 安全に公開するための設計

- **ターゲットガード：** 1 つ目のリクエストを送る前に、DNS で確認済みでない公開ホストは
  すべて拒否します。ホスト名は名前解決して判定するため、内部アドレスを指す公開名にも
  正しく対応します（`scanner/guard.py`）。
- **プラットフォームはスキャンしない：** ジョブの発行と結果の保存だけを行い、結果は
  localhost／内部ネットワーク、または確認済みドメインのものしか保存しません。
- **データを壊さない検査：** GET リクエストと読み取り専用の検査用入力のみ。スキャンごとの
  リクエスト数上限があり、リダイレクトは追いません（他のサーバーへ誘導されないため）。
- **プラットフォームの防御：** パスワードは scrypt でハッシュ化、トークンとキーは SHA-256 の
  ハッシュだけを保存し表示は 1 回のみ、ログイン試行の制限、JSON 以外の書き込み拒否と
  SameSite Cookie による CSRF 対策、セキュリティヘッダー（CSP など）、全操作の監査ログ。
- **GitHub Action の防御：** 入力値は環境変数経由でのみシェルに渡し、`${{ }}` で直接
  埋め込まないことで、コマンドインジェクションを防いでいます。

## クイックスタート：ワンクリックのデモ

Python 3.10 以上が必要です。

1. プロジェクトをダウンロードして（GitHub の **Code → Download ZIP**、または `git clone`）展開します。
2. **Windows：** **`start-demo.bat`** をダブルクリックします。**macOS／Linux：** プロジェクトのフォルダで
   `python -m demo` を実行します。初回は必要な Python パッケージを自動でインストールします。
3. ブラウザがログイン済みの状態でダッシュボードを開き、最初の 2 回のスキャン結果が表示されます。
   **Scan the vulnerable API** や **Scan the secure API** を押すか、**Agent mode** タブを試してください。

デモのウィンドウを閉じる（または Ctrl+C を押す）とすべて停止します。デモのデータは一時的なもので、
停止すると削除されます。

デモのウィンドウは、2 つのデモ API、ダッシュボード、エージェントを 1 つのプロセスで起動し、
状況を表示します。

```
Starting...
  Vulnerable demo API ... http://127.0.0.1:8000
  Secure demo API ....... http://127.0.0.1:8001
  Dashboard ............. http://127.0.0.1:5000
  Demo account and project created
  First scans (CI mode with the OpenAPI file check, as GitHub Actions would run them):
    http://127.0.0.1:8000  ->  FAILED   3 high, 4 medium, 0 low, 0 passed
    http://127.0.0.1:8001  ->  PASSED   0 high, 0 medium, 0 low, 5 passed
  Demo agent running: it scans whatever you queue on the dashboard
```

デモモードでも安全のための設計は変わりません。プラットフォームは引き続き一切スキャンせず、
スキャンは通常のエージェントのコードがデモのウィンドウの中で実行します。デモ専用の機能
（1 回だけ使えるログインリンクと、ドメイン確認用の **DNS レコードの模擬** ボタン）は、デモが
プラットフォームを起動したときにだけ存在し、デモは 127.0.0.1 でのみ待ち受けます。

### 各部分を手動で動かす

CI モードの処理を 1 ステップずつ実行する方法です（サーバーごとに PowerShell のウィンドウを 1 つ使います）。

```powershell
python -m pip install -r requirements.txt
python -m demo_apis.vulnerable_api      # ウィンドウ 1：http://127.0.0.1:8000
python -m demo_apis.secure_api          # ウィンドウ 2：http://127.0.0.1:8001

# ウィンドウ 3：スキャン
python -m scanner --config demo_apis/apiscan.yml --openapi demo_apis/openapi_vulnerable.json
python -m scanner --config demo_apis/apiscan.yml --target http://127.0.0.1:8001 --openapi demo_apis/openapi_secure.json
```

1 回目は high 3 件・medium 4 件を報告し、終了コード 1（ビルド失敗）になります。
2 回目は終了コード 0 で合格します。`python -m scanner --target https://example.com` は
終了コード 2 で拒否されます。安全な API を続けてスキャンするときは約 10 秒待ってください。
検査対象の 1 つであるレート制限が、まだ前回のスキャンを数えているためです。

ダッシュボードだけを動かす場合は `python -m server` を実行し、http://127.0.0.1:5000 を開きます。
アカウントを作成し（メールサーバーがない場合は自動で確認済みになります）、プロジェクトを作ると
表示されるトークンで結果を送信できます。

```powershell
$env:SCANNER_TOKEN="scn_..."
python -m scanner --config demo_apis/apiscan.yml --platform http://127.0.0.1:5000
```

macOS／Linux では `$env:...` の代わりに `export SCANNER_TOKEN=scn_...` を使います。
Docker の場合は `docker compose up --build`（プラットフォーム＋PostgreSQL）です。

## 自分のリポジトリで使う

1. [`demo_apis/apiscan.yml`](demo_apis/apiscan.yml) を `apiscan.yml` としてコピーし、
   パスを自分の API のエンドポイントに変更します。
2. [`examples/example-workflow.yml`](examples/example-workflow.yml) を
   `.github/workflows/api-security.yml` としてコピーし、API を起動する行を変更します。
3. 任意：シークレット `API_SCANNER_TOKEN`（ダッシュボードへの送信用）と
   `SCANNER_USER_A_TOKEN`（アクセス制御の検査用のテストユーザーのトークン）を追加します。

`apiscan.yml` にないエンドポイントは、OpenAPI ファイルを渡すとそこから自動で見つけます。
検査対象がない検査は `info: skipped` になり、1 つも検査を実行できなかった場合
（API が起動していないなど）は、合格扱いにせず終了コード 2 になります。

## ドキュメント

- **技術説明書（Word）：** [日本語](docs/API_Security_Scanner_How_It_Works_JA.docx) ·
  [English](docs/API_Security_Scanner_How_It_Works_EN.docx)。システム構成、各検査の判定方法、
  プラットフォームのセキュリティ対策、エージェントモード、テスト、既知の限界を説明しています。
- **インタラクティブな図：** [`docs/how-it-works-diagram.html`](docs/how-it-works-diagram.html)。
  ダウンロードしてブラウザで開きます。各シナリオを 1 ステップずつ動きで示し、各ステップを
  処理するファイル名を表示します。英語と日本語を切り替えられます。
- **図の画像：** CI モード（[JA](docs/images/diagram-ci-ja.png) · [EN](docs/images/diagram-ci-en.png)）、
  エージェントモード（[JA](docs/images/diagram-agent-ja.png) · [EN](docs/images/diagram-agent-en.png)）。

## ディレクトリ構成

```
scanner/        スキャンエンジン：設定、ターゲットガード、HTTP クライアント、4 つの検査、OpenAPI 検査、レポート、CLI
action/         GitHub Action（composite）
server/         プラットフォーム：Flask API（認証、プロジェクト、エージェントモード、スキャナー用、デモ専用）＋ダッシュボード
web/            ダッシュボードのソース（React + Recharts）。server/static/app.js にビルド
agent/          フェーズ2 のエージェント：ジョブを取得し、ローカルでスキャンし、結果を送信
demo/           ワンコマンドのデモ（python -m demo）。Windows では start-demo.bat で起動
demo_apis/      脆弱なデモ API、修正済みの API、それぞれの OpenAPI ファイルとスキャン設定
tests/          99 個のテスト：単体、プラットフォーム、エージェントモード、デモ、実際の HTTP での結合テスト
docs/           スクリーンショットと設計資料（英語／日本語）
```

## 開発

```powershell
python -m pytest -q                      # 99 テスト、約 10 秒
python -m pip install pyflakes; python -m pyflakes scanner server agent demo_apis demo tests
cd web; npm install; npm run build       # ダッシュボードのソースを変更したときだけ必要
```

[`self-test`](.github/workflows/self-test.yml) ワークフローは push のたびに実行されます。
テストを実行し、Action が脆弱な API を不合格・安全な API を合格にすること、公開ホストを
拒否すること、2 つの Docker イメージがビルド・起動できることを確認します。

## 既知の限界

- 4 つの検査は代表的な問題を対象にしたもので、すべてではありません。合格は
  「この検査では見つからなかった」という意味で、「API が安全」という意味ではありません。
- スキャナーとエージェントは利用者側で動くため、改造することは可能です。これは
  OWASP ZAP などの無料ツールと同じで、通信には改造した本人の IP が使われます。
  また、プラットフォームは未確認の対象について結果の保存やジョブの作成を拒否します。
  スキャンの途中で DNS の応答を変える（DNS リバインディング）といった手口も同様で、
  ターゲットガードが防ぐのは間違いや安易な悪用であり、自分のマシンで意図的に行う人ではありません。
- ログイン試行の制限はサーバープロセスごとのメモリに保持しています。複数サーバー構成では
  Redis やデータベースに保持する必要があります。

## AI活用について

本プロジェクトのコードは、AIツール（Claude）を活用して作成しました。CIモードとエージェントモードの構成や、自分が管理していないAPIには使えない仕組みなどの設計方針は自分で決め、動作確認を行いました。

## ライセンス

[MIT](LICENSE)
