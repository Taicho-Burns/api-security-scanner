# API Security Scanner

A tool that checks a REST API for common security problems and suggests how
to fix them. It runs inside GitHub Actions and only scans your own API.

REST API のよくあるセキュリティ上の問題を自動で検査し、直し方を提案するツールです。
GitHub Actions の中で動き、自分の API だけを検査します。

> 個人開発 (personal development project) · 開発中 (work in progress)

---

## What it checks / 検査する項目

| Check / 項目 | What it looks for / 内容 |
|---|---|
| Authentication / 認証 | Protected data can be read without logging in / ログインなしで保護されたデータが見えないか |
| SQL injection / SQLインジェクション | Unusual input causes database errors (read-only checks) / おかしな入力でデータベースのエラーが出ないか（読み取りのみ） |
| Rate limiting / レート制限 | Many fast requests are not limited / 短時間の大量アクセスを制限しているか |
| Access control / アクセス制御 | One user can see another user's data / 他のユーザーのデータが見えないか |

Based on the OWASP API Security Top 10. Results are points to confirm, not
proven vulnerabilities.

OWASP API Security Top 10 を参考にしています。結果は「確認が必要な点」であり、
脆弱性と断定するものではありません。

---

## How it prevents misuse / 悪用を防ぐ仕組み

- The scan runs on the user's side (inside GitHub Actions), not on a shared server.
- In CI mode, it only scans `localhost` or private addresses. Public sites are refused.

- 検査は利用者側（GitHub Actions の中）で実行し、共有のサーバーからは行いません。
- CI モードでは localhost などにしか検査できず、公開されているサイトは拒否します。

---

## Quick start / 使い方

```bash
pip install -r requirements.txt

# Start the test API (it has problems on purpose), then scan it
python -m testapi.vulnerable_api &
python -m scanner.cli --target http://127.0.0.1:8000

# Run the tests
python -m pytest -q
```

To use it in your own repository, copy `examples/example-workflow.yml` to
`.github/workflows/` and change the two marked lines.

自分のリポジトリで使う場合は、`examples/example-workflow.yml` を
`.github/workflows/` にコピーし、印の付いた2行を変更してください。

---

## Status / 今後

The main version (CI mode) works. An extension for APIs that are already
published is still in development.

CI モードは動作します。公開済みの API 向けの拡張は開発中です。

---

## About AI use / AI活用について

I built this project with help from AI tools (Claude). I decided the design myself (CI mode first, then agent mode, and the rule that only the owner of an API can scan it) and checked that it works.

本プロジェクトのコードは、AIツール（Claude）を活用して作成しました。CIモードとエージェントモードの構成や、自分が管理していないAPIには使えない仕組みなどの設計方針は自分で決め、動作確認を行いました。

Not a replacement for a professional security assessment.
