# Sekisho-MCP (Aegis-MCP) 🛡️

> **🚧 Alpha Release / アルファ版公開中**  
> This is an early alpha prototype. Feedback, bug reports, and pull requests are very welcome! Please open an [Issue](../../issues) to share your thoughts.  
> 現在公開しているのは初期テスト版（アルファ版）です。プログラムの改造、バグ報告、改善アイデアなどは **[Issues](../../issues)** からいつでも大歓迎です！

---

## 日本語概要 (Overview in Japanese)

**Sekisho-MCP** は、AIエージェント（Claude Desktop など）がパソコン内の重要なファイルを勝手に削除・変更するのを防ぐ、ローカル完結型のセキュリティ・ガード（「関所」）です。  
外部のサーバーやインターネットには一切通信せず、**あなたのPC・Macの中（`localhost`）だけで安全に動作**します。

### 主な機能
* **Web管理ダッシュボード (`http://127.0.0.1:3000`)**：ブラウザから操作履歴（監査ログ）の確認や、安全ルールの変更ができます。
* **動的ポリシー設定 (`sekisho_policy.json`)**：
  * **ブロックゾーン (`blocked_paths`)**：AIに絶対に触らせたくないファイル・フォルダを遮断します。
  * **セーフゾーン (`safe_paths`)**：AIが自由に作業してよい安全なフォルダを指定します。
* **改ざん検知付き監査ログ (`aegis-audit.jsonl`)**：すべてのリクエストと判定結果をハッシュチェーン形式で安全に記録します。

### クイックスタート
1. ターミナルで `cargo run` を実行して起動します。
2. ブラウザで `http://127.0.0.1:3000` を開くと管理画面が表示されます。

---

## English Specification

Local-only Rust prototype that validates JSON Lines tool requests and returns allow/block decisions. It does not execute tools or make outbound network connections.

Run with `cargo run`. The local dashboard is available at `http://127.0.0.1:3000`. Requests can be inspected in the browser and the audit chain is shown live. The server binds only to localhost; it does not execute submitted commands.

The stdin JSON Lines interface remains available. Each input line must be a JSON object with either `{"id":"...","command":"..."}` or `{"id":"...","path":"..."}`. Responses are written as JSON Lines and include the audit-chain hash. Audit records are appended to `aegis-audit.jsonl`; startup fails if the existing chain is invalid. The dashboard submits to the same guard and appends to the same audit log.

The dashboard also reads and updates `sekisho_policy.json` through `GET /api/policy` and `PUT /api/policy`. The file is loaded on startup; when it does not exist, both zones default to empty. Example:

```json
{
  "blocked_paths": ["/workspace/.env", "/workspace/private"],
  "safe_paths": ["/workspace/src", "/workspace/tests"]
}
```
Blocked zones take precedence. When safe_paths is non-empty, path requests must fall within one of those zones; an empty safe-zone list leaves the existing baseline path behavior unchanged. Commands keep the baseline checks and are additionally blocked if a command argument references a blocked path. Policy updates are validated, atomically saved, and applied to subsequent requests.

Run cargo test to exercise the guard, malformed
-input handling, and audit-chain integrity checks.
