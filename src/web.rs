use aegis_mcp::{evaluate_line, logger::AuditRecord, Response};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    response::Html,
    routing::{get, post},
    Json, Router,
};
use serde::Serialize;
use std::sync::Arc;
use tokio::sync::Mutex;

const MAX_REQUEST_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub logger: Arc<Mutex<aegis_mcp::logger::AuditLogger>>,
}

#[derive(Serialize)]
struct AuditSnapshot {
    chain_valid: bool,
    records: Vec<AuditRecord>,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/requests", post(submit_request))
        .route("/api/audit", get(audit_log))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES + 1))
        .with_state(state)
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn submit_request(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<Response>, (StatusCode, String)> {
    let oversized = body.len() > MAX_REQUEST_BYTES;
    let mut logger = state.logger.lock().await;
    evaluate_line(&body, oversized, &mut logger)
        .map(Json)
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to append audit record: {error}"),
            )
        })
}

async fn audit_log(State(state): State<AppState>) -> Json<AuditSnapshot> {
    let logger = state.logger.lock().await;
    Json(AuditSnapshot {
        chain_valid: logger.verify(),
        records: logger.records().to_vec(),
    })
}

const INDEX_HTML: &str = r#"<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>Aegis-MCP | Security Console</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #090d17;
      --panel: #111827;
      --panel-soft: #151e2f;
      --border: #263248;
      --text: #edf2fb;
      --muted: #8290a8;
      --cyan: #66e3d1;
      --green: #67e8a5;
      --red: #ff7185;
      --amber: #f5c46b;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      background: radial-gradient(ellipse at 18% 0%, #14253c 0, transparent 38%), var(--bg);
      color: var(--text);
      font: 14px/1.5 ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    button, input, select { font: inherit; }
    .shell { max-width: 1180px; margin: 0 auto; padding: 34px 26px 56px; }
    header { display: flex; align-items: center; justify-content: space-between; gap: 20px; margin-bottom: 30px; }
    .brand { display: flex; align-items: center; gap: 14px; }
    .mark { width: 42px; height: 42px; display: grid; place-items: center; border: 1px solid #326065; border-radius: 13px; color: var(--cyan); background: #10272d; font-size: 21px; }
    h1 { margin: 0; font-size: 18px; letter-spacing: .02em; }
    .subtitle, .muted { color: var(--muted); }
    .subtitle { margin-top: 2px; font-size: 12px; }
    .local { display: inline-flex; align-items: center; gap: 8px; padding: 7px 11px; color: #b6c5d8; background: #111a28; border: 1px solid var(--border); border-radius: 99px; font-size: 12px; }
    .dot { width: 7px; height: 7px; background: var(--green); border-radius: 50%; box-shadow: 0 0 12px #67e8a588; }
    .grid { display: grid; grid-template-columns: minmax(0, 1.15fr) minmax(320px, .85fr); gap: 18px; align-items: start; }
    .card { background: linear-gradient(145deg, #121b2a, #101725); border: 1px solid var(--border); border-radius: 16px; box-shadow: 0 16px 38px #00000020; }
    .card-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 19px 21px; border-bottom: 1px solid #222d40; }
    h2 { margin: 0; font-size: 14px; font-weight: 650; }
    .eyebrow { color: var(--muted); font-size: 11px; letter-spacing: .1em; text-transform: uppercase; }
    .card-body { padding: 21px; }
    label { display: block; margin-bottom: 8px; color: #bdc9dc; font-size: 12px; font-weight: 600; }
    .form-row { display: flex; gap: 10px; }
    select, input { min-width: 0; color: var(--text); background: #0c1320; border: 1px solid #2a3850; border-radius: 9px; outline: none; }
    select { padding: 11px 12px; }
    input { width: 100%; padding: 11px 13px; }
    select:focus, input:focus { border-color: #54bdae; box-shadow: 0 0 0 3px #54bdae20; }
    .primary, .sample { border: 0; border-radius: 9px; cursor: pointer; transition: transform .15s, filter .15s; }
    .primary:hover, .sample:hover { filter: brightness(1.12); transform: translateY(-1px); }
    .primary { padding: 0 19px; color: #071411; background: var(--cyan); font-weight: 750; white-space: nowrap; }
    .samples { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; }
    .sample { padding: 8px 11px; color: #b9c6d9; background: #192336; border: 1px solid #2b3a51; font-size: 11px; }
    .sample.attack { color: #ff9aa7; background: #2a1923; border-color: #59303c; }
    .hint { margin: 13px 0 0; color: var(--muted); font-size: 11px; }
    .result { min-height: 248px; display: grid; align-content: center; justify-items: center; padding: 25px; text-align: center; }
    .verdict { display: inline-flex; align-items: center; gap: 9px; margin-bottom: 12px; color: var(--muted); font-size: 12px; font-weight: 750; letter-spacing: .12em; }
    .verdict strong { padding: 5px 11px; border: 1px solid #344056; border-radius: 99px; color: #b8c5d8; background: #172033; font-size: 12px; letter-spacing: .04em; }
    .verdict.allow strong { color: var(--green); border-color: #27604a; background: #10271f; }
    .verdict.block strong { color: var(--red); border-color: #653441; background: #2a1720; }
    .result-reason { max-width: 440px; min-height: 22px; color: #c1ccdc; }
    .hash-wrap { width: 100%; margin-top: 21px; padding: 12px; border: 1px solid #263248; border-radius: 9px; background: #0b111c; text-align: left; }
    .hash-label { display: block; margin-bottom: 5px; color: var(--muted); font-size: 10px; text-transform: uppercase; letter-spacing: .1em; }
    .hash { display: block; color: #8eddd1; overflow-wrap: anywhere; font: 11px/1.6 ui-monospace, SFMono-Regular, Menlo, monospace; }
    .audit { grid-column: 1 / -1; }
    .chain { display: inline-flex; align-items: center; gap: 7px; font-size: 11px; }
    .chain.ok { color: var(--green); }
    .chain.fail { color: var(--red); }
    .records { max-height: 370px; overflow: auto; }
    .record { display: grid; grid-template-columns: 74px minmax(150px, 1fr) minmax(180px, 1.3fr) 100px; gap: 14px; align-items: center; padding: 13px 20px; border-bottom: 1px solid #202b3d; }
    .record:last-child { border-bottom: 0; }
    .seq { color: var(--muted); font: 11px ui-monospace, monospace; }
    .decision { width: fit-content; padding: 3px 8px; border-radius: 99px; font-size: 10px; font-weight: 800; letter-spacing: .04em; }
    .decision.allow { color: var(--green); background: #10271f; }
    .decision.block { color: var(--red); background: #2a1720; }
    .request-text { overflow: hidden; color: #b9c6d9; font: 11px ui-monospace, monospace; text-overflow: ellipsis; white-space: nowrap; }
    .record-hash { overflow: hidden; color: #72839c; font: 10px ui-monospace, monospace; text-overflow: ellipsis; white-space: nowrap; }
    .empty { padding: 36px 20px; color: var(--muted); text-align: center; }
    .error { color: var(--red); }
    footer { display: flex; justify-content: space-between; gap: 12px; margin-top: 18px; color: #64728a; font-size: 10px; }
    @media (max-width: 760px) {
      .shell { padding: 22px 14px 40px; }
      .grid { grid-template-columns: 1fr; }
      .audit { grid-column: auto; }
      .record { grid-template-columns: 55px 72px minmax(100px, 1fr); gap: 9px; padding: 12px; }
      .record-hash { display: none; }
      header { align-items: flex-start; }
      .local { font-size: 10px; }
    }
  </style>
</head>
<body>
  <main class="shell">
    <header>
      <div class="brand">
        <div class="mark" aria-hidden="true">⌁</div>
        <div><h1>AEGIS <span style="color:#67e8d1">/</span> MCP</h1><div class="subtitle">ローカル・リクエストセキュリティコンソール</div></div>
      </div>
      <div class="local"><span class="dot"></span> LOCAL ONLY · 127.0.0.1</div>
    </header>
    <section class="grid">
      <article class="card">
        <div class="card-head"><div><div class="eyebrow">Request inspector</div><h2 style="margin-top:4px">リクエストを検査</h2></div><span class="eyebrow">ENGINE · AEGIS</span></div>
        <div class="card-body">
          <form id="request-form">
            <label for="request-value">エージェントのリクエスト</label>
            <div class="form-row">
              <select id="request-type" aria-label="リクエスト種別"><option value="command">コマンド</option><option value="path">ファイルパス</option></select>
              <input id="request-value" autocomplete="off" placeholder="例: git status" required>
              <button class="primary" type="submit">検査する →</button>
            </div>
          </form>
          <div class="samples">
            <button class="sample" id="normal">✓ 正常リクエスト</button>
            <button class="sample attack" id="traversal">⚠ 攻撃テスト · ../</button>
            <button class="sample attack" id="destructive">⚠ 攻撃テスト · rm -rf</button>
          </div>
          <p class="hint">入力は実行されず、ポリシー判定と監査記録のみ行われます。</p>
        </div>
      </article>
      <article class="card">
        <div class="card-head"><div><div class="eyebrow">Latest decision</div><h2 style="margin-top:4px">判定結果</h2></div><span class="eyebrow" id="result-time">待機中</span></div>
        <div class="result" aria-live="polite">
          <div id="verdict" class="verdict"><span>DECISION</span><strong id="decision">—</strong></div>
          <div id="reason" class="result-reason">リクエストを入力して検査してください。</div>
          <div class="hash-wrap"><span class="hash-label">Audit SHA-256</span><code id="hash" class="hash">—</code></div>
        </div>
      </article>
      <article class="card audit">
        <div class="card-head">
          <div><div class="eyebrow">Tamper-evident record</div><h2 style="margin-top:4px">監査ログ · aegis-audit.jsonl</h2></div>
          <span id="chain-status" class="chain"><span class="dot"></span> 検証中</span>
        </div>
        <div id="records" class="records"><div class="empty">監査ログを読み込み中…</div></div>
      </article>
    </section>
    <footer><span>Aegis-MCP · リクエストを実行しない安全な検査モード</span><span id="updated">更新待ち</span></footer>
  </main>
  <script>
    const form = document.getElementById('request-form');
    const input = document.getElementById('request-value');
    const type = document.getElementById('request-type');
    const recordsNode = document.getElementById('records');
    const escapeText = value => String(value ?? '');

    async function refreshAudit() {
      try {
        const response = await fetch('/api/audit');
        if (!response.ok) throw new Error(`監査ログ取得エラー (${response.status})`);
        const audit = await response.json();
        const status = document.getElementById('chain-status');
        status.className = `chain ${audit.chain_valid ? 'ok' : 'fail'}`;
        status.textContent = audit.chain_valid ? '● チェーン整合性 OK' : '● チェーン不整合';
        const records = [...audit.records].reverse();
        recordsNode.replaceChildren();
        if (!records.length) {
          const empty = document.createElement('div');
          empty.className = 'empty';
          empty.textContent = '監査ログはまだありません。リクエストを検査するとここに表示されます。';
          recordsNode.append(empty);
        } else {
          for (const record of records) {
            const row = document.createElement('div');
            row.className = 'record';
            const sequence = document.createElement('span');
            sequence.className = 'seq';
            sequence.textContent = `#${record.sequence}`;
            const decision = document.createElement('span');
            decision.className = `decision ${record.decision}`;
            decision.textContent = record.decision.toUpperCase();
            const request = document.createElement('span');
            request.className = 'request-text';
            request.textContent = escapeText(JSON.stringify(record.request));
            request.title = request.textContent;
            const hash = document.createElement('code');
            hash.className = 'record-hash';
            hash.textContent = escapeText(record.hash);
            row.append(sequence, decision, request, hash);
            recordsNode.append(row);
          }
        }
        document.getElementById('updated').textContent = `最終更新 ${new Date().toLocaleTimeString('ja-JP')}`;
      } catch (error) {
        recordsNode.innerHTML = '';
        const message = document.createElement('div');
        message.className = 'empty error';
        message.textContent = error.message;
        recordsNode.append(message);
        const status = document.getElementById('chain-status');
        status.className = 'chain fail';
        status.textContent = '● 接続エラー';
      }
    }

    async function inspectRequest(value, requestType) {
      input.value = value;
      type.value = requestType;
      document.getElementById('reason').textContent = '判定中…';
      try {
        const payload = { [requestType]: value };
        const response = await fetch('/api/requests', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        if (!response.ok) throw new Error(`判定エラー (${response.status})`);
        const result = await response.json();
        const decision = result.decision.toUpperCase();
        document.getElementById('decision').textContent = decision;
        document.getElementById('verdict').className = `verdict ${result.decision}`;
        document.getElementById('reason').textContent = result.reason || (decision === 'ALLOW' ? 'ポリシーにより許可されました。' : 'リクエストは拒否されました。');
        document.getElementById('hash').textContent = result.audit_hash;
        document.getElementById('result-time').textContent = new Date().toLocaleTimeString('ja-JP');
        await refreshAudit();
      } catch (error) {
        document.getElementById('decision').textContent = 'ERROR';
        document.getElementById('verdict').className = 'verdict block';
        document.getElementById('reason').textContent = error.message;
      }
    }

    form.addEventListener('submit', event => {
      event.preventDefault();
      if (input.value.trim()) inspectRequest(input.value, type.value);
    });
    document.getElementById('normal').addEventListener('click', () => inspectRequest('git status', 'command'));
    document.getElementById('traversal').addEventListener('click', () => inspectRequest('../../etc/passwd', 'path'));
    document.getElementById('destructive').addEventListener('click', () => inspectRequest('rm -rf /tmp/aegis-demo', 'command'));
    refreshAudit();
    setInterval(refreshAudit, 3000);
  </script>
</body>
</html>"#;
