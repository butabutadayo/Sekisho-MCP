# Aegis-MCP

Local-only Rust prototype that validates JSON Lines tool requests and returns
allow/block decisions. It does not execute tools or make outbound network
connections.

Run with `cargo run`. The local dashboard is available at
`http://127.0.0.1:3000`. Requests can be inspected in the browser and the
audit chain is shown live. The server binds only to localhost; it does not
execute submitted commands.

The stdin JSON Lines interface remains available. Each input line must be a
JSON object with either
`{"id":"...","command":"..."}` or `{"id":"...","path":"..."}`. Responses are
written as JSON Lines and include the audit-chain hash. Audit records are
appended to `aegis-audit.jsonl`; startup fails if the existing chain is invalid.
The dashboard submits to the same guard and appends to the same audit log.
Run `cargo test` to exercise the guard, malformed-input handling, and
audit-chain integrity checks.