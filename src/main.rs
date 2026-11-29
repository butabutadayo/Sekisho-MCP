mod web;

use aegis_mcp::{evaluate_line, logger::AuditLogger};
use std::{io, sync::Arc};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

const MAX_REQUEST_BYTES: usize = 64 * 1024;

#[tokio::main]
async fn main() -> io::Result<()> {
    let logger = AuditLogger::open("aegis-audit.jsonl")?;
    let state = web::AppState {
        logger: Arc::new(Mutex::new(logger)),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    let app = web::router(state.clone());

    process_stdin(state.clone());
    axum::serve(listener, app).await
}

fn process_stdin(state: web::AppState) {
    tokio::spawn(async move {
        if let Err(error) = process_stdin_requests(state).await {
            eprintln!("stdin request processing failed: {error}");
        }
    });
}

async fn process_stdin_requests(state: web::AppState) -> io::Result<()> {
    let stdin = tokio::io::stdin();
    let mut reader = BufReader::new(stdin);
    let mut stdout = tokio::io::stdout();
    let mut line = Vec::new();

    while let Some(oversized) = read_request_line(&mut reader, &mut line).await? {
        let response = {
            let mut logger = state.logger.lock().await;
            evaluate_line(&line, oversized, &mut logger)?
        };
        let mut output = serde_json::to_vec(&response)
            .map_err(|error| io::Error::new(io::ErrorKind::Other, error))?;
        output.push(b'\n');
        stdout.write_all(&output).await?;
        stdout.flush().await?;
    }
    Ok(())
}

async fn read_request_line<R>(reader: &mut R, line: &mut Vec<u8>) -> io::Result<Option<bool>>
where
    R: AsyncBufRead + Unpin,
{
    line.clear();
    let mut oversized = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if line.is_empty() && !oversized {
                Ok(None)
            } else {
                Ok(Some(oversized))
            };
        }

        let newline = available.iter().position(|byte| *byte == b'\n');
        let consumed = newline.map_or(available.len(), |index| index + 1);
        let content_length = newline.map_or(consumed, |index| index);
        if !oversized {
            let remaining = MAX_REQUEST_BYTES.saturating_sub(line.len());
            let to_copy = content_length.min(remaining);
            line.extend_from_slice(&available[..to_copy]);
            if to_copy < content_length {
                oversized = true;
                line.clear();
            }
        }
        reader.consume(consumed);
        if newline.is_some() {
            return Ok(Some(oversized));
        }
    }
}
