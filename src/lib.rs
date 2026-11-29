pub mod guard;
pub mod logger;

use guard::Verdict;
use logger::AuditLogger;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)]
    pub id: Option<Value>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Block,
}

#[derive(Debug, Clone, Serialize)]
pub struct Response {
    pub id: Option<Value>,
    pub decision: Decision,
    pub reason: Option<String>,
    pub audit_hash: String,
}

pub fn evaluate_line(
    line: &[u8],
    oversized: bool,
    logger: &mut AuditLogger,
) -> io::Result<Response> {
    let parsed = if oversized {
        Err("request exceeds the 65536-byte limit".to_owned())
    } else {
        std::str::from_utf8(line)
            .map_err(|_| "request is not valid UTF-8".to_owned())
            .and_then(|text| {
                serde_json::from_str::<Value>(text)
                    .map_err(|_| "request is not valid JSON".to_owned())
            })
    };

    let (audit_request, request, parse_error) = match parsed {
        Ok(value) => match serde_json::from_value::<Request>(value.clone()) {
            Ok(request) => (value, Some(request), None),
            Err(_) => (
                value,
                None,
                Some("request has an invalid shape or field type".to_owned()),
            ),
        },
        Err(error) => {
            let logged = if oversized {
                Value::String("<oversized request>".to_owned())
            } else {
                Value::String(String::from_utf8_lossy(line).into_owned())
            };
            (logged, None, Some(error))
        }
    };

    let id = request.as_ref().and_then(|request| request.id.clone());
    let verdict = match (request.as_ref(), parse_error.as_ref()) {
        (Some(request), None) => guard::inspect(request),
        (_, Some(error)) => Verdict::Block(error.clone()),
        _ => Verdict::Block("invalid request".to_owned()),
    };
    let decision = match &verdict {
        Verdict::Allow => Decision::Allow,
        Verdict::Block(_) => Decision::Block,
    };
    let reason = match &verdict {
        Verdict::Allow => None,
        Verdict::Block(reason) => Some(reason.clone()),
    };
    let audit_record = logger.append(
        audit_request,
        match &decision {
            Decision::Allow => "allow",
            Decision::Block => "block",
        },
        reason.clone(),
    )?;

    Ok(Response {
        id,
        decision,
        reason,
        audit_hash: audit_record.hash.clone(),
    })
}
