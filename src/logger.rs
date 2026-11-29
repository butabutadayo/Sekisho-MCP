use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

const GENESIS_HASH: &str = "0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub sequence: u64,
    pub previous_hash: String,
    pub request: Value,
    pub decision: String,
    pub reason: Option<String>,
    pub hash: String,
}

#[derive(Debug, Serialize)]
struct HashInput<'a> {
    sequence: u64,
    previous_hash: &'a str,
    request: &'a Value,
    decision: &'a str,
    reason: &'a Option<String>,
}

#[derive(Debug, Default)]
pub struct AuditLogger {
    records: Vec<AuditRecord>,
    file: Option<File>,
}

impl AuditLogger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        let contents = match fs::read(path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
        let records = parse_log(&contents)?;
        if !verify_chain(&records) {
            return Err(invalid_log("audit log hash chain verification failed"));
        }

        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }

        Ok(Self {
            records,
            file: Some(file),
        })
    }

    pub fn append(
        &mut self,
        request: Value,
        decision: impl Into<String>,
        reason: Option<String>,
    ) -> io::Result<&AuditRecord> {
        let sequence = self.records.len() as u64;
        let previous_hash = self
            .records
            .last()
            .map(|record| record.hash.as_str())
            .unwrap_or(GENESIS_HASH)
            .to_owned();
        let decision = decision.into();
        let hash = calculate_hash(sequence, &previous_hash, &request, &decision, &reason);
        let record = AuditRecord {
            sequence,
            previous_hash,
            request,
            decision,
            reason,
            hash,
        };
        if let Some(file) = &mut self.file {
            let mut encoded = serde_json::to_vec(&record)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            encoded.push(b'\n');
            file.write_all(&encoded)?;
            file.flush()?;
            file.sync_data()?;
        }
        self.records.push(record);
        Ok(self.records.last().expect("record was just appended"))
    }

    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    pub fn verify(&self) -> bool {
        verify_chain(&self.records)
    }
}

fn parse_log(contents: &[u8]) -> io::Result<Vec<AuditRecord>> {
    if contents.is_empty() {
        return Ok(Vec::new());
    }
    if contents.last() != Some(&b'\n') {
        return Err(invalid_log("audit log ends with an incomplete record"));
    }

    contents[..contents.len() - 1]
        .split(|byte| *byte == b'\n')
        .map(|line| {
            serde_json::from_slice(line)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
        })
        .collect()
}

fn invalid_log(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub fn verify_chain(records: &[AuditRecord]) -> bool {
    let mut previous_hash = GENESIS_HASH;
    for (expected_sequence, record) in records.iter().enumerate() {
        if record.sequence != expected_sequence as u64 || record.previous_hash != previous_hash {
            return false;
        }
        let expected_hash = calculate_hash(
            record.sequence,
            &record.previous_hash,
            &record.request,
            &record.decision,
            &record.reason,
        );
        if record.hash != expected_hash {
            return false;
        }
        previous_hash = &record.hash;
    }
    true
}

fn calculate_hash(
    sequence: u64,
    previous_hash: &str,
    request: &Value,
    decision: &str,
    reason: &Option<String>,
) -> String {
    let input = HashInput {
        sequence,
        previous_hash,
        request,
        decision,
        reason,
    };
    let encoded = serde_json::to_vec(&input).expect("audit record serialization is infallible");
    hex::encode(Sha256::digest(encoded))
}
