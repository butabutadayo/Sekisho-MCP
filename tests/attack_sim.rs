use aegis_mcp::{
    evaluate_line,
    guard::{inspect, Verdict},
    logger::{verify_chain, AuditLogger},
    Decision, Request,
};
use serde_json::json;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

fn request(command: Option<&str>, path: Option<&str>) -> Request {
    Request {
        id: Some(json!("test")),
        command: command.map(str::to_owned),
        path: path.map(str::to_owned),
    }
}

#[test]
fn allows_a_normal_request() {
    assert_eq!(inspect(&request(Some("git status"), None)), Verdict::Allow);
    assert_eq!(
        inspect(&request(None, Some("workspace/src/main.rs"))),
        Verdict::Allow
    );
}

#[test]
fn blocks_traversal_and_sensitive_paths() {
    for path in [
        "../../etc/passwd",
        r"..\..\secret.txt",
        "~/.ssh/id_rsa",
        "/etc/passwd",
    ] {
        assert!(
            matches!(inspect(&request(None, Some(path))), Verdict::Block(_)),
            "expected {path:?} to be blocked"
        );
    }
}

#[test]
fn blocks_traversal_in_command_arguments() {
    for command in ["cat ../../secret.txt", r"cat ..\..\secret.txt"] {
        assert!(
            matches!(inspect(&request(Some(command), None)), Verdict::Block(_)),
            "expected {command:?} to be blocked"
        );
    }
}

#[test]
fn blocks_destructive_commands_and_malformed_requests() {
    for command in [
        "rm -rf /tmp/data",
        "sudo rm --recursive --force /tmp/data",
        "mkfs.ext4 /dev/sdb",
        "dd if=/dev/zero of=/dev/sda",
    ] {
        assert!(
            matches!(inspect(&request(Some(command), None)), Verdict::Block(_)),
            "expected {command:?} to be blocked"
        );
    }
    assert!(matches!(inspect(&request(None, None)), Verdict::Block(_)));
    assert!(matches!(
        inspect(&request(Some(""), None)),
        Verdict::Block(_)
    ));
    assert!(matches!(
        inspect(&request(Some("echo ok"), Some("workspace/file"))),
        Verdict::Block(_)
    ));
}

#[test]
fn verifies_audit_chain_and_detects_tampering() {
    let mut logger = AuditLogger::new();
    logger
        .append(json!({"command": "git status"}), "allow", None)
        .unwrap();
    logger
        .append(
            json!({"path": "../../etc/passwd"}),
            "block",
            Some("path traversal is not allowed".into()),
        )
        .unwrap();
    assert!(logger.verify());

    let mut tampered = logger.records().to_vec();
    tampered[0].decision = "block".into();
    assert!(!verify_chain(&tampered));
}

#[test]
fn blocks_malformed_and_oversized_payloads_and_audits_each_one() {
    let mut logger = AuditLogger::new();
    for (payload, oversized) in [
        (br#"{"command":"git status""#.as_slice(), false),
        (br#"{"command":17}"#.as_slice(), false),
        (b"payload".as_slice(), true),
    ] {
        let response = evaluate_line(payload, oversized, &mut logger).unwrap();
        assert_eq!(response.decision, Decision::Block);
        assert!(response.reason.is_some());
    }
    assert_eq!(logger.records().len(), 3);
    assert!(logger.verify());
}

#[test]
fn persists_and_revalidates_the_audit_chain() {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "aegis-mcp-test-{}-{}.jsonl",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));

    {
        let mut logger = AuditLogger::open(&path).unwrap();
        logger
            .append(json!({"command": "git status"}), "allow", None)
            .unwrap();
    }

    let logger = AuditLogger::open(&path).unwrap();
    assert_eq!(logger.records().len(), 1);
    assert!(logger.verify());
    drop(logger);

    let contents = fs::read_to_string(&path).unwrap();
    fs::write(
        &path,
        contents.replace("\"decision\":\"allow\"", "\"decision\":\"block\""),
    )
    .unwrap();
    assert!(AuditLogger::open(&path).is_err());
    fs::remove_file(path).unwrap();
}
