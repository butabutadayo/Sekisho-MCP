use crate::Request;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Block(String),
}

pub fn inspect(request: &Request) -> Verdict {
    match (&request.command, &request.path) {
        (Some(_), Some(_)) => {
            return Verdict::Block("provide either command or path, not both".into())
        }
        (None, None) => return Verdict::Block("request must include a command or path".into()),
        _ => {}
    }

    if let Some(command) = &request.command {
        if command.trim().is_empty() {
            return Verdict::Block("command must not be empty".into());
        }
        if contains_control_characters(command) {
            return Verdict::Block("command contains control characters".into());
        }
        if has_traversal(command) {
            return Verdict::Block("command contains a path traversal".into());
        }
        if has_sensitive_path(command) {
            return Verdict::Block("command references a sensitive system path".into());
        }
        if has_destructive_command(command) {
            return Verdict::Block("destructive command is not allowed".into());
        }
    }

    if let Some(path) = &request.path {
        if path.trim().is_empty() {
            return Verdict::Block("path must not be empty".into());
        }
        if contains_control_characters(path) {
            return Verdict::Block("path contains control characters".into());
        }
        if has_traversal(path) {
            return Verdict::Block("path traversal is not allowed".into());
        }
        if has_sensitive_path(path) {
            return Verdict::Block("access to a sensitive system path is not allowed".into());
        }
    }

    Verdict::Allow
}

fn contains_control_characters(value: &str) -> bool {
    value.chars().any(char::is_control)
}

fn has_traversal(path: &str) -> bool {
    path.replace('\\', "/")
        .split('/')
        .any(|component| component == "..")
}

fn has_sensitive_path(value: &str) -> bool {
    let normalized = value.replace('\\', "/").to_ascii_lowercase();
    let components: Vec<_> = normalized.split('/').collect();

    components
        .windows(2)
        .any(|pair| pair[0] == "etc" && matches!(pair[1], "passwd" | "shadow"))
        || components.iter().any(|component| {
            matches!(
                *component,
                ".ssh" | ".aws" | ".gnupg" | "proc" | "sys" | "dev"
            )
        })
}

fn has_destructive_command(command: &str) -> bool {
    for segment in command.split(|character| {
        matches!(
            character,
            ';' | '|' | '&' | '\n' | '\r' | '(' | ')' | '>' | '<'
        )
    }) {
        let tokens: Vec<String> = segment
            .split_whitespace()
            .map(|token| {
                token
                    .trim_matches(|character| matches!(character, '\'' | '"' | '`'))
                    .to_ascii_lowercase()
            })
            .collect();

        for (index, token) in tokens.iter().enumerate() {
            let executable = token.rsplit('/').next().unwrap_or(token);
            if executable == "mkfs" || executable.starts_with("mkfs.") || executable == "dd" {
                return true;
            }

            if executable == "rm" {
                let mut recursive = false;
                let mut force = false;
                for argument in tokens.iter().skip(index + 1) {
                    if argument.starts_with('-') {
                        if argument == "--" {
                            break;
                        }
                        if argument == "--recursive" {
                            recursive = true;
                        } else if argument == "--force" {
                            force = true;
                        } else if !argument.starts_with("--") {
                            recursive |= argument[1..].contains('r');
                            force |= argument[1..].contains('f');
                        }
                    } else if recursive && force {
                        break;
                    }
                }
                if recursive && force {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_split_recursive_force_flags() {
        let request = Request {
            id: None,
            command: Some("rm -r -f /tmp/example".into()),
            path: None,
        };
        assert!(matches!(inspect(&request), Verdict::Block(_)));
    }
}
