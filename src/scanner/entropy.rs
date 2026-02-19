use super::patterns::shannon_entropy;
use super::types::{FoundSecret, SecretType};
use std::collections::HashMap;

/// Context keywords that indicate a string is likely a secret.
const SECRET_KEYWORDS: &[&str] = &[
    "key", "secret", "token", "password", "passwd", "pwd", "api_key", "apikey",
    "api-key", "access_key", "access_token", "auth_token", "auth", "credential",
    "private_key", "client_secret", "client_id", "secret_key", "encryption_key",
    "signing_key", "bearer", "authorization", "db_password", "database_url",
    "connection_string", "conn_str", "dsn", "smtp_password", "mail_password",
];

/// Assignment operators to detect variable assignments.
const ASSIGNMENT_OPS: &[&str] = &["=", ":", "=>", ":="];

/// Minimum entropy threshold (bits per character) for flagging.
const ENTROPY_THRESHOLD: f64 = 4.2;

/// Minimum string length to consider for entropy analysis.
const MIN_LENGTH: usize = 16;

/// Maximum string length to consider (avoids base64-encoded files, etc.).
const MAX_LENGTH: usize = 256;

/// Check if a character class distribution looks like a real secret
/// (mix of upper, lower, digits, and possibly special chars).
fn has_mixed_charset(s: &str) -> bool {
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut has_special = false;

    for ch in s.chars() {
        if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else if !ch.is_ascii_whitespace() {
            has_special = true;
        }
    }

    // At least 3 of 4 character classes present
    let classes = has_upper as u8 + has_lower as u8 + has_digit as u8 + has_special as u8;
    classes >= 3 || (classes >= 2 && has_digit)
}

/// Check if any line in the context contains a secret-related keyword.
fn has_secret_context(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    SECRET_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

/// Check if a string looks like it's in an assignment context.
/// e.g., `API_KEY = "some_value"` or `secret: "some_value"`
fn is_assignment_context(line: &str, value_start: usize) -> bool {
    // Look at what's before the value
    if value_start == 0 {
        return false;
    }
    let before = &line[..value_start];
    let before_trimmed = before.trim_end();

    // Check if there's an assignment operator right before
    ASSIGNMENT_OPS.iter().any(|op| before_trimmed.ends_with(op))
}

/// Extract quoted strings from a line.
fn extract_quoted_strings(line: &str) -> Vec<(usize, String)> {
    let mut results = Vec::new();
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let quote = chars[i];
        if quote == '"' || quote == '\'' || quote == '`' {
            let start = i;
            i += 1;
            let mut value = String::new();
            while i < chars.len() && chars[i] != quote {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1; // skip escaped char
                }
                value.push(chars[i]);
                i += 1;
            }
            if i < chars.len() {
                // Closed quote found
                results.push((start, value));
            }
            i += 1;
        } else {
            i += 1;
        }
    }

    results
}

/// Scan text for high-entropy strings in assignment contexts.
/// This catches secrets that regex patterns miss.
pub fn scan_for_entropy_secrets(
    content: &str,
    source_url: Option<&str>,
    source_repo: Option<&str>,
    source_file: Option<&str>,
    existing_values: &std::collections::HashSet<String>,
) -> Vec<FoundSecret> {
    let lines: Vec<&str> = content.lines().collect();
    let mut found = Vec::new();

    for (line_idx, line) in lines.iter().enumerate() {
        // Skip comments
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with(" * ") {
            continue;
        }

        // Only process lines that have secret-related keywords
        if !has_secret_context(line) {
            continue;
        }

        // Extract quoted strings from this line
        let quoted = extract_quoted_strings(line);

        for (pos, value) in &quoted {
            // Skip if too short/long
            if value.len() < MIN_LENGTH || value.len() > MAX_LENGTH {
                continue;
            }

            // Skip if already found by regex patterns
            if existing_values.contains(value) {
                continue;
            }

            // Skip common false positives
            if is_common_false_positive(value) {
                continue;
            }

            // Check entropy
            let entropy = shannon_entropy(value);
            if entropy < ENTROPY_THRESHOLD {
                continue;
            }

            // Check character class distribution
            if !has_mixed_charset(value) {
                continue;
            }

            // Check assignment context
            if !is_assignment_context(line, *pos) {
                continue;
            }

            // Extract context
            let ctx_start = line_idx.saturating_sub(1);
            let ctx_end = (line_idx + 2).min(lines.len());
            let context = lines[ctx_start..ctx_end].join("\n");

            found.push(FoundSecret {
                secret_type: SecretType::HighEntropy,
                value: value.clone(),
                source_url: source_url.map(String::from),
                source_repo: source_repo.map(String::from),
                source_file: source_file.map(String::from),
                source_line: Some(line_idx + 1),
                context: Some(context),
            });
        }
    }

    found
}

/// Filter out common false positives.
fn is_common_false_positive(value: &str) -> bool {
    // Skip placeholder/example values
    let lower = value.to_lowercase();
    if lower.contains("example") || lower.contains("placeholder") || lower.contains("your_")
        || lower.contains("xxx") || lower.contains("changeme") || lower.contains("replace_")
        || lower.contains("todo") || lower.contains("fixme") || lower.starts_with("test")
    {
        return true;
    }

    // Skip file paths
    if value.contains('/') && (value.starts_with('/') || value.starts_with("./") || value.starts_with("../")) {
        return true;
    }

    // Skip URLs without credentials
    if (value.starts_with("http://") || value.starts_with("https://")) && !value.contains('@') {
        return true;
    }

    // Skip things that look like hashes (all hex, no mixed case needed)
    let hex_chars = value.chars().filter(|c| c.is_ascii_hexdigit()).count();
    if hex_chars == value.len() && value.len() == 64 {
        // Likely a SHA-256 hash, not a secret
        return true;
    }

    // Skip base64-encoded binary data (very long, repeated patterns)
    if value.len() > 200 {
        return true;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entropy_detection() {
        let content = r#"
API_KEY = "aB3kL9mZ2wX5cR7eQ4tY1uI8oP0hJ6fG"
PASSWORD = "aaaaaaaaaaaaaaaa"
SOME_VAR = "hello world"
SECRET_TOKEN = "xK9mW2vL5bN8rZ3qE7yA1tP4sF6gH0jC"
"#;
        let existing = std::collections::HashSet::new();
        let results = scan_for_entropy_secrets(content, None, None, None, &existing);
        // Should find the high-entropy strings in assignment contexts
        assert!(results.len() >= 1);
        for r in &results {
            assert_eq!(r.secret_type, SecretType::HighEntropy);
        }
    }

    #[test]
    fn test_no_false_positives_entropy() {
        let content = r#"
PATH = "/usr/local/bin:/usr/bin"
URL = "https://example.com/api/v1"
NAME = "John Doe"
DESCRIPTION = "This is a test description for the app"
"#;
        let existing = std::collections::HashSet::new();
        let results = scan_for_entropy_secrets(content, None, None, None, &existing);
        assert!(results.is_empty());
    }

    #[test]
    fn test_shannon_entropy_values() {
        assert!(shannon_entropy("aaaaaaaaaa") < 1.0);
        assert!(shannon_entropy("aB3$kL9!mZ2@wX5") > 3.5);
        assert!(shannon_entropy("abcdefghijklmnop") > 3.5);
    }
}
