pub fn canonical(
    method: &str,
    path: &str,
    query: &str,
    timestamp: &str,
    nonce: &str,
    body_hash: &str,
) -> String {
    format!("{method}|{path}|{query}|{timestamp}|{nonce}|{body_hash}")
}

pub fn aad(
    method: &str,
    path: &str,
    query: &str,
    timestamp: &str,
    nonce: &str,
    session_id: &str,
) -> String {
    format!("{method}|{path}|{query}|{timestamp}|{nonce}|{session_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_format_is_stable() {
        assert_eq!(
            canonical("POST", "/v1/dashboard", "", "1710000000", "nonce-1", "abc"),
            "POST|/v1/dashboard||1710000000|nonce-1|abc"
        );
    }

    #[test]
    fn aad_format_is_stable() {
        assert_eq!(
            aad("POST", "/v1/dashboard", "", "1710000000", "nonce-1", "session-1"),
            "POST|/v1/dashboard||1710000000|nonce-1|session-1"
        );
    }
}

