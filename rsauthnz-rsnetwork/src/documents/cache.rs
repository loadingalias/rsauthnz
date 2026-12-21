use core::time::Duration;

/// RFC 9111, section 5.2. A quoted extension can contain commas and escaped quotes.
pub(super) fn max_age(value: &[u8]) -> Option<Duration> {
    let (mut quoted, mut escaped) = (false, false);
    let directives = value.split(|&byte| {
        if escaped {
            escaped = false;
        } else if quoted && byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            quoted = !quoted;
        }
        !quoted && byte == b','
    });
    for directive in directives {
        if let Some((name, age)) = directive.trim_ascii().split_once(|&byte| byte == b'=')
            && name.eq_ignore_ascii_case(b"max-age")
        {
            let digits = match age {
                [b'"', digits @ .., b'"'] => digits,
                _ => age,
            };
            if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let seconds = digits
                .iter()
                .fold(0_u64, |n, d| n.saturating_mul(10).saturating_add(u64::from(d - b'0')));
            return Some(Duration::from_secs(seconds));
        }
    }
    None
}
