//! Byte sizes: parsing `100M`-style arguments and compact IEC formatting.

/// Parses `0`, `512`, `100K`, `1.5G`, `2TiB`, `10MB` (all binary: K = 1024).
/// A trailing `%` is not handled here.
pub fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let split = t
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let (whole, fraction) = num.split_once('.').unwrap_or((num, ""));
    if (whole.is_empty() && fraction.is_empty()) || fraction.contains('.') {
        return Err(format!("invalid size {s:?} (try 100M or 1G)"));
    }
    let mult: u64 = match unit.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "K" | "KB" | "KIB" => 1 << 10,
        "M" | "MB" | "MIB" => 1 << 20,
        "G" | "GB" | "GIB" => 1 << 30,
        "T" | "TB" | "TIB" => 1 << 40,
        _ => return Err(format!("invalid size unit in {s:?} (use K, M, G or T)")),
    };
    // Multiply the decimal fraction from right to left. Only the carry
    // (always less than mult) and the tenths digit are needed for rounding.
    let (mut carry, mut tenths) = (0, 0);
    for digit in fraction.bytes().rev() {
        let product = u64::from(digit - b'0') * mult + carry;
        carry = product / 10;
        tenths = product % 10;
    }
    let whole = if whole.is_empty() { "0" } else { whole };
    whole
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .and_then(|n| n.checked_add(carry + u64::from(tenths >= 5)))
        .ok_or_else(|| format!("size {s:?} is too large"))
}

/// Compact binary size: `0B`, `512B`, `4.0K`, `182.4G`, `1.2T`.
pub fn human(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "K", "M", "G", "T", "P"];
    if bytes < 1024 {
        return format!("{bytes}B");
    }
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v >= 1000.0 {
        format!("{v:.0}{}", UNITS[i])
    } else {
        format!("{v:.1}{}", UNITS[i])
    }
}

/// Parses a duration in whole seconds: `90s`, `15m`, `24h`, `7d`, `2w`
/// (a bare number is seconds).
pub fn parse_duration(s: &str) -> Result<i64, String> {
    let t = s.trim();
    let split = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let n: i64 = num
        .parse()
        .map_err(|_| format!("invalid duration {s:?} (try 60s, 24h or 7d)"))?;
    let mult: i64 = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 7 * 86_400,
        _ => {
            return Err(format!(
                "invalid duration unit in {s:?} (use s, m, h, d or w)"
            ));
        }
    };
    n.checked_mul(mult)
        .ok_or_else(|| format!("duration {s:?} is too long"))
}

/// Signed compact size: `+4.0K`, `-182.4G`, `0B`.
pub fn signed(bytes: i64) -> String {
    match bytes {
        0 => "0B".into(),
        b if b > 0 => format!("+{}", human(b as u64)),
        b => format!("-{}", human(b.unsigned_abs())),
    }
}

/// A rough age: `45s`, `12m`, `3h 5m`, `2d 4h`.
pub fn age(secs: i64) -> String {
    let s = secs.max(0);
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m", s / 60),
        3600..86_400 => format!("{}h {}m", s / 3600, s % 3600 / 60),
        _ => format!("{}d {}h", s / 86_400, s % 86_400 / 3600),
    }
}

/// `12345678` -> `12,345,678`.
pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse() {
        assert_eq!(parse_size("0"), Ok(0));
        assert_eq!(parse_size("512"), Ok(512));
        assert_eq!(parse_size("100M"), Ok(100 << 20));
        assert_eq!(parse_size("1.5G"), Ok(3 << 29));
        assert_eq!(parse_size("2TiB"), Ok(2 << 40));
        assert_eq!(parse_size("10mb"), Ok(10 << 20));
        assert!(parse_size("ten").is_err());
        assert!(parse_size("5X").is_err());
    }

    #[test]
    fn sizes_are_rounded_once_without_saturation() {
        assert_eq!(parse_size("9007199254740993"), Ok(9_007_199_254_740_993));
        assert_eq!(parse_size("18446744073709551615"), Ok(u64::MAX));
        assert_eq!(parse_size(".5"), Ok(1));
        assert_eq!(parse_size("1."), Ok(1));
        assert_eq!(parse_size("1.0004882812499999999999999999999K"), Ok(1024));
        assert_eq!(parse_size("1.00048828125K"), Ok(1025));
        assert_eq!(
            parse_size(".99999999999999999999999999999999T"),
            Ok(1 << 40)
        );
        for s in [
            ".",
            "1..0",
            "18446744073709551616",
            "18446744073709551615.5",
            "16777216T",
        ] {
            assert!(parse_size(s).is_err(), "{s}");
        }
    }

    #[test]
    fn format() {
        assert_eq!(human(0), "0B");
        assert_eq!(human(1023), "1023B");
        assert_eq!(human(4096), "4.0K");
        assert_eq!(human(195_891_408_896), "182.4G");
        assert_eq!(human(1023 << 20), "1023M");
        assert_eq!(thousands(1234567), "1,234,567");
        assert_eq!(thousands(12), "12");
        assert_eq!(signed(4096), "+4.0K");
        assert_eq!(signed(-4096), "-4.0K");
        assert_eq!(signed(0), "0B");
        assert_eq!(signed(i64::MIN), "-8192P");
        assert_eq!(age(59), "59s");
        assert_eq!(age(3599), "59m");
        assert_eq!(age(3 * 3600 + 300), "3h 5m");
        assert_eq!(age(2 * 86_400 + 4 * 3600), "2d 4h");
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90"), Ok(90));
        assert_eq!(parse_duration("60s"), Ok(60));
        assert_eq!(parse_duration("15m"), Ok(900));
        assert_eq!(parse_duration("24h"), Ok(86_400));
        assert_eq!(parse_duration("7d"), Ok(604_800));
        assert_eq!(parse_duration("2w"), Ok(1_209_600));
        assert!(parse_duration("1.5h").is_err());
        assert!(parse_duration("h").is_err());
        assert!(parse_duration("3y").is_err());
        assert!(parse_duration("-5m").is_err());
        assert!(parse_duration("99999999999999999w").is_err());
    }
}
