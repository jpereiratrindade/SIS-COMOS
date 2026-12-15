// SPDX-License-Identifier: GPL-3.0-only
//! First Rust probe: bounded, read-only local uptime observation.
#![forbid(unsafe_code)]
use std::fs::File;
use std::io::{self, Read};

fn uptime_seconds(input: &str) -> io::Result<u64> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid procfs uptime");
    let first = input.split_ascii_whitespace().next().ok_or_else(invalid)?;
    let (whole, fraction) = first.split_once('.').ok_or_else(invalid)?;
    if whole.is_empty() || fraction.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    whole.parse::<u64>().map_err(|_| invalid())
}

fn main() -> io::Result<()> {
    if std::env::args_os().len() != 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no arguments accepted"));
    }
    let mut bytes = Vec::new();
    File::open("/proc/uptime")?.take(129).read_to_end(&mut bytes)?;
    if bytes.len() > 128 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "uptime exceeds limit"));
    }
    let raw = std::str::from_utf8(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8"))?;
    println!("{{\"source\":\"local procfs\",\"uptime_seconds\":{}}}", uptime_seconds(raw)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn valid() {
        assert_eq!(uptime_seconds("123.45 600.01\n").unwrap(), 123);
        assert_eq!(uptime_seconds("0.00 0.00\n").unwrap(), 0);
    }
    #[test]
    fn malformed() {
        for s in ["", "-1.2", "NaN", "12", "12.", ".2", "1.a", "18446744073709551616.00"] {
            assert!(uptime_seconds(s).is_err(), "{s}");
        }
    }
}
