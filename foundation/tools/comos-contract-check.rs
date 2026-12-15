// SPDX-License-Identifier: GPL-3.0-only
//! Bounded, zero-dependency Rust validator for COMOS foundation contracts.
//! Validates storage state, node identity state, and node snapshot JSON without
//! executing commands or granting authority.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process;

const MAX_BYTES: usize = 16 * 1024;

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_uuid_lower(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !matches!(ch, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    true
}

fn is_printable_token(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes().all(|b| matches!(b, 0x21..=0x7e))
}

fn is_printable_text(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes().all(|b| matches!(b, 0x20..=0x7e))
}

fn parse_kv_contract(input: &str, required: &[&str]) -> Result<BTreeMap<String, String>, String> {
    if input.len() > MAX_BYTES {
        return Err("contract exceeds size limit".to_string());
    }
    let mut map = BTreeMap::new();
    for (idx, line) in input.lines().enumerate() {
        if line.is_empty() {
            return Err(format!("empty line at line {}", idx + 1));
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("missing '=' at line {}", idx + 1));
        };
        if !is_printable_token(k, 64) {
            return Err(format!("invalid key at line {}", idx + 1));
        }
        if !required.contains(&k) {
            return Err(format!("unknown key: {k}"));
        }
        if map.contains_key(k) {
            return Err(format!("duplicate key: {k}"));
        }
        if !is_printable_token(v, 256) {
            return Err(format!("invalid value for key: {k}"));
        }
        map.insert(k.to_string(), v.to_string());
    }
    for &req in required {
        if !map.contains_key(req) {
            return Err(format!("missing required key: {req}"));
        }
    }
    Ok(map)
}

pub fn validate_storage_state(input: &str) -> Result<(), String> {
    const KEYS: &[&str] = &[
        "SCHEMA",
        "STATE",
        "CAUSE",
        "PROFILE",
        "DEVICE",
        "PARTUUID",
        "FS_UUID",
        "MOUNT_OPTS",
    ];
    let map = parse_kv_contract(input, KEYS)?;
    if map["SCHEMA"] != "comos.storage.state.v1" {
        return Err("unsupported storage state schema".to_string());
    }
    let state = map["STATE"].as_str();
    if !matches!(state, "READY" | "VOLATILE" | "UNAVAILABLE") {
        return Err(format!("invalid storage STATE: {state}"));
    }
    if map["PARTUUID"] != "none" && !is_uuid_lower(&map["PARTUUID"]) {
        return Err("invalid PARTUUID format".to_string());
    }
    if map["FS_UUID"] != "none" && !is_uuid_lower(&map["FS_UUID"]) {
        return Err("invalid FS_UUID format".to_string());
    }
    match state {
        "READY" => {
            if map["DEVICE"] == "none" || map["MOUNT_OPTS"] == "none" || map["PROFILE"] == "none" {
                return Err("READY state requires non-none DEVICE, MOUNT_OPTS, and PROFILE".to_string());
            }
        }
        "VOLATILE" => {
            if map["DEVICE"] != "tmpfs" || map["PARTUUID"] != "none" || map["FS_UUID"] != "none" {
                return Err("VOLATILE state must use tmpfs with none UUIDs".to_string());
            }
        }
        "UNAVAILABLE" => {
            if map["MOUNT_OPTS"] != "none" {
                return Err("UNAVAILABLE state must report MOUNT_OPTS=none".to_string());
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

pub fn validate_identity_state(input: &str) -> Result<(), String> {
    const KEYS: &[&str] = &["SCHEMA", "STATE", "SCOPE", "NODE_ID", "CAUSE"];
    let map = parse_kv_contract(input, KEYS)?;
    if map["SCHEMA"] != "comos.identity.state.v1" {
        return Err("unsupported identity state schema".to_string());
    }
    let state = map["STATE"].as_str();
    let scope = map["SCOPE"].as_str();
    let node_id = map["NODE_ID"].as_str();
    match (state, scope) {
        ("READY", "persistent") | ("EPHEMERAL", "ephemeral") => {
            if !is_lower_hex(node_id, 32) {
                return Err("invalid NODE_ID format".to_string());
            }
        }
        ("UNAVAILABLE", "none") => {
            if node_id != "none" {
                return Err("UNAVAILABLE identity must set NODE_ID=none".to_string());
            }
        }
        _ => return Err(format!("invalid STATE/SCOPE combination: {state}/{scope}")),
    }
    Ok(())
}

#[derive(Debug)]
enum JsonVal {
    Str(String),
    UInt(u64),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\n' | b'\r' | b'\t' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Result<u8, String> {
        let b = self.peek().ok_or_else(|| "unexpected EOF".to_string())?;
        self.pos += 1;
        Ok(b)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.next()? != b'"' {
            return Err("expected string".to_string());
        }
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.next()?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next()?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => return Err("unsupported JSON escape".to_string()),
                    }
                }
                0x00..=0x1f => return Err("unescaped control character in JSON string".to_string()),
                _ => {
                    if b.is_ascii() {
                        out.push(b as char);
                    } else {
                        return Err("non-ASCII byte in snapshot field".to_string());
                    }
                }
            }
            if out.len() > 256 {
                return Err("JSON string exceeds limit".to_string());
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_uint(&mut self) -> Result<u64, String> {
        let start = self.pos;
        let first = self.peek().ok_or_else(|| "expected integer".to_string())?;
        if !first.is_ascii_digit() {
            return Err("expected unsigned integer".to_string());
        }
        if first == b'0' {
            self.pos += 1;
            if matches!(self.peek(), Some(b'0'..=b'9' | b'.' | b'e' | b'E')) {
                return Err("invalid integer format".to_string());
            }
            return Ok(0);
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else if matches!(b, b'.' | b'e' | b'E') {
                return Err("floating point values not allowed".to_string());
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 number".to_string())?;
        s.parse::<u64>().map_err(|_| "integer out of range".to_string())
    }

    fn parse_flat_object(&mut self) -> Result<BTreeMap<String, JsonVal>, String> {
        self.skip_ws();
        if self.next()? != b'{' {
            return Err("expected JSON object".to_string());
        }
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.skip_ws();
            if self.pos != self.bytes.len() {
                return Err("trailing data after JSON object".to_string());
            }
            return Ok(map);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if map.contains_key(&key) {
                return Err(format!("duplicate JSON field: {key}"));
            }
            self.skip_ws();
            if self.next()? != b':' {
                return Err("expected ':' after key".to_string());
            }
            self.skip_ws();
            let val = match self.peek() {
                Some(b'"') => JsonVal::Str(self.parse_string()?),
                Some(b'0'..=b'9') => JsonVal::UInt(self.parse_uint()?),
                _ => return Err(format!("unsupported JSON value for field: {key}")),
            };
            map.insert(key, val);
            self.skip_ws();
            match self.next()? {
                b',' => continue,
                b'}' => break,
                _ => return Err("expected ',' or '}'".to_string()),
            }
        }
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing data after JSON object".to_string());
        }
        Ok(map)
    }
}

pub fn validate_node_snapshot(raw: &[u8]) -> Result<(), String> {
    if raw.len() > MAX_BYTES {
        return Err("snapshot exceeds size limit".to_string());
    }
    let mut parser = JsonParser::new(raw);
    let obj = parser.parse_flat_object()?;

    let expected: BTreeSet<&str> = [
        "schema",
        "node_id",
        "hostname",
        "kernel",
        "arch",
        "boot_id",
        "captured_unix",
        "cpu_online",
        "ram_pages",
        "page_bytes",
    ]
    .into_iter()
    .collect();

    if obj.len() != expected.len() || obj.keys().any(|k| !expected.contains(k.as_str())) {
        return Err("snapshot field set mismatch".to_string());
    }

    let get_str = |k: &str| -> Result<&str, String> {
        match obj.get(k) {
            Some(JsonVal::Str(s)) => Ok(s.as_str()),
            _ => Err(format!("field {k} must be a string")),
        }
    };
    let get_uint = |k: &str| -> Result<u64, String> {
        match obj.get(k) {
            Some(JsonVal::UInt(n)) => Ok(*n),
            _ => Err(format!("field {k} must be an unsigned integer")),
        }
    };

    if get_str("schema")? != "comos.node.snapshot.v1" {
        return Err("unsupported snapshot schema".to_string());
    }
    if !is_lower_hex(get_str("node_id")?, 32) {
        return Err("invalid node_id".to_string());
    }
    if !is_uuid_lower(get_str("boot_id")?) {
        return Err("invalid boot_id".to_string());
    }
    for k in ["hostname", "kernel", "arch"] {
        if !is_printable_text(get_str(k)?, 128) {
            return Err(format!("invalid text field: {k}"));
        }
    }

    let checks = [
        ("captured_unix", 1u64, i64::MAX as u64),
        ("cpu_online", 1u64, 1u64 << 20),
        ("ram_pages", 1u64, 1u64 << 48),
        ("page_bytes", 1u64, 1u64 << 24),
    ];
    for (k, lo, hi) in checks {
        let v = get_uint(k)?;
        if v < lo || v > hi {
            return Err(format!("field {k} out of range"));
        }
    }
    Ok(())
}

fn read_regular_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let smeta = fs::symlink_metadata(path).map_err(|e| format!("cannot stat file: {e}"))?;
    if smeta.file_type().is_symlink() || !smeta.file_type().is_file() {
        return Err("regular non-symlink file required".to_string());
    }
    let f = File::open(path).map_err(|e| format!("cannot open file: {e}"))?;
    let fmeta = f.metadata().map_err(|e| format!("cannot fstat file: {e}"))?;
    if !fmeta.file_type().is_file() {
        return Err("regular file required".to_string());
    }
    let mut buf = Vec::new();
    f.take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read error: {e}"))?;
    if buf.len() > MAX_BYTES {
        return Err("file exceeds 16 KiB limit".to_string());
    }
    Ok(buf)
}

fn run(args: &[String]) -> Result<(), String> {
    if args.len() != 3 {
        return Err("usage: comos-contract-check {storage-state|identity-state|node-snapshot} <file>".to_string());
    }
    let kind = args[1].as_str();
    let raw = read_regular_bounded(Path::new(&args[2]))?;
    match kind {
        "storage-state" => {
            let s = std::str::from_utf8(&raw).map_err(|_| "invalid UTF-8".to_string())?;
            validate_storage_state(s)
        }
        "identity-state" => {
            let s = std::str::from_utf8(&raw).map_err(|_| "invalid UTF-8".to_string())?;
            validate_identity_state(s)
        }
        "node-snapshot" => validate_node_snapshot(&raw),
        _ => Err(format!("unsupported contract kind: {kind}")),
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if let Err(err) = run(&args) {
        eprintln!("INVALID: {err}");
        process::exit(1);
    }
    println!("VALID: {}", args[1]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_storage_states() {
        let ready = "\
SCHEMA=comos.storage.state.v1
STATE=READY
CAUSE=verified-persistent-ext4
PROFILE=comos-w-qemu
DEVICE=/dev/vdb
PARTUUID=none
FS_UUID=11111111-2222-3333-4444-555555555555
MOUNT_OPTS=rw,nosuid,nodev,noexec
";
        assert!(validate_storage_state(ready).is_ok());

        let vol = "\
SCHEMA=comos.storage.state.v1
STATE=VOLATILE
CAUSE=volatile-live-session
PROFILE=comos-w-live-uefi
DEVICE=tmpfs
PARTUUID=none
FS_UUID=none
MOUNT_OPTS=rw,nosuid,nodev,noexec,mode=0755,size=64m
";
        assert!(validate_storage_state(vol).is_ok());
    }

    #[test]
    fn reject_bad_storage_states() {
        let dup = "\
SCHEMA=comos.storage.state.v1
STATE=READY
STATE=UNAVAILABLE
CAUSE=x
PROFILE=p
DEVICE=/dev/vdb
PARTUUID=none
FS_UUID=none
MOUNT_OPTS=rw,nosuid,nodev,noexec
";
        assert!(validate_storage_state(dup).is_err());

        let bad_uuid = "\
SCHEMA=comos.storage.state.v1
STATE=READY
CAUSE=x
PROFILE=p
DEVICE=/dev/sdb3
PARTUUID=not-a-uuid
FS_UUID=none
MOUNT_OPTS=rw,nosuid,nodev,noexec
";
        assert!(validate_storage_state(bad_uuid).is_err());

        let truncated = "SCHEMA=comos.storage.state.v1\nSTATE=READY\n";
        assert!(validate_storage_state(truncated).is_err());
    }

    #[test]
    fn valid_and_invalid_identity_states() {
        let ok = "\
SCHEMA=comos.identity.state.v1
STATE=READY
SCOPE=persistent
NODE_ID=0123456789abcdef0123456789abcdef
CAUSE=verified-persistent-identity
";
        assert!(validate_identity_state(ok).is_ok());

        let unavail = "\
SCHEMA=comos.identity.state.v1
STATE=UNAVAILABLE
SCOPE=none
NODE_ID=none
CAUSE=storage-unavailable
";
        assert!(validate_identity_state(unavail).is_ok());

        let mismatch = "\
SCHEMA=comos.identity.state.v1
STATE=READY
SCOPE=ephemeral
NODE_ID=0123456789abcdef0123456789abcdef
CAUSE=bad
";
        assert!(validate_identity_state(mismatch).is_err());
    }

    #[test]
    fn valid_and_invalid_snapshots() {
        let valid = br#"{
  "schema": "comos.node.snapshot.v1",
  "node_id": "00000000000000000000000000000001",
  "hostname": "synthetic-node",
  "kernel": "6.18.7",
  "arch": "x86_64",
  "boot_id": "00000000-0000-0000-0000-000000000001",
  "captured_unix": 1790000000,
  "cpu_online": 4,
  "ram_pages": 4194304,
  "page_bytes": 4096
}"#;
        assert!(validate_node_snapshot(valid).is_ok());

        let dup_key = br#"{"schema":"comos.node.snapshot.v1","schema":"comos.node.snapshot.v1","node_id":"00000000000000000000000000000001","hostname":"a","kernel":"6","arch":"x86_64","boot_id":"00000000-0000-0000-0000-000000000001","captured_unix":1,"cpu_online":1,"ram_pages":1,"page_bytes":4096}"#;
        assert!(validate_node_snapshot(dup_key).is_err());

        let trailing = br#"{"schema":"comos.node.snapshot.v1","node_id":"00000000000000000000000000000001","hostname":"a","kernel":"6","arch":"x86_64","boot_id":"00000000-0000-0000-0000-000000000001","captured_unix":1,"cpu_online":1,"ram_pages":1,"page_bytes":4096} extra"#;
        assert!(validate_node_snapshot(trailing).is_err());

        let huge = vec![b' '; MAX_BYTES + 1];
        assert!(validate_node_snapshot(&huge).is_err());
    }
}
