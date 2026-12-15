// SPDX-License-Identifier: GPL-3.0-only
//! Bounded, zero-dependency Rust security & integrity policy validator for the
//! COMOS-W / COMOS-S native development environment.
//! Validates contracts and path confinement without executing commands.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process;

const MAX_BYTES: usize = 16 * 1024;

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

pub fn validate_devarea_state(input: &str) -> Result<(), String> {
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
    if map["SCHEMA"] != "comos.devarea.state.v1" {
        return Err("unsupported devarea schema".to_string());
    }
    let state = map["STATE"].as_str();
    if !matches!(state, "READY" | "UNAVAILABLE") {
        return Err(format!("invalid devarea STATE: {state}"));
    }
    if map["PARTUUID"] != "none" && !is_uuid_lower(&map["PARTUUID"]) {
        return Err("invalid PARTUUID format".to_string());
    }
    if map["FS_UUID"] != "none" && !is_uuid_lower(&map["FS_UUID"]) {
        return Err("invalid FS_UUID format".to_string());
    }
    match state {
        "READY" => {
            if map["DEVICE"] == "none" || map["PROFILE"] == "none" || map["MOUNT_OPTS"] == "none" {
                return Err("READY devarea requires DEVICE, PROFILE, and MOUNT_OPTS".to_string());
            }
            let opts: Vec<&str> = map["MOUNT_OPTS"].split(',').collect();
            if !opts.contains(&"nosuid") || !opts.contains(&"nodev") {
                return Err("READY devarea MOUNT_OPTS must include nosuid and nodev".to_string());
            }
            if opts.contains(&"noexec") {
                return Err("READY executable devarea must not mount with noexec".to_string());
            }
        }
        "UNAVAILABLE" => {
            if map["MOUNT_OPTS"] != "none" {
                return Err("UNAVAILABLE devarea must set MOUNT_OPTS=none".to_string());
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

pub fn validate_cdk_manifest(input: &str) -> Result<(), String> {
    const KEYS: &[&str] = &[
        "SCHEMA",
        "CDK_VERSION",
        "ARCH",
        "TOOLCHAIN_ROOT",
        "SHA256_SUMS",
        "STATUS",
    ];
    let map = parse_kv_contract(input, KEYS)?;
    if map["SCHEMA"] != "comos.cdk.manifest.v1" {
        return Err("unsupported cdk manifest schema".to_string());
    }
    if !matches!(map["STATUS"].as_str(), "READY" | "PARTIAL" | "ABSENT") {
        return Err(format!("invalid CDK STATUS: {}", map["STATUS"]));
    }
    if !map["TOOLCHAIN_ROOT"].starts_with('/') {
        return Err("TOOLCHAIN_ROOT must be an absolute path".to_string());
    }
    Ok(())
}

#[derive(Debug)]
enum JsonVal {
    Str(String),
    UInt(u64),
    Array(Vec<String>),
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

    fn parse_string(&mut self, max_len: usize) -> Result<String, String> {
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
                        return Err("non-ASCII byte in JSON string".to_string());
                    }
                }
            }
            if out.len() > max_len {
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

    fn parse_string_array(&mut self) -> Result<Vec<String>, String> {
        if self.next()? != b'[' {
            return Err("expected '['".to_string());
        }
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            self.skip_ws();
            items.push(self.parse_string(512)?);
            if items.len() > 64 {
                return Err("argv exceeds 64 items".to_string());
            }
            self.skip_ws();
            match self.next()? {
                b',' => continue,
                b']' => break,
                _ => return Err("expected ',' or ']'".to_string()),
            }
        }
        Ok(items)
    }

    fn parse_object(&mut self) -> Result<BTreeMap<String, JsonVal>, String> {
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
            let key = self.parse_string(64)?;
            if map.contains_key(&key) {
                return Err(format!("duplicate JSON field: {key}"));
            }
            self.skip_ws();
            if self.next()? != b':' {
                return Err("expected ':' after key".to_string());
            }
            self.skip_ws();
            let val = match self.peek() {
                Some(b'"') => JsonVal::Str(self.parse_string(512)?),
                Some(b'0'..=b'9') => JsonVal::UInt(self.parse_uint()?),
                Some(b'[') => JsonVal::Array(self.parse_string_array()?),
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

pub fn is_safe_relative_path(rel: &str) -> bool {
    if rel.is_empty() || rel.len() > 512 || rel.contains('\0') || rel.starts_with('/') {
        return false;
    }
    let path = Path::new(rel);
    for comp in path.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

pub fn validate_exec_request(raw: &[u8]) -> Result<(), String> {
    if raw.len() > MAX_BYTES {
        return Err("exec request exceeds size limit".to_string());
    }
    let mut parser = JsonParser::new(raw);
    let obj = parser.parse_object()?;

    let expected: BTreeSet<&str> = ["schema", "source", "cwd", "argv", "timeout_secs", "target"]
        .into_iter()
        .collect();
    if obj.len() != expected.len() || obj.keys().any(|k| !expected.contains(k.as_str())) {
        return Err("exec request field set mismatch".to_string());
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

    if get_str("schema")? != "comos.exec.request.v1" {
        return Err("unsupported exec request schema".to_string());
    }
    if get_str("source")? != "explicit-user-action" {
        return Err("execution refused: source must be explicit-user-action".to_string());
    }
    let cwd = get_str("cwd")?;
    if !is_safe_relative_path(cwd) {
        return Err("unsafe relative cwd".to_string());
    }
    let target = get_str("target")?;
    if !matches!(target, "local" | "remote-plan") {
        return Err(format!("invalid execution target: {target}"));
    }
    let timeout = get_uint("timeout_secs")?;
    if !(1..=3600).contains(&timeout) {
        return Err("timeout_secs out of range (1..=3600)".to_string());
    }

    let argv = match obj.get("argv") {
        Some(JsonVal::Array(a)) => a,
        _ => return Err("argv must be a string array".to_string()),
    };
    if argv.is_empty() || argv.len() > 64 {
        return Err("argv must contain 1..=64 items".to_string());
    }
    for (idx, item) in argv.iter().enumerate() {
        if !is_printable_text(item, 512) {
            return Err(format!("argv[{idx}] is empty or contains invalid characters"));
        }
    }
    Ok(())
}

pub fn check_confined_path(root: &Path, rel: &str) -> Result<PathBuf, String> {
    if !is_safe_relative_path(rel) {
        return Err("invalid or traversing relative path".to_string());
    }
    let canon_root = fs::canonicalize(root).map_err(|e| format!("cannot canonicalize root: {e}"))?;
    let mut cur = canon_root.clone();
    for comp in Path::new(rel).components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    let target = fs::canonicalize(&cur)
                        .map_err(|_| "broken symlink inside dev root".to_string())?;
                    if !target.starts_with(&canon_root) {
                        return Err("symlink escapes dev root".to_string());
                    }
                    cur = target;
                }
            }
        }
    }
    if cur.exists() {
        let canon_final = fs::canonicalize(&cur).map_err(|e| format!("cannot canonicalize target: {e}"))?;
        if !canon_final.starts_with(&canon_root) {
            return Err("resolved path escapes dev root".to_string());
        }
        Ok(canon_final)
    } else {
        Ok(cur)
    }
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
    match args.get(1).map(String::as_str) {
        Some("devarea-state") if args.len() == 3 => {
            let raw = read_regular_bounded(Path::new(&args[2]))?;
            let s = std::str::from_utf8(&raw).map_err(|_| "invalid UTF-8".to_string())?;
            validate_devarea_state(s)
        }
        Some("cdk-manifest") if args.len() == 3 => {
            let raw = read_regular_bounded(Path::new(&args[2]))?;
            let s = std::str::from_utf8(&raw).map_err(|_| "invalid UTF-8".to_string())?;
            validate_cdk_manifest(s)
        }
        Some("exec-request") if args.len() == 3 => {
            let raw = read_regular_bounded(Path::new(&args[2]))?;
            validate_exec_request(&raw)
        }
        Some("check-path") if args.len() == 4 => {
            check_confined_path(Path::new(&args[2]), &args[3])?;
            Ok(())
        }
        _ => Err(
            "usage: comos-dev-policy {devarea-state|cdk-manifest|exec-request} <file> | check-path <root> <rel>"
                .to_string(),
        ),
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
    use std::os::unix::fs::symlink;

    #[test]
    fn valid_and_invalid_devarea_states() {
        let ready = "\
SCHEMA=comos.devarea.state.v1
STATE=READY
CAUSE=verified-devarea-ext4
PROFILE=comos-w-live-uefi
DEVICE=/dev/sdb4
PARTUUID=11111111-2222-3333-4444-555555555555
FS_UUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
MOUNT_OPTS=rw,nosuid,nodev
";
        assert!(validate_devarea_state(ready).is_ok());

        let with_noexec = ready.replace("rw,nosuid,nodev", "rw,nosuid,nodev,noexec");
        assert!(validate_devarea_state(&with_noexec).is_err());

        let missing_nosuid = ready.replace("rw,nosuid,nodev", "rw,nodev");
        assert!(validate_devarea_state(&missing_nosuid).is_err());
    }

    #[test]
    fn valid_and_invalid_exec_requests() {
        let ok = br#"{
  "schema": "comos.exec.request.v1",
  "source": "explicit-user-action",
  "cwd": "projects/demo",
  "argv": ["make", "test"],
  "timeout_secs": 30,
  "target": "local"
}"#;
        assert!(validate_exec_request(ok).is_ok());

        let from_doc = br#"{"schema":"comos.exec.request.v1","source":"document-text","cwd":"projects","argv":["id"],"timeout_secs":10,"target":"local"}"#;
        assert!(validate_exec_request(from_doc).is_err());

        let from_llm = br#"{"schema":"comos.exec.request.v1","source":"llm-proposal","cwd":"projects","argv":["id"],"timeout_secs":10,"target":"local"}"#;
        assert!(validate_exec_request(from_llm).is_err());

        let dup = br#"{"schema":"comos.exec.request.v1","source":"explicit-user-action","source":"explicit-user-action","cwd":"projects","argv":["id"],"timeout_secs":10,"target":"local"}"#;
        assert!(validate_exec_request(dup).is_err());

        let empty_argv = br#"{"schema":"comos.exec.request.v1","source":"explicit-user-action","cwd":"projects","argv":[],"timeout_secs":10,"target":"local"}"#;
        assert!(validate_exec_request(empty_argv).is_err());

        let bad_timeout = br#"{"schema":"comos.exec.request.v1","source":"explicit-user-action","cwd":"projects","argv":["id"],"timeout_secs":0,"target":"local"}"#;
        assert!(validate_exec_request(bad_timeout).is_err());
    }

    #[test]
    fn valid_cdk_manifest_and_path_confinement() {
        let m = "\
SCHEMA=comos.cdk.manifest.v1
CDK_VERSION=0.1.0
ARCH=x86_64
TOOLCHAIN_ROOT=/opt/comos-dev/toolchains
SHA256_SUMS=none
STATUS=READY
";
        assert!(validate_cdk_manifest(m).is_ok());

        let base = env::temp_dir().join(format!("comos_dev_policy_test_{}", process::id()));
        let outside = env::temp_dir().join(format!("comos_dev_policy_out_{}", process::id()));
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir_all(base.join("projects")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, base.join("projects/escape")).unwrap();

        assert!(check_confined_path(&base, "projects/new_proj/main.c").is_ok());
        assert!(check_confined_path(&base, "../etc/passwd").is_err());
        assert!(check_confined_path(&base, "/etc/passwd").is_err());
        assert!(check_confined_path(&base, "projects/escape/secret").is_err());

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&outside);
    }
}

