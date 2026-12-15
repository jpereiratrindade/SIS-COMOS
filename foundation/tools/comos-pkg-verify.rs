// SPDX-License-Identifier: GPL-3.0-only
//! Bounded, zero-dependency Rust validator for COMOS-PKG manifests and generations.
//! Rejects duplicate keys, unknown/script fields, traversal paths, file/dir collisions,
//! non-empty v1 dependencies, executable payloads in model/dataset packages, and ABI mismatches.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path};
use std::process;

const MAX_BYTES: usize = 64 * 1024;
const MAX_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024;
const MAX_FILES: usize = 128;
const MAX_GENERATION: u64 = 128;

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_pkg_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && matches!(s.as_bytes()[0], b'a'..=b'z' | b'0'..=b'9')
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

fn is_store_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && matches!(s.as_bytes()[0], b'a'..=b'z' | b'0'..=b'9')
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

fn is_signer_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

fn is_version(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    let core = s.split(['+', '-']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit())) {
        return false;
    }
    s.bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'.' | b'+' | b'-'))
}

fn is_token(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'.' | b'_' | b'-'))
}

fn is_safe_rel_path(s: &str) -> bool {
    if s.is_empty() || s.len() > 240 || s.starts_with('/') || s.contains('\0') {
        return false;
    }
    let path = Path::new(s);
    let mut count = 0usize;
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let st = seg.to_str().unwrap_or("");
                if !is_token(st, 96) {
                    return false;
                }
                count += 1;
            }
            _ => return false,
        }
    }
    (1..=12).contains(&count)
}

fn is_safe_export_path(s: &str) -> bool {
    if !is_safe_rel_path(s) {
        return false;
    }
    (s.starts_with("bin/")
        || s.starts_with("lib/")
        || s.starts_with("share/")
        || s.starts_with("include/"))
        && s.contains('/')
}

#[derive(Debug)]
enum JsonVal {
    Str(String),
    UInt(u64),
    Bool(bool),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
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

    fn parse_bool(&mut self) -> Result<bool, String> {
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err("invalid boolean literal".to_string())
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > 4 {
            return Err("JSON nesting exceeds depth limit".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => Ok(JsonVal::Str(self.parse_string(256)?)),
            Some(b'0'..=b'9') => Ok(JsonVal::UInt(self.parse_uint()?)),
            Some(b't' | b'f') => Ok(JsonVal::Bool(self.parse_bool()?)),
            Some(b'[') => Ok(JsonVal::Array(self.parse_array(depth + 1)?)),
            Some(b'{') => Ok(JsonVal::Object(self.parse_object(depth + 1)?)),
            _ => Err("unsupported JSON value".to_string()),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Vec<JsonVal>, String> {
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
            items.push(self.parse_value(depth)?);
            if items.len() > 256 {
                return Err("array exceeds 256 entries".to_string());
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

    fn parse_object(&mut self, depth: usize) -> Result<BTreeMap<String, JsonVal>, String> {
        if self.next()? != b'{' {
            return Err("expected JSON object".to_string());
        }
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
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
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.next()? {
                b',' => continue,
                b'}' => break,
                _ => return Err("expected ',' or '}'".to_string()),
            }
        }
        Ok(map)
    }

    fn parse_root_object(&mut self) -> Result<BTreeMap<String, JsonVal>, String> {
        self.skip_ws();
        let obj = self.parse_object(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("trailing data after JSON object".to_string());
        }
        Ok(obj)
    }
}

fn get_str<'a>(m: &'a BTreeMap<String, JsonVal>, k: &str) -> Result<&'a str, String> {
    match m.get(k) {
        Some(JsonVal::Str(s)) => Ok(s.as_str()),
        _ => Err(format!("field {k} must be a string")),
    }
}

fn get_uint(m: &BTreeMap<String, JsonVal>, k: &str) -> Result<u64, String> {
    match m.get(k) {
        Some(JsonVal::UInt(n)) => Ok(*n),
        _ => Err(format!("field {k} must be an unsigned integer")),
    }
}

pub fn validate_manifest(
    raw: &[u8],
    expect_abi: Option<&str>,
    expect_arch: Option<&str>,
    expect_role: Option<&str>,
) -> Result<(), String> {
    if raw.len() > MAX_BYTES {
        return Err("manifest exceeds 64 KiB limit".to_string());
    }
    let mut parser = JsonParser::new(raw);
    let obj = parser.parse_root_object()?;

    let expected: BTreeSet<&str> = [
        "schema",
        "name",
        "version",
        "arch",
        "abi",
        "role",
        "category",
        "license",
        "payload_sha256",
        "payload_bytes",
        "signer",
        "dependencies",
        "files",
        "exports",
    ]
    .into_iter()
    .collect();

    if let Some(bad_key) = obj.keys().find(|k| !expected.contains(k.as_str())) {
        return Err(format!("forbidden or unknown manifest field: {bad_key}"));
    }
    if obj.len() != expected.len() {
        return Err("missing required manifest fields".to_string());
    }

    if get_str(&obj, "schema")? != "comos.pkg.manifest.v1" {
        return Err("unsupported manifest schema".to_string());
    }
    if !is_pkg_name(get_str(&obj, "name")?) {
        return Err("invalid package name".to_string());
    }
    if !is_version(get_str(&obj, "version")?) {
        return Err("invalid package version".to_string());
    }
    let arch = get_str(&obj, "arch")?;
    if !matches!(arch, "x86_64" | "noarch") {
        return Err(format!("unsupported arch: {arch}"));
    }
    if let Some(want) = expect_arch {
        if arch != "noarch" && arch != want {
            return Err(format!("arch mismatch: got {arch}, expected {want} or noarch"));
        }
    }
    let abi = get_str(&obj, "abi")?;
    if !is_token(abi, 64) {
        return Err("invalid abi token".to_string());
    }
    if let Some(want) = expect_abi {
        if abi != want {
            return Err(format!("abi mismatch: got {abi}, expected {want}"));
        }
    }
    let role = get_str(&obj, "role")?;
    if !matches!(role, "shared" | "workstation" | "server") {
        return Err(format!("invalid role: {role}"));
    }
    if let Some(want) = expect_role {
        if role != "shared" && role != want {
            return Err(format!("role mismatch: got {role}, expected {want} or shared"));
        }
    }
    let cat = get_str(&obj, "category")?;
    if !matches!(
        cat,
        "cdk" | "tool" | "kernel-sis" | "app" | "runtime" | "intelligence" | "model" | "dataset"
    ) {
        return Err(format!("invalid category: {cat}"));
    }
    if !is_token(get_str(&obj, "license")?, 64) {
        return Err("invalid license token".to_string());
    }
    if !is_lower_hex(get_str(&obj, "payload_sha256")?, 64) {
        return Err("invalid payload_sha256".to_string());
    }
    let payload_bytes = get_uint(&obj, "payload_bytes")?;
    if payload_bytes == 0 || payload_bytes > MAX_PAYLOAD_BYTES {
        return Err("payload_bytes out of range".to_string());
    }
    if !is_signer_id(get_str(&obj, "signer")?) {
        return Err("invalid signer".to_string());
    }

    match obj.get("dependencies") {
        Some(JsonVal::Array(deps)) if deps.is_empty() => {}
        _ => return Err("v1 requires empty dependencies list []".to_string()),
    }

    let files = match obj.get("files") {
        Some(JsonVal::Array(f)) if (1..=MAX_FILES).contains(&f.len()) => f,
        _ => return Err("files must contain 1..=128 entries".to_string()),
    };
    let file_fields: BTreeSet<&str> = ["path", "size", "sha256", "executable"].into_iter().collect();
    let mut file_paths = BTreeSet::new();
    for entry in files {
        let JsonVal::Object(fobj) = entry else {
            return Err("file entry must be an object".to_string());
        };
        if fobj.len() != file_fields.len() || fobj.keys().any(|k| !file_fields.contains(k.as_str())) {
            return Err("invalid file entry fields".to_string());
        }
        let path = get_str(fobj, "path")?;
        if !is_safe_rel_path(path) {
            return Err(format!("invalid file path: {path}"));
        }
        if !file_paths.insert(path.to_string()) {
            return Err(format!("duplicate file path: {path}"));
        }
        let size = get_uint(fobj, "size")?;
        if size > MAX_PAYLOAD_BYTES {
            return Err("file size exceeds limit".to_string());
        }
        if !is_lower_hex(get_str(fobj, "sha256")?, 64) {
            return Err(format!("invalid sha256 for file: {path}"));
        }
        let executable = match fobj.get("executable") {
            Some(JsonVal::Bool(b)) => *b,
            _ => return Err(format!("executable must be bool for file: {path}")),
        };
        if executable && matches!(cat, "model" | "dataset") {
            return Err(format!("executable file forbidden in {cat} package: {path}"));
        }
    }
    for p in &file_paths {
        let parts: Vec<&str> = p.split('/').collect();
        for i in 1..parts.len() {
            let prefix = parts[..i].join("/");
            if file_paths.contains(&prefix) {
                return Err(format!("file/directory path collision: {prefix} vs {p}"));
            }
        }
    }

    let exports = match obj.get("exports") {
        Some(JsonVal::Array(a)) => a,
        _ => return Err("exports must be an array".to_string()),
    };
    let mut seen_exports = BTreeSet::new();
    for item in exports {
        let JsonVal::Str(s) = item else {
            return Err("exports items must be strings".to_string());
        };
        if !is_safe_export_path(s) {
            return Err(format!("invalid export path: {s}"));
        }
        if !seen_exports.insert(s.as_str()) {
            return Err(format!("duplicate export path: {s}"));
        }
        if !file_paths.contains(s.as_str()) {
            return Err(format!("exported path not listed in files: {s}"));
        }
    }
    Ok(())
}

pub fn validate_generation(raw: &[u8]) -> Result<(), String> {
    if raw.len() > MAX_BYTES {
        return Err("generation file exceeds 64 KiB limit".to_string());
    }
    let mut parser = JsonParser::new(raw);
    let obj = parser.parse_root_object()?;

    let expected: BTreeSet<&str> = ["schema", "generation", "created_unix", "packages"]
        .into_iter()
        .collect();
    if obj.len() != expected.len() || obj.keys().any(|k| !expected.contains(k.as_str())) {
        return Err("generation field set mismatch".to_string());
    }

    match obj.get("schema") {
        Some(JsonVal::Str(s)) if s == "comos.pkg.generation.v1" => {}
        _ => return Err("unsupported generation schema".to_string()),
    }
    match obj.get("generation") {
        Some(JsonVal::UInt(n)) if (1..=MAX_GENERATION).contains(n) => {}
        _ => return Err("generation number must be 1..=128".to_string()),
    }
    match obj.get("created_unix") {
        Some(JsonVal::UInt(n)) if *n >= 1 => {}
        _ => return Err("created_unix must be >= 1".to_string()),
    }
    let pkgs = match obj.get("packages") {
        Some(JsonVal::Array(a)) => a,
        _ => return Err("packages must be an array".to_string()),
    };
    let mut seen = BTreeSet::new();
    for item in pkgs {
        let JsonVal::Str(p) = item else {
            return Err("packages entries must be strings".to_string());
        };
        if !is_store_id(p) {
            return Err(format!("invalid store_id in generation: {p}"));
        }
        if !seen.insert(p.as_str()) {
            return Err(format!("duplicate store_id in generation: {p}"));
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
        return Err("file exceeds 64 KiB limit".to_string());
    }
    Ok(buf)
}

fn run(args: &[String]) -> Result<String, String> {
    if args.len() < 3 {
        return Err("usage: comos-pkg-verify {manifest|generation} <file> [--expect-abi A] [--expect-arch X] [--expect-role R]".to_string());
    }
    let kind = args[1].as_str();
    let raw = read_regular_bounded(Path::new(&args[2]))?;
    match kind {
        "manifest" => {
            let mut expect_abi: Option<&str> = None;
            let mut expect_arch: Option<&str> = None;
            let mut expect_role: Option<&str> = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--expect-abi" if i + 1 < args.len() => {
                        expect_abi = Some(args[i + 1].as_str());
                        i += 2;
                    }
                    "--expect-arch" if i + 1 < args.len() => {
                        expect_arch = Some(args[i + 1].as_str());
                        i += 2;
                    }
                    "--expect-role" if i + 1 < args.len() => {
                        expect_role = Some(args[i + 1].as_str());
                        i += 2;
                    }
                    other => return Err(format!("unknown option: {other}")),
                }
            }
            validate_manifest(&raw, expect_abi, expect_arch, expect_role)?;
            Ok("manifest".to_string())
        }
        "generation" if args.len() == 3 => {
            validate_generation(&raw)?;
            Ok("generation".to_string())
        }
        _ => Err(format!("unsupported verification kind or arguments: {kind}")),
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match run(&args) {
        Ok(kind) => println!("VALID: {kind}"),
        Err(err) => {
            eprintln!("INVALID: {err}");
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_MANIFEST: &[u8] = br#"{
  "schema": "comos.pkg.manifest.v1",
  "name": "comos-cdk-core",
  "version": "0.1.0",
  "arch": "x86_64",
  "abi": "comos-abi-1",
  "role": "shared",
  "category": "cdk",
  "license": "GPL-3.0-only",
  "payload_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "payload_bytes": 1024,
  "signer": "comos-local-dev",
  "dependencies": [],
  "files": [
    {
      "path": "bin/comos-cdk-ext",
      "size": 128,
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "executable": true
    }
  ],
  "exports": ["bin/comos-cdk-ext"]
}"#;

    #[test]
    fn valid_manifest_and_abi_role_checks() {
        assert!(validate_manifest(VALID_MANIFEST, Some("comos-abi-1"), Some("x86_64"), Some("workstation")).is_ok());
        assert!(validate_manifest(VALID_MANIFEST, Some("comos-abi-1"), Some("x86_64"), Some("server")).is_ok());
        assert!(validate_manifest(VALID_MANIFEST, Some("comos-abi-2"), Some("x86_64"), Some("workstation")).is_err());
        assert!(validate_manifest(VALID_MANIFEST, Some("comos-abi-1"), Some("aarch64"), Some("workstation")).is_err());
    }

    #[test]
    fn reject_scripts_deps_data_exec_and_collisions() {
        let with_script = String::from_utf8_lossy(VALID_MANIFEST).replace(
            r#""exports": ["bin/comos-cdk-ext"]"#,
            r#""exports": ["bin/comos-cdk-ext"], "postinst": "id""#,
        );
        assert!(validate_manifest(with_script.as_bytes(), None, None, None).is_err());

        let with_deps = String::from_utf8_lossy(VALID_MANIFEST).replace(
            r#""dependencies": []"#,
            r#""dependencies": ["foo"]"#,
        );
        assert!(validate_manifest(with_deps.as_bytes(), None, None, None).is_err());

        let dataset_exec = String::from_utf8_lossy(VALID_MANIFEST).replace(
            r#""category": "cdk""#,
            r#""category": "dataset""#,
        );
        assert!(validate_manifest(dataset_exec.as_bytes(), None, None, None).is_err());

        let collision = br#"{
  "schema": "comos.pkg.manifest.v1",
  "name": "col",
  "version": "0.1.0",
  "arch": "noarch",
  "abi": "comos-abi-1",
  "role": "shared",
  "category": "tool",
  "license": "MIT",
  "payload_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "payload_bytes": 10,
  "signer": "s",
  "dependencies": [],
  "files": [
    {"path": "bin/a", "size": 5, "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "executable": true},
    {"path": "bin/a/b", "size": 5, "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "executable": false}
  ],
  "exports": []
}"#;
        assert!(validate_manifest(collision, None, None, None).is_err());

        let unlisted_export = String::from_utf8_lossy(VALID_MANIFEST).replace(
            r#""exports": ["bin/comos-cdk-ext"]"#,
            r#""exports": ["bin/missing"]"#,
        );
        assert!(validate_manifest(unlisted_export.as_bytes(), None, None, None).is_err());
    }

    #[test]
    fn valid_and_invalid_generations() {
        let gen_ok = br#"{"schema":"comos.pkg.generation.v1","generation":1,"created_unix":1790000000,"packages":["comos-cdk-core-0.1.0-0123456789ab"]}"#;
        assert!(validate_generation(gen_ok).is_ok());

        let gen_zero = br#"{"schema":"comos.pkg.generation.v1","generation":0,"created_unix":1790000000,"packages":[]}"#;
        assert!(validate_generation(gen_zero).is_err());

        let gen_over = br#"{"schema":"comos.pkg.generation.v1","generation":129,"created_unix":1790000000,"packages":[]}"#;
        assert!(validate_generation(gen_over).is_err());

        let gen_dup = br#"{"schema":"comos.pkg.generation.v1","generation":2,"created_unix":1790000000,"packages":["a-1","a-1"]}"#;
        assert!(validate_generation(gen_dup).is_err());
    }
}
