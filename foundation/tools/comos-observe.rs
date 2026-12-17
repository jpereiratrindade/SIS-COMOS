// SPDX-License-Identifier: GPL-3.0-only
//! Bounded, read-only local host health and observability probe for COMOS-S.
#![forbid(unsafe_code)]

use std::env;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::path::Path;
use std::process::{Command, ExitCode};

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonVal {
    Null,
    Bool(bool),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn get(&self, key: &str) -> Option<&JsonVal> {
        match self {
            JsonVal::Obj(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            JsonVal::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

fn parse_json(input: &str) -> Option<JsonVal> {
    let bytes = input.as_bytes();
    let mut pos = 0;

    fn skip_ws(b: &[u8], p: &mut usize) {
        while *p < b.len() && b[*p].is_ascii_whitespace() {
            *p += 1;
        }
    }

    fn parse_str(b: &[u8], p: &mut usize) -> Option<String> {
        if *p >= b.len() || b[*p] != b'"' {
            return None;
        }
        *p += 1;
        let mut out = String::new();
        while *p < b.len() {
            let ch = b[*p];
            if ch == b'"' {
                *p += 1;
                return Some(out);
            }
            if ch == b'\\' {
                *p += 1;
                if *p >= b.len() {
                    return None;
                }
                match b[*p] {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if *p + 4 >= b.len() {
                            return None;
                        }
                        let hex = std::str::from_utf8(&b[*p + 1..*p + 5]).ok()?;
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        *p += 4;
                    }
                    _ => return None,
                }
                *p += 1;
            } else {
                let rest = std::str::from_utf8(&b[*p..]).ok()?;
                let c = rest.chars().next()?;
                out.push(c);
                *p += c.len_utf8();
            }
        }
        None
    }

    fn parse_val(b: &[u8], p: &mut usize, depth: usize) -> Option<JsonVal> {
        if depth > 32 {
            return None;
        }
        skip_ws(b, p);
        if *p >= b.len() {
            return None;
        }
        match b[*p] {
            b'"' => parse_str(b, p).map(JsonVal::Str),
            b't' => {
                if b[*p..].starts_with(b"true") {
                    *p += 4;
                    Some(JsonVal::Bool(true))
                } else {
                    None
                }
            }
            b'f' => {
                if b[*p..].starts_with(b"false") {
                    *p += 5;
                    Some(JsonVal::Bool(false))
                } else {
                    None
                }
            }
            b'n' => {
                if b[*p..].starts_with(b"null") {
                    *p += 4;
                    Some(JsonVal::Null)
                } else {
                    None
                }
            }
            b'[' => {
                *p += 1;
                let mut arr = Vec::new();
                skip_ws(b, p);
                if *p < b.len() && b[*p] == b']' {
                    *p += 1;
                    return Some(JsonVal::Arr(arr));
                }
                loop {
                    arr.push(parse_val(b, p, depth + 1)?);
                    skip_ws(b, p);
                    if *p >= b.len() {
                        return None;
                    }
                    if b[*p] == b']' {
                        *p += 1;
                        return Some(JsonVal::Arr(arr));
                    }
                    if b[*p] != b',' {
                        return None;
                    }
                    *p += 1;
                }
            }
            b'{' => {
                *p += 1;
                let mut obj = Vec::new();
                skip_ws(b, p);
                if *p < b.len() && b[*p] == b'}' {
                    *p += 1;
                    return Some(JsonVal::Obj(obj));
                }
                loop {
                    skip_ws(b, p);
                    let key = parse_str(b, p)?;
                    skip_ws(b, p);
                    if *p >= b.len() || b[*p] != b':' {
                        return None;
                    }
                    *p += 1;
                    let val = parse_val(b, p, depth + 1)?;
                    obj.push((key, val));
                    skip_ws(b, p);
                    if *p >= b.len() {
                        return None;
                    }
                    if b[*p] == b'}' {
                        *p += 1;
                        return Some(JsonVal::Obj(obj));
                    }
                    if b[*p] != b',' {
                        return None;
                    }
                    *p += 1;
                }
            }
            c if c == b'-' || c.is_ascii_digit() => {
                let start = *p;
                if b[*p] == b'-' {
                    *p += 1;
                }
                while *p < b.len()
                    && (b[*p].is_ascii_digit()
                        || matches!(b[*p], b'.' | b'e' | b'E' | b'+' | b'-'))
                {
                    *p += 1;
                }
                let raw = std::str::from_utf8(&b[start..*p]).ok()?.to_string();
                Some(JsonVal::Str(raw))
            }
            _ => None,
        }
    }

    let val = parse_val(bytes, &mut pos, 0)?;
    skip_ws(bytes, &mut pos);
    if pos == bytes.len() {
        Some(val)
    } else {
        None
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn read_bounded(path: &Path, limit: usize) -> io::Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds read limit",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8"))
}

fn uptime_seconds(input: &str) -> io::Result<u64> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid procfs uptime");
    let first = input.split_ascii_whitespace().next().ok_or_else(invalid)?;
    let (whole, fraction) = first.split_once('.').ok_or_else(invalid)?;
    if whole.is_empty()
        || fraction.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid());
    }
    whole.parse::<u64>().map_err(|_| invalid())
}

fn parse_loadavg(input: &str) -> Option<(String, String, String)> {
    let mut parts = input.split_ascii_whitespace();
    let one = parts.next()?.to_string();
    let five = parts.next()?.to_string();
    let fifteen = parts.next()?.to_string();
    Some((one, five, fifteen))
}

fn parse_meminfo(input: &str) -> (Option<u64>, Option<u64>) {
    let mut total = None;
    let mut available = None;
    for line in input.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            available = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        }
    }
    (total, available)
}

fn is_recovery_cmdline(cmdline: &str) -> bool {
    cmdline
        .split_ascii_whitespace()
        .any(|w| w == "comos.mode=recovery")
}

fn extract_cmdline_param(cmdline: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    cmdline
        .split_ascii_whitespace()
        .rfind(|w| w.starts_with(&prefix))
        .map(|w| w[prefix.len()..].to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MountEntry {
    device: String,
    mountpoint: String,
    fstype: String,
    options: Vec<String>,
}

impl MountEntry {
    fn has_opt(&self, opt: &str) -> bool {
        self.options.iter().any(|o| o == opt)
    }
}

fn parse_mounts(input: &str) -> Vec<MountEntry> {
    let mut out = Vec::new();
    for line in input.lines() {
        let mut parts = line.split_ascii_whitespace();
        let (Some(dev), Some(mp), Some(fs), Some(opts)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        out.push(MountEntry {
            device: dev.to_string(),
            mountpoint: mp.to_string(),
            fstype: fs.to_string(),
            options: opts.split(',').map(|s| s.to_string()).collect(),
        });
    }
    out
}

fn find_mount<'a>(mounts: &'a [MountEntry], target: &str) -> Option<&'a MountEntry> {
    mounts.iter().rev().find(|m| m.mountpoint == target)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiskUsage {
    total_kb: u64,
    used_kb: u64,
    available_kb: u64,
    used_pct: u64,
}

fn parse_df_capacity(df_output: &str, target: &str) -> Option<DiskUsage> {
    for line in df_output.lines().rev() {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let n = parts.len();
        if parts[n - 1] != target {
            continue;
        }
        let pct_raw = parts[n - 2].strip_suffix('%')?;
        let used_pct = pct_raw.parse::<u64>().ok()?;
        let available_kb = parts[n - 3].parse::<u64>().ok()?;
        let used_kb = parts[n - 4].parse::<u64>().ok()?;
        let total_kb = parts[n - 5].parse::<u64>().ok()?;
        return Some(DiskUsage {
            total_kb,
            used_kb,
            available_kb,
            used_pct,
        });
    }
    None
}

fn probe_df(target: &str) -> Option<DiskUsage> {
    let df_bin = if Path::new("/bin/df").is_file() {
        "/bin/df"
    } else {
        "df"
    };
    let output = Command::new(df_bin)
        .args(["-k", "-P", target])
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    parse_df_capacity(&text, target)
}

fn parse_kv_state(input: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            out.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

fn kv_get<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .rfind(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ServerPolicy {
    network_enabled: bool,
    ssh_enabled: bool,
    repository_enabled: bool,
}

fn parse_server_policy(input: &str) -> Option<ServerPolicy> {
    let root = parse_json(input)?;
    let net = root.get("network")?.get("enabled")?.as_bool()?;
    let ssh = root.get("ssh")?.get("enabled")?.as_bool()?;
    Some(ServerPolicy {
        network_enabled: net,
        ssh_enabled: ssh,
        repository_enabled: root.get("repository")
            .and_then(|r| r.get("enabled")).and_then(|e| e.as_bool()).unwrap_or(false),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NtpTracking {
    configured: bool,
    synchronized: bool,
    state: String,
    ref_id: Option<String>,
    ref_ip: Option<String>,
    stratum: Option<u32>,
    offset_seconds: Option<String>,
    leap_status: Option<String>,
}

fn parse_chrony_csv(input: &str, configured: bool) -> Option<NtpTracking> {
    let line = input.lines().find(|l| !l.trim().is_empty())?;
    let fields: Vec<&str> = line.split(',').collect();
    if fields.len() < 14 {
        return None;
    }
    let ref_id = fields[0].trim();
    let ref_ip = fields[1].trim();
    let stratum = fields[2].trim().parse::<u32>().ok()?;
    let offset_seconds = fields[4].trim();
    let leap_status = fields[13].trim();
    let synchronized = (1..=15).contains(&stratum)
        && !leap_status.is_empty()
        && !leap_status.eq_ignore_ascii_case("Not synchronised");
    Some(NtpTracking {
        configured,
        synchronized,
        state: if synchronized {
            "synchronized".to_string()
        } else {
            "configured-unsynchronized".to_string()
        },
        ref_id: if ref_id.is_empty() {
            None
        } else {
            Some(ref_id.to_string())
        },
        ref_ip: if ref_ip.is_empty() {
            None
        } else {
            Some(ref_ip.to_string())
        },
        stratum: Some(stratum),
        offset_seconds: if offset_seconds.is_empty() {
            None
        } else {
            Some(offset_seconds.to_string())
        },
        leap_status: if leap_status.is_empty() {
            None
        } else {
            Some(leap_status.to_string())
        },
    })
}

fn probe_chrony(configured: bool, chronyd_running: bool, recovery: bool) -> NtpTracking {
    if recovery {
        return NtpTracking {
            configured,
            synchronized: false,
            state: "disabled-recovery".to_string(),
            ref_id: None,
            ref_ip: None,
            stratum: None,
            offset_seconds: None,
            leap_status: None,
        };
    }
    if !chronyd_running {
        return NtpTracking {
            configured,
            synchronized: false,
            state: "stopped".to_string(),
            ref_id: None,
            ref_ip: None,
            stratum: None,
            offset_seconds: None,
            leap_status: None,
        };
    }
    let chronyc_bin = if Path::new("/usr/bin/chronyc").is_file() {
        "/usr/bin/chronyc"
    } else {
        "chronyc"
    };
    if let Ok(output) = Command::new(chronyc_bin)
        .args(["-c", "tracking"])
        .env("LC_ALL", "C")
        .output()
    {
        if output.status.success() {
            if let Ok(text) = String::from_utf8(output.stdout) {
                if let Some(parsed) = parse_chrony_csv(&text, configured) {
                    return parsed;
                }
            }
        }
    }
    NtpTracking {
        configured,
        synchronized: false,
        state: "configured-unsynchronized".to_string(),
        ref_id: None,
        ref_ip: None,
        stratum: None,
        offset_seconds: None,
        leap_status: None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ServiceStatus {
    state: String,
    pid: Option<u32>,
    detail: Option<String>,
}

fn python_script_matches(dir: &Path, expected_names: &[&str]) -> bool {
    let bytes = fs::read(dir.join("cmdline")).unwrap_or_default();
    let args: Vec<&str> = bytes.split(|b| *b == 0).filter(|s| !s.is_empty())
        .filter_map(|s| std::str::from_utf8(s).ok()).collect();
    if !args.first().and_then(|a| Path::new(a).file_name()).and_then(|s| s.to_str())
        .map(|s| s.starts_with("python3")).unwrap_or(false) { return false; }
    for arg in args.iter().skip(1) {
        if *arg == "-c" || *arg == "-m" { return false; }
        if arg.starts_with('-') { continue; }
        return Path::new(arg).file_name().and_then(|s| s.to_str())
            .map(|s| expected_names.contains(&s)).unwrap_or(false);
    }
    false
}

fn match_proc_pid(pid: u32, expected_names: &[&str], proc_root: &Path) -> ServiceStatus {
    let dir = proc_root.join(pid.to_string());
    if !dir.is_dir() {
        return ServiceStatus {
            state: "not-running".to_string(),
            pid: Some(pid),
            detail: None,
        };
    }

    match fs::read_link(dir.join("exe")) {
        Ok(target) => {
            let base = target.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let applet_matches = base == "busybox" && expected_names.contains(&"udhcpc")
                && fs::read(dir.join("cmdline")).ok().map(|bytes| {
                    let args: Vec<&[u8]> = bytes.split(|b| *b == 0).filter(|s| !s.is_empty()).collect();
                    args.first().and_then(|a| std::str::from_utf8(a).ok())
                        .and_then(|a| Path::new(a).file_name()).and_then(|a| a.to_str()) == Some("udhcpc")
                    || (args.first().and_then(|a| std::str::from_utf8(a).ok())
                        .and_then(|a| Path::new(a).file_name()).and_then(|a| a.to_str()) == Some("busybox")
                        && args.get(1).copied() == Some(b"udhcpc".as_slice()))
                }).unwrap_or(false);
            if expected_names.contains(&base) || applet_matches
                || (base.starts_with("python3") && python_script_matches(&dir, expected_names)) {
                ServiceStatus {
                    state: "running".to_string(),
                    pid: Some(pid),
                    detail: None,
                }
            } else {
                ServiceStatus {
                    state: "executable-mismatch".to_string(),
                    pid: Some(pid),
                    detail: Some(base.to_string()),
                }
            }
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            let comm = read_bounded(&dir.join("comm"), 128)
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let cmdline_bytes = fs::read(dir.join("cmdline")).unwrap_or_default();
            let argv: Vec<String> = cmdline_bytes
                .split(|b| *b == 0)
                .filter(|s| !s.is_empty())
                .filter_map(|s| std::str::from_utf8(s).ok().map(|x| x.to_string()))
                .collect();
            let argv0_base = argv
                .first()
                .and_then(|a| Path::new(a).file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let argv1_base = argv
                .get(1)
                .and_then(|a| Path::new(a).file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let matched = expected_names.iter().any(|name| {
                comm == *name
                    || argv0_base == *name
                    || argv1_base == *name
                    || (name.len() > 15 && comm == &name[..15])
            });
            if matched || python_script_matches(&dir, expected_names) {
                ServiceStatus {
                    state: "running".to_string(),
                    pid: Some(pid),
                    detail: Some("verified-via-proc-comm".to_string()),
                }
            } else if comm.is_empty() && argv.is_empty() {
                ServiceStatus {
                    state: "present-unverified".to_string(),
                    pid: Some(pid),
                    detail: None,
                }
            } else {
                ServiceStatus {
                    state: "executable-mismatch".to_string(),
                    pid: Some(pid),
                    detail: Some(comm),
                }
            }
        }
        Err(_) => ServiceStatus {
            state: "unobservable".to_string(),
            pid: Some(pid),
            detail: None,
        },
    }
}

fn observe_pidfile(pidfile: &Path, expected_names: &[&str], proc_root: &Path) -> ServiceStatus {
    if !pidfile.is_file() {
        return ServiceStatus {
            state: "not-recorded".to_string(),
            pid: None,
            detail: None,
        };
    }
    let Ok(raw) = read_bounded(pidfile, 64) else {
        return ServiceStatus {
            state: "invalid-pidfile".to_string(),
            pid: None,
            detail: None,
        };
    };
    let trimmed = raw.trim();
    let Ok(pid) = trimmed.parse::<u32>() else {
        return ServiceStatus {
            state: "invalid-pidfile".to_string(),
            pid: None,
            detail: None,
        };
    };
    if pid == 0 {
        return ServiceStatus {
            state: "invalid-pidfile".to_string(),
            pid: None,
            detail: None,
        };
    }
    match_proc_pid(pid, expected_names, proc_root)
}

#[derive(Debug, Clone)]
struct MountHealthInput {
    mount: Option<MountEntry>,
    usage: Option<DiskUsage>,
    state: Option<String>,
    cause: Option<String>,
    enabled: bool,
}

#[derive(Debug, Clone)]
struct HealthEvalInput {
    recovery: bool,
    root: MountHealthInput,
    data: MountHealthInput,
    var_log: MountHealthInput,
    dev_area: MountHealthInput,
    network_enabled: bool,
    ssh_enabled: bool,
    chrony_configured: bool,
    pkg_repo_configured: bool,
    sshd: ServiceStatus,
    udhcpc: ServiceStatus,
    lease_state: Option<String>,
    chronyd: ServiceStatus,
    pkg_repo: ServiceStatus,
    ntp: NtpTracking,
}

fn evaluate_health(input: &HealthEvalInput, require_ntp_sync: bool) -> (bool, Vec<String>) {
    let mut issues = Vec::new();

    match &input.root.mount {
        None => issues.push("mount:/:missing".to_string()),
        Some(m) => {
            if !m.has_opt("ro") {
                issues.push("mount:/:not-ro".to_string());
            }
            if let Some(u) = &input.root.usage {
                if u.used_pct >= 95 {
                    issues.push("disk:/:capacity-high".to_string());
                }
            }
        }
    }

    if input.recovery {
        if input.data.mount.is_some() {
            issues.push("mount:/data:unexpected-in-recovery".to_string());
        }
        if input.var_log.mount.is_none() {
            issues.push("mount:/var/log:missing".to_string());
        }
    } else {
        match &input.data.mount {
            None => issues.push("mount:/data:missing".to_string()),
            Some(m) => {
                if !m.has_opt("nosuid") || !m.has_opt("nodev") || !m.has_opt("noexec") {
                    issues.push("mount:/data:missing-noexec-policy".to_string());
                }
                if input.data.state.as_deref() != Some("READY") {
                    issues.push("mount:/data:state-not-ready".to_string());
                }
                if let Some(u) = &input.data.usage {
                    if u.used_pct >= 95 {
                        issues.push("disk:/data:capacity-high".to_string());
                    }
                }
            }
        }

        match &input.var_log.mount {
            None => issues.push("mount:/var/log:missing".to_string()),
            Some(m) => {
                if input.data.state.as_deref() == Some("READY") {
                    if m.fstype == "tmpfs" {
                        issues.push("mount:/var/log:not-persistent".to_string());
                    } else if !m.has_opt("noexec") {
                        issues.push("mount:/var/log:missing-noexec".to_string());
                    }
                }
            }
        }

        if input.dev_area.enabled || input.dev_area.mount.is_some() {
            match &input.dev_area.mount {
                None => issues.push("mount:/opt/comos-dev:missing".to_string()),
                Some(m) => {
                    if m.has_opt("noexec") || !m.has_opt("nosuid") || !m.has_opt("nodev") {
                        issues.push("mount:/opt/comos-dev:invalid-exec-policy".to_string());
                    }
                    if input.dev_area.enabled
                        && input.dev_area.state.as_deref() != Some("READY")
                    {
                        issues.push("mount:/opt/comos-dev:state-not-ready".to_string());
                    }
                    if let Some(u) = &input.dev_area.usage {
                        if u.used_pct >= 95 {
                            issues.push("disk:/opt/comos-dev:capacity-high".to_string());
                        }
                    }
                }
            }
        }

        if input.network_enabled {
            if input.udhcpc.state != "running" {
                issues.push(format!("service:udhcpc:{}", input.udhcpc.state));
            }
            if matches!(
                input.lease_state.as_deref(),
                Some("NETWORK_LOST" | "STOPPED")
            ) {
                issues.push("network:lease-lost".to_string());
            }
        }

        if input.ssh_enabled && input.sshd.state != "running" {
            issues.push(format!("service:sshd:{}", input.sshd.state));
        }

        if input.chrony_configured && input.chronyd.state != "running" {
            issues.push(format!("service:chronyd:{}", input.chronyd.state));
        }

        if input.pkg_repo_configured && input.pkg_repo.state != "running" {
            issues.push(format!("service:comos-pkg-repo:{}", input.pkg_repo.state));
        }
    }

    if require_ntp_sync && !input.ntp.synchronized {
        issues.push("ntp:not-synchronized".to_string());
    }

    (issues.is_empty(), issues)
}

fn opt_str_json(val: Option<&str>) -> String {
    match val {
        Some(s) => json_escape(s),
        None => "null".to_string(),
    }
}

fn opt_u64_json(val: Option<u64>) -> String {
    match val {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    }
}

fn opt_u32_json(val: Option<u32>) -> String {
    match val {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    }
}

fn mount_json(info: &MountHealthInput, extra_mode: Option<&str>) -> String {
    let mounted = info.mount.is_some();
    let device = info.mount.as_ref().map(|m| m.device.as_str());
    let fstype = info.mount.as_ref().map(|m| m.fstype.as_str());
    let opts = info.mount.as_ref().map(|m| m.options.join(","));
    let total_kb = info.usage.as_ref().map(|u| u.total_kb);
    let used_kb = info.usage.as_ref().map(|u| u.used_kb);
    let avail_kb = info.usage.as_ref().map(|u| u.available_kb);
    let used_pct = info.usage.as_ref().map(|u| u.used_pct);

    let mut out = format!(
        "{{\"mounted\":{},\"device\":{},\"fstype\":{},\"options\":{},\"state\":{},\"cause\":{},\"total_kb\":{},\"used_kb\":{},\"available_kb\":{},\"used_pct\":{}",
        mounted,
        opt_str_json(device),
        opt_str_json(fstype),
        opt_str_json(opts.as_deref()),
        opt_str_json(info.state.as_deref()),
        opt_str_json(info.cause.as_deref()),
        opt_u64_json(total_kb),
        opt_u64_json(used_kb),
        opt_u64_json(avail_kb),
        opt_u64_json(used_pct),
    );
    if let Some(m) = extra_mode {
        out.push_str(&format!(",\"mode\":{}", json_escape(m)));
    }
    out.push('}');
    out
}

fn service_json(status: &ServiceStatus) -> String {
    format!(
        "{{\"state\":{},\"pid\":{},\"detail\":{}}}",
        json_escape(&status.state),
        opt_u32_json(status.pid),
        opt_str_json(status.detail.as_deref())
    )
}

fn run_health(require_ntp_sync: bool) -> io::Result<bool> {
    let uptime_raw = read_bounded(Path::new("/proc/uptime"), 128)?;
    let uptime = uptime_seconds(&uptime_raw)?;

    let loadavg = read_bounded(Path::new("/proc/loadavg"), 256)
        .ok()
        .and_then(|s| parse_loadavg(&s));
    let (mem_total_kb, mem_available_kb) = read_bounded(Path::new("/proc/meminfo"), 16384)
        .map(|s| parse_meminfo(&s))
        .unwrap_or((None, None));
    let cmdline = read_bounded(Path::new("/proc/cmdline"), 8192).unwrap_or_default();
    let recovery = is_recovery_cmdline(&cmdline);

    let mounts_raw = read_bounded(Path::new("/proc/mounts"), 65536).unwrap_or_default();
    let mounts = parse_mounts(&mounts_raw);

    let storage_pairs = read_bounded(Path::new("/run/comos/storage.state"), 4096)
        .map(|s| parse_kv_state(&s))
        .unwrap_or_default();
    let devarea_pairs = read_bounded(Path::new("/run/comos/devarea.state"), 4096)
        .map(|s| parse_kv_state(&s))
        .unwrap_or_default();
    let devconf_pairs = read_bounded(Path::new("/etc/comos/devarea.conf"), 4096)
        .map(|s| parse_kv_state(&s))
        .unwrap_or_default();
    let dev_enabled = kv_get(&devconf_pairs, "COMOS_DEV_MODE")
        .map(|v| v != "disabled")
        .unwrap_or(false);

    let root_mount = find_mount(&mounts, "/").cloned();
    let data_mount = find_mount(&mounts, "/data").cloned();
    let var_log_mount = find_mount(&mounts, "/var/log").cloned();
    let dev_mount = find_mount(&mounts, "/opt/comos-dev").cloned();

    let root_info = MountHealthInput {
        usage: if root_mount.is_some() {
            probe_df("/")
        } else {
            None
        },
        mount: root_mount,
        state: Some("READY".to_string()),
        cause: None,
        enabled: true,
    };
    let data_info = MountHealthInput {
        usage: if data_mount.is_some() {
            probe_df("/data")
        } else {
            None
        },
        mount: data_mount,
        state: kv_get(&storage_pairs, "STATE").map(|s| s.to_string()),
        cause: kv_get(&storage_pairs, "CAUSE").map(|s| s.to_string()),
        enabled: !recovery,
    };
    let var_log_mode = match &var_log_mount {
        Some(m) if m.fstype == "tmpfs" => "tmpfs",
        Some(_) => "persistent",
        None => "missing",
    };
    let var_log_info = MountHealthInput {
        usage: if var_log_mount.is_some() {
            probe_df("/var/log")
        } else {
            None
        },
        mount: var_log_mount,
        state: Some(var_log_mode.to_string()),
        cause: None,
        enabled: true,
    };
    let dev_info = MountHealthInput {
        usage: if dev_mount.is_some() {
            probe_df("/opt/comos-dev")
        } else {
            None
        },
        mount: dev_mount,
        state: if dev_enabled || find_mount(&mounts, "/opt/comos-dev").is_some() {
            kv_get(&devarea_pairs, "STATE").map(|s| s.to_string())
        } else {
            Some("disabled".to_string())
        },
        cause: kv_get(&devarea_pairs, "CAUSE").map(|s| s.to_string()),
        enabled: dev_enabled,
    };

    let policy = read_bounded(Path::new("/etc/comos/server.json"), 16384)
        .ok()
        .and_then(|s| parse_server_policy(&s));
    let network_enabled = policy.as_ref().map(|p| p.network_enabled).unwrap_or(false);
    let ssh_enabled = policy.as_ref().map(|p| p.ssh_enabled).unwrap_or(false);

    let proc_root = Path::new("/proc");
    let sshd = if recovery || !ssh_enabled {
        ServiceStatus {
            state: "disabled".to_string(),
            pid: None,
            detail: None,
        }
    } else {
        observe_pidfile(
            Path::new("/run/comos/server/sshd.pid"),
            &["sshd"],
            proc_root,
        )
    };
    let udhcpc = if recovery || !network_enabled {
        ServiceStatus {
            state: "disabled".to_string(),
            pid: None,
            detail: None,
        }
    } else {
        observe_pidfile(
            Path::new("/run/comos/server/dhcp.pid"),
            &["udhcpc"],
            proc_root,
        )
    };
    let lease_state = read_bounded(Path::new("/run/comos/server/network.json"), 4096)
        .ok()
        .and_then(|s| parse_json(&s))
        .and_then(|v| v.get("state").and_then(|x| x.as_str()).map(|x| x.to_string()));

    let chrony_configured = Path::new("/etc/chrony.conf").is_file();
    let chronyd = if recovery {
        ServiceStatus {
            state: "disabled".to_string(),
            pid: None,
            detail: None,
        }
    } else if chrony_configured {
        observe_pidfile(
            Path::new("/run/chrony/chronyd.pid"),
            &["chronyd"],
            proc_root,
        )
    } else {
        ServiceStatus {
            state: "not-configured".to_string(),
            pid: None,
            detail: None,
        }
    };

    let pkg_repo_configured = policy.as_ref().map(|p| p.repository_enabled).unwrap_or(false)
        || Path::new("/etc/comos/pkg-repo.json")
        .is_file()
        && read_bounded(Path::new("/etc/comos/pkg-repo.json"), 4096)
            .ok()
            .and_then(|s| parse_json(&s))
            .and_then(|v| v.get("enabled").and_then(|b| b.as_bool()))
            .unwrap_or(false);
    let pkg_repo = if recovery {
        ServiceStatus {
            state: "disabled".to_string(),
            pid: None,
            detail: None,
        }
    } else if pkg_repo_configured {
        observe_pidfile(
            Path::new("/run/comos/pkg-repo.pid"),
            &["comos-pkg-repo"],
            proc_root,
        )
    } else {
        ServiceStatus {
            state: "not-configured".to_string(),
            pid: None,
            detail: None,
        }
    };

    let ntp = probe_chrony(chrony_configured, chronyd.state == "running", recovery);

    let eval_in = HealthEvalInput {
        recovery,
        root: root_info.clone(),
        data: data_info.clone(),
        var_log: var_log_info.clone(),
        dev_area: dev_info.clone(),
        network_enabled,
        ssh_enabled,
        chrony_configured,
        pkg_repo_configured,
        sshd: sshd.clone(),
        udhcpc: udhcpc.clone(),
        lease_state: lease_state.clone(),
        chronyd: chronyd.clone(),
        pkg_repo: pkg_repo.clone(),
        ntp: ntp.clone(),
    };

    let (healthy, issues) = evaluate_health(&eval_in, require_ntp_sync);

    let gen_slot = extract_cmdline_param(&cmdline, "comos.slot");
    let cmd_root = extract_cmdline_param(&cmdline, "root");
    let gen_state = read_bounded(Path::new("/run/comos/generation.state"), 4096)
        .ok()
        .map(|s| s.trim().to_string());
    let candidate_gen = match read_bounded(
        Path::new("/data/state/system-generations/candidate.json"),
        8192,
    ) {
        Ok(s) => parse_json(&s)
            .and_then(|v| v.get("generation").and_then(|g| g.as_str()).map(|x| x.to_string())),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => Some("restricted".to_string()),
        Err(_) => None,
    };

    let issues_json: Vec<String> = issues.iter().map(|i| json_escape(i)).collect();
    let (l1, l5, l15) = loadavg
        .map(|(a, b, c)| (Some(a), Some(b), Some(c)))
        .unwrap_or((None, None, None));

    println!(
        concat!(
            "{{\"schema\":\"comos.observe.v1\",",
            "\"source\":\"local procfs\",",
            "\"uptime_seconds\":{},",
            "\"mode\":{},",
            "\"healthy\":{},",
            "\"status\":{},",
            "\"issues\":[{}],",
            "\"system\":{{\"uptime_seconds\":{},\"loadavg\":{{\"one\":{},\"five\":{},\"fifteen\":{}}},\"mem_total_kb\":{},\"mem_available_kb\":{}}},",
            "\"mounts\":{{\"root\":{},\"data\":{},\"var_log\":{},\"dev_area\":{}}},",
            "\"services\":{{\"sshd\":{},\"udhcpc\":{},\"lease_state\":{},\"chronyd\":{},\"comos_pkg_repo\":{}}},",
            "\"ntp\":{{\"configured\":{},\"synchronized\":{},\"state\":{},\"ref_id\":{},\"ref_ip\":{},\"stratum\":{},\"offset_seconds\":{},\"leap_status\":{}}},",
            "\"generation\":{{\"cmdline_root\":{},\"slot\":{},\"state\":{},\"candidate\":{}}}}}"
        ),
        uptime,
        json_escape(if recovery { "recovery" } else { "normal" }),
        healthy,
        json_escape(if healthy { "healthy" } else { "degraded" }),
        issues_json.join(","),
        uptime,
        opt_str_json(l1.as_deref()),
        opt_str_json(l5.as_deref()),
        opt_str_json(l15.as_deref()),
        opt_u64_json(mem_total_kb),
        opt_u64_json(mem_available_kb),
        mount_json(&root_info, None),
        mount_json(&data_info, None),
        mount_json(&var_log_info, Some(var_log_mode)),
        mount_json(&dev_info, None),
        service_json(&sshd),
        service_json(&udhcpc),
        opt_str_json(lease_state.as_deref()),
        service_json(&chronyd),
        service_json(&pkg_repo),
        ntp.configured,
        ntp.synchronized,
        json_escape(&ntp.state),
        opt_str_json(ntp.ref_id.as_deref()),
        opt_str_json(ntp.ref_ip.as_deref()),
        opt_u32_json(ntp.stratum),
        opt_str_json(ntp.offset_seconds.as_deref()),
        opt_str_json(ntp.leap_status.as_deref()),
        opt_str_json(cmd_root.as_deref()),
        opt_str_json(gen_slot.as_deref()),
        opt_str_json(gen_state.as_deref()),
        opt_str_json(candidate_gen.as_deref()),
    );

    Ok(healthy)
}

fn main() -> ExitCode {
    let mut require_ntp_sync = false;
    let mut uptime_only = false;

    for arg in env::args().skip(1) {
        match arg.as_str() {
            "--json" | "health" => {}
            "--require-ntp-sync" => require_ntp_sync = true,
            "--uptime" => uptime_only = true,
            "-h" | "--help" => {
                println!("Usage: comos-observe [--json|health|--uptime] [--require-ntp-sync]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    if uptime_only {
        match read_bounded(Path::new("/proc/uptime"), 128).and_then(|s| uptime_seconds(&s)) {
            Ok(secs) => {
                println!("{{\"source\":\"local procfs\",\"uptime_seconds\":{secs}}}");
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("comos-observe error: {err}");
                return ExitCode::from(1);
            }
        }
    }

    match run_health(require_ntp_sync) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(err) => {
            eprintln!("comos-observe error: {err}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn valid() {
        assert_eq!(uptime_seconds("123.45 600.01\n").unwrap(), 123);
        assert_eq!(uptime_seconds("0.00 0.00\n").unwrap(), 0);
    }

    #[test]
    fn malformed() {
        for s in [
            "",
            "-1.2",
            "NaN",
            "12",
            "12.",
            ".2",
            "1.a",
            "18446744073709551616.00",
        ] {
            assert!(uptime_seconds(s).is_err(), "{s}");
        }
    }

    #[test]
    fn mounts_and_df_parsing() {
        let mounts_txt = "\
/dev/sda2 / ext4 ro,relatime 0 0
tmpfs /var/log tmpfs rw,nosuid,nodev,noexec,mode=755 0 0
/dev/sda3 /data ext4 rw,nosuid,nodev,noexec 0 0
/dev/sda3 /var/log ext4 rw,nosuid,nodev,noexec 0 0
";
        let mounts = parse_mounts(mounts_txt);
        assert!(find_mount(&mounts, "/").unwrap().has_opt("ro"));
        assert!(find_mount(&mounts, "/data").unwrap().has_opt("noexec"));
        let vlog = find_mount(&mounts, "/var/log").unwrap();
        assert_eq!(vlog.fstype, "ext4");

        let df_txt = "\
Filesystem     1024-blocks    Used Available Capacity Mounted on
/dev/sda3         32963900 1048576  30218124       4% /data
";
        let usage = parse_df_capacity(df_txt, "/data").unwrap();
        assert_eq!(usage.total_kb, 32963900);
        assert_eq!(usage.used_kb, 1048576);
        assert_eq!(usage.available_kb, 30218124);
        assert_eq!(usage.used_pct, 4);
    }

    #[test]
    fn server_policy_and_chrony_parsing() {
        let policy_raw = r#"{
          "schema": "comos.server.v1",
          "network": {"enabled": true, "interface": "eth0", "mac": "52:54:00:12:34:56", "mode": "dhcp", "management_cidrs": ["10.0.2.0/24"]},
          "ssh": {"enabled": true, "port": 22},
          "services": []
        }"#;
        let policy = parse_server_policy(policy_raw).unwrap();
        assert!(policy.network_enabled);
        assert!(policy.ssh_enabled);

        let sync_csv = "A0B1C2D3,162.159.200.123,3,1734459000.123456,-0.000123,0.000010,0.000050,12.345,0.010,0.100,0.020,0.005,64.0,Normal\n";
        let ntp = parse_chrony_csv(sync_csv, true).unwrap();
        assert!(ntp.synchronized);
        assert_eq!(ntp.stratum, Some(3));
        assert_eq!(ntp.state, "synchronized");

        let unsync_csv = "00000000,,0,0.000000,0.000000,0.000000,0.000000,0.000,0.000,0.000,0.000,0.000,0.0,Not synchronised\n";
        let ntp_unsync = parse_chrony_csv(unsync_csv, true).unwrap();
        assert!(!ntp_unsync.synchronized);
        assert_eq!(ntp_unsync.state, "configured-unsynchronized");
    }

    #[test]
    fn cmdline_and_health_evaluation() {
        let cmdline = "root=PARTUUID=8a0c940c-06d2-46eb-9fa1-0fc905c04e01 rootwait ro comos.slot=a";
        assert!(!is_recovery_cmdline(cmdline));
        assert_eq!(extract_cmdline_param(cmdline, "comos.slot").as_deref(), Some("a"));
        assert!(is_recovery_cmdline("quiet comos.mode=recovery console=ttyS0"));

        let base_input = HealthEvalInput {
            recovery: false,
            root: MountHealthInput {
                mount: Some(MountEntry {
                    device: "/dev/sda2".into(),
                    mountpoint: "/".into(),
                    fstype: "ext4".into(),
                    options: vec!["ro".into()],
                }),
                usage: Some(DiskUsage {
                    total_kb: 1000,
                    used_kb: 200,
                    available_kb: 800,
                    used_pct: 20,
                }),
                state: Some("READY".into()),
                cause: None,
                enabled: true,
            },
            data: MountHealthInput {
                mount: Some(MountEntry {
                    device: "/dev/sda3".into(),
                    mountpoint: "/data".into(),
                    fstype: "ext4".into(),
                    options: vec!["rw".into(), "nosuid".into(), "nodev".into(), "noexec".into()],
                }),
                usage: Some(DiskUsage {
                    total_kb: 1000,
                    used_kb: 100,
                    available_kb: 900,
                    used_pct: 10,
                }),
                state: Some("READY".into()),
                cause: None,
                enabled: true,
            },
            var_log: MountHealthInput {
                mount: Some(MountEntry {
                    device: "/dev/sda3".into(),
                    mountpoint: "/var/log".into(),
                    fstype: "ext4".into(),
                    options: vec!["rw".into(), "nosuid".into(), "nodev".into(), "noexec".into()],
                }),
                usage: None,
                state: Some("persistent".into()),
                cause: None,
                enabled: true,
            },
            dev_area: MountHealthInput {
                mount: None,
                usage: None,
                state: Some("disabled".into()),
                cause: None,
                enabled: false,
            },
            network_enabled: false,
            ssh_enabled: false,
            chrony_configured: true,
            pkg_repo_configured: false,
            sshd: ServiceStatus { state: "disabled".into(), pid: None, detail: None },
            udhcpc: ServiceStatus { state: "disabled".into(), pid: None, detail: None },
            lease_state: None,
            chronyd: ServiceStatus { state: "running".into(), pid: Some(120), detail: None },
            pkg_repo: ServiceStatus { state: "not-configured".into(), pid: None, detail: None },
            ntp: NtpTracking {
                configured: true,
                synchronized: false,
                state: "configured-unsynchronized".into(),
                ref_id: None,
                ref_ip: None,
                stratum: Some(0),
                offset_seconds: None,
                leap_status: Some("Not synchronised".into()),
            },
        };

        let (ok, issues) = evaluate_health(&base_input, false);
        assert!(ok, "unexpected issues: {issues:?}");
        let (ok_strict, issues_strict) = evaluate_health(&base_input, true);
        assert!(!ok_strict);
        assert!(issues_strict.contains(&"ntp:not-synchronized".to_string()));

        let mut stopped_chrony = base_input.clone();
        stopped_chrony.chronyd.state = "not-running".into();
        let (ok_chr, issues_chr) = evaluate_health(&stopped_chrony, false);
        assert!(!ok_chr);
        assert!(issues_chr.contains(&"service:chronyd:not-running".to_string()));

        let mut tmpfs_log = base_input.clone();
        tmpfs_log.var_log.mount = Some(MountEntry {
            device: "tmpfs".into(),
            mountpoint: "/var/log".into(),
            fstype: "tmpfs".into(),
            options: vec!["rw".into(), "nosuid".into(), "nodev".into(), "noexec".into()],
        });
        let (ok_log, issues_log) = evaluate_health(&tmpfs_log, false);
        assert!(!ok_log);
        assert!(issues_log.contains(&"mount:/var/log:not-persistent".to_string()));

        let mut recovery_input = base_input.clone();
        recovery_input.recovery = true;
        recovery_input.data.mount = None;
        recovery_input.data.state = Some("UNAVAILABLE".into());
        recovery_input.var_log = tmpfs_log.var_log.clone();
        recovery_input.chronyd.state = "disabled".into();
        let (ok_rec, issues_rec) = evaluate_health(&recovery_input, false);
        assert!(ok_rec, "recovery issues: {issues_rec:?}");
    }

    #[test]
    fn pidfile_observation_checks_proc() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = env::temp_dir().join(format!("comos-observe-test-{}-{nanos}", std::process::id()));
        let proc_dir = tmp.join("proc/42");
        fs::create_dir_all(&proc_dir).unwrap();
        let fake_exe = tmp.join("chronyd");
        fs::write(&fake_exe, b"elf").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&fake_exe, proc_dir.join("exe")).unwrap();
        let pidfile = tmp.join("chronyd.pid");
        fs::write(&pidfile, "42\n").unwrap();

        let status = observe_pidfile(&pidfile, &["chronyd"], &tmp.join("proc"));
        assert_eq!(status.state, "running");
        assert_eq!(status.pid, Some(42));

        let mismatch = observe_pidfile(&pidfile, &["sshd"], &tmp.join("proc"));
        assert_eq!(mismatch.state, "executable-mismatch");

        fs::remove_file(proc_dir.join("exe")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(tmp.join("busybox"), proc_dir.join("exe")).unwrap();
        fs::write(proc_dir.join("cmdline"), b"/sbin/udhcpc\0-b\0").unwrap();
        assert_eq!(observe_pidfile(&pidfile, &["udhcpc"], &tmp.join("proc")).state, "running");
        fs::write(proc_dir.join("cmdline"), b"/bin/busybox\0sleep\0").unwrap();
        assert_eq!(observe_pidfile(&pidfile, &["udhcpc"], &tmp.join("proc")).state, "executable-mismatch");
        fs::remove_file(proc_dir.join("exe")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(tmp.join("python3.14"), proc_dir.join("exe")).unwrap();
        fs::write(proc_dir.join("cmdline"), b"/usr/bin/python3\0-B\0/usr/bin/comos-pkg-repo\0").unwrap();
        assert_eq!(observe_pidfile(&pidfile, &["comos-pkg-repo"], &tmp.join("proc")).state, "running");
        fs::write(proc_dir.join("cmdline"), b"/usr/bin/python3\0-c\0comos-pkg-repo\0").unwrap();
        assert_eq!(observe_pidfile(&pidfile, &["comos-pkg-repo"], &tmp.join("proc")).state, "executable-mismatch");

        let _ = fs::remove_dir_all(&tmp);
    }
}
