use crate::models::{
    Alert, Module, NetworkEndpoint, PersistenceItem, ProcessSummary, RecommendedAction, Severity,
};
use crate::monitors::ai_guard::ai_service_hint;
use chrono::Utc;
use std::fs;
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use uuid::Uuid;

const SUSPICIOUS_C2_PORTS: &[(u16, &str)] = &[
    (4444, "Metasploit / Default Reverse Shell"),
    (4445, "Alternate Reverse Shell"),
    (1337, "Common Backdoor / C2 Port"),
    (31337, "Back Orifice / Elite Backdoor Port"),
    (5555, "Android ADB / Remote Shell"),
    (6667, "IRC Botnet C2"),
    (9001, "Tor / Reverse Shell Listener"),
    (9050, "Tor SOCKS Proxy"),
];

const TEMP_EXEC_MARKERS: &[&str] = &[
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "\\temp\\",
    "\\appdata\\local\\temp\\",
];

/// Collect active TCP network endpoints cross-platform without requiring elevated privileges.
pub fn collect_network_endpoints() -> Vec<NetworkEndpoint> {
    #[cfg(target_os = "linux")]
    {
        let mut endpoints = Vec::new();
        endpoints.extend(parse_proc_net_tcp("/proc/net/tcp", false));
        endpoints.extend(parse_proc_net_tcp("/proc/net/tcp6", true));
        endpoints
    }

    #[cfg(target_os = "windows")]
    {
        collect_netstat_endpoints()
    }

    #[cfg(target_os = "macos")]
    {
        collect_macos_netstat_endpoints()
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_net_tcp(path: &str, ipv6: bool) -> Vec<NetworkEndpoint> {
    let mut results = Vec::new();
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return results,
    };

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let (local_addr, local_port) = match parse_hex_addr_port(cols[1], ipv6) {
            Some(v) => v,
            None => continue,
        };
        let (remote_addr, remote_port) = match parse_hex_addr_port(cols[2], ipv6) {
            Some(v) => v,
            None => continue,
        };
        let state = match cols[3] {
            "01" => "ESTABLISHED",
            "0A" => "LISTEN",
            "02" => "SYN_SENT",
            "03" => "SYN_RECV",
            "06" => "TIME_WAIT",
            "08" => "CLOSE_WAIT",
            _ => continue,
        }
        .to_string();

        let exposed_publicly = state == "LISTEN"
            && (local_addr == "0.0.0.0" || local_addr == "::" || local_addr == "*");

        let mut service_hint = ai_service_hint(local_port).map(|s| s.to_string());
        let mut risk_level = if exposed_publicly && service_hint.is_some() {
            Severity::High
        } else {
            Severity::Info
        };

        if let Some((_, c2_desc)) = SUSPICIOUS_C2_PORTS
            .iter()
            .find(|(p, _)| *p == local_port || *p == remote_port)
        {
            service_hint = Some((*c2_desc).to_string());
            risk_level = Severity::Critical;
        }

        results.push(NetworkEndpoint {
            protocol: if ipv6 { "TCP6" } else { "TCP" }.to_string(),
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state,
            exposed_publicly,
            service_hint,
            risk_level,
        });
    }

    results
}

#[cfg(target_os = "linux")]
fn parse_hex_addr_port(token: &str, ipv6: bool) -> Option<(String, u16)> {
    let (addr_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    if !ipv6 {
        if addr_hex.len() != 8 {
            return None;
        }
        let raw = u32::from_str_radix(addr_hex, 16).ok()?;
        let ip = Ipv4Addr::from(u32::from_be(raw));
        Some((ip.to_string(), port))
    } else {
        if addr_hex.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        for i in 0..4 {
            let chunk = &addr_hex[i * 8..(i + 1) * 8];
            let word = u32::from_str_radix(chunk, 16).ok()?;
            let bytes = word.to_le_bytes();
            octets[i * 4..i * 4 + 4].copy_from_slice(&bytes);
        }
        let ip = Ipv6Addr::from(octets);
        Some((ip.to_string(), port))
    }
}

#[cfg(target_os = "windows")]
fn collect_netstat_endpoints() -> Vec<NetworkEndpoint> {
    use std::process::Command;
    let output = match Command::new("netstat").args(["-ano", "-p", "TCP"]).output() {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut results = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 || !cols[0].eq_ignore_ascii_case("TCP") {
            continue;
        }
        let (local_addr, local_port) = match split_host_port(cols[1]) {
            Some(v) => v,
            None => continue,
        };
        let (remote_addr, remote_port) = match split_host_port(cols[2]) {
            Some(v) => v,
            None => continue,
        };
        let state = match cols[3].to_uppercase().as_str() {
            "LISTENING" => "LISTEN".to_string(),
            other => other.to_string(),
        };
        let exposed_publicly = state == "LISTEN"
            && (local_addr == "0.0.0.0" || local_addr == "::" || local_addr == "[::]");
        let mut service_hint = ai_service_hint(local_port).map(|s| s.to_string());
        let mut risk_level = if exposed_publicly && service_hint.is_some() {
            Severity::High
        } else {
            Severity::Info
        };
        if let Some((_, c2_desc)) = SUSPICIOUS_C2_PORTS
            .iter()
            .find(|(p, _)| *p == local_port || *p == remote_port)
        {
            service_hint = Some((*c2_desc).to_string());
            risk_level = Severity::Critical;
        }
        results.push(NetworkEndpoint {
            protocol: "TCP".to_string(),
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state,
            exposed_publicly,
            service_hint,
            risk_level,
        });
    }
    results
}

#[cfg(target_os = "macos")]
fn collect_macos_netstat_endpoints() -> Vec<NetworkEndpoint> {
    use std::process::Command;
    let output = match Command::new("netstat").args(["-an", "-p", "tcp"]).output() {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut results = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 || !cols[0].starts_with("tcp") {
            continue;
        }
        let (local_addr, local_port) = match split_macos_dot_port(cols[3]) {
            Some(v) => v,
            None => continue,
        };
        let (remote_addr, remote_port) = match split_macos_dot_port(cols[4]) {
            Some(v) => v,
            None => continue,
        };
        let state = cols[5].to_string();
        let exposed_publicly =
            state == "LISTEN" && (local_addr == "*" || local_addr == "0.0.0.0" || local_addr == "::");
        let mut service_hint = ai_service_hint(local_port).map(|s| s.to_string());
        let mut risk_level = if exposed_publicly && service_hint.is_some() {
            Severity::High
        } else {
            Severity::Info
        };
        if let Some((_, c2_desc)) = SUSPICIOUS_C2_PORTS
            .iter()
            .find(|(p, _)| *p == local_port || *p == remote_port)
        {
            service_hint = Some((*c2_desc).to_string());
            risk_level = Severity::Critical;
        }
        results.push(NetworkEndpoint {
            protocol: cols[0].to_uppercase(),
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state,
            exposed_publicly,
            service_hint,
            risk_level,
        });
    }
    results
}

#[cfg(target_os = "windows")]
fn split_host_port(s: &str) -> Option<(String, u16)> {
    let idx = s.rfind(':')?;
    let host = s[..idx].trim_matches(&['[', ']'][..]).to_string();
    let port = s[idx + 1..].parse::<u16>().ok()?;
    Some((host, port))
}

#[cfg(target_os = "macos")]
fn split_macos_dot_port(s: &str) -> Option<(String, u16)> {
    let idx = s.rfind('.')?;
    let host = s[..idx].to_string();
    let port = s[idx + 1..].parse::<u16>().unwrap_or(0);
    Some((host, port))
}

/// Analyze network endpoints & processes for intrusion indicators (C2 ports, temp execution).
pub fn analyze_intrusions(
    processes: &[ProcessSummary],
    endpoints: &[NetworkEndpoint],
) -> Vec<Alert> {
    let mut alerts = Vec::new();

    // 1. Flag suspicious C2 / reverse shell network ports
    for ep in endpoints {
        if let Some((port, desc)) = SUSPICIOUS_C2_PORTS
            .iter()
            .find(|(p, _)| *p == ep.local_port || *p == ep.remote_port)
        {
            let fp = format!("ids_c2_port:{}:{}:{}", ep.state, ep.remote_addr, port);
            alerts.push(Alert {
                id: Uuid::new_v4().to_string(),
                fingerprint: fp.clone(),
                timestamp: Utc::now(),
                severity: Severity::Critical,
                module: Module::Ids,
                title: format!("Suspicious Port {} ({}) Active", port, desc),
                description: format!(
                    "Active {} socket {}:{} -> {}:{} ({}) matches a known backdoor, reverse-shell, or C2 port.",
                    ep.protocol, ep.local_addr, ep.local_port, ep.remote_addr, ep.remote_port, ep.state
                ),
                indicator: format!("{}:{} -> {}:{}", ep.local_addr, ep.local_port, ep.remote_addr, ep.remote_port),
                pid: None,
                file_path: None,
                actions: vec![
                    RecommendedAction::Inspect {
                        detail: format!("Verify what process owns port {} and terminate if unexpected.", port),
                    },
                    RecommendedAction::Allowlist {
                        fingerprint: fp,
                        label: format!("Allow port {} ({})", port, ep.state),
                    },
                ],
                acknowledged: false,
            });
        }
    }

    // 2. Flag processes executing directly out of world-writable temp directories
    for proc in processes {
        let lower_exe = proc.exe_path.to_lowercase();
        if TEMP_EXEC_MARKERS.iter().any(|m| lower_exe.contains(m)) {
            let fp = format!("ids_temp_exec:{}:{}", proc.name, proc.exe_path);
            alerts.push(Alert {
                id: Uuid::new_v4().to_string(),
                fingerprint: fp.clone(),
                timestamp: Utc::now(),
                severity: Severity::High,
                module: Module::Ids,
                title: format!("Binary Executing from Temp Directory: {}", proc.name),
                description: format!(
                    "Process '{}' (PID {}) is running directly from a temporary directory ({}). Malware droppers frequently unpack and run payloads from temp paths.",
                    proc.name, proc.pid, proc.exe_path
                ),
                indicator: proc.exe_path.clone(),
                pid: Some(proc.pid),
                file_path: Some(proc.exe_path.clone()),
                actions: vec![
                    RecommendedAction::KillProcess {
                        pid: proc.pid,
                        name: proc.name.clone(),
                    },
                    RecommendedAction::QuarantineFile {
                        path: proc.exe_path.clone(),
                    },
                    RecommendedAction::Allowlist {
                        fingerprint: fp,
                        label: format!("Trust temp binary {}", proc.name),
                    },
                ],
                acknowledged: false,
            });
        }
    }

    alerts
}

/// Enumerate common user-level persistence/autorun items across Linux, macOS, and Windows.
pub fn collect_persistence_items() -> Vec<PersistenceItem> {
    let mut items = Vec::new();
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return items,
    };

    let mut dirs_to_check: Vec<(&str, PathBuf)> = Vec::new();

    #[cfg(target_os = "linux")]
    {
        dirs_to_check.push(("XDG Autostart", home.join(".config/autostart")));
        dirs_to_check.push(("Systemd User", home.join(".config/systemd/user")));
        dirs_to_check.push(("Cron.d", PathBuf::from("/etc/cron.d")));
    }

    #[cfg(target_os = "macos")]
    {
        dirs_to_check.push(("User LaunchAgents", home.join("Library/LaunchAgents")));
        dirs_to_check.push(("Global LaunchAgents", PathBuf::from("/Library/LaunchAgents")));
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(roaming) = dirs::config_dir() {
            dirs_to_check.push((
                "Windows Startup",
                roaming.join("Microsoft/Windows/Start Menu/Programs/Startup"),
            ));
        }
    }

    for (source, dir) in dirs_to_check {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten().take(60) {
                let path = entry.path();
                if path.is_file() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    let content = fs::read_to_string(&path).unwrap_or_default().to_lowercase();
                    let (suspicious, reason) = check_persistence_content(&content);
                    items.push(PersistenceItem {
                        source: source.to_string(),
                        location: path.to_string_lossy().to_string(),
                        name,
                        suspicious,
                        reason,
                    });
                }
            }
        }
    }

    items
}

fn check_persistence_content(lower_content: &str) -> (bool, Option<String>) {
    let red_flags = [
        ("curl ", "Startup entry downloads remote payload with curl"),
        ("wget ", "Startup entry downloads remote payload with wget"),
        ("base64", "Startup entry contains base64 obfuscation"),
        ("/tmp/", "Startup entry executes from /tmp"),
        ("/dev/shm/", "Startup entry executes from /dev/shm"),
        ("powershell -e", "Startup entry launches encoded PowerShell"),
        ("nc -e", "Startup entry spawns netcat shell"),
    ];
    for (needle, msg) in red_flags {
        if lower_content.contains(needle) {
            return (true, Some(msg.to_string()));
        }
    }
    (false, None)
}

pub fn analyze_persistence(items: &[PersistenceItem]) -> Vec<Alert> {
    let mut alerts = Vec::new();
    for item in items.iter().filter(|i| i.suspicious) {
        let fp = format!("ids_persistence:{}", item.location);
        alerts.push(Alert {
            id: Uuid::new_v4().to_string(),
            fingerprint: fp.clone(),
            timestamp: Utc::now(),
            severity: Severity::High,
            module: Module::Ids,
            title: format!("Suspicious Persistence Entry: {}", item.name),
            description: format!(
                "{} entry '{}' flagged: {}",
                item.source,
                item.location,
                item.reason
                    .clone()
                    .unwrap_or_else(|| "Suspicious startup command".to_string())
            ),
            indicator: item.location.clone(),
            pid: None,
            file_path: Some(item.location.clone()),
            actions: vec![
                RecommendedAction::QuarantineFile {
                    path: item.location.clone(),
                },
                RecommendedAction::Allowlist {
                    fingerprint: fp,
                    label: format!("Trust startup entry {}", item.name),
                },
            ],
            acknowledged: false,
        });
    }
    alerts
}
