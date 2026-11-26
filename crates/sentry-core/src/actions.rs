use crate::models::{AllowlistRule, QuarantineEntry, SystemSnapshot};
use crate::monitors::malware::sha256_hex;
use chrono::Utc;
use std::fs;
use std::path::{Path, PathBuf};
use sysinfo::{Pid, Signal, System};
use uuid::Uuid;

/// Critical OS processes that Security Sentry will NEVER terminate even if requested.
const PROTECTED_PROCESS_NAMES: &[&str] = &[
    "systemd",
    "init",
    "launchd",
    "kernel_task",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "lsass.exe",
    "services.exe",
    "smss.exe",
    "explorer.exe",
    "finder",
    "windowserver",
    "xorg",
    "cosmic-comp",
    "gnome-shell",
    "security-sentry",
    "security-sentry-cli",
];

pub fn sentry_data_dir() -> PathBuf {
    if let Ok(override_dir) = std::env::var("SECURITY_SENTRY_HOME") {
        if !override_dir.trim().is_empty() {
            return PathBuf::from(override_dir);
        }
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".security-sentry")
}

/// Safely terminate a user-selected process with built-in OS-critical guardrails.
pub fn kill_process_safe(pid: u32) -> Result<String, String> {
    if pid <= 1 {
        return Err("Refused: Cannot terminate kernel/init PID <= 1.".to_string());
    }
    let self_pid = std::process::id();
    if pid == self_pid {
        return Err("Refused: Cannot terminate Security Sentry itself.".to_string());
    }

    let mut sys = System::new();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All);
    let target_pid = Pid::from_u32(pid);
    let proc = sys
        .process(target_pid)
        .ok_or_else(|| format!("Process PID {} not found (it may have already exited).", pid))?;

    let name = proc.name().to_string_lossy().to_string();
    let lower = name.to_lowercase();
    if PROTECTED_PROCESS_NAMES.iter().any(|p| lower == *p) {
        return Err(format!(
            "Refused: '{}' (PID {}) is a protected OS/desktop process.",
            name, pid
        ));
    }

    if proc.kill_with(Signal::Term).unwrap_or(false) || proc.kill() {
        Ok(format!("Terminated process '{}' (PID {}).", name, pid))
    } else {
        Err(format!(
            "Failed to terminate '{}' (PID {}). Elevated privileges may be required.",
            name, pid
        ))
    }
}

/// Move a suspicious file into the isolated Quarantine Vault (`~/.security-sentry/quarantine/`)
/// and strip execute permissions so it cannot run.
pub fn quarantine_file(path: &Path, reason: &str) -> Result<QuarantineEntry, String> {
    if !path.exists() || !path.is_file() {
        return Err(format!(
            "File not found or not a regular file: {}",
            path.display()
        ));
    }

    let q_dir = sentry_data_dir().join("quarantine");
    fs::create_dir_all(&q_dir).map_err(|e| format!("Failed to create quarantine dir: {e}"))?;

    let bytes = fs::read(path).map_err(|e| format!("Failed to read target file: {e}"))?;
    let sha256 = sha256_hex(&bytes);
    let size_bytes = bytes.len() as u64;
    let id = Uuid::new_v4().to_string();
    let dest = q_dir.join(format!("{}.quarantined", id));
    let meta_path = q_dir.join(format!("{}.meta.json", id));

    // Move or copy+delete if crossing filesystems
    if fs::rename(path, &dest).is_err() {
        fs::write(&dest, &bytes)
            .map_err(|e| format!("Failed to write quarantined copy: {e}"))?;
        fs::remove_file(path).map_err(|e| {
            let _ = fs::remove_file(&dest);
            format!("Failed to remove original file after copy: {e}")
        })?;
    }

    // Strip execute permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o400));
    }

    let entry = QuarantineEntry {
        id: id.clone(),
        original_path: path.to_string_lossy().to_string(),
        quarantined_path: dest.to_string_lossy().to_string(),
        sha256,
        reason: reason.to_string(),
        quarantined_at: Utc::now(),
        size_bytes,
    };

    let meta_json = serde_json::to_string_pretty(&entry)
        .map_err(|e| format!("Failed to serialize metadata: {e}"))?;
    fs::write(&meta_path, meta_json)
        .map_err(|e| format!("Failed to write quarantine metadata: {e}"))?;

    Ok(entry)
}

pub fn list_quarantine() -> Vec<QuarantineEntry> {
    let q_dir = sentry_data_dir().join("quarantine");
    let mut items = Vec::new();
    if let Ok(entries) = fs::read_dir(&q_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("json") {
                if let Ok(content) = fs::read_to_string(&p) {
                    if let Ok(item) = serde_json::from_str::<QuarantineEntry>(&content) {
                        items.push(item);
                    }
                }
            }
        }
    }
    items.sort_by(|a, b| b.quarantined_at.cmp(&a.quarantined_at));
    items
}

pub fn restore_quarantined_file(id: &str) -> Result<String, String> {
    let q_dir = sentry_data_dir().join("quarantine");
    let meta_path = q_dir.join(format!("{}.meta.json", id));
    let content = fs::read_to_string(&meta_path)
        .map_err(|_| format!("Quarantine entry '{}' not found.", id))?;
    let entry: QuarantineEntry =
        serde_json::from_str(&content).map_err(|e| format!("Corrupt metadata: {e}"))?;

    let src = PathBuf::from(&entry.quarantined_path);
    let dst = PathBuf::from(&entry.original_path);

    if let Some(parent) = dst.parent() {
        let _ = fs::create_dir_all(parent);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&src, fs::Permissions::from_mode(0o600));
    }

    if fs::rename(&src, &dst).is_err() {
        fs::copy(&src, &dst).map_err(|e| format!("Failed to restore file: {e}"))?;
        let _ = fs::remove_file(&src);
    }
    let _ = fs::remove_file(&meta_path);

    Ok(format!("Restored '{}' to original location.", entry.original_path))
}

pub fn delete_quarantined_file(id: &str) -> Result<String, String> {
    let q_dir = sentry_data_dir().join("quarantine");
    let data_path = q_dir.join(format!("{}.quarantined", id));
    let meta_path = q_dir.join(format!("{}.meta.json", id));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&data_path, fs::Permissions::from_mode(0o600));
    }

    if data_path.exists() {
        fs::remove_file(&data_path)
            .map_err(|e| format!("Failed to delete quarantined binary: {e}"))?;
    }
    if meta_path.exists() {
        let _ = fs::remove_file(&meta_path);
    }
    Ok(format!("Permanently deleted quarantine entry '{}'.", id))
}

/// Persistent Allowlist store (`~/.security-sentry/allowlist.json`).
#[derive(Debug, Default)]
pub struct AllowlistStore {
    path: PathBuf,
    rules: Vec<AllowlistRule>,
}

impl AllowlistStore {
    pub fn load(base_dir: &Path) -> Self {
        let _ = fs::create_dir_all(base_dir);
        let path = base_dir.join("allowlist.json");
        let rules = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<AllowlistRule>>(&s).ok())
            .unwrap_or_default();
        Self { path, rules }
    }

    pub fn is_allowed(&self, fingerprint: &str) -> bool {
        self.rules.iter().any(|r| r.fingerprint == fingerprint)
    }

    pub fn list(&self) -> Vec<AllowlistRule> {
        self.rules.clone()
    }

    pub fn add(&mut self, fingerprint: String, label: String) -> AllowlistRule {
        if let Some(existing) = self.rules.iter().find(|r| r.fingerprint == fingerprint) {
            return existing.clone();
        }
        let rule = AllowlistRule {
            fingerprint,
            label,
            added_at: Utc::now(),
        };
        self.rules.push(rule.clone());
        self.save();
        rule
    }

    pub fn remove(&mut self, fingerprint: &str) {
        self.rules.retain(|r| r.fingerprint != fingerprint);
        self.save();
    }

    fn save(&self) {
        if let Ok(json) = serde_json::to_string_pretty(&self.rules) {
            let _ = fs::write(&self.path, json);
        }
    }
}

/// Export a clean Markdown forensic report from the current system snapshot.
pub fn export_report_markdown(snapshot: &SystemSnapshot) -> String {
    let mut out = String::new();
    out.push_str("# Security Sentry — Incident & Posture Report\n\n");
    out.push_str(&format!("- **Version:** `{}`\n", snapshot.version));
    out.push_str(&format!("- **Host:** `{}` ({})\n", snapshot.hostname, snapshot.os_name));
    out.push_str(&format!("- **Generated:** `{}`\n", snapshot.timestamp.to_rfc3339()));
    out.push_str(&format!("- **Security Score:** `{}/100`\n", snapshot.security_score));
    out.push_str(&format!(
        "- **Active Alerts:** `{}` | **Processes:** `{}` (`{}` AI-related)\n\n",
        snapshot.alerts.len(),
        snapshot.total_processes,
        snapshot.ai_processes
    ));

    out.push_str("## Active Alerts\n\n");
    if snapshot.alerts.is_empty() {
        out.push_str("_No active threats detected._\n\n");
    } else {
        for a in &snapshot.alerts {
            out.push_str(&format!(
                "### [{:?}] {} ({:?})\n- **Indicator:** `{}`\n- **Details:** {}\n\n",
                a.severity, a.title, a.module, a.indicator, a.description
            ));
        }
    }

    out.push_str("## Exposed / Listening Network Endpoints\n\n");
    let listeners: Vec<_> = snapshot
        .network_endpoints
        .iter()
        .filter(|e| e.state == "LISTEN")
        .collect();
    if listeners.is_empty() {
        out.push_str("_No listening TCP endpoints captured._\n");
    } else {
        out.push_str("| Protocol | Local | Exposed | Hint |\n|---|---|---|---|\n");
        for ep in listeners.iter().take(30) {
            out.push_str(&format!(
                "| {} | `{}:{}` | {} | {} |\n",
                ep.protocol,
                ep.local_addr,
                ep.local_port,
                if ep.exposed_publicly { "YES (LAN/WAN)" } else { "Local" },
                ep.service_hint.as_deref().unwrap_or("-")
            ));
        }
    }

    out
}
