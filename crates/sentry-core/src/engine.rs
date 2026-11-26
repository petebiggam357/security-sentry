use crate::actions::{sentry_data_dir, AllowlistStore};
use crate::models::{
    Alert, AllowlistRule, ProcessSummary, SentryConfig, Severity, SystemSnapshot,
};
use crate::monitors::{ai_guard, ids, malware::CanaryGuard, privacy::PrivacyShield};
use chrono::Utc;
use std::collections::HashSet;
use std::path::PathBuf;
use sysinfo::{ProcessesToUpdate, System};

pub const SENTRY_VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct SentryEngine {
    sys: System,
    config: SentryConfig,
    monitoring_active: bool,
    canary: CanaryGuard,
    privacy: PrivacyShield,
    allowlist: AllowlistStore,
    acknowledged_fingerprints: HashSet<String>,
    last_snapshot: Option<SystemSnapshot>,
}

impl SentryEngine {
    pub fn new() -> Self {
        let base_dir = sentry_data_dir();
        Self::with_data_dir(base_dir)
    }

    pub fn with_data_dir(base_dir: PathBuf) -> Self {
        let mut sys = System::new_all();
        sys.refresh_processes(ProcessesToUpdate::All);
        let canary = CanaryGuard::initialize(&base_dir);
        let privacy = PrivacyShield::new();
        let allowlist = AllowlistStore::load(&base_dir);

        Self {
            sys,
            config: SentryConfig::default(),
            monitoring_active: true,
            canary,
            privacy,
            allowlist,
            acknowledged_fingerprints: HashSet::new(),
            last_snapshot: None,
        }
    }

    pub fn config(&self) -> &SentryConfig {
        &self.config
    }

    pub fn update_config(&mut self, cfg: SentryConfig) {
        self.config = cfg;
    }

    pub fn set_monitoring_active(&mut self, active: bool) {
        self.monitoring_active = active;
    }

    pub fn is_monitoring_active(&self) -> bool {
        self.monitoring_active
    }

    pub fn acknowledge_alert(&mut self, fingerprint: &str) {
        self.acknowledged_fingerprints.insert(fingerprint.to_string());
    }

    pub fn add_allowlist(&mut self, fingerprint: String, label: String) -> AllowlistRule {
        self.allowlist.add(fingerprint, label)
    }

    pub fn remove_allowlist(&mut self, fingerprint: &str) {
        self.allowlist.remove(fingerprint);
    }

    pub fn list_allowlist(&self) -> Vec<AllowlistRule> {
        self.allowlist.list()
    }

    pub fn reset_canary(&mut self) {
        let base_dir = sentry_data_dir();
        self.canary = CanaryGuard::initialize(&base_dir);
    }

    pub fn last_snapshot(&self) -> Option<&SystemSnapshot> {
        self.last_snapshot.as_ref()
    }

    /// Execute a full cross-platform security sweep across all enabled sensors.
    pub fn run_scan(&mut self) -> SystemSnapshot {
        self.sys.refresh_processes(ProcessesToUpdate::All);

        let mut processes: Vec<ProcessSummary> = self
            .sys
            .processes()
            .iter()
            .map(|(pid, proc)| {
                let name = proc.name().to_string_lossy().to_string();
                let exe_path = proc
                    .exe()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                let cmdline = proc
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy().to_string())
                    .collect::<Vec<_>>()
                    .join(" ");
                let is_ai = ai_guard::is_ai_process(&name, &cmdline);
                let mut risk_flags = Vec::new();
                if is_ai {
                    risk_flags.push("AI_RUNTIME".to_string());
                }
                let lower_exe = exe_path.to_lowercase();
                if lower_exe.contains("/tmp/")
                    || lower_exe.contains("/dev/shm/")
                    || lower_exe.contains("\\temp\\")
                {
                    risk_flags.push("TEMP_EXEC".to_string());
                }

                ProcessSummary {
                    pid: pid.as_u32(),
                    parent_pid: proc.parent().map(|p| p.as_u32()),
                    name,
                    exe_path,
                    cmdline,
                    cpu_percent: proc.cpu_usage(),
                    memory_mb: (proc.memory() as f64) / (1024.0 * 1024.0),
                    is_ai_related: is_ai,
                    risk_flags,
                }
            })
            .collect();

        // Sort processes so AI-related and flagged ones surface first, then by memory desc
        processes.sort_by(|a, b| {
            b.risk_flags
                .len()
                .cmp(&a.risk_flags.len())
                .then_with(|| b.is_ai_related.cmp(&a.is_ai_related))
                .then_with(|| {
                    b.memory_mb
                        .partial_cmp(&a.memory_mb)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });

        let total_processes = processes.len();
        let ai_processes = processes.iter().filter(|p| p.is_ai_related).count();

        let network_endpoints = if self.config.enable_ids || self.config.enable_ai_guard {
            ids::collect_network_endpoints()
        } else {
            Vec::new()
        };

        let persistence_items = if self.config.enable_ids {
            ids::collect_persistence_items()
        } else {
            Vec::new()
        };

        let mut raw_alerts: Vec<Alert> = Vec::new();

        if self.config.enable_ai_guard {
            raw_alerts.extend(ai_guard::analyze_ai_processes(&processes));
            raw_alerts.extend(ai_guard::analyze_exposed_ai_endpoints(&network_endpoints));
        }

        if self.config.enable_ids {
            raw_alerts.extend(ids::analyze_intrusions(&processes, &network_endpoints));
            raw_alerts.extend(ids::analyze_persistence(&persistence_items));
        }

        let (canary_status, canary_alerts) = if self.config.enable_malware_guard {
            self.canary.verify()
        } else {
            (
                crate::models::CanaryStatus {
                    active: false,
                    directory: self.canary.directory.to_string_lossy().to_string(),
                    file_count: 0,
                    compromised: false,
                    last_verified: Utc::now(),
                },
                Vec::new(),
            )
        };
        raw_alerts.extend(canary_alerts);

        let (usb_devices, privacy_alerts) = if self.config.enable_privacy_shield {
            self.privacy.check()
        } else {
            (Vec::new(), Vec::new())
        };
        raw_alerts.extend(privacy_alerts);

        // Deduplicate by fingerprint, filter out allowlisted alerts, mark acknowledged
        let mut seen = HashSet::new();
        let mut alerts: Vec<Alert> = Vec::new();
        for mut alert in raw_alerts {
            if self.allowlist.is_allowed(&alert.fingerprint) {
                continue;
            }
            if seen.insert(alert.fingerprint.clone()) {
                if self.acknowledged_fingerprints.contains(&alert.fingerprint) {
                    alert.acknowledged = true;
                }
                alerts.push(alert);
            }
        }

        // Sort alerts: Critical -> High -> Medium -> Low -> Info
        alerts.sort_by(|a, b| b.severity.cmp(&a.severity));

        // Compute posture score (100 minus unacknowledged alert penalties, clamped to 0..100)
        let penalty: u32 = alerts
            .iter()
            .filter(|a| !a.acknowledged)
            .map(|a| a.severity.penalty())
            .sum();
        let security_score = 100u32.saturating_sub(penalty);

        // Keep top 150 processes in snapshot to keep IPC payloads lightweight and fast
        processes.truncate(150);

        let hostname = System::host_name().unwrap_or_else(|| "unknown-host".to_string());
        let os_name = format!(
            "{} {}",
            System::name().unwrap_or_else(|| std::env::consts::OS.to_string()),
            System::os_version().unwrap_or_default()
        )
        .trim()
        .to_string();

        let snapshot = SystemSnapshot {
            version: SENTRY_VERSION.to_string(),
            hostname,
            os_name,
            timestamp: Utc::now(),
            security_score,
            monitoring_active: self.monitoring_active,
            total_processes,
            ai_processes,
            alerts,
            processes,
            network_endpoints,
            persistence_items,
            usb_devices,
            canary_status,
            config: self.config.clone(),
        };

        self.last_snapshot = Some(snapshot.clone());
        snapshot
    }
}

impl Default for SentryEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(dead_code)]
fn _severity_unused_guard(_: Severity) {}
