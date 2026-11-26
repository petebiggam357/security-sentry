use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn penalty(&self) -> u32 {
        match self {
            Severity::Info => 0,
            Severity::Low => 3,
            Severity::Medium => 8,
            Severity::High => 18,
            Severity::Critical => 30,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Module {
    AiGuard,
    Ids,
    Malware,
    Privacy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecommendedAction {
    KillProcess { pid: u32, name: String },
    QuarantineFile { path: String },
    Allowlist { fingerprint: String, label: String },
    Inspect { detail: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub fingerprint: String,
    pub timestamp: DateTime<Utc>,
    pub severity: Severity,
    pub module: Module,
    pub title: String,
    pub description: String,
    pub indicator: String,
    pub pid: Option<u32>,
    pub file_path: Option<String>,
    pub actions: Vec<RecommendedAction>,
    pub acknowledged: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessSummary {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub exe_path: String,
    pub cmdline: String,
    pub cpu_percent: f32,
    pub memory_mb: f64,
    pub is_ai_related: bool,
    pub risk_flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkEndpoint {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub exposed_publicly: bool,
    pub service_hint: Option<String>,
    pub risk_level: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceItem {
    pub source: String,
    pub location: String,
    pub name: String,
    pub suspicious: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbDeviceSummary {
    pub id: String,
    pub vendor_product: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryStatus {
    pub active: bool,
    pub directory: String,
    pub file_count: usize,
    pub compromised: bool,
    pub last_verified: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub quarantined_path: String,
    pub sha256: String,
    pub reason: String,
    pub quarantined_at: DateTime<Utc>,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowlistRule {
    pub fingerprint: String,
    pub label: String,
    pub added_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptFinding {
    pub rule_id: String,
    pub severity: Severity,
    pub title: String,
    pub matched_excerpt: String,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptScanResult {
    pub risk_score: u32,
    pub verdict: String,
    pub findings: Vec<PromptFinding>,
    pub scanned_chars: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileScanFinding {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub entropy: f64,
    pub severity: Severity,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileScanReport {
    pub target: String,
    pub files_scanned: usize,
    pub threats_found: usize,
    pub findings: Vec<FileScanFinding>,
    pub scanned_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentryConfig {
    pub enable_ai_guard: bool,
    pub enable_ids: bool,
    pub enable_malware_guard: bool,
    pub enable_privacy_shield: bool,
    pub poll_interval_secs: u64,
    pub desktop_notifications: bool,
}

impl Default for SentryConfig {
    fn default() -> Self {
        Self {
            enable_ai_guard: true,
            enable_ids: true,
            enable_malware_guard: true,
            enable_privacy_shield: true,
            poll_interval_secs: 5,
            desktop_notifications: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSnapshot {
    pub version: String,
    pub hostname: String,
    pub os_name: String,
    pub timestamp: DateTime<Utc>,
    pub security_score: u32,
    pub monitoring_active: bool,
    pub total_processes: usize,
    pub ai_processes: usize,
    pub alerts: Vec<Alert>,
    pub processes: Vec<ProcessSummary>,
    pub network_endpoints: Vec<NetworkEndpoint>,
    pub persistence_items: Vec<PersistenceItem>,
    pub usb_devices: Vec<UsbDeviceSummary>,
    pub canary_status: CanaryStatus,
    pub config: SentryConfig,
}
