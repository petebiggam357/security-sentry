use crate::models::{Alert, Module, RecommendedAction, Severity, UsbDeviceSummary};
use crate::monitors::malware::sha256_hex;
use chrono::Utc;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

/// Watches critical credential & identity files for unauthorized modifications.
#[derive(Debug, Default)]
pub struct PrivacyShield {
    credential_hashes: HashMap<PathBuf, String>,
    known_usb_ids: HashSet<String>,
    initialized: bool,
}

impl PrivacyShield {
    pub fn new() -> Self {
        let mut shield = Self::default();
        shield.capture_baseline();
        shield
    }

    fn watched_credential_paths() -> Vec<PathBuf> {
        let mut paths = Vec::new();
        if let Some(home) = dirs::home_dir() {
            paths.push(home.join(".ssh/authorized_keys"));
            paths.push(home.join(".ssh/config"));
            paths.push(home.join(".aws/credentials"));
            paths.push(home.join(".kube/config"));
            paths.push(home.join(".gitconfig"));
        }
        #[cfg(not(target_os = "windows"))]
        paths.push(PathBuf::from("/etc/hosts"));
        #[cfg(target_os = "windows")]
        paths.push(PathBuf::from(
            r"C:\Windows\System32\drivers\etc\hosts",
        ));
        paths
    }

    fn capture_baseline(&mut self) {
        for path in Self::watched_credential_paths() {
            if let Ok(bytes) = fs::read(&path) {
                self.credential_hashes.insert(path, sha256_hex(&bytes));
            }
        }
        for dev in collect_usb_devices() {
            self.known_usb_ids.insert(dev.id);
        }
        self.initialized = true;
    }

    pub fn check(&mut self) -> (Vec<UsbDeviceSummary>, Vec<Alert>) {
        let mut alerts = Vec::new();

        // 1. Verify sensitive credential files against baseline hashes
        for path in Self::watched_credential_paths() {
            if let Ok(bytes) = fs::read(&path) {
                let current_hash = sha256_hex(&bytes);
                if let Some(prev_hash) = self.credential_hashes.get(&path) {
                    if prev_hash != &current_hash {
                        let path_str = path.to_string_lossy().to_string();
                        let fp = format!("privacy_cred_modified:{}", path_str);
                        alerts.push(Alert {
                            id: Uuid::new_v4().to_string(),
                            fingerprint: fp.clone(),
                            timestamp: Utc::now(),
                            severity: Severity::High,
                            module: Module::Privacy,
                            title: format!(
                                "Sensitive Identity/Config File Modified: {}",
                                path.file_name()
                                    .map(|n| n.to_string_lossy().to_string())
                                    .unwrap_or_else(|| path_str.clone())
                            ),
                            description: format!(
                                "Watched sensitive file '{}' changed since Security Sentry started. Unauthorized edits to SSH authorized_keys, /etc/hosts, or cloud credentials are a common post-exploitation step.",
                                path_str
                            ),
                            indicator: path_str.clone(),
                            pid: None,
                            file_path: Some(path_str),
                            actions: vec![
                                RecommendedAction::Inspect {
                                    detail: "Inspect recent changes to this file immediately.".to_string(),
                                },
                                RecommendedAction::Allowlist {
                                    fingerprint: fp,
                                    label: "Accept this credential file change".to_string(),
                                },
                            ],
                            acknowledged: false,
                        });
                        // Update baseline so we don't fire infinitely on the same change
                        self.credential_hashes.insert(path, current_hash);
                    }
                } else {
                    self.credential_hashes.insert(path, current_hash);
                }
            }
        }

        // 2. Check USB devices for new hot-plugged peripherals (BadUSB awareness)
        let current_usb = collect_usb_devices();
        if self.initialized {
            for dev in &current_usb {
                if !self.known_usb_ids.contains(&dev.id) {
                    let fp = format!("privacy_new_usb:{}", dev.vendor_product);
                    alerts.push(Alert {
                        id: Uuid::new_v4().to_string(),
                        fingerprint: fp.clone(),
                        timestamp: Utc::now(),
                        severity: Severity::Medium,
                        module: Module::Privacy,
                        title: format!("New USB Device Connected: {}", dev.description),
                        description: format!(
                            "A new USB peripheral ({} / {}) was connected. Verify this device is trusted (guards against rogue HID / BadUSB hardware).",
                            dev.description, dev.vendor_product
                        ),
                        indicator: format!("{} [{}]", dev.description, dev.vendor_product),
                        pid: None,
                        file_path: None,
                        actions: vec![RecommendedAction::Allowlist {
                            fingerprint: fp,
                            label: format!("Trust USB device {}", dev.vendor_product),
                        }],
                        acknowledged: false,
                    });
                    self.known_usb_ids.insert(dev.id.clone());
                }
            }
        }

        (current_usb, alerts)
    }
}

/// Enumerate connected USB devices cross-platform (best-effort, zero elevated privileges).
pub fn collect_usb_devices() -> Vec<UsbDeviceSummary> {
    #[cfg(target_os = "linux")]
    {
        let mut devices = Vec::new();
        let sys_usb = PathBuf::from("/sys/bus/usb/devices");
        if let Ok(entries) = fs::read_dir(&sys_usb) {
            for entry in entries.flatten() {
                let p = entry.path();
                let vendor = fs::read_to_string(p.join("idVendor"))
                    .ok()
                    .map(|s| s.trim().to_string());
                let product = fs::read_to_string(p.join("idProduct"))
                    .ok()
                    .map(|s| s.trim().to_string());
                if let (Some(v), Some(pr)) = (vendor, product) {
                    let manufacturer = fs::read_to_string(p.join("manufacturer"))
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    let prod_name = fs::read_to_string(p.join("product"))
                        .unwrap_or_else(|_| "USB Peripheral".to_string())
                        .trim()
                        .to_string();
                    let desc = if manufacturer.is_empty() {
                        prod_name
                    } else {
                        format!("{} {}", manufacturer, prod_name)
                    };
                    let id = entry.file_name().to_string_lossy().to_string();
                    devices.push(UsbDeviceSummary {
                        id,
                        vendor_product: format!("{}:{}", v, pr),
                        description: desc,
                    });
                }
            }
        }
        devices
    }

    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// Inspect clipboard or pasted text for sensitive secrets (private keys, API tokens, crypto addresses).
pub fn inspect_text_for_secrets(text: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let checks: &[(&str, &str)] = &[
        ("Private Key Block", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        ("OpenAI / Anthropic API Key", r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}"),
        ("Google API Key", r"AIza[0-9A-Za-z_-]{35}"),
        ("GitHub Token", r"(?:ghp_|github_pat_)[A-Za-z0-9_]{20,}"),
        ("AWS Access Key", r"AKIA[0-9A-Z]{16}"),
        ("Ethereum Address", r"\b0x[a-fA-F0-9]{40}\b"),
        ("Bitcoin Bech32 Address", r"\bbc1[a-zA-HJ-NP-Z0-9]{25,62}\b"),
    ];
    for (label, pattern) in checks {
        if let Ok(re) = Regex::new(pattern) {
            if re.is_match(text) {
                hits.push((*label).to_string());
            }
        }
    }
    hits
}
