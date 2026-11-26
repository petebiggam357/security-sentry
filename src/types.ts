export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type SentryModule = "ai_guard" | "ids" | "malware" | "privacy";

export type RecommendedAction =
  | { kind: "kill_process"; pid: number; name: string }
  | { kind: "quarantine_file"; path: string }
  | { kind: "allowlist"; fingerprint: string; label: string }
  | { kind: "inspect"; detail: string };

export interface Alert {
  id: string;
  fingerprint: string;
  timestamp: string;
  severity: Severity;
  module: SentryModule;
  title: string;
  description: string;
  indicator: string;
  pid: number | null;
  file_path: string | null;
  actions: RecommendedAction[];
  acknowledged: boolean;
}

export interface ProcessSummary {
  pid: number;
  parent_pid: number | null;
  name: string;
  exe_path: string;
  cmdline: string;
  cpu_percent: number;
  memory_mb: number;
  is_ai_related: boolean;
  risk_flags: string[];
}

export interface NetworkEndpoint {
  protocol: string;
  local_addr: string;
  local_port: number;
  remote_addr: string;
  remote_port: number;
  state: string;
  exposed_publicly: boolean;
  service_hint: string | null;
  risk_level: Severity;
}

export interface PersistenceItem {
  source: string;
  location: string;
  name: string;
  suspicious: boolean;
  reason: string | null;
}

export interface UsbDeviceSummary {
  id: string;
  vendor_product: string;
  description: string;
}

export interface CanaryStatus {
  active: boolean;
  directory: string;
  file_count: number;
  compromised: boolean;
  last_verified: string;
}

export interface QuarantineEntry {
  id: string;
  original_path: string;
  quarantined_path: string;
  sha256: string;
  reason: string;
  quarantined_at: string;
  size_bytes: number;
}

export interface AllowlistRule {
  fingerprint: string;
  label: string;
  added_at: string;
}

export interface PromptFinding {
  rule_id: string;
  severity: Severity;
  title: string;
  matched_excerpt: string;
  explanation: string;
}

export interface PromptScanResult {
  risk_score: number;
  verdict: string;
  findings: PromptFinding[];
  scanned_chars: number;
}

export interface FileScanFinding {
  path: string;
  sha256: string;
  size_bytes: number;
  entropy: number;
  severity: Severity;
  reasons: string[];
}

export interface FileScanReport {
  target: string;
  files_scanned: number;
  threats_found: number;
  findings: FileScanFinding[];
  scanned_at: string;
}

export interface SentryConfig {
  enable_ai_guard: boolean;
  enable_ids: boolean;
  enable_malware_guard: boolean;
  enable_privacy_shield: boolean;
  poll_interval_secs: number;
  desktop_notifications: boolean;
}

export interface SystemSnapshot {
  version: string;
  hostname: string;
  os_name: string;
  timestamp: string;
  security_score: number;
  monitoring_active: boolean;
  total_processes: number;
  ai_processes: number;
  alerts: Alert[];
  processes: ProcessSummary[];
  network_endpoints: NetworkEndpoint[];
  persistence_items: PersistenceItem[];
  usb_devices: UsbDeviceSummary[];
  canary_status: CanaryStatus;
  config: SentryConfig;
}
