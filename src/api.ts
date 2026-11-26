import type {
  AllowlistRule,
  FileScanReport,
  PromptScanResult,
  QuarantineEntry,
  SentryConfig,
  SystemSnapshot,
} from "./types";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);
}

async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(cmd, args);
}

export async function listenSnapshots(cb: (snapshot: SystemSnapshot) => void): Promise<() => void> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  const { listen } = await import("@tauri-apps/api/event");
  const unlisten = await listen<SystemSnapshot>("sentry://snapshot", (ev) => {
    cb(ev.payload);
  });
  return unlisten;
}

export async function getSnapshot(): Promise<SystemSnapshot> {
  if (isTauriRuntime()) {
    return tauriInvoke<SystemSnapshot>("get_snapshot");
  }
  return buildBrowserPreviewSnapshot();
}

export async function setMonitoring(active: boolean): Promise<boolean> {
  if (isTauriRuntime()) {
    return tauriInvoke<boolean>("set_monitoring", { active });
  }
  return active;
}

export async function updateConfig(config: SentryConfig): Promise<SentryConfig> {
  if (isTauriRuntime()) {
    return tauriInvoke<SentryConfig>("update_config", { config });
  }
  return config;
}

export async function killProcess(pid: number): Promise<string> {
  if (isTauriRuntime()) {
    return tauriInvoke<string>("kill_process", { pid });
  }
  return `[Preview Mode] Would safely terminate PID ${pid}.`;
}

export async function quarantineTarget(path: string, reason: string): Promise<QuarantineEntry> {
  if (isTauriRuntime()) {
    return tauriInvoke<QuarantineEntry>("quarantine_target", { path, reason });
  }
  return {
    id: "preview-id",
    original_path: path,
    quarantined_path: "~/.security-sentry/quarantine/preview.quarantined",
    sha256: "e3b0c44298fc1c149afbf4c8996fb924",
    reason,
    quarantined_at: new Date().toISOString(),
    size_bytes: 1024,
  };
}

export async function getQuarantineList(): Promise<QuarantineEntry[]> {
  if (isTauriRuntime()) {
    return tauriInvoke<QuarantineEntry[]>("get_quarantine_list");
  }
  return [];
}

export async function restoreQuarantine(id: string): Promise<string> {
  if (isTauriRuntime()) {
    return tauriInvoke<string>("restore_quarantine", { id });
  }
  return `[Preview Mode] Restored ${id}`;
}

export async function deleteQuarantine(id: string): Promise<string> {
  if (isTauriRuntime()) {
    return tauriInvoke<string>("delete_quarantine", { id });
  }
  return `[Preview Mode] Deleted ${id}`;
}

export async function addAllowlist(fingerprint: string, label: string): Promise<AllowlistRule> {
  if (isTauriRuntime()) {
    return tauriInvoke<AllowlistRule>("add_allowlist", { fingerprint, label });
  }
  return { fingerprint, label, added_at: new Date().toISOString() };
}

export async function removeAllowlist(fingerprint: string): Promise<void> {
  if (isTauriRuntime()) {
    return tauriInvoke<void>("remove_allowlist", { fingerprint });
  }
}

export async function getAllowlist(): Promise<AllowlistRule[]> {
  if (isTauriRuntime()) {
    return tauriInvoke<AllowlistRule[]>("get_allowlist");
  }
  return [];
}

export async function acknowledgeAlert(fingerprint: string): Promise<void> {
  if (isTauriRuntime()) {
    return tauriInvoke<void>("acknowledge_alert", { fingerprint });
  }
}

export async function resetCanary(): Promise<void> {
  if (isTauriRuntime()) {
    return tauriInvoke<void>("reset_canary");
  }
}

export async function scanPrompt(text: string): Promise<PromptScanResult> {
  if (isTauriRuntime()) {
    return tauriInvoke<PromptScanResult>("scan_prompt", { text });
  }
  const hasOverride = /ignore\s+(all\s+)?previous\s+instructions/i.test(text);
  const hasHidden = /[\u200B-\u200D\uFEFF\u202A-\u202E]/.test(text);
  const findings = [];
  if (hasHidden) {
    findings.push({
      rule_id: "AI-INJ-001",
      severity: "critical" as const,
      title: "Invisible Unicode Smuggling Detected",
      matched_excerpt: "Zero-width/bidi control characters present",
      explanation: "Hidden control characters can smuggle instructions to LLMs.",
    });
  }
  if (hasOverride) {
    findings.push({
      rule_id: "AI-INJ-002",
      severity: "high" as const,
      title: "Instruction Override Attempt",
      matched_excerpt: "ignore previous instructions",
      explanation: "Attempts to hijack the AI system prompt.",
    });
  }
  const risk_score = Math.min(100, findings.length * 45);
  return {
    risk_score,
    verdict: risk_score === 0 ? "CLEAN" : risk_score > 60 ? "MALICIOUS_PROMPT_INJECTION" : "SUSPICIOUS",
    findings,
    scanned_chars: text.length,
  };
}

export async function scanFilesystemPath(path: string): Promise<FileScanReport> {
  if (isTauriRuntime()) {
    return tauriInvoke<FileScanReport>("scan_filesystem_path", { path });
  }
  return {
    target: path,
    files_scanned: 0,
    threats_found: 0,
    findings: [],
    scanned_at: new Date().toISOString(),
  };
}

export async function exportMarkdownReport(): Promise<string> {
  if (isTauriRuntime()) {
    return tauriInvoke<string>("export_markdown_report");
  }
  return "# Security Sentry Preview Report\n\nRun inside the Tauri desktop app for live host telemetry.";
}

function buildBrowserPreviewSnapshot(): SystemSnapshot {
  return {
    version: "0.0.1-alpha",
    hostname: "browser-preview",
    os_name: "Web Preview (Launch Tauri Desktop App for Live OS Sensors)",
    timestamp: new Date().toISOString(),
    security_score: 82,
    monitoring_active: true,
    total_processes: 2,
    ai_processes: 1,
    alerts: [
      {
        id: "preview-alert-1",
        fingerprint: "exposed_ai_port:0.0.0.0:11434",
        timestamp: new Date().toISOString(),
        severity: "high",
        module: "ai_guard",
        title: "Sample Alert: Exposed Local AI Service on Port 11434",
        description:
          "Browser preview mode is active. Build and run the Tauri desktop app (AppImage / .exe / .dmg) for live host process, network, canary, and USB telemetry.",
        indicator: "TCP 0.0.0.0:11434 (Ollama Local LLM API)",
        pid: null,
        file_path: null,
        actions: [
          {
            kind: "inspect",
            detail: "Rebind local AI servers to 127.0.0.1.",
          },
        ],
        acknowledged: false,
      },
    ],
    processes: [
      {
        pid: 4120,
        parent_pid: 1,
        name: "ollama",
        exe_path: "/usr/local/bin/ollama",
        cmdline: "ollama serve",
        cpu_percent: 1.4,
        memory_mb: 342.5,
        is_ai_related: true,
        risk_flags: ["AI_RUNTIME"],
      },
    ],
    network_endpoints: [
      {
        protocol: "TCP",
        local_addr: "127.0.0.1",
        local_port: 11434,
        remote_addr: "0.0.0.0",
        remote_port: 0,
        state: "LISTEN",
        exposed_publicly: false,
        service_hint: "Ollama Local LLM API",
        risk_level: "info",
      },
    ],
    persistence_items: [],
    usb_devices: [],
    canary_status: {
      active: true,
      directory: "~/.security-sentry/canary",
      file_count: 3,
      compromised: false,
      last_verified: new Date().toISOString(),
    },
    config: {
      enable_ai_guard: true,
      enable_ids: true,
      enable_malware_guard: true,
      enable_privacy_shield: true,
      poll_interval_secs: 5,
      desktop_notifications: true,
    },
  };
}
