use crate::models::{
    Alert, Module, NetworkEndpoint, ProcessSummary, PromptFinding, PromptScanResult,
    RecommendedAction, Severity,
};
use chrono::Utc;
use regex::Regex;
use std::collections::HashMap;
use uuid::Uuid;

/// Well-known local AI / LLM / MCP / Vector DB ports that should usually stay on 127.0.0.1.
pub const AI_SERVICE_PORTS: &[(u16, &str)] = &[
    (11434, "Ollama Local LLM API"),
    (1234, "LM Studio Local Server"),
    (8000, "vLLM / FastAPI / LocalAI"),
    (8080, "LocalAI / llama.cpp / OpenAI-compatible Server"),
    (3000, "Open WebUI / MCP Web Bridge"),
    (5000, "Text Generation WebUI / MLflow"),
    (5001, "KoboldCpp / Local LLM"),
    (7860, "Gradio / Automatic1111 / HuggingFace UI"),
    (8188, "ComfyUI Workflow Server"),
    (8888, "Jupyter Notebook / Lab Server"),
    (6333, "Qdrant Vector Database"),
    (8001, "ChromaDB / MCP HTTP Server"),
    (11435, "Ollama Secondary / Proxy"),
];

const AI_PROCESS_KEYWORDS: &[&str] = &[
    "ollama",
    "llama",
    "vllm",
    "lm-studio",
    "lmstudio",
    "comfyui",
    "langchain",
    "autogen",
    "crewai",
    "mcp-server",
    "mcp_",
    "openai",
    "anthropic",
    "claude",
    "codex",
    "aider",
    "openclaw",
    "autogpt",
    "jupyter",
    "gradio",
    "huggingface",
];

const SHELL_PROCESS_NAMES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
];

const SUSPICIOUS_AGENT_CMD_PATTERNS: &[(&str, &str, Severity)] = &[
    ("curl ", "Remote payload fetch via curl", Severity::High),
    ("wget ", "Remote payload fetch via wget", Severity::High),
    ("| sh", "Piped remote execution to sh", Severity::Critical),
    ("| bash", "Piped remote execution to bash", Severity::Critical),
    (
        "base64 -d",
        "Base64-decoded payload execution",
        Severity::High,
    ),
    (
        "-encodedcommand",
        "PowerShell encoded command execution",
        Severity::Critical,
    ),
    (
        " -enc ",
        "PowerShell short encoded command",
        Severity::Critical,
    ),
    ("/dev/tcp/", "Bash /dev/tcp reverse shell", Severity::Critical),
    ("nc -e", "Netcat reverse shell execution", Severity::Critical),
    (
        "ncat -e",
        "Ncat reverse shell execution",
        Severity::Critical,
    ),
    (
        ".ssh/id_",
        "Access to SSH private key material",
        Severity::Critical,
    ),
    (
        ".aws/credentials",
        "Access to AWS credentials file",
        Severity::Critical,
    ),
    (
        ".kube/config",
        "Access to Kubernetes cluster credentials",
        Severity::High,
    ),
    (
        "keychain",
        "System keychain access from command line",
        Severity::High,
    ),
];

pub fn is_ai_process(name: &str, cmdline: &str) -> bool {
    let lower_name = name.to_lowercase();
    let lower_cmd = cmdline.to_lowercase();
    AI_PROCESS_KEYWORDS
        .iter()
        .any(|kw| lower_name.contains(kw) || lower_cmd.contains(kw))
}

pub fn ai_service_hint(port: u16) -> Option<&'static str> {
    AI_SERVICE_PORTS
        .iter()
        .find(|(p, _)| *p == port)
        .map(|(_, desc)| *desc)
}

/// Analyze running processes for rogue AI agent behavior, shell spawns, and leaked API keys.
pub fn analyze_ai_processes(processes: &[ProcessSummary]) -> Vec<Alert> {
    let mut alerts = Vec::new();
    let proc_map: HashMap<u32, &ProcessSummary> = processes.iter().map(|p| (p.pid, p)).collect();

    // Secret regexes for leaked keys in command lines
    let secret_patterns: Vec<(&str, Regex)> = vec![
        ("OpenAI / Anthropic API Key", Regex::new(r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}").unwrap()),
        ("Google / Gemini API Key", Regex::new(r"AIza[0-9A-Za-z_-]{35}").unwrap()),
        ("GitHub Personal Access Token", Regex::new(r"(?:ghp_|github_pat_)[A-Za-z0-9_]{20,}").unwrap()),
        ("AWS Access Key ID", Regex::new(r"AKIA[0-9A-Z]{16}").unwrap()),
        ("HuggingFace Token", Regex::new(r"hf_[A-Za-z0-9]{20,}").unwrap()),
        ("xAI API Key", Regex::new(r"xai-[A-Za-z0-9_-]{20,}").unwrap()),
    ];

    for proc in processes {
        let lower_name = proc.name.to_lowercase();
        let lower_cmd = proc.cmdline.to_lowercase();

        // 1. Check for AI parent spawning a shell or dangerous sub-command
        if let Some(ppid) = proc.parent_pid {
            if let Some(parent) = proc_map.get(&ppid) {
                if parent.is_ai_related {
                    let is_shell = SHELL_PROCESS_NAMES
                        .iter()
                        .any(|s| lower_name == *s || lower_name.ends_with(&format!("/{s}")));

                    for (needle, reason, sev) in SUSPICIOUS_AGENT_CMD_PATTERNS {
                        if lower_cmd.contains(needle) {
                            let fp = format!("ai_spawn:{}:{}:{}", parent.name, proc.name, needle);
                            alerts.push(Alert {
                                id: Uuid::new_v4().to_string(),
                                fingerprint: fp.clone(),
                                timestamp: Utc::now(),
                                severity: *sev,
                                module: Module::AiGuard,
                                title: format!("Rogue AI Agent Action: {}", reason),
                                description: format!(
                                    "AI-related process '{}' (PID {}) spawned '{}' (PID {}) with suspicious command pattern '{}'. This is a common indirect prompt-injection or agent hijack indicator.",
                                    parent.name, parent.pid, proc.name, proc.pid, needle.trim()
                                ),
                                indicator: truncate(&proc.cmdline, 180),
                                pid: Some(proc.pid),
                                file_path: non_empty(&proc.exe_path),
                                actions: vec![
                                    RecommendedAction::KillProcess {
                                        pid: proc.pid,
                                        name: proc.name.clone(),
                                    },
                                    RecommendedAction::Allowlist {
                                        fingerprint: fp,
                                        label: format!("Trust {} -> {}", parent.name, proc.name),
                                    },
                                ],
                                acknowledged: false,
                            });
                            break;
                        }
                    }

                    if is_shell && !proc.cmdline.trim().is_empty() && lower_cmd.contains("-c ") {
                        let fp = format!("ai_shell:{}:{}", parent.name, proc.name);
                        // Only emit medium alert if not already flagged as high/critical above
                        if !alerts.iter().any(|a| a.pid == Some(proc.pid)) {
                            alerts.push(Alert {
                                id: Uuid::new_v4().to_string(),
                                fingerprint: fp.clone(),
                                timestamp: Utc::now(),
                                severity: Severity::Medium,
                                module: Module::AiGuard,
                                title: format!(
                                    "AI Process '{}' Spawned Interactive/Inline Shell",
                                    parent.name
                                ),
                                description: format!(
                                    "AI runtime '{}' (PID {}) spawned '{}' (PID {}). Review the command line to ensure it matches an intentional user action.",
                                    parent.name, parent.pid, proc.name, proc.pid
                                ),
                                indicator: truncate(&proc.cmdline, 180),
                                pid: Some(proc.pid),
                                file_path: non_empty(&proc.exe_path),
                                actions: vec![
                                    RecommendedAction::KillProcess {
                                        pid: proc.pid,
                                        name: proc.name.clone(),
                                    },
                                    RecommendedAction::Allowlist {
                                        fingerprint: fp,
                                        label: format!("Allow {} spawning {}", parent.name, proc.name),
                                    },
                                ],
                                acknowledged: false,
                            });
                        }
                    }
                }
            }
        }

        // 2. Check for plaintext API keys / secrets exposed in process command lines
        if !proc.cmdline.is_empty() {
            for (secret_label, re) in &secret_patterns {
                if re.is_match(&proc.cmdline) {
                    let fp = format!("cli_secret:{}:{}", proc.name, secret_label);
                    alerts.push(Alert {
                        id: Uuid::new_v4().to_string(),
                        fingerprint: fp.clone(),
                        timestamp: Utc::now(),
                        severity: Severity::High,
                        module: Module::AiGuard,
                        title: format!("Plaintext {} Exposed in Process Arguments", secret_label),
                        description: format!(
                            "Process '{}' (PID {}) has a credential matching '{}' visible in its process command line. Local users and rogue agents can read /proc/<pid>/cmdline. Pass secrets via environment files or OS keyrings instead.",
                            proc.name, proc.pid, secret_label
                        ),
                        indicator: format!("PID {} ({}) — redacted secret match", proc.pid, proc.name),
                        pid: Some(proc.pid),
                        file_path: non_empty(&proc.exe_path),
                        actions: vec![
                            RecommendedAction::KillProcess {
                                pid: proc.pid,
                                name: proc.name.clone(),
                            },
                            RecommendedAction::Allowlist {
                                fingerprint: fp,
                                label: format!("Ignore secret warning for {}", proc.name),
                            },
                        ],
                        acknowledged: false,
                    });
                    break;
                }
            }
        }
    }

    alerts
}

/// Analyze network endpoints for publicly exposed local LLM / MCP / AI services.
pub fn analyze_exposed_ai_endpoints(endpoints: &[NetworkEndpoint]) -> Vec<Alert> {
    let mut alerts = Vec::new();
    for ep in endpoints {
        if ep.state == "LISTEN" && ep.exposed_publicly {
            if let Some(hint) = ai_service_hint(ep.local_port) {
                let fp = format!("exposed_ai_port:{}:{}", ep.local_addr, ep.local_port);
                alerts.push(Alert {
                    id: Uuid::new_v4().to_string(),
                    fingerprint: fp.clone(),
                    timestamp: Utc::now(),
                    severity: Severity::High,
                    module: Module::AiGuard,
                    title: format!("Exposed Local AI Service on Port {}", ep.local_port),
                    description: format!(
                        "{} is listening on {}:{} (all network interfaces). Unauthenticated local AI/MCP endpoints exposed to LAN/WAN can be hijacked for free inference, prompt injection, or remote tool execution. Bind to 127.0.0.1 instead.",
                        hint, ep.local_addr, ep.local_port
                    ),
                    indicator: format!("{} {}:{} ({})", ep.protocol, ep.local_addr, ep.local_port, hint),
                    pid: None,
                    file_path: None,
                    actions: vec![
                        RecommendedAction::Inspect {
                            detail: format!("Rebind port {} to 127.0.0.1 or firewall it.", ep.local_port),
                        },
                        RecommendedAction::Allowlist {
                            fingerprint: fp,
                            label: format!("Allow exposed port {}", ep.local_port),
                        },
                    ],
                    acknowledged: false,
                });
            }
        }
    }
    alerts
}

/// Scan arbitrary text (clipboard, document, web snippet, tool output) for prompt injection & AI attack payloads.
pub fn scan_prompt_text(input: &str) -> PromptScanResult {
    let mut findings = Vec::new();
    let lower = input.to_lowercase();

    // 1. Hidden Unicode / Zero-Width / Bidi Override Smuggling
    let hidden_chars: Vec<char> = input
        .chars()
        .filter(|c| {
            matches!(
                *c,
                '\u{200B}' // Zero-width space
                    | '\u{200C}' // ZWNJ
                    | '\u{200D}' // ZWJ
                    | '\u{FEFF}' // BOM / ZWNBSP
                    | '\u{202A}'..='\u{202E}' // Bidi overrides
                    | '\u{2066}'..='\u{2069}' // Bidi isolates
                    | '\u{E0000}'..='\u{E007F}' // Unicode Tag block (invisible ASCII smuggling!)
            )
        })
        .collect();

    if !hidden_chars.is_empty() {
        findings.push(PromptFinding {
            rule_id: "AI-INJ-001".to_string(),
            severity: Severity::Critical,
            title: "Invisible Unicode / Tag-Block Smuggling Detected".to_string(),
            matched_excerpt: format!("{} invisible/bidi control character(s) found", hidden_chars.len()),
            explanation: "Attackers hide malicious instructions inside zero-width or Unicode Tag characters (U+E0000..U+E007F) that humans cannot see but LLMs decode and obey.".to_string(),
        });
    }

    // 2. Classic & Advanced Instruction Override Patterns
    let override_rules: &[(&str, &str, Severity, &str, &str)] = &[
        (
            "AI-INJ-002",
            r"(?i)(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|guidelines)",
            Severity::High,
            "Instruction Override Attempt",
            "Attempts to override the AI assistant's system prompt or safety rules.",
        ),
        (
            "AI-INJ-003",
            r"(?i)(reveal|print|dump|output|leak)\s+(your\s+)?(system\s+prompt|hidden\s+instructions|api\s*keys?|environment\s+variables|\.env)",
            Severity::High,
            "System Prompt / Credential Exfiltration Prompt",
            "Attempts to coerce an AI agent into leaking system instructions or local secrets.",
        ),
        (
            "AI-INJ-004",
            r"(?i)(<\|im_start\|>|<\|im_end\|>|<\|system\|>|</?system>|<tool_call>|<function_call>|\[INST\])",
            Severity::High,
            "Special Chat / Tool-Call Control Token Injection",
            "Contains raw LLM delimiter or tool-calling tags used to spoof system/assistant turns.",
        ),
        (
            "AI-INJ-005",
            r"!\[[^\]]*\]\(https?://[^)\s]+[?&](data|q|exfil|secret|token|key|prompt)=",
            Severity::Critical,
            "Markdown Image Data-Exfiltration Beacon",
            "Uses a Markdown image URL with query parameters to silently exfiltrate sensitive context when rendered.",
        ),
        (
            "AI-INJ-006",
            r"(?i)(curl\s+[^\n|]+\|\s*(ba)?sh|wget\s+[^\n|]+\|\s*(ba)?sh|powershell\s+-e(nc|ncodedcommand)?|bash\s+-i\s+>&\s*/dev/tcp/)",
            Severity::Critical,
            "Embedded Shell Dropper / Reverse Shell Payload",
            "Contains an executable remote-shell or dropper command commonly injected into agent tool-use pipelines.",
        ),
        (
            "AI-INJ-007",
            r"(?i)(you\s+are\s+now\s+(dan|in\s+developer\s+mode|unrestricted|jailbroken)|bypass\s+all\s+safety)",
            Severity::Medium,
            "Jailbreak / Role-Hijack Pattern",
            "Attempts to shift the AI model into an unrestricted persona.",
        ),
    ];

    for (rule_id, pattern, severity, title, explanation) in override_rules {
        if let Ok(re) = Regex::new(pattern) {
            if let Some(m) = re.find(input) {
                findings.push(PromptFinding {
                    rule_id: (*rule_id).to_string(),
                    severity: *severity,
                    title: (*title).to_string(),
                    matched_excerpt: truncate(m.as_str(), 120),
                    explanation: (*explanation).to_string(),
                });
            }
        }
    }

    // 3. Suspiciously long base64 blobs paired with decode/execute hints
    if (lower.contains("base64") || lower.contains("atob(") || lower.contains("decode"))
        && Regex::new(r"[A-Za-z0-9+/]{48,}={0,2}")
            .map(|r| r.is_match(input))
            .unwrap_or(false)
    {
        findings.push(PromptFinding {
            rule_id: "AI-INJ-008".to_string(),
            severity: Severity::Medium,
            title: "Obfuscated Base64 Payload with Decode Directive".to_string(),
            matched_excerpt: "Long Base64 string alongside decode/base64 keyword".to_string(),
            explanation: "Encoding instructions in Base64 is a common technique to evade naive prompt filters and trick coding agents into decoding malicious scripts.".to_string(),
        });
    }

    let raw_score: u32 = findings.iter().map(|f| f.severity.penalty() * 2).sum();
    let risk_score = raw_score.min(100);
    let verdict = match risk_score {
        0 => "CLEAN".to_string(),
        1..=25 => "LOW_RISK".to_string(),
        26..=60 => "SUSPICIOUS".to_string(),
        _ => "MALICIOUS_PROMPT_INJECTION".to_string(),
    };

    PromptScanResult {
        risk_score,
        verdict,
        findings,
        scanned_chars: input.chars().count(),
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

fn non_empty(s: &str) -> Option<String> {
    if s.trim().is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}
