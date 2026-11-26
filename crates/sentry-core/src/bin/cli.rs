use sentry_core::actions::export_report_markdown;
use sentry_core::monitors::{ai_guard, malware};
use sentry_core::SentryEngine;
use std::env;
use std::path::Path;

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("scan");

    match cmd {
        "scan" => {
            let mut engine = SentryEngine::new();
            let snap = engine.run_scan();
            if args.iter().any(|a| a == "--json") {
                println!("{}", serde_json::to_string_pretty(&snap).unwrap());
            } else {
                println!("{}", export_report_markdown(&snap));
            }
        }
        "scan-path" => {
            let target = args.get(2).map(|s| s.as_str()).unwrap_or(".");
            let report = malware::scan_path(Path::new(target), 500);
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        }
        "scan-prompt" => {
            let text = args[2..].join(" ");
            let result = ai_guard::scan_prompt_text(&text);
            println!("{}", serde_json::to_string_pretty(&result).unwrap());
        }
        _ => {
            eprintln!(
                "Security Sentry CLI v{}\nUsage:\n  security-sentry-cli scan [--json]\n  security-sentry-cli scan-path <file-or-dir>\n  security-sentry-cli scan-prompt <text>",
                sentry_core::engine::SENTRY_VERSION
            );
            std::process::exit(1);
        }
    }
}
