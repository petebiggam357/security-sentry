use sentry_core::actions::{
    delete_quarantined_file, export_report_markdown, kill_process_safe, list_quarantine,
    quarantine_file, restore_quarantined_file,
};
use sentry_core::monitors::{ai_guard, malware, privacy};
use sentry_core::{
    AllowlistRule, FileScanReport, PromptScanResult, QuarantineEntry, SentryConfig, SentryEngine,
    Severity, SystemSnapshot,
};
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_notification::NotificationExt;

struct AppState {
    engine: Arc<Mutex<SentryEngine>>,
}

#[tauri::command]
fn get_snapshot(state: State<'_, AppState>) -> Result<SystemSnapshot, String> {
    let mut engine = state
        .engine
        .lock()
        .map_err(|_| "Engine state lock poisoned".to_string())?;
    Ok(engine.run_scan())
}

#[tauri::command]
fn set_monitoring(active: bool, state: State<'_, AppState>) -> Result<bool, String> {
    let mut engine = state
        .engine
        .lock()
        .map_err(|_| "Engine state lock poisoned".to_string())?;
    engine.set_monitoring_active(active);
    Ok(active)
}

#[tauri::command]
fn update_config(config: SentryConfig, state: State<'_, AppState>) -> Result<SentryConfig, String> {
    let mut engine = state
        .engine
        .lock()
        .map_err(|_| "Engine state lock poisoned".to_string())?;
    engine.update_config(config.clone());
    Ok(config)
}

#[tauri::command]
fn kill_process(pid: u32) -> Result<String, String> {
    kill_process_safe(pid)
}

#[tauri::command]
fn quarantine_target(path: String, reason: String) -> Result<QuarantineEntry, String> {
    quarantine_file(Path::new(&path), &reason)
}

#[tauri::command]
fn get_quarantine_list() -> Vec<QuarantineEntry> {
    list_quarantine()
}

#[tauri::command]
fn restore_quarantine(id: String) -> Result<String, String> {
    restore_quarantined_file(&id)
}

#[tauri::command]
fn delete_quarantine(id: String) -> Result<String, String> {
    delete_quarantined_file(&id)
}

#[tauri::command]
fn add_allowlist(
    fingerprint: String,
    label: String,
    state: State<'_, AppState>,
) -> Result<AllowlistRule, String> {
    let mut engine = state
        .engine
        .lock()
        .map_err(|_| "Engine state lock poisoned".to_string())?;
    Ok(engine.add_allowlist(fingerprint, label))
}

#[tauri::command]
fn remove_allowlist(fingerprint: String, state: State<'_, AppState>) -> Result<(), String> {
    let mut engine = state
        .engine
        .lock()
        .map_err(|_| "Engine state lock poisoned".to_string())?;
    engine.remove_allowlist(&fingerprint);
    Ok(())
}

#[tauri::command]
fn get_allowlist(state: State<'_, AppState>) -> Result<Vec<AllowlistRule>, String> {
    let engine = state
        .engine
        .lock()
        .map_err(|_| "Engine state lock poisoned".to_string())?;
    Ok(engine.list_allowlist())
}

#[tauri::command]
fn acknowledge_alert(fingerprint: String, state: State<'_, AppState>) -> Result<(), String> {
    let mut engine = state
        .engine
        .lock()
        .map_err(|_| "Engine state lock poisoned".to_string())?;
    engine.acknowledge_alert(&fingerprint);
    Ok(())
}

#[tauri::command]
fn reset_canary(state: State<'_, AppState>) -> Result<(), String> {
    let mut engine = state
        .engine
        .lock()
        .map_err(|_| "Engine state lock poisoned".to_string())?;
    engine.reset_canary();
    Ok(())
}

#[tauri::command]
fn scan_prompt(text: String) -> PromptScanResult {
    ai_guard::scan_prompt_text(&text)
}

#[tauri::command]
fn scan_secrets_text(text: String) -> Vec<String> {
    privacy::inspect_text_for_secrets(&text)
}

#[tauri::command]
fn scan_filesystem_path(path: String) -> FileScanReport {
    malware::scan_path(Path::new(&path), 1000)
}

#[tauri::command]
fn export_markdown_report(state: State<'_, AppState>) -> Result<String, String> {
    let mut engine = state
        .engine
        .lock()
        .map_err(|_| "Engine state lock poisoned".to_string())?;
    let snap = engine
        .last_snapshot()
        .cloned()
        .unwrap_or_else(|| engine.run_scan());
    Ok(export_report_markdown(&snap))
}

fn spawn_background_monitor(app: AppHandle, engine: Arc<Mutex<SentryEngine>>) {
    std::thread::spawn(move || {
        let mut notified_fingerprints: HashSet<String> = HashSet::new();

        loop {
            let (should_scan, interval_secs, notify_enabled) = {
                match engine.lock() {
                    Ok(guard) => (
                        guard.is_monitoring_active(),
                        guard.config().poll_interval_secs.max(2),
                        guard.config().desktop_notifications,
                    ),
                    Err(_) => (false, 5, false),
                }
            };

            if should_scan {
                let snapshot_opt = engine.lock().ok().map(|mut g| g.run_scan());
                if let Some(snapshot) = snapshot_opt {
                    if notify_enabled {
                        for alert in &snapshot.alerts {
                            if alert.severity >= Severity::High
                                && !alert.acknowledged
                                && notified_fingerprints.insert(alert.fingerprint.clone())
                            {
                                let _ = app
                                    .notification()
                                    .builder()
                                    .title(format!("Security Sentry: {}", alert.title))
                                    .body(&alert.description)
                                    .show();
                            }
                        }
                    }
                    let _ = app.emit("sentry://snapshot", &snapshot);
                }
            }

            std::thread::sleep(Duration::from_secs(interval_secs));
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let engine = Arc::new(Mutex::new(SentryEngine::new()));
    let bg_engine = Arc::clone(&engine);

    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .manage(AppState { engine })
        .setup(move |app| {
            // Build lightweight system tray menu
            let show_item = MenuItem::with_id(app, "show", "Open Security Sentry", true, None::<&str>)?;
            let scan_item = MenuItem::with_id(app, "scan", "Run Quick Scan Now", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit Security Sentry", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &scan_item, &quit_item])?;

            let tray_engine = Arc::clone(&bg_engine);
            let _tray = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Security Sentry — AI & Endpoint Guard")
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "scan" => {
                        if let Ok(mut guard) = tray_engine.lock() {
                            let snap = guard.run_scan();
                            let _ = app.emit("sentry://snapshot", &snap);
                        }
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                })
                .build(app)?;

            spawn_background_monitor(app.handle().clone(), bg_engine);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            set_monitoring,
            update_config,
            kill_process,
            quarantine_target,
            get_quarantine_list,
            restore_quarantine,
            delete_quarantine,
            add_allowlist,
            remove_allowlist,
            get_allowlist,
            acknowledge_alert,
            reset_canary,
            scan_prompt,
            scan_secrets_text,
            scan_filesystem_path,
            export_markdown_report,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Security Sentry");
}
