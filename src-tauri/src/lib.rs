//! XWall — Tauri backend: commands, tray, single instance, background loop.

use std::sync::Arc;
use std::time::Duration;
use tauri::{Emitter, Manager};
use xwall_app::{AppService, ServiceError};

/// Shared service state.
pub struct AppState(pub Arc<AppService>);

#[tauri::command]
fn get_dashboard(
    state: tauri::State<'_, AppState>,
) -> Result<xwall_app::DashboardSnapshot, String> {
    Ok(state.0.snapshot())
}

#[tauri::command]
fn tick(state: tauri::State<'_, AppState>) -> Result<xwall_app::DashboardSnapshot, String> {
    state.0.tick().map_err(|e: ServiceError| e.to_string())
}

#[tauri::command]
fn set_filtering(state: tauri::State<'_, AppState>, enabled: bool) -> Result<String, String> {
    state.0.set_filtering(enabled).map_err(|e| e.to_string())
}

#[tauri::command]
fn set_app_enabled(
    state: tauri::State<'_, AppState>,
    app_id: String,
    enabled: bool,
) -> Result<(), String> {
    state
        .0
        .set_app_enabled(&app_id, enabled)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn quick_block(state: tauri::State<'_, AppState>, app_id: String) -> Result<(), String> {
    state.0.quick_block(&app_id).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_settings(
    state: tauri::State<'_, AppState>,
) -> Result<xwall_core::settings::Settings, String> {
    Ok(state.0.settings.lock().unwrap().clone())
}

#[tauri::command]
fn save_settings(
    state: tauri::State<'_, AppState>,
    settings: xwall_core::settings::Settings,
) -> Result<(), String> {
    *state.0.settings.lock().unwrap() = settings;
    state.0.save_settings().map_err(|e| e.to_string())
}

#[tauri::command]
fn get_rules(state: tauri::State<'_, AppState>) -> Result<Vec<xwall_core::rules::Rule>, String> {
    Ok(state.0.rules.lock().unwrap().clone())
}

#[tauri::command]
fn upsert_rule(
    state: tauri::State<'_, AppState>,
    rule: xwall_core::rules::Rule,
) -> Result<(), String> {
    {
        let mut rules = state.0.rules.lock().unwrap();
        let (_, err) = xwall_core::rules::parse_rule_string(&rule.rule_remote);
        let mut r = rule;
        r.parse_error = err;
        if let Some(existing) = rules.iter_mut().find(|x| x.name == r.name) {
            *existing = r;
        } else {
            rules.push(r);
        }
    }
    state.0.save_profile();
    Ok(())
}

#[tauri::command]
fn delete_rule(state: tauri::State<'_, AppState>, name: String) -> Result<(), String> {
    let mut rules = state.0.rules.lock().unwrap();
    rules.retain(|r| r.name != name);
    drop(rules);
    state.0.save_profile();
    Ok(())
}

/// Emit tick events to the UI so it re-pulls snapshots.
fn background_loop(app: tauri::AppHandle, state: Arc<AppService>) {
    std::thread::spawn(move || {
        let svc = state;
        // Drive the service tick itself (connections/events/charts) and
        // notify the UI.
        loop {
            let interval = svc.settings.lock().unwrap().stats_interval_ms.max(250);
            std::thread::sleep(Duration::from_millis(interval));
            let _ = svc.tick();
            let _ = app.emit("dashboard://tick", ());
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let service = Arc::new(AppService::new());
    let _ = service.bootstrap();

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            let _ = app.get_webview_window("main").map(|w| w.set_focus());
        }))
        .plugin(tauri_plugin_opener::init())
        .manage(AppState(service.clone()))
        .invoke_handler(tauri::generate_handler![
            get_dashboard,
            tick,
            set_filtering,
            set_app_enabled,
            quick_block,
            get_settings,
            save_settings,
            get_rules,
            upsert_rule,
            delete_rule,
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            background_loop(handle, service.clone());
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
