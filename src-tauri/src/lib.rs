//! XWall — Tauri backend: commands, tray, single instance, background loop.

use std::sync::Arc;
use std::time::Duration;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{Emitter, Manager, WindowEvent};
use xwall_app::{AppService, ServiceError};

/// Shared service state.
pub struct AppState(pub Arc<AppService>);

/// Live handles to tray menu items (updated when settings/firewall change).
pub struct TrayState(pub std::sync::Mutex<Option<TrayItems>>);

pub struct TrayItems {
    firewall: MenuItem<tauri::Wry>,
    autostart: CheckMenuItem<tauri::Wry>,
}

/// Refresh the tray menu labels from the current service state.
fn update_tray(app: &tauri::AppHandle) {
    let state = app.state::<TrayState>();
    let Ok(guard) = state.0.lock() else { return };
    let Some(items) = guard.as_ref() else { return };
    let svc = app.state::<AppState>().0.clone();
    let enabled = svc.install_state() != "disabled";
    let _ = items.firewall.set_text(if enabled {
        "Disable firewall"
    } else {
        "Enable firewall"
    });
    let _ = items
        .autostart
        .set_checked(svc.settings.lock().unwrap().autostart);
}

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
fn set_filtering(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    enabled: bool,
) -> Result<String, String> {
    let s = state.0.set_filtering(enabled).map_err(|e| e.to_string())?;
    update_tray(&app);
    let _ = app.emit("install_state_changed", &s);
    Ok(s)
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
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    settings: xwall_core::settings::Settings,
) -> Result<(), String> {
    let svc = &state.0;
    let old_autostart = svc.settings.lock().unwrap().autostart;
    // Registry write first, settings second: a crash between the two
    // leaves xwall.json claiming autostart while the Run key is empty —
    // the registry is the source of truth for the next boot.
    let new_autostart = settings.autostart;
    if new_autostart != old_autostart {
        autostart::set(new_autostart).map_err(|e| e.to_string())?;
    }
    *svc.settings.lock().unwrap() = settings;
    svc.save_settings().map_err(|e| e.to_string())?;
    if new_autostart != old_autostart {
        update_tray(&app);
    }
    // Reflect filter-affecting settings in the engine immediately.
    if svc.install_state() != "disabled" {
        svc.apply_all_filters().map_err(|e| e.to_string())?;
    }
    Ok(())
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
    state.0.upsert_rule(rule).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_rule(state: tauri::State<'_, AppState>, name: String) -> Result<(), String> {
    state.0.delete_rule(&name).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_status(state: tauri::State<'_, AppState>) -> Result<xwall_app::ServiceStatus, String> {
    Ok(state.0.status())
}

#[tauri::command]
fn set_autostart(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    enabled: bool,
) -> Result<(), String> {
    autostart::set(enabled).map_err(|e| e.to_string())?;
    state.0.settings.lock().unwrap().autostart = enabled;
    state.0.save_settings().map_err(|e| e.to_string())?;
    update_tray(&app);
    Ok(())
}

#[tauri::command]
fn export_data(
    state: tauri::State<'_, AppState>,
    kind: String,
    format: String,
) -> Result<String, String> {
    state.0.export(&kind, &format).map_err(|e| e.to_string())
}

/// Relaunch the app with an elevation prompt (fallback when the manifest
/// was not honored, e.g. a manually started portable build).
///
/// The spawn happens in `RunEvent::Exit` (after the single-instance slot
/// is freed): spawning earlier lets the elevated child see the dying
/// parent as "already running" and forward its show-window instead of
/// launching.
#[tauri::command]
fn restart_elevated(app: tauri::AppHandle) -> Result<(), String> {
    #[cfg(windows)]
    {
        PENDING_ELEVATED_RELAUNCH.store(true, std::sync::atomic::Ordering::SeqCst);
        // The RunEvent::Exit handler tears down filters, then spawns the
        // elevated child once the single-instance slot is being freed.
        app.exit(0);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        Err("elevation restart is only supported on windows".into())
    }
}

/// Perform the elevated relaunch (RunEvent::Exit context on Windows).
#[cfg(windows)]
fn spawn_elevated_relaunch() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let _ = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "Start-Process -FilePath ([Environment]::GetEnvironmentVariable('XWALL_RELAUNCH')) -Verb RunAs",
        ])
        .env("XWALL_RELAUNCH", exe.display().to_string())
        .spawn();
}

/// Windows autostart via the HKCU Run key (no service needed; the app's
/// manifest makes the launched process elevate itself).
#[cfg(windows)]
pub mod autostart {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegQueryValueExW, RegSetValueExW,
        HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };
    const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const VALUE: &str = "XWall";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    pub fn set(enabled: bool) -> Result<(), String> {
        unsafe {
            let mut hkey = std::ptr::null_mut();
            let hr = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide(RUN_KEY).as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_QUERY_VALUE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            );
            if hr != 0 {
                return Err(format!("RegCreateKeyExW hr=0x{hr:08x}"));
            }
            let result = if enabled {
                let exe = std::env::current_exe().map_err(|e| e.to_string())?;
                let val = format!("\"{}\"", exe.display());
                let data: Vec<u16> = val.encode_utf16().chain([0]).collect();
                RegSetValueExW(
                    hkey,
                    wide(VALUE).as_ptr(),
                    0,
                    REG_SZ,
                    data.as_ptr() as *const u8,
                    (data.len() * 2) as u32,
                )
            } else {
                // ERROR_FILE_NOT_FOUND (2) simply means it was already off.
                RegDeleteValueW(hkey, wide(VALUE).as_ptr())
            };
            RegCloseKey(hkey);
            if result != 0 && !(result == 2 && !enabled) {
                return Err(format!("registry write hr=0x{result:08x}"));
            }
            Ok(())
        }
    }

    pub fn is_set() -> bool {
        unsafe {
            let mut hkey = std::ptr::null_mut();
            let hr = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide(RUN_KEY).as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_QUERY_VALUE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            );
            if hr != 0 {
                return false;
            }
            let mut buf = [0u16; 512];
            let mut size = (buf.len() * 2) as u32;
            let mut r#type = 0u32;
            let ok = RegQueryValueExW(
                hkey,
                wide(VALUE).as_ptr(),
                std::ptr::null(),
                &mut r#type,
                buf.as_mut_ptr() as *mut u8,
                &mut size,
            ) == 0;
            RegCloseKey(hkey);
            ok
        }
    }
}

#[cfg(not(windows))]
pub mod autostart {
    pub fn set(_enabled: bool) -> Result<(), String> {
        Ok(())
    }

    pub fn is_set() -> bool {
        false
    }
}

/// Emit tick events to the UI so it re-pulls snapshots.
fn background_loop(app: tauri::AppHandle, state: Arc<AppService>) {
    std::thread::spawn(move || {
        let svc = state;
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
            let _ = app.get_webview_window("main").map(|w| {
                w.show();
                w.set_focus();
            });
        }))
        .plugin(tauri_plugin_opener::init())
        .manage(AppState(service.clone()))
        .manage(TrayState(std::sync::Mutex::new(None)))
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
            get_status,
            set_autostart,
            export_data,
            restart_elevated,
        ])
        .setup(move |app| {
            let handle = app.handle().clone();

            // Start minimized leaves the app in the tray.
            if service.settings.lock().unwrap().start_minimized {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.hide();
                }
            }

            // Tray: quick access to show / toggle / autostart / quit.
            let show = MenuItem::with_id(app, "show", "Show XWall", true, None::<&str>)?;
            // Label derived from the live install state: bootstrap may
            // have re-attached a persistent install before this runs.
            let firewall = MenuItem::with_id(
                app,
                "toggle_firewall",
                if service.install_state() == "disabled" {
                    "Enable firewall"
                } else {
                    "Disable firewall"
                },
                true,
                None::<&str>,
            )?;
            let autostart_item = CheckMenuItem::with_id(
                app,
                "autostart",
                "Start with Windows",
                true,
                service.settings.lock().unwrap().autostart,
                None::<&str>,
            )?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[
                    &show,
                    &PredefinedMenuItem::separator(app)?,
                    &firewall,
                    &autostart_item,
                    &PredefinedMenuItem::separator(app)?,
                    &quit,
                ],
            )?;
            let svc = service.clone();
            let tray = TrayIconBuilder::with_id("main")
                .icon(
                    app.default_window_icon()
                        .map(|i| i.clone())
                        .unwrap_or_else(|| tauri::image::Image::new(&Vec::new(), 0, 0)),
                )
                .tooltip("XWall")
                .menu(&menu)
                .show_menu_on_left_click(true)
                .on_menu_event(move |app, event| {
                    let state = app.state::<AppState>();
                    let svc = state.0.clone();
                    match event.id().as_ref() {
                        "show" => {
                            if let Some(win) = app.get_webview_window("main") {
                                let _ = win.show();
                                let _ = win.set_focus();
                            }
                        }
                        "toggle_firewall" => {
                            let enabled = svc.install_state() == "disabled";
                            // Engine round-trips (install/uninstall + full
                            // filter rebuild) run off the main thread so
                            // the menu/window never freeze during them.
                            let app2 = app.clone();
                            std::thread::spawn(move || {
                                match svc.set_filtering(enabled) {
                                    Ok(s) => {
                                        let _ = app2.emit("install_state_changed", s);
                                    }
                                    Err(e) => {
                                        let _ = app2.emit("xwall://error", e.to_string());
                                    }
                                }
                                update_tray(&app2);
                            });
                        }
                        "autostart" => {
                            let checked = svc.settings.lock().unwrap().autostart;
                            let next = !checked;
                            if let Err(e) = autostart::set(next) {
                                let _ = app.emit("xwall://error", e);
                            } else {
                                svc.settings.lock().unwrap().autostart = next;
                                let _ = svc.save_settings();
                            }
                            update_tray(app);
                        }
                        "quit" => {
                            // Tear down filters before exiting so a dead app
                            // never leaves default-deny running machine-wide.
                            let _ = service.set_filtering(false);
                            app.exit(0)
                        }
                        _ => {}
                    }
                })
                .build(app)?;
            *app.state::<TrayState>().0.lock().unwrap() = Some(TrayItems {
                firewall,
                autostart: autostart_item,
            });
            let _ = tray;

            background_loop(handle, service.clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                let close_to_tray = app
                    .state::<AppState>()
                    .0
                    .settings
                    .lock()
                    .unwrap()
                    .close_to_tray;
                if close_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                }
                // close_to_tray = false: the default event loop exits the
                // app on last-window close WITHOUT filter teardown. The
                // RunEvent::Exit handler below performs the teardown then.
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(move |app, event| {
            // Exit handling for EVERY exit path (tray quit, last window
            // closed, exit(0)): tear down filters first so the machine is
            // never left with a default-deny and no running app.
            if let tauri::RunEvent::Exit = event {
                let svc = app.state::<AppState>().0.clone();
                let _ = svc.set_filtering(false);
                // A pending elevated relaunch now runs after the
                // single-instance slot is freed (see restart_elevated).
                #[cfg(windows)]
                if PENDING_ELEVATED_RELAUNCH.load(std::sync::atomic::Ordering::SeqCst) {
                    spawn_elevated_relaunch();
                }
            }
        });
}

/// Set by the `restart_elevated` command: the actual spawn is deferred to
/// `RunEvent::Exit` so the elevated child does not collide with the dying
/// parent's single-instance registration.
#[cfg(windows)]
static PENDING_ELEVATED_RELAUNCH: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
