mod hud;
mod sidecar;
mod tray;

use hud::{HudBounds, HudMode};
use serde::Serialize;
use sidecar::{ManagedSidecar, StartupStatus};
use std::sync::Mutex;
use tauri::{AppHandle, Manager, State, Url, WindowEvent};

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct AppState {
    pub port: u16,
    pub sidecar: Mutex<ManagedSidecar>,
    pub startup: Mutex<StartupStatus>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppInfo {
    pub version: String,
    pub desktop: bool,
    #[serde(rename = "managedServer")]
    pub managed_server: bool,
}

#[tauri::command]
fn resize_hud(app: AppHandle, mode: String) -> Result<HudBounds, String> {
    let parsed = HudMode::parse(&mode)?;
    hud::resize_hud_mode(&app, parsed)
}

#[tauri::command]
fn toggle_hud(app: AppHandle) -> Result<bool, String> {
    hud::toggle_hud_window(&app)
}

#[tauri::command]
fn show_hud(app: AppHandle) -> Result<(), String> {
    hud::show_hud_window(&app)
}

#[tauri::command]
fn hide_hud(app: AppHandle) -> Result<(), String> {
    hud::hide_hud_window(&app)
}

#[tauri::command]
fn open_main_window(app: AppHandle) -> Result<(), String> {
    hud::focus_main_window(&app)
}

#[tauri::command]
fn set_hud_always_on_top(app: AppHandle, enabled: bool) -> Result<(), String> {
    hud::set_hud_topmost(&app, enabled)
}

#[tauri::command]
fn update_tray_tooltip(app: AppHandle, text: String) -> Result<(), String> {
    tray::set_tooltip(&app, &text)
}

#[tauri::command]
fn get_app_info(state: State<'_, AppState>) -> AppInfo {
    let managed = state
        .sidecar
        .lock()
        .map(|s| s.managed_server)
        .unwrap_or(false);
    AppInfo {
        version: APP_VERSION.to_string(),
        desktop: true,
        managed_server: managed,
    }
}

#[tauri::command]
fn get_startup_status(state: State<'_, AppState>) -> StartupStatus {
    state
        .startup
        .lock()
        .map(|s| s.clone())
        .unwrap_or_else(|_| StartupStatus::pending(state.port))
}

#[tauri::command]
fn retry_sidecar_startup(app: AppHandle) -> Result<(), String> {
    launch_sidecar_async(app);
    Ok(())
}

fn navigate_windows_to_loopback(app: &AppHandle, status: &StartupStatus) {
    if !status.ready {
        return;
    }
    if let Ok(main_url) = Url::parse(&status.url) {
        if let Some(main_win) = app.get_webview_window("main") {
            let _ = main_win.navigate(main_url);
        }
    }
    if let Ok(hud_url) = Url::parse(&status.hud_url) {
        if let Some(hud_win) = app.get_webview_window("hud") {
            let _ = hud::position_hud_initial(app, HudMode::Pill);
            let _ = hud_win.navigate(hud_url);
            let shown = hud_win.is_visible().unwrap_or(false);
            let _ = hud::set_shown(&hud_win, shown);
        }
    }
}

fn launch_sidecar_async(app: AppHandle) {
    let port = app.state::<AppState>().port;
    if let Ok(mut st) = app.state::<AppState>().startup.lock() {
        *st = StartupStatus::pending(port);
    }

    let resource_dir = app.path().resource_dir().ok();
    std::thread::spawn(move || {
        let status = {
            let state = app.state::<AppState>();
            let result = if let Ok(mut guard) = state.sidecar.lock() {
                guard.ensure_running(port, resource_dir.as_deref())
            } else {
                StartupStatus::failed(
                    port,
                    "Internal startup lock error",
                    "Restart Wiretok to recover.",
                    "Could not acquire sidecar state lock.",
                )
            };
            result
        };

        if let Ok(mut st) = app.state::<AppState>().startup.lock() {
            *st = status.clone();
        }
        if status.ready {
            navigate_windows_to_loopback(&app, &status);
        }
    });
}

pub fn run() {
    let port = sidecar::configured_port();

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            let _ = hud::focus_main_window(app);
        }))
        .manage(AppState {
            port,
            sidecar: Mutex::new(ManagedSidecar::default()),
            startup: Mutex::new(StartupStatus::pending(port)),
        })
        .setup(move |app| {
            let handle = app.handle().clone();
            tray::build_tray(&handle)?;
            let _ = hud::position_hud_initial(&handle, HudMode::Pill);

            // Fast path: if local backend is already healthy, navigate immediately.
            // Otherwise spawn managed Node sidecar asynchronously without blocking UI setup.
            if sidecar::check_health(port).is_some() {
                let ready = StartupStatus::ready(port, false);
                if let Ok(mut st) = app.state::<AppState>().startup.lock() {
                    *st = ready.clone();
                }
                navigate_windows_to_loopback(&handle, &ready);
            } else {
                launch_sidecar_async(handle);
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            let Some(win) = window.app_handle().get_webview_window(window.label()) else {
                return;
            };
            match event {
                WindowEvent::CloseRequested { api, .. } => {
                    api.prevent_close();
                    let _ = hud::set_shown(&win, false);
                }
                // Minimizing and restoring arrive as a resize. Let the page rest meanwhile.
                WindowEvent::Resized(_) if win.is_visible().unwrap_or(false) => {
                    let page: &tauri::Webview = win.as_ref();
                    let _ = if win.is_minimized().unwrap_or(false) {
                        page.hide()
                    } else {
                        page.show()
                    };
                }
                _ => {}
            }
        })
        .invoke_handler(tauri::generate_handler![
            resize_hud,
            toggle_hud,
            show_hud,
            hide_hud,
            open_main_window,
            set_hud_always_on_top,
            update_tray_tooltip,
            get_app_info,
            get_startup_status,
            retry_sidecar_startup,
        ])
        .build(tauri::generate_context!())
        .expect("Failed to build Wiretok desktop shell");

    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            if let Ok(mut guard) = app_handle.state::<AppState>().sidecar.lock() {
                guard.stop_if_managed();
            }
        }
    });
}
