use crate::hud::{self, HudMode};
use crate::sidecar;
use crate::AppState;
use std::fs;
use std::process::Command;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

pub const TRAY_ID: &str = "wiretok-tray";
const MAX_WINDOWS_TOOLTIP_UTF16: usize = 127;

const MENU_OPEN_DASHBOARD: &str = "open_dashboard";
const MENU_TOGGLE_HUD: &str = "toggle_hud";
const MENU_HUD_PILL: &str = "hud_pill";
const MENU_HUD_STRIP: &str = "hud_strip";
const MENU_HUD_CARD: &str = "hud_card";
const MENU_TOGGLE_SYNC: &str = "toggle_sync";
const MENU_SYNC_NOW: &str = "sync_now";
const MENU_OPEN_DATA_DIR: &str = "open_data_folder";
const MENU_QUIT: &str = "quit";

/// Sanitize and truncate tooltip text to <= 127 UTF-16 code units for Windows tray API safety.
pub fn sanitize_tooltip(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    let mut out = String::new();
    let mut utf16_len = 0usize;
    for ch in trimmed.chars() {
        let units = ch.len_utf16();
        if utf16_len + units > MAX_WINDOWS_TOOLTIP_UTF16 {
            break;
        }
        out.push(ch);
        utf16_len += units;
    }
    if out.is_empty() {
        "Wiretok".to_string()
    } else {
        out
    }
}

pub fn set_tooltip(app: &AppHandle, text: &str) -> Result<(), String> {
    let safe = sanitize_tooltip(text);
    let tray = app
        .tray_by_id(TRAY_ID)
        .ok_or_else(|| "System tray icon is not initialized".to_string())?;
    tray.set_tooltip(Some(safe)).map_err(|e| e.to_string())
}

fn open_data_folder() {
    let dir = sidecar::resolve_data_dir();
    let _ = fs::create_dir_all(&dir);
    let target = fs::canonicalize(&dir).unwrap_or(dir);

    #[cfg(windows)]
    {
        let _ = Command::new("explorer.exe").arg(&target).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(&target).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(&target).spawn();
    }
}

fn switch_hud_from_tray(app: &AppHandle, mode: HudMode) {
    let _ = hud::resize_hud_mode(app, mode);
    let _ = hud::show_hud_window(app);
    if let Some(win) = app.get_webview_window("hud") {
        let _ = win.emit("hud-mode-changed", mode);
    }
}

pub fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let open_dashboard =
        MenuItem::with_id(app, MENU_OPEN_DASHBOARD, "Open Dashboard", true, None::<&str>)?;
    let toggle_hud =
        MenuItem::with_id(app, MENU_TOGGLE_HUD, "Toggle Floating HUD", true, None::<&str>)?;
    let hud_pill = MenuItem::with_id(app, MENU_HUD_PILL, "HUD: Micro Pill", true, None::<&str>)?;
    let hud_strip =
        MenuItem::with_id(app, MENU_HUD_STRIP, "HUD: Compact Strip", true, None::<&str>)?;
    let hud_card =
        MenuItem::with_id(app, MENU_HUD_CARD, "HUD: Expanded Card", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let toggle_sync =
        MenuItem::with_id(app, MENU_TOGGLE_SYNC, "Pause / Resume Sync", true, None::<&str>)?;
    let sync_now = MenuItem::with_id(app, MENU_SYNC_NOW, "Sync Now", true, None::<&str>)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let open_data =
        MenuItem::with_id(app, MENU_OPEN_DATA_DIR, "Open Data Folder", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, MENU_QUIT, "Quit Wiretok", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &open_dashboard,
            &toggle_hud,
            &hud_pill,
            &hud_strip,
            &hud_card,
            &sep1,
            &toggle_sync,
            &sync_now,
            &sep2,
            &open_data,
            &quit,
        ],
    )?;

    let tray_icon = Image::from_bytes(include_bytes!("../icons/tray.png"))
        .or_else(|_| Image::from_bytes(include_bytes!("../icons/icon.png")))
        .ok();

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("Wiretok - Local Telemetry")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| {
            let port = app.state::<AppState>().port;
            match event.id.as_ref() {
                MENU_OPEN_DASHBOARD => {
                    let _ = hud::focus_main_window(app);
                }
                MENU_TOGGLE_HUD => {
                    let _ = hud::toggle_hud_window(app);
                }
                MENU_HUD_PILL => switch_hud_from_tray(app, HudMode::Pill),
                MENU_HUD_STRIP => switch_hud_from_tray(app, HudMode::Strip),
                MENU_HUD_CARD => switch_hud_from_tray(app, HudMode::Card),
                MENU_TOGGLE_SYNC => {
                    let app_clone = app.clone();
                    std::thread::spawn(move || {
                        if let Ok(paused) = sidecar::toggle_sync_pause(port) {
                            let label = if paused {
                                "Wiretok - Sync Paused"
                            } else {
                                "Wiretok - Sync Active"
                            };
                            let _ = set_tooltip(&app_clone, label);
                        }
                    });
                }
                MENU_SYNC_NOW => {
                    std::thread::spawn(move || {
                        let _ = sidecar::trigger_sync_now(port);
                    });
                }
                MENU_OPEN_DATA_DIR => {
                    open_data_folder();
                }
                MENU_QUIT => {
                    if let Ok(mut sidecar_guard) = app.state::<AppState>().sidecar.lock() {
                        sidecar_guard.stop_if_managed();
                    }
                    app.exit(0);
                }
                _ => {}
            }
        })
        .on_tray_icon_event(|tray, event| match event {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } => {
                let _ = hud::toggle_hud_window(tray.app_handle());
            }
            TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } => {
                let _ = hud::focus_main_window(tray.app_handle());
            }
            _ => {}
        });

    if let Some(icon) = tray_icon {
        builder = builder.icon(icon);
    } else if let Some(default_icon) = app.default_window_icon() {
        builder = builder.icon(default_icon.clone());
    }

    let _ = builder.build(app)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tooltip_sanitizes_controls_and_caps_at_127_utf16_units() {
        let long = format!("Wiretok\n\r\t{}", "a".repeat(200));
        let clean = sanitize_tooltip(&long);
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\r'));
        assert!(clean.encode_utf16().count() <= 127);

        let fallback = sanitize_tooltip("   \n\0  ");
        assert_eq!(fallback, "Wiretok");
    }
}
