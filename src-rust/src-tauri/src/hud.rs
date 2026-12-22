use serde::Serialize;
use tauri::{AppHandle, LogicalPosition, LogicalSize, Manager, Position, Size, WebviewWindow};

const WORK_AREA_MARGIN: i32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HudMode {
    Pill,
    Strip,
    Card,
}

impl HudMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pill" => Ok(Self::Pill),
            "strip" => Ok(Self::Strip),
            "card" => Ok(Self::Card),
            other => Err(format!(
                "Invalid HUD mode '{other}' (expected pill, strip, or card)"
            )),
        }
    }

    pub fn logical_dimensions(self) -> (u32, u32) {
        match self {
            Self::Pill => (260, 52),
            Self::Strip => (368, 68),
            Self::Card => (356, 360),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HudBounds {
    pub mode: HudMode,
    pub width: u32,
    pub height: u32,
    pub x: i32,
    pub y: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

/// Pure work-area clamping math in logical coordinates.
/// Keeps a window fully inside the active monitor work area with margin.
pub fn clamp_to_work_area(
    x: i32,
    y: i32,
    win_size: (i32, i32),
    work: Rect,
    margin: i32,
) -> (i32, i32) {
    let (win_w, win_h) = win_size;
    let min_x = work.x + margin;
    let max_x = (work.x + work.w - win_w - margin).max(min_x);
    let min_y = work.y + margin;
    let max_y = (work.y + work.h - win_h - margin).max(min_y);
    (x.clamp(min_x, max_x), y.clamp(min_y, max_y))
}

/// Anchor-preserving reposition when resizing the HUD: if near right or bottom edge,
/// grow inward instead of pushing off-screen, then clamp strictly within work area.
pub fn compute_resized_position(
    current: Rect,
    new_size: (i32, i32),
    work: Rect,
    margin: i32,
) -> (i32, i32) {
    let (new_w, new_h) = new_size;
    let center_x = work.x + work.w / 2;
    let center_y = work.y + work.h / 2;
    let win_mid_x = current.x + current.w / 2;
    let win_mid_y = current.y + current.h / 2;

    let desired_x = if win_mid_x >= center_x {
        current.x + (current.w - new_w)
    } else {
        current.x
    };
    let desired_y = if win_mid_y >= center_y {
        current.y + (current.h - new_h)
    } else {
        current.y
    };

    clamp_to_work_area(desired_x, desired_y, (new_w, new_h), work, margin)
}

fn hud_window(app: &AppHandle) -> Result<WebviewWindow, String> {
    app.get_webview_window("hud")
        .ok_or_else(|| "HUD window is unavailable".to_string())
}

pub fn position_hud_initial(app: &AppHandle, mode: HudMode) -> Result<(), String> {
    let win = hud_window(app)?;
    let (w, h) = mode.logical_dimensions();
    win.set_size(Size::Logical(LogicalSize::new(f64::from(w), f64::from(h))))
        .map_err(|e| e.to_string())?;

    if let Ok(Some(monitor)) = win
        .current_monitor()
        .or_else(|_| win.primary_monitor())
    {
        let scale = monitor.scale_factor();
        let wa = monitor.work_area();
        let work = Rect {
            x: (f64::from(wa.position.x) / scale).round() as i32,
            y: (f64::from(wa.position.y) / scale).round() as i32,
            w: (f64::from(wa.size.width) / scale).round() as i32,
            h: (f64::from(wa.size.height) / scale).round() as i32,
        };

        // Place neatly at bottom-right work-area margin (above Windows taskbar)
        let target_x = work.x + work.w - (w as i32) - WORK_AREA_MARGIN;
        let target_y = work.y + work.h - (h as i32) - WORK_AREA_MARGIN;
        let (cx, cy) = clamp_to_work_area(
            target_x,
            target_y,
            (w as i32, h as i32),
            work,
            WORK_AREA_MARGIN,
        );
        let _ = win.set_position(Position::Logical(LogicalPosition::new(
            f64::from(cx),
            f64::from(cy),
        )));
    }
    Ok(())
}

pub fn resize_hud_mode(app: &AppHandle, mode: HudMode) -> Result<HudBounds, String> {
    let win = hud_window(app)?;
    let (new_w, new_h) = mode.logical_dimensions();

    let scale = win.scale_factor().unwrap_or(1.0).max(0.5);
    let cur_pos = win.outer_position().ok();
    let cur_size = win.outer_size().ok();

    let (mut final_x, mut final_y) = cur_pos
        .map(|p| {
            (
                (f64::from(p.x) / scale).round() as i32,
                (f64::from(p.y) / scale).round() as i32,
            )
        })
        .unwrap_or((WORK_AREA_MARGIN, WORK_AREA_MARGIN));

    let (old_w, old_h) = cur_size
        .map(|s| {
            (
                (f64::from(s.width) / scale).round() as i32,
                (f64::from(s.height) / scale).round() as i32,
            )
        })
        .unwrap_or((new_w as i32, new_h as i32));

    if let Ok(Some(monitor)) = win
        .current_monitor()
        .or_else(|_| win.primary_monitor())
    {
        let mon_scale = monitor.scale_factor().max(0.5);
        let wa = monitor.work_area();
        let work = Rect {
            x: (f64::from(wa.position.x) / mon_scale).round() as i32,
            y: (f64::from(wa.position.y) / mon_scale).round() as i32,
            w: (f64::from(wa.size.width) / mon_scale).round() as i32,
            h: (f64::from(wa.size.height) / mon_scale).round() as i32,
        };
        let current = Rect {
            x: final_x,
            y: final_y,
            w: old_w,
            h: old_h,
        };

        let (nx, ny) =
            compute_resized_position(current, (new_w as i32, new_h as i32), work, WORK_AREA_MARGIN);
        final_x = nx;
        final_y = ny;
    }

    win.set_size(Size::Logical(LogicalSize::new(
        f64::from(new_w),
        f64::from(new_h),
    )))
    .map_err(|e| e.to_string())?;
    let _ = win.set_position(Position::Logical(LogicalPosition::new(
        f64::from(final_x),
        f64::from(final_y),
    )));

    Ok(HudBounds {
        mode,
        width: new_w,
        height: new_h,
        x: final_x,
        y: final_y,
    })
}

/// Show or hide a window together with its page. Hiding only the window leaves WebView2
/// believing that it is on screen, so the page would keep polling and animating in the tray.
pub fn set_shown(win: &WebviewWindow, shown: bool) -> Result<(), String> {
    let page: &tauri::Webview = win.as_ref();
    let result = if shown {
        win.show().and_then(|()| page.show())
    } else {
        win.hide().and_then(|()| page.hide())
    };
    result.map_err(|e| e.to_string())
}

pub fn show_hud_window(app: &AppHandle) -> Result<(), String> {
    let win = hud_window(app)?;
    set_shown(&win, true)
}

pub fn hide_hud_window(app: &AppHandle) -> Result<(), String> {
    let win = hud_window(app)?;
    set_shown(&win, false)
}

pub fn toggle_hud_window(app: &AppHandle) -> Result<bool, String> {
    let win = hud_window(app)?;
    let visible = win.is_visible().unwrap_or(false);
    set_shown(&win, !visible)?;
    Ok(!visible)
}

pub fn set_hud_topmost(app: &AppHandle, enabled: bool) -> Result<(), String> {
    let win = hud_window(app)?;
    win.set_always_on_top(enabled).map_err(|e| e.to_string())
}

pub fn focus_main_window(app: &AppHandle) -> Result<(), String> {
    let win = app
        .get_webview_window("main")
        .ok_or_else(|| "Main window is unavailable".to_string())?;
    let _ = win.unminimize();
    set_shown(&win, true)?;
    let _ = win.set_focus();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_hud_modes_and_dimensions() {
        assert_eq!(HudMode::parse("pill").unwrap().logical_dimensions(), (260, 52));
        assert_eq!(HudMode::parse("STRIP").unwrap().logical_dimensions(), (368, 68));
        assert_eq!(HudMode::parse("card").unwrap().logical_dimensions(), (356, 360));
        assert!(HudMode::parse("fullscreen").is_err());
        assert!(HudMode::parse("").is_err());
    }

    #[test]
    fn clamps_expanding_hud_inside_bottom_right_work_area() {
        // 1920x1040 work area (40px taskbar excluded), pill at bottom-right
        let current = Rect {
            x: 1644,
            y: 972,
            w: 260,
            h: 52,
        };
        let work = Rect {
            x: 0,
            y: 0,
            w: 1920,
            h: 1040,
        };
        let (x, y) = compute_resized_position(current, (356, 360), work, WORK_AREA_MARGIN);
        assert!(x >= WORK_AREA_MARGIN);
        assert!(x + 356 <= 1920 - WORK_AREA_MARGIN);
        assert!(y >= WORK_AREA_MARGIN);
        assert!(y + 360 <= 1040 - WORK_AREA_MARGIN);
        assert_eq!(x, 1920 - 356 - WORK_AREA_MARGIN);
        assert_eq!(y, 1040 - 360 - WORK_AREA_MARGIN);
    }

    #[test]
    fn clamps_negative_secondary_monitor_coordinates() {
        // Left secondary monitor spanning [-1920, 0)
        let work = Rect {
            x: -1920,
            y: 0,
            w: 1920,
            h: 1040,
        };
        let (x, y) = clamp_to_work_area(-2100, -100, (356, 360), work, 16);
        assert_eq!(x, -1904);
        assert_eq!(y, 16);
    }
}
