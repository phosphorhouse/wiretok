fn main() {
    // Pages may only call commands that are listed here and allowed in capabilities/.
    let commands = tauri_build::AppManifest::new().commands(&[
        "get_startup_status",
        "retry_sidecar_startup",
        "toggle_hud",
        "hide_hud",
        "resize_hud",
        "open_main_window",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(commands))
        .expect("could not prepare the desktop app");
}
