//! Avvio di Latens all'accesso dell'utente (app con interfaccia, non i servizi di sistema).
//!
//! - Windows: valore "Latens" nella chiave Run dell'utente (lo crea anche l'installer).
//! - macOS: un LaunchAgent in ~/Library/LaunchAgents.
//! - Linux (AppImage o binario): un file .desktop in ~/.config/autostart.
//!
//! Con i pacchetti .deb/.rpm il nodo è un servizio di sistema: lì si usa systemctl.

use std::path::PathBuf;

use anyhow::{Context, Result};

/// Stato dell'avvio automatico per l'interfaccia.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub enum State {
    On,
    Off,
    /// Il nodo gira come servizio di sistema: avvio deciso da systemd.
    Service,
}

/// Il nodo gira come servizio di sistema (pacchetti Linux): lo dice la variabile d'ambiente
/// impostata nel file del servizio.
pub fn is_service() -> bool {
    std::env::var_os("LATENS_SERVICE").is_some()
}

/// Programma da avviare: per una AppImage il file .AppImage, non il binario estratto.
fn program() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os("APPIMAGE") {
        return Ok(PathBuf::from(p));
    }
    Ok(std::env::current_exe()?)
}

pub fn state() -> State {
    if is_service() {
        return State::Service;
    }
    if imp::is_on() {
        State::On
    } else {
        State::Off
    }
}

pub fn set(on: bool) -> Result<()> {
    anyhow::ensure!(!is_service(), "{}", crate::tr!("cli.autostart.service"));
    let exe = program()?;
    if on {
        imp::enable(&exe)
    } else {
        imp::disable()
    }
}

/// Al primo avvio dell'app con interfaccia (macOS e Linux) l'avvio automatico si accende:
/// è il comportamento predefinito. Su Windows lo decide l'installer.
pub fn first_run_default(data_dir: &std::path::Path) {
    let marker = data_dir.join("avvio-automatico.impostato");
    if cfg!(windows) || is_service() || marker.exists() {
        return;
    }
    if set(true).is_ok() {
        let _ = std::fs::write(marker, b"");
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

    fn reg(args: &[&str]) -> std::io::Result<std::process::Output> {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("reg")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
    }

    pub fn is_on() -> bool {
        reg(&["query", KEY, "/v", "Latens"]).is_ok_and(|o| o.status.success())
    }

    pub fn enable(exe: &std::path::Path) -> Result<()> {
        let value = format!("\"{}\"", exe.display());
        let out = reg(&[
            "add", KEY, "/v", "Latens", "/t", "REG_SZ", "/d", &value, "/f",
        ])?;
        anyhow::ensure!(out.status.success(), "reg add");
        Ok(())
    }

    pub fn disable() -> Result<()> {
        let _ = reg(&["delete", KEY, "/v", "Latens", "/f"])?;
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;

    fn plist() -> Option<PathBuf> {
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join("Library/LaunchAgents/net.latens.app.plist"))
    }

    pub fn is_on() -> bool {
        plist().is_some_and(|p| p.exists())
    }

    pub fn enable(exe: &std::path::Path) -> Result<()> {
        let p = plist().context("HOME")?;
        std::fs::create_dir_all(p.parent().unwrap())?;
        let body = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>net.latens.app</string>
  <key>ProgramArguments</key><array><string>{}</string></array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
"#,
            exe.display()
        );
        std::fs::write(p, body)?;
        Ok(())
    }

    pub fn disable() -> Result<()> {
        if let Some(p) = plist() {
            let _ = std::fs::remove_file(p);
        }
        Ok(())
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod imp {
    use super::*;

    fn desktop() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
        Some(base.join("autostart/latens.desktop"))
    }

    pub fn is_on() -> bool {
        desktop().is_some_and(|p| p.exists())
    }

    pub fn enable(exe: &std::path::Path) -> Result<()> {
        let p = desktop().context("HOME")?;
        std::fs::create_dir_all(p.parent().unwrap())?;
        let body = format!(
            "[Desktop Entry]\nType=Application\nName=Latens\nExec=\"{}\"\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
            exe.display()
        );
        std::fs::write(p, body)?;
        Ok(())
    }

    pub fn disable() -> Result<()> {
        if let Some(p) = desktop() {
            let _ = std::fs::remove_file(p);
        }
        Ok(())
    }
}
