//! Latens per l'uso quotidiano: icona vicino all'orologio e interfaccia nel browser.
//!
//! Su Windows non apre nessuna console. Menu dell'icona: "Apri Latens" ed "Esci".
//! Su Linux e sui VPS, senza tray: usare `latens app --headless`.

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::path::PathBuf;

use latens_node::{app::App, web};

/// Cartella dati: `%LOCALAPPDATA%\Latens` su Windows, `~/.local/share/latens` altrove,
/// oppure quella passata come primo argomento.
fn data_dir() -> PathBuf {
    if let Some(arg) = std::env::args().nth(1) {
        return PathBuf::from(arg);
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("Latens");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".local/share/latens");
    }
    PathBuf::from("latens-data")
}

/// Senza console gli errori finirebbero nel nulla: li scriviamo in un file accanto ai dati.
fn fatal(dir: &std::path::Path, msg: &str) -> ! {
    let _ = std::fs::create_dir_all(dir);
    let _ = std::fs::write(dir.join("errore.txt"), msg);
    eprintln!("{msg}");
    std::process::exit(1);
}

fn main() {
    let dir = data_dir();
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => fatal(&dir, &format!("avvio runtime: {e}")),
    };
    let url = match rt.block_on(async {
        let app = App::start(dir.clone()).await?;
        web::serve(app).await
    }) {
        Ok(url) => url,
        Err(e) => fatal(&dir, &format!("avvio di Latens: {e:#}")),
    };
    let _ = std::fs::write(dir.join("interfaccia.url"), &url);

    // Il runtime continua a lavorare in un thread suo; il thread principale gestisce l'icona.
    std::thread::spawn(move || rt.block_on(std::future::pending::<()>()));
    let _ = open::that(&url);

    #[cfg(windows)]
    tray::run(url);

    #[cfg(not(windows))]
    {
        println!("interfaccia: {url}");
        loop {
            std::thread::park();
        }
    }
}

#[cfg(windows)]
mod tray {
    use tao::{
        event::{Event, StartCause},
        event_loop::{ControlFlow, EventLoopBuilder},
    };
    use tray_icon::{
        menu::{Menu, MenuEvent, MenuItem},
        Icon, TrayIconBuilder,
    };

    enum UserEvent {
        Menu(MenuEvent),
    }

    pub fn run(url: String) -> ! {
        let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
        let proxy = event_loop.create_proxy();
        MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| {
            let _ = proxy.send_event(UserEvent::Menu(e));
        })));

        let menu = Menu::new();
        let open_item = MenuItem::new("Apri Latens", true, None);
        let quit_item = MenuItem::new("Esci", true, None);
        let _ = menu.append(&open_item);
        let _ = menu.append(&quit_item);
        let open_id = open_item.id().clone();
        let quit_id = quit_item.id().clone();

        let mut tray = None;
        event_loop.run(move |event, _, control_flow| {
            *control_flow = ControlFlow::Wait;
            match event {
                Event::NewEvents(StartCause::Init) => {
                    tray = TrayIconBuilder::new()
                        .with_menu(Box::new(menu.clone()))
                        .with_tooltip("Latens")
                        .with_icon(icon())
                        .build()
                        .ok();
                }
                Event::UserEvent(UserEvent::Menu(e)) => {
                    if e.id == open_id {
                        let _ = open::that(&url);
                    } else if e.id == quit_id {
                        tray.take();
                        *control_flow = ControlFlow::Exit;
                    }
                }
                _ => {}
            }
        })
    }

    /// Icona provvisoria: un cerchio verde petrolio con un anello chiaro (32×32).
    fn icon() -> Icon {
        const N: u32 = 32;
        let mut rgba = Vec::with_capacity((N * N * 4) as usize);
        for y in 0..N {
            for x in 0..N {
                let dx = x as f32 - 15.5;
                let dy = y as f32 - 15.5;
                let d = (dx * dx + dy * dy).sqrt();
                let px: [u8; 4] = if d > 15.5 {
                    [0, 0, 0, 0]
                } else if d > 11.0 && d < 13.0 {
                    [226, 239, 237, 255]
                } else {
                    [47, 111, 106, 255]
                };
                rgba.extend_from_slice(&px);
            }
        }
        Icon::from_rgba(rgba, N, N).expect("icona valida")
    }
}
