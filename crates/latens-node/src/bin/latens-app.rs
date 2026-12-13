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
    let started = rt.block_on(async {
        let app = App::start(dir.clone()).await?;
        let url = web::serve(app.clone()).await?;
        anyhow::Ok((app, url))
    });
    let (app, url) = match started {
        Ok(v) => v,
        Err(e) => fatal(&dir, &format!("avvio di Latens: {e:#}")),
    };
    let _ = std::fs::write(dir.join("interfaccia.url"), &url);

    // Il runtime continua a lavorare in un thread suo; il thread principale gestisce l'icona.
    let handle = rt.handle().clone();
    std::thread::spawn(move || rt.block_on(std::future::pending::<()>()));
    let _ = open::that(&url);

    // All'uscita le nostre voci spariscono dal catalogo: da spenti non possiamo servirle.
    let on_quit = move || handle.block_on(app.shutdown());

    #[cfg(windows)]
    tray::run(url, on_quit);

    #[cfg(not(windows))]
    {
        println!("interfaccia: {url}");
        let h = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        h.block_on(latens_node::app::shutdown_signal());
        on_quit();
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

    pub fn run(url: String, on_quit: impl Fn() + 'static) -> ! {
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
                        on_quit();
                        *control_flow = ControlFlow::Exit;
                    }
                }
                _ => {}
            }
        })
    }

    /// Icona di Latens, 32×32 RGBA già decodificata (assets/tray32.rgba).
    fn icon() -> Icon {
        const RGBA: &[u8] = include_bytes!("../../assets/tray32.rgba");
        Icon::from_rgba(RGBA.to_vec(), 32, 32).expect("icona valida")
    }
}
