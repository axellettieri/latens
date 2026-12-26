#![recursion_limit = "256"]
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

/// Se Latens è già acceso (indirizzo dell'interfaccia su file e porta che risponde), apre
/// solo l'interfaccia: un secondo avvio non deve far partire un secondo nodo.
fn already_running(dir: &std::path::Path) -> Option<String> {
    let url = std::fs::read_to_string(dir.join(web::GUI_URL_FILE)).ok()?;
    let url = url.trim().to_string();
    let addr = url.strip_prefix("http://")?.split('/').next()?.to_string();
    let addr: std::net::SocketAddr = addr.parse().ok()?;
    std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(500)).ok()?;
    Some(url)
}

fn main() {
    let dir = data_dir();
    let restarted = std::env::var_os(latens_node::app::RESTARTED_ENV).is_some();
    if restarted {
        // Riavvio chiesto dalle impostazioni: il programma di prima sta finendo di chiudersi.
        for _ in 0..60 {
            if already_running(&dir).is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    } else if let Some(url) = already_running(&dir) {
        let _ = open::that(web::launch_url(&url));
        return;
    }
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
    latens_node::autostart::first_run_default(&dir);

    // Il runtime continua a lavorare in un thread suo; il thread principale gestisce l'icona.
    let handle = rt.handle().clone();
    std::thread::spawn(move || rt.block_on(std::future::pending::<()>()));
    if !restarted {
        let _ = open::that(web::launch_url(&url));
    }

    // "Chiudi Latens" dall'interfaccia: un segnale da un thread a parte.
    let (quit_tx, quit_rx) = std::sync::mpsc::channel::<()>();
    {
        let (app, handle) = (app.clone(), handle.clone());
        std::thread::spawn(move || {
            handle.block_on(app.quit.notified());
            let _ = quit_tx.send(());
        });
    }

    let dir_err = dir.clone();
    // All'uscita le nostre voci spariscono dal catalogo: da spenti non possiamo servirle.
    let on_quit = move || {
        handle.block_on(app.shutdown());
        if app.restart_requested() {
            if let Err(e) = latens_node::app::restart_process() {
                let _ = std::fs::write(dir_err.join("errore.txt"), format!("riavvio: {e:#}"));
            }
        }
    };

    #[cfg(windows)]
    tray::run(dir.join(web::GUI_URL_FILE), url, quit_rx, on_quit);

    #[cfg(not(windows))]
    {
        println!("interfaccia: {}", url.split('#').next().unwrap_or(&url));
        let (sig_tx, sig_rx) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let h = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            h.block_on(latens_node::app::shutdown_signal());
            let _ = sig_tx.send(());
        });
        // Esce al primo dei due: segnale del sistema o "Chiudi Latens".
        loop {
            if quit_rx
                .recv_timeout(std::time::Duration::from_millis(200))
                .is_ok()
                || sig_rx.try_recv().is_ok()
            {
                break;
            }
        }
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
        Quit,
    }

    pub fn run(
        url_file: std::path::PathBuf,
        url: String,
        quit_rx: std::sync::mpsc::Receiver<()>,
        on_quit: impl Fn() + 'static,
    ) -> ! {
        let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
        let proxy = event_loop.create_proxy();
        {
            let proxy = event_loop.create_proxy();
            std::thread::spawn(move || {
                if quit_rx.recv().is_ok() {
                    let _ = proxy.send_event(UserEvent::Quit);
                }
            });
        }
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
                Event::UserEvent(UserEvent::Quit) => {
                    tray.take();
                    on_quit();
                    *control_flow = ControlFlow::Exit;
                }
                Event::UserEvent(UserEvent::Menu(e)) => {
                    if e.id == open_id {
                        // Dal file: il token può essere cambiato dall'avvio.
                        let current =
                            std::fs::read_to_string(&url_file).unwrap_or_else(|_| url.clone());
                        let _ = open::that(latens_node::web::launch_url(&current));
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
