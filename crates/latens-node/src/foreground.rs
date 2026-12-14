//! Windows: le finestre che apriamo su richiesta dell'interfaccia web (scelta di cartelle,
//! Esplora file) devono comparire davanti al browser, non dietro.
//!
//! Windows lascia portare in primo piano una finestra solo al processo che ha ricevuto
//! l'ultimo input; il clic è arrivato al browser, non a noi. Ci si aggancia per un momento
//! alla coda di input della finestra in primo piano (quella del browser): così il nostro
//! thread può crearne una attiva e concedere il primo piano anche ad altri processi
//! (Esplora file).

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;

    #[link(name = "user32")]
    extern "system" {
        fn GetForegroundWindow() -> *mut c_void;
        fn GetWindowThreadProcessId(hwnd: *mut c_void, pid: *mut u32) -> u32;
        fn AttachThreadInput(attach: u32, attach_to: u32, on: i32) -> i32;
        fn AllowSetForegroundWindow(pid: u32) -> i32;
        fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
        fn EnumWindows(cb: extern "system" fn(*mut c_void, isize) -> i32, lparam: isize) -> i32;
        fn GetClassNameW(hwnd: *mut c_void, buf: *mut u16, len: i32) -> i32;
        fn IsWindowVisible(hwnd: *mut c_void) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentThreadId() -> u32;
    }

    const ASFW_ANY: u32 = u32::MAX;

    /// Agganciato alla coda di input della finestra in primo piano finché esiste.
    pub struct Guard {
        attached: Option<(u32, u32)>,
    }

    impl Guard {
        pub fn new() -> Self {
            // SAFETY: chiamate di user32/kernel32 con argomenti semplici; il puntatore pid
            // può essere nullo.
            unsafe {
                let fg = GetForegroundWindow();
                let me = GetCurrentThreadId();
                let mut attached = None;
                if !fg.is_null() {
                    let other = GetWindowThreadProcessId(fg, std::ptr::null_mut());
                    if other != 0 && other != me && AttachThreadInput(me, other, 1) != 0 {
                        attached = Some((me, other));
                    }
                }
                AllowSetForegroundWindow(ASFW_ANY);
                Self { attached }
            }
        }
    }

    impl Guard {
        /// Si sgancia dopo `delay` da un altro thread: intanto la finestra appena creata
        /// (anche una modale che blocca questo thread) è già in primo piano, e il browser
        /// non resta legato a un thread fermo nella modale.
        pub fn release_after(self, delay: std::time::Duration) {
            std::thread::spawn(move || {
                std::thread::sleep(delay);
                drop(self);
            });
        }
    }

    /// Finestre di Esplora file visibili, dalla più in alto.
    fn explorer_windows() -> Vec<usize> {
        extern "system" fn cb(hwnd: *mut c_void, lparam: isize) -> i32 {
            let mut buf = [0u16; 64];
            // SAFETY: buffer locale di 64 caratteri; lparam punta al Vec di chi chiama.
            unsafe {
                let n = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
                if n > 0
                    && IsWindowVisible(hwnd) != 0
                    && String::from_utf16_lossy(&buf[..n as usize]) == "CabinetWClass"
                {
                    (*(lparam as *mut Vec<usize>)).push(hwnd as usize);
                }
            }
            1
        }
        let mut out: Vec<usize> = Vec::new();
        // SAFETY: il callback scrive solo nel Vec, che vive per tutta la chiamata.
        unsafe {
            EnumWindows(cb, &mut out as *mut Vec<usize> as isize);
        }
        out
    }

    /// Avvia Esplora file e porta davanti la sua finestra appena compare (quella nuova, o
    /// quella già aperta che ha riusato).
    pub fn spawn_explorer_in_front(mut cmd: std::process::Command) -> std::io::Result<()> {
        let before = explorer_windows();
        cmd.spawn()?;
        std::thread::spawn(move || {
            let _guard = Guard::new();
            for i in 0..40 {
                std::thread::sleep(std::time::Duration::from_millis(100));
                let now = explorer_windows();
                let new = now.iter().find(|h| !before.contains(h)).copied();
                // Nessuna finestra nuova dopo un secondo e mezzo: ha riusato una già aperta,
                // che è la più in alto della sua classe.
                let target = new.or_else(|| (i >= 15).then(|| now.first().copied()).flatten());
                if let Some(h) = target {
                    // SAFETY: handle appena enumerato; se nel frattempo è chiuso la chiamata
                    // fallisce e basta.
                    unsafe {
                        SetForegroundWindow(h as *mut c_void);
                    }
                    break;
                }
            }
        });
        Ok(())
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            if let Some((me, other)) = self.attached {
                // SAFETY: stessa coppia di thread agganciata in `new`.
                unsafe {
                    AttachThreadInput(me, other, 0);
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub struct Guard;
    impl Guard {
        pub fn new() -> Self {
            Guard
        }
        pub fn release_after(self, _delay: std::time::Duration) {}
    }

    pub fn spawn_explorer_in_front(mut cmd: std::process::Command) -> std::io::Result<()> {
        cmd.spawn().map(|_| ())
    }
}

pub use imp::{spawn_explorer_in_front, Guard};
