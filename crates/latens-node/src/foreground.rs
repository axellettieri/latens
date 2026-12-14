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
}

pub use imp::Guard;
