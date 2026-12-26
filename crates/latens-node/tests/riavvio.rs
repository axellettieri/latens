//! Un'impostazione che la rete dei messaggi legge solo all'avvio fa ripartire il programma da
//! sé, allo stesso indirizzo e con lo stesso token; le altre valgono senza riavviare.

use std::time::{Duration, Instant};

struct Kill(std::process::Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Richiesta HTTP minima: (stato, corpo), o `None` se non risponde nessuno.
fn ask(addr: &str, token: &str, method: &str, path: &str, body: &str) -> Option<(u16, String)> {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(addr).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(20))).ok()?;
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nX-Latens-Token: {token}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    let status = out.split(' ').nth(1)?.parse().ok()?;
    let body = out.split_once("\r\n\r\n")?.1.to_string();
    Some((status, body))
}

#[cfg(unix)]
#[test]
fn salvare_mette_in_vigore_tutto() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_latens"))
        .args(["app", "--headless", "--data"])
        .arg(dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let _child = Kill(child);
    let wait = |what: &str, ok: &mut dyn FnMut() -> bool| {
        let t = Instant::now();
        while !ok() {
            assert!(
                t.elapsed() < Duration::from_secs(90),
                "tempo scaduto: {what}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let file = dir.join("interfaccia.txt");
    wait("avvio", &mut || {
        latens_node::web::saved_address(dir).is_some()
    });
    let before = std::fs::read_to_string(&file).unwrap();
    let (addr, token) = latens_node::web::saved_address(dir).unwrap();
    let addr = addr.to_string();
    let get = || ask(&addr, &token, "GET", "/api/config", "");
    let read = || -> serde_json::Value { serde_json::from_str(&get().unwrap().1).unwrap() };
    let save = |cfg: &serde_json::Value| -> serde_json::Value {
        let (st, body) = ask(&addr, &token, "POST", "/api/config", &cfg.to_string()).unwrap();
        assert_eq!(st, 200, "{body}");
        serde_json::from_str(&body).unwrap()
    };
    wait("interfaccia", &mut || get().is_some_and(|r| r.0 == 200));

    // Limiti e numero di upload: subito, senza riavviare.
    let mut cfg = read();
    cfg["max_uploads"] = 7.into();
    cfg["relay_total_mbit"] = 40.into();
    assert_eq!(save(&cfg)["restarting"], false);

    // La porta dei messaggi: il programma riparte.
    let mut cfg = read();
    let free = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    cfg["veilid_port"] = free.local_addr().unwrap().port().into();
    drop(free);
    assert_eq!(save(&cfg)["restarting"], true);
    let saved = Instant::now();
    wait("ripartenza", &mut || {
        let waited = saved.elapsed().as_millis() as u64;
        ask(&addr, &token, "GET", "/api/status", "").is_some_and(|(st, body)| {
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            st == 200 && v["uptime_ms"].as_u64().unwrap() < waited
        })
    });
    assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
    let now = read();
    assert_eq!(now["veilid_port"], cfg["veilid_port"]);
    assert_eq!(now["max_uploads"], 7);
}
