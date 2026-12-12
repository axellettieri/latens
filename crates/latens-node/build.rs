//! Su Windows incorpora l'icona nell'eseguibile. Se il compilatore delle risorse
//! non è disponibile, la build prosegue senza icona (solo un avviso).
fn main() {
    println!("cargo:rerun-if-changed=assets/latens.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/latens.ico");
        if let Err(e) = res.compile() {
            println!("cargo:warning=icona dell'eseguibile non incorporata: {e}");
        }
    }
}
