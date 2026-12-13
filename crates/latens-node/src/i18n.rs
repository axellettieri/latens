//! Traduzioni dell'interfaccia (GUI) e dei messaggi a riga di comando.
//!
//! Ogni lingua è un file JSON in `i18n/<codice>.json`, chiave → testo, incluso nel
//! binario. Le chiavi `gui.*` vanno alla pagina web, le `cli.*` ai messaggi del programma.
//! Nei testi, `{0}`, `{1}`… sono i valori inseriti al momento. Se una chiave manca nella
//! lingua scelta si usa l'inglese, poi l'italiano (la lingua in cui il codice è scritto).

use std::{
    collections::HashMap,
    sync::{OnceLock, RwLock},
};

/// Lingue disponibili: codice, nome nella lingua stessa, file.
pub const LANGUAGES: &[(&str, &str, &str)] = &[
    ("it", "Italiano", include_str!("../i18n/it.json")),
    ("en", "English", include_str!("../i18n/en.json")),
    ("es", "Español", include_str!("../i18n/es.json")),
    ("fr", "Français", include_str!("../i18n/fr.json")),
    ("de", "Deutsch", include_str!("../i18n/de.json")),
    ("pt", "Português", include_str!("../i18n/pt.json")),
    ("nl", "Nederlands", include_str!("../i18n/nl.json")),
    ("pl", "Polski", include_str!("../i18n/pl.json")),
    ("ru", "Русский", include_str!("../i18n/ru.json")),
    ("uk", "Українська", include_str!("../i18n/uk.json")),
    ("ja", "日本語", include_str!("../i18n/ja.json")),
    ("zh", "简体中文", include_str!("../i18n/zh.json")),
];

type Catalog = HashMap<String, String>;

fn catalogs() -> &'static HashMap<&'static str, Catalog> {
    static C: OnceLock<HashMap<&'static str, Catalog>> = OnceLock::new();
    C.get_or_init(|| {
        LANGUAGES
            .iter()
            .map(|(code, _, json)| {
                let map: Catalog = serde_json::from_str(json)
                    .unwrap_or_else(|e| panic!("i18n/{code}.json non valido: {e}"));
                (*code, map)
            })
            .collect()
    })
}

static CURRENT: RwLock<&'static str> = RwLock::new("it");

/// Codice di lingua supportato più vicino a `tag` ("pt_BR.UTF-8" → "pt", "zh-Hans" → "zh").
pub fn supported(tag: &str) -> Option<&'static str> {
    let base = tag
        .split(['.', '@'])
        .next()
        .unwrap_or("")
        .split(['_', '-'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    LANGUAGES.iter().map(|l| l.0).find(|c| *c == base)
}

/// Lingua del sistema (variabili LANG / LC_* su Linux, impostazioni su Windows e macOS).
pub fn system_language() -> &'static str {
    for var in ["LATENS_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Some(c) = std::env::var(var).ok().as_deref().and_then(supported) {
            return c;
        }
    }
    sys_locale::get_locales()
        .find_map(|l| supported(&l))
        .unwrap_or("en")
}

/// Sceglie la lingua: quella richiesta se esiste, altrimenti quella del sistema.
pub fn set_language(requested: Option<&str>) -> &'static str {
    let code = requested
        .and_then(supported)
        .unwrap_or_else(system_language);
    *CURRENT.write().unwrap() = code;
    code
}

pub fn current() -> &'static str {
    *CURRENT.read().unwrap()
}

fn lookup(lang: &str, key: &str) -> Option<&'static str> {
    catalogs()
        .get(lang)
        .and_then(|c| c.get(key))
        .map(|s| s.as_str())
}

/// Testo di una chiave nella lingua corrente (con le sostituzioni `{0}`, `{1}`…).
pub fn t(key: &str, args: &[String]) -> String {
    let lang = current();
    let template = lookup(lang, key)
        .or_else(|| lookup("en", key))
        .or_else(|| lookup("it", key))
        .unwrap_or(key);
    fill(template, args)
}

fn fill(template: &str, args: &[String]) -> String {
    let mut out = template.to_string();
    for (i, a) in args.iter().enumerate() {
        out = out.replace(&format!("{{{i}}}"), a);
    }
    out
}

/// Testo di una chiave se esiste (nella lingua corrente, o in inglese/italiano).
pub fn t_opt(key: &str) -> Option<String> {
    lookup(current(), key)
        .or_else(|| lookup("en", key))
        .or_else(|| lookup("it", key))
        .map(str::to_string)
}

/// Tutti i testi `gui.*` di una lingua, con l'inglese e l'italiano a riempire i buchi:
/// è quello che riceve la pagina web.
pub fn gui_strings(lang: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for l in ["it", "en", lang] {
        if let Some(c) = catalogs().get(l) {
            for (k, v) in c.iter().filter(|(k, _)| k.starts_with("gui.")) {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    out
}

/// `tr!("cli.chiave", a, b)`: testo tradotto con i valori al posto di `{0}`, `{1}`…
/// I valori devono già essere formattati come si vuole (`format!("{:.1}", x)`).
#[macro_export]
macro_rules! tr {
    ($key:expr) => {
        $crate::i18n::t($key, &[])
    };
    ($key:expr, $($arg:expr),+ $(,)?) => {
        $crate::i18n::t($key, &[$(($arg).to_string()),+])
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tutte_le_lingue_hanno_le_stesse_chiavi_dell_italiano() {
        let it = &catalogs()["it"];
        for (code, _, _) in LANGUAGES {
            let c = &catalogs()[code];
            let mancano: Vec<_> = it.keys().filter(|k| !c.contains_key(*k)).collect();
            let in_piu: Vec<_> = c.keys().filter(|k| !it.contains_key(*k)).collect();
            assert!(mancano.is_empty(), "{code}: mancano {mancano:?}");
            assert!(in_piu.is_empty(), "{code}: chiavi in più {in_piu:?}");
            // Gli stessi segnaposto in ogni traduzione.
            for (k, v) in it {
                for i in 0..6 {
                    let p = format!("{{{i}}}");
                    assert_eq!(
                        v.contains(&p),
                        c[k].contains(&p),
                        "{code}: {k} non ha il segnaposto {p} come l'italiano"
                    );
                }
            }
        }
    }

    #[test]
    fn scelta_della_lingua() {
        assert_eq!(supported("pt_BR.UTF-8"), Some("pt"));
        assert_eq!(supported("zh-Hans-CN"), Some("zh"));
        assert_eq!(supported("en-US"), Some("en"));
        assert_eq!(supported("xx"), None);
        assert_eq!(fill("{0} di {1}", &["3".into(), "5".into()]), "3 di 5");
    }
}
