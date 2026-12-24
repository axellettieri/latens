#![recursion_limit = "256"]
//! Nodo Latens: piano di controllo (Veilid), piano dati (relay iroh), catalogo,
//! e l'applicazione con interfaccia web per l'uso quotidiano.

/// Allocatore di memoria per tutti i binari (latens, latens-app): vedi Cargo.toml.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

pub mod app;
pub mod autostart;
pub mod catalog;
pub mod catalog_db;
pub mod config;
pub mod content;
pub mod control;
pub mod credits;
pub mod data;
pub mod feed;
pub mod foreground;
#[cfg(test)]
mod fuzz_decoders;
pub mod heads;
pub mod i18n;
pub mod inbox;
pub mod lists;
pub mod load;
pub mod presence;
pub mod protect;
pub mod relay_book;
pub mod relay_tls;
pub mod relays;
pub mod reputation;
pub mod secret;
pub mod servers;
pub mod session;
pub mod shards;
pub mod sim;
pub mod upnp;
pub mod web;
