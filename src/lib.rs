//! Latens — protocollo di base.
//!
//! Questo crate contiene le parti pure del protocollo, senza rete:
//! messaggi della trattativa, impegno-rivelazione, estrazione del relay,
//! cifratura delle richieste pubblicate nella tabella e derivazione delle chiavi
//! della tabella a partire dall'hash del file.
//!
//! Vedi il documento di design per il quadro completo.

pub mod proto;

pub mod catalog;
pub mod credits;
pub mod directory;
pub mod pow;
pub mod private;
