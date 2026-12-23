//! Simulazione con molti nodi in un solo processo.
//!
//! Rete dei messaggi in memoria (con un ritardo casuale per operazione, come il multi-hop),
//! relay iroh veri su 127.0.0.1, directory e catalogo veri (con le catene di shard),
//! fornitori e richiedenti veri. Durante la prova si spengono alcuni fornitori e alcuni
//! relay, e alcuni pseudonimi annunciano file che non hanno: si misura cosa regge.

use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{bail, Result};
use iroh_blobs::{api::Store, store::mem::MemStore, Hash};
use latens::catalog::ContentKind;

use crate::{
    catalog::{self, Identity},
    control::{Control, MemControl},
    credits::UploadSlots,
    data::{self, RelayHandle, RelayLimits},
    relays::{self, PowIdentity, RelayBook},
    reputation::{Reputation, Verdict},
    session::{fetch, is_error, FetchOptions, NoProvider, Provider},
};

pub struct SimConfig {
    pub relays: usize,
    pub publishers: usize,
    pub files: usize,
    pub max_file_kib: u64,
    pub max_providers_per_file: usize,
    pub downloads: usize,
    pub stagger_secs: u64,
    pub latency_ms: (u64, u64),
    /// Dopo quanti secondi spegnere fornitori e relay.
    pub chaos_after_secs: u64,
    pub kill_providers_pct: u32,
    pub kill_relays: usize,
    pub ghost_publishers: usize,
    pub cache_dir: PathBuf,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            relays: 70,
            publishers: 24,
            files: 80,
            max_file_kib: 9 * 1024,
            max_providers_per_file: 3,
            downloads: 40,
            stagger_secs: 20,
            latency_ms: (80, 400),
            chaos_after_secs: 12,
            kill_providers_pct: 20,
            kill_relays: 10,
            ghost_publishers: 3,
            cache_dir: std::env::temp_dir().join("latens-sim-identita"),
        }
    }
}

fn rand_u64() -> u64 {
    u64::from_le_bytes(data::random32()[..8].try_into().unwrap())
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[((v.len() - 1) as f64 * p).round() as usize]
}

/// Identità con la prova di lavoro, tenute in cache tra un'esecuzione e l'altra.
async fn identities(cfg: &SimConfig, kind: &'static str, n: usize) -> Result<Vec<PowIdentity>> {
    let dir = cfg.cache_dir.clone();
    let mut jobs = tokio::task::JoinSet::new();
    for i in 0..n {
        let d = dir.join(format!("{kind}-{i}"));
        jobs.spawn_blocking(move || (i, PowIdentity::load_or_create(&d, kind)));
    }
    let mut out: Vec<Option<PowIdentity>> = (0..n).map(|_| None).collect();
    while let Some(r) = jobs.join_next().await {
        let (i, id) = r?;
        out[i] = Some(id?);
    }
    Ok(out.into_iter().map(|o| o.unwrap()).collect())
}

struct Dl {
    file: usize,
    ok: bool,
    total: f64,
    first: Option<f64>,
    relays: Vec<String>,
    after_chaos: bool,
    error: Option<String>,
}

pub async fn simulate(cfg: SimConfig) -> Result<()> {
    relays::allow_loopback_relays_for_simulation();
    let t0 = Instant::now();
    let control = Control::Mem(MemControl::with_latency(cfg.latency_ms.0, cfg.latency_ms.1));

    // --- Relay e directory -------------------------------------------------------------
    println!(
        "identità (prova di lavoro, in cache in {})...",
        cfg.cache_dir.display()
    );
    let relay_ids: Vec<std::sync::Arc<relays::PowIdentity>> = identities(&cfg, "relay", cfg.relays)
        .await?
        .into_iter()
        .map(std::sync::Arc::new)
        .collect();
    let pub_ids: Vec<Identity> =
        identities(&cfg, "pseudonimo", cfg.publishers + cfg.ghost_publishers)
            .await?
            .into_iter()
            .map(Identity::from_pow)
            .collect();
    println!("  pronte in {:.0} s", t0.elapsed().as_secs_f64());

    let mut servers: Vec<Option<RelayHandle>> = Vec::new();
    let mut urls = Vec::new();
    for id in &relay_ids {
        let signer: data::RelaySigner = {
            let id = id.clone();
            std::sync::Arc::new(move |m: &[u8]| id.sign(m))
        };
        let limits = RelayLimits {
            signer: Some(signer),
            ..Default::default()
        };
        let (s, url) = data::spawn_relay(([127, 0, 0, 1], 0).into(), vec![], limits).await?;
        let u = latens::directory::canonical(url.as_str());
        relays::announce(&control, id, &u, 0, vec![], vec![]).await?;
        urls.push(u);
        servers.push(Some(s));
    }
    let dir = relays::read_directory(&control).await?;
    let probe = RelayBook::new(vec![]);
    probe.refresh(&control).await?;
    println!(
        "directory: {} relay annunciati, {} letti dalla directory, {} nella lista di lavoro (al massimo {}, a rotazione)",
        cfg.relays,
        dir.len(),
        probe.current().len(),
        latens::directory::MAX_RELAYS
    );

    // --- Contenuti, catalogo, fornitori -----------------------------------------------
    let mut files = Vec::new(); // (hash, size, name)
    let mut provider_tasks: Vec<(usize, tokio::task::AbortHandle)> = Vec::new();
    let mut stores: Vec<MemStore> = Vec::new();
    for f in 0..cfg.files {
        let size = (1 + rand_u64() % cfg.max_file_kib) * 1024;
        let mut bytes = vec![0u8; size as usize];
        let mut xof = blake3::Hasher::new_keyed(&data::random32()).finalize_xof();
        xof.fill(&mut bytes);
        let name = format!("comune simulazione file{f}.bin");
        let n_prov = 1 + (rand_u64() as usize % cfg.max_providers_per_file);
        let mut hash = None;
        for _ in 0..n_prov {
            let mem = MemStore::new();
            hash = Some(mem.add_bytes(bytes.clone()).await?.hash);
            let store: Store = (*mem).clone();
            let p = Arc::new(Provider {
                kind: ContentKind::File,
                control: control.clone(),
                store,
                relays: {
                    let b = RelayBook::new(vec![]);
                    b.refresh(&control).await?;
                    b
                },
                hash: hash.unwrap(),
                size,
                slots: UploadSlots::new(4),
                table: true,
                inbox: true,
            });
            provider_tasks.push((f, tokio::spawn(p.serve()).abort_handle()));
            stores.push(mem);
        }
        let hash = hash.unwrap();
        // Ogni file da uno pseudonimo; al massimo 4 per pseudonimo sotto la stessa parola.
        let ident = &pub_ids[f % cfg.publishers];
        catalog::publish(&control, ident, *hash.as_bytes(), size, &name, &[]).await?;
        files.push((hash, size, name, n_prov));
    }
    // Pseudonimi fantasma: annunciano file che nessuno ha.
    let mut ghosts = Vec::new();
    for g in 0..cfg.ghost_publishers {
        let ident = &pub_ids[cfg.publishers + g];
        for k in 0..4 {
            let fake = data::random32();
            catalog::publish(
                &control,
                ident,
                fake,
                5 << 20,
                &format!("fantasma esca {g}-{k}.bin"),
                &[],
            )
            .await?;
            ghosts.push(fake);
        }
    }
    let hits = catalog::search(&control, "comune simulazione").await?;
    println!(
        "catalogo: {} file annunciati sotto \"comune\", la ricerca ne trova {} ({} fornitori in tutto)",
        cfg.files,
        hits.len(),
        provider_tasks.len()
    );

    // --- Caos programmato --------------------------------------------------------------
    let chaos_at = Instant::now() + Duration::from_secs(cfg.chaos_after_secs);
    let n_kill = provider_tasks.len() * cfg.kill_providers_pct as usize / 100;
    let mut killed_files: HashMap<usize, usize> = HashMap::new();
    let victims: Vec<(usize, tokio::task::AbortHandle)> = provider_tasks
        .iter()
        .step_by(provider_tasks.len().max(1) / n_kill.max(1))
        .take(n_kill)
        .cloned()
        .collect();
    for (f, _) in &victims {
        *killed_files.entry(*f).or_default() += 1;
    }
    let relay_victims: Vec<RelayHandle> = servers
        .iter_mut()
        .step_by((cfg.relays / cfg.kill_relays.max(1)).max(1))
        .take(cfg.kill_relays)
        .filter_map(|s| s.take())
        .collect();
    let chaos = tokio::spawn(async move {
        tokio::time::sleep_until(chaos_at.into()).await;
        println!(
            "--- caos: spengo {} fornitori e {} relay ---",
            victims.len(),
            relay_victims.len()
        );
        for (_, h) in victims {
            h.abort();
        }
        for r in relay_victims {
            r.shutdown().await;
        }
    });

    // --- Download ----------------------------------------------------------------------
    let book = RelayBook::new(vec![]);
    book.refresh(&control).await?;
    let mut jobs = tokio::task::JoinSet::new();
    for d in 0..cfg.downloads {
        let fi = rand_u64() as usize % files.len();
        let (hash, _, _, _) = files[fi].clone();
        let control = control.clone();
        let book = book.clone();
        let delay =
            Duration::from_millis(cfg.stagger_secs * 1000 * d as u64 / cfg.downloads.max(1) as u64);
        jobs.spawn(async move {
            tokio::time::sleep(delay).await;
            let start = Instant::now();
            let store = MemStore::new();
            let opts = FetchOptions {
                direct: Vec::new(),
                direct_only: false,
                max_sources: 3,
                max_rounds: 3,
                max_size: None,
                expected_size: None,
                admit: None,
                wallet: None,
                min_relays_to_spend: usize::MAX,
                hide_sizes: d % 2 == 0,
                ranges: None,
            };
            let r = fetch(
                &control,
                &store,
                &book,
                hash,
                ContentKind::File,
                &opts,
                None,
            )
            .await;
            let after_chaos = start > chaos_at;
            match r {
                Ok(rep) => Dl {
                    file: fi,
                    ok: true,
                    total: start.elapsed().as_secs_f64(),
                    first: rep.first_negotiation.map(|d| d.as_secs_f64()),
                    relays: rep.sources.iter().map(|s| s.relay.to_string()).collect(),
                    after_chaos,
                    error: None,
                },
                Err(e) => Dl {
                    file: fi,
                    ok: false,
                    total: start.elapsed().as_secs_f64(),
                    first: None,
                    relays: vec![],
                    after_chaos,
                    error: Some(format!("{e:#}")),
                },
            }
        });
    }

    // Un richiedente prova i file fantasma: la reputazione locale deve accorgersene.
    let rep = Arc::new(Reputation::in_memory());
    let ghost_job = {
        let control = control.clone();
        let book = book.clone();
        let rep = rep.clone();
        tokio::spawn(async move {
            let hits = catalog::search(&control, "fantasma esca")
                .await
                .unwrap_or_default();
            let mut checks = tokio::task::JoinSet::new();
            for h in hits {
                let (control, book, rep) = (control.clone(), book.clone(), rep.clone());
                checks.spawn(async move {
                    let opts = FetchOptions {
                direct: Vec::new(),
                direct_only: false,
                        max_sources: 3,
                        max_rounds: 1,
                        max_size: None,
                        expected_size: None,
                        admit: None,
                        wallet: None,
                        min_relays_to_spend: usize::MAX,
                        hide_sizes: false,
                        ranges: None,
                    };
                    let store = MemStore::new();
                    let r = fetch(
                        &control,
                        &store,
                        &book,
                        Hash::from_bytes(h.hash),
                        ContentKind::File,
                        &opts,
                        None,
                    )
                    .await;
                    if let Err(e) = r {
                        if is_error::<NoProvider>(&e) {
                            rep.record_ghost(&h.hash, &h.publisher_ids);
                        }
                    }
                });
            }
            while checks.join_next().await.is_some() {}
        })
    };

    let mut results = Vec::new();
    while let Some(r) = jobs.join_next().await {
        results.push(r?);
    }
    ghost_job.await?;
    chaos.await?;

    // --- Risultati ---------------------------------------------------------------------
    let ok = results.iter().filter(|d| d.ok).count();
    let mut totals: Vec<f64> = results.iter().filter(|d| d.ok).map(|d| d.total).collect();
    let mut firsts: Vec<f64> = results.iter().filter_map(|d| d.first).collect();
    println!(
        "\ndownload riusciti: {ok}/{} (dopo il caos: {}/{})",
        results.len(),
        results.iter().filter(|d| d.ok && d.after_chaos).count(),
        results.iter().filter(|d| d.after_chaos).count()
    );
    println!(
        "prima trattativa: mediana {:.1} s, 95° percentile {:.1} s; download completo: mediana {:.1} s, 95° percentile {:.1} s",
        pct(&mut firsts, 0.5),
        pct(&mut firsts, 0.95),
        pct(&mut totals, 0.5),
        pct(&mut totals, 0.95)
    );
    let mut errors: BTreeMap<String, usize> = BTreeMap::new();
    for d in results.iter().filter(|d| !d.ok) {
        let e = d.error.clone().unwrap_or_default();
        *errors.entry(e.chars().take(90).collect()).or_default() += 1;
    }
    for (e, n) in &errors {
        println!("  fallito {n}×: {e}");
    }
    let mut use_per_relay: HashMap<String, usize> = HashMap::new();
    for d in &results {
        for r in &d.relays {
            *use_per_relay
                .entry(latens::directory::canonical(r))
                .or_default() += 1;
        }
    }
    let max_use = use_per_relay.values().max().copied().unwrap_or(0);
    let total_use: usize = use_per_relay.values().sum();
    println!(
        "relay usati: {} diversi su {} connessioni, il più usato {} volte; relay messi da parte per interruzioni: {}",
        use_per_relay.len(),
        total_use,
        max_use,
        book.skipped()
    );
    let ghost_ids: Vec<_> = pub_ids[cfg.publishers..]
        .iter()
        .map(|id| id.public())
        .collect();
    let suspect = ghost_ids
        .iter()
        .filter(|p| rep.verdict(&[0; 32], &[**p]) == Verdict::Sospetto)
        .count();
    let honest_flagged = pub_ids[..cfg.publishers]
        .iter()
        .filter(|id| rep.stats(&id.public()).verdict() != Verdict::Ok)
        .count();
    println!(
        "pseudonimi fantasma marcati sospetti: {suspect}/{} (onesti marcati per errore: {honest_flagged})",
        ghost_ids.len()
    );
    println!("durata totale: {:.0} s", t0.elapsed().as_secs_f64());
    drop(stores);
    for s in servers.into_iter().flatten() {
        s.shutdown().await;
    }
    // File rimasti senza nessun fornitore dopo il caos: lì fallire è giusto.
    let orphan = |f: usize| killed_files.get(&f).copied().unwrap_or(0) >= files[f].3;
    let orphans = (0..files.len()).filter(|f| orphan(*f)).count();
    let possible: Vec<&Dl> = results
        .iter()
        .filter(|d| !(d.after_chaos && orphan(d.file)))
        .collect();
    let ok_possible = possible.iter().filter(|d| d.ok).count();
    println!(
        "file rimasti senza fornitori: {orphans}; download possibili riusciti: {ok_possible}/{}",
        possible.len()
    );
    if ok_possible * 10 < possible.len() * 9 {
        bail!("meno del 90% dei download possibili è riuscito");
    }
    Ok(())
}
