"""Modello della rete Latens a orologio simulato.

Non simula pacchetti: conta le operazioni (letture e scritture della DHT di Veilid, blocchi
dei registri, richieste, download) con le regole del codice di Latens 0.2.0, e le converte in
byte con i parametri di params.py. Due ritmi:
- ogni passo (1 minuto simulato): accensioni e spegnimenti, prima pubblicazione delle teste,
  download e ricerche;
- ogni giro (10 minuti, come SYNC_EVERY): lettura delle teste, segnali di vita, copia dei
  registri, tabelle delle richieste, directory dei relay, carico dei nodi che ospitano i record.

Le approssimazioni sono elencate in docs/simulazione/MODELLO.md.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

import numpy as np

from params import DAY, HOUR, Params

ROLE_NAMES = ("passivo", "condivide", "sempre_acceso")


@dataclass
class Stats:
    """Una riga di metriche, ogni giro."""
    t: float
    utenti: int
    accesi: int
    condividono_accesi: int
    relay_accesi: int
    teste_valide: int
    teste_utenti_presenti: float      # quota di utenti attivi nell'ultima settimana con la testa in directory
    gruppi_pieni: int
    teste_perse_giro: int             # teste di utenti sovrascritte o cancellate in questo giro
    pubblicatori_visibili: float      # quota dei pubblicatori vivi che un lettore vede
    catalogo_nuovi: float             # completezza media del catalogo dei nodi entrati da meno di 1 giorno
    letture_teste_giro: float         # operazioni DHT per giro e per nodo acceso (lettura teste)
    byte_controllo_nodo_giorno_p50: float
    byte_controllo_nodo_giorno_p95: float
    byte_controllo_nodo_giorno_max: float
    carico_record_max_rps: float      # richieste/s sul nodo che ospita il record più caldo
    osservatori_per_tabella: float
    ricerche_ok: float
    download_ok: float                # quota di download con almeno una fonte accesa e visibile
    download_interrotti: float        # di questi, quelli che il richiedente spegne prima della fine (riprendono dopo)
    download_tempo_mediano_s: float
    relay_byte_giorno_p50: float
    relay_byte_giorno_max: float
    db_catalogo_mb_p50: float
    db_catalogo_oltre_tetto: float
    directory_relay_piena: int


def _lognormal(rng, median, sigma, n):
    return rng.lognormal(math.log(median), sigma, n)


class Model:
    def __init__(self, p: Params):
        self.p = p
        self.rng = np.random.default_rng(p.seed)
        rng = self.rng
        n = p.users + max(0, p.flash_users)
        self.n = n

        # ------------------------------------------------ arrivi nella rete
        arrive = np.zeros(n)
        base = p.users
        late = rng.random(base) >= p.initial_fraction
        if p.growth_days > 0:
            arrive[:base][late] = rng.random(late.sum()) * p.growth_days * DAY
        if p.flash_users > 0 and p.flash_day >= 0:
            arrive[base:] = (p.flash_day * DAY
                             + rng.random(n - base) * p.flash_hours * HOUR)
        self.arrive = arrive

        # ------------------------------------------------ caratteristiche degli utenti
        self.always_on = rng.random(n) < p.always_on_fraction
        self.reachable = self.always_on | (rng.random(n) < p.reachable_fraction)
        self.sharer = self.always_on | (rng.random(n) < p.sharer_fraction)
        tz_vals = np.array(list(p.timezones.keys()), dtype=float)
        tz_w = np.array(list(p.timezones.values()), dtype=float)
        self.tz = rng.choice(tz_vals, n, p=tz_w / tz_w.sum())
        bw_names = list(p.bandwidth)
        bw_w = np.array([p.bandwidth[k][0] for k in bw_names])
        cls = rng.choice(len(bw_names), n, p=bw_w / bw_w.sum())
        self.down_mbit = np.array([p.bandwidth[k][1] for k in bw_names])[cls]
        self.up_mbit = np.array([p.bandwidth[k][2] for k in bw_names])[cls]
        server_cls = bw_names.index("server") if "server" in bw_names else None
        if server_cls is not None:
            self.down_mbit[self.always_on] = p.bandwidth["server"][1]
            self.up_mbit[self.always_on] = p.bandwidth["server"][2]
        files = np.where(self.sharer, _lognormal(rng, p.files_median, p.files_sigma, n), 0)
        self.files = np.minimum(np.round(files), p.files_max).astype(np.int64)
        self.disk_free_gb = _lognormal(rng, p.disk_free_gb_median, 0.9, n)
        self.role = np.where(self.always_on, 2, np.where(self.sharer, 1, 0))
        # Gruppo della testa: i primi 6 bit dello pseudonimo, cioè a caso.
        self.group = rng.integers(0, p.head_groups, n)

        # ------------------------------------------------ stato
        self.online = np.zeros(n, bool)
        self.joined = np.zeros(n, bool)
        self.next_change = arrive.copy()           # prossimo cambio di stato
        self.session_start = np.zeros(n)
        self.last_online = np.full(n, -1e18)       # ultimo istante acceso (per "attivo nell'ultima settimana")
        self.last_heartbeat = np.full(n, -1e18)
        self.last_read = np.full(n, -1.0)          # ultimo giro di lettura completato (-1 = mai)
        self.known_pubs = np.zeros(n)              # pubblicatori noti nel catalogo locale
        self.first_online = np.full(n, -1.0)
        self.bytes_ctrl = np.zeros(n)              # byte di controllo (Veilid + catalogo) per nodo
        self.cat = {}                              # byte di controllo totali per causa
        self.bytes_relay = np.zeros(n)             # byte passati come relay
        self.time_online = np.zeros(n)             # secondi accesi

        # ------------------------------------------------ directory delle teste
        slots = p.head_shards * p.head_slots
        self.dir_owner = np.full((p.head_groups, slots), -1, np.int64)
        self.dir_time = np.full((p.head_groups, slots), -1e18)
        self.head_slot = np.full(n, -1, np.int64)  # casella usata (feed.head_slot, persistente)
        self.writes_total = 0.0                    # scritture cumulate nella directory
        self.writes_at = np.zeros(int(p.days * DAY // p.sync_every) + 2)  # giro -> scritture cumulate
        # Pseudonimi falsi: occupano caselle con teste valide e rinnovate.
        self.sybil_ids = np.arange(n, n + p.sybils)
        self.sybil_group = rng.integers(0, p.head_groups, p.sybils) if p.sybils else np.zeros(0, int)
        self.sybil_slot = np.full(p.sybils, -1, np.int64)
        self.eclipsed = np.zeros(p.head_groups, bool)
        if p.eclipse_groups:
            self.eclipsed[rng.choice(p.head_groups, min(p.eclipse_groups, p.head_groups), replace=False)] = True

        # ------------------------------------------------ contenuti
        # Release distinte e quanti le hanno: ogni condivisore pesca i suoi file dalla
        # popolarità (Mandelbrot-Zipf), così le release popolari hanno tante copie.
        total_files = int(self.files.sum())
        self.n_releases = max(1, int(total_files * 0.6))
        ranks = np.arange(1, self.n_releases + 1)
        w = 1.0 / (ranks + p.zipf_q) ** p.zipf_alpha
        self.pop = w / w.sum()
        self.pop_cdf = np.cumsum(self.pop)
        self.holders = np.bincount(self._pick(total_files), minlength=self.n_releases).astype(np.float64)
        mix = list(p.size_mix.values())
        mw = np.array([m[0] for m in mix])
        kind = rng.choice(len(mix), self.n_releases, p=mw / mw.sum())
        med = np.array([m[1] for m in mix])[kind]
        sig = np.array([m[2] for m in mix])[kind]
        self.size_mb = np.exp(np.log(med) + sig * rng.standard_normal(self.n_releases))
        self.ghosts = p.ghost_publishers
        self.feed_changes_total = 0.0
        self.feed_changes_at = np.zeros(int(p.days * DAY // p.sync_every) + 2)

        # ------------------------------------------------ registro dei download
        self.dl_done = 0
        self.dl_failed = 0
        self.dl_interrupted = 0
        self.dl_times = []
        self.search_ok = 0
        self.search_total = 0
        self.lost_heads_round = 0
        self.rows: list[Stats] = []
        self.peak_record_load = 0.0
        self._steady_start()

    def _steady_start(self):
        """Chi c'è già al minuto zero non si accende tutto insieme: è acceso con la probabilità
        di regime (durata media della sessione sulla somma delle durate medie) ed è nella
        directory con una testa scritta di recente."""
        p = self.p
        idx = np.nonzero(self.arrive <= 0)[0]
        if not len(idx):
            return
        mean_on = p.session_scale_h * HOUR * math.gamma(1 + 1 / p.session_shape)
        mean_off = p.offline_median_h * HOUR * math.exp(p.offline_sigma ** 2 / 2)
        p_on = mean_on / (mean_on + mean_off)
        on = self.always_on[idx] | (self.rng.random(len(idx)) < p_on)
        a, b = idx[on], idx[~on]
        self.joined[idx] = True
        self.online[a] = True
        self.first_online[idx] = -DAY * self.rng.random(len(idx)) * 7
        self.session_start[a] = 0.0
        self.next_change[a] = np.where(self.always_on[a], 1e18, self._session_len(len(a)) * self.rng.random(len(a)))
        self.last_online[b] = -self._offline_len(len(b)) * self.rng.random(len(b))
        self.next_change[b] = -self.last_online[b] * self.rng.random(len(b)) + 60
        self.known_pubs[idx] = np.inf   # chi c'era ha già il catalogo (si riduce al primo giro)
        self.last_read[idx] = 0.0
        # Teste già scritte: per chi è acceso nelle ultime 3 ore, per gli altri all'ultima accensione.
        when = np.where(on, -self.rng.random(len(idx)) * p.heartbeat, self.last_online[idx])
        order = np.argsort(when)
        self.head_slot[idx[order]] = self._place(idx[order], self.group[idx[order]], 0.0)
        ok = self.head_slot[idx] >= 0
        self.dir_time[self.group[idx][ok], self.head_slot[idx][ok]] = when[ok]
        self.last_heartbeat[a] = when[on]
        self.writes_total = 0.0
        self.lost_heads_round = 0

    def _add(self, idx, amount, cat):
        """Aggiunge byte di controllo ai nodi `idx` e al totale della causa `cat`."""
        if np.ndim(amount) == 0:
            self.bytes_ctrl[idx] += amount
            self.cat[cat] = self.cat.get(cat, 0.0) + float(amount) * (len(idx) if np.ndim(idx) else 1)
        else:
            np.add.at(self.bytes_ctrl, idx, amount)
            self.cat[cat] = self.cat.get(cat, 0.0) + float(np.sum(amount))

    def _pick(self, k):
        """k release estratte secondo la popolarità."""
        return np.minimum(np.searchsorted(self.pop_cdf, self.rng.random(k)), self.n_releases - 1)

    # ======================================================================== sessioni
    def _diurnal_ok(self, t, idx):
        """Accetta un'accensione all'ora locale con probabilità proporzionale al profilo
        giornaliero (picco alle 21)."""
        a = self.p.diurnal_amplitude
        if a <= 0:
            return np.ones(len(idx), bool)
        hour = ((t / HOUR) + self.tz[idx]) % 24
        f = 1 + a * np.cos(2 * np.pi * (hour - 21) / 24)
        return self.rng.random(len(idx)) < f / (1 + a)

    def _session_len(self, k):
        p = self.p
        return np.maximum(60.0, self.rng.weibull(p.session_shape, k) * p.session_scale_h * HOUR)

    def _offline_len(self, k):
        p = self.p
        return np.maximum(300.0, _lognormal(self.rng, p.offline_median_h * HOUR, p.offline_sigma, k))

    def _sessions(self, t):
        due = np.nonzero((self.next_change <= t))[0]
        if not len(due):
            return np.zeros(0, int), np.zeros(0, int)
        going_off = due[self.online[due] & ~self.always_on[due]]
        coming = due[~self.online[due]]
        # Accensioni: solo se l'ora locale lo "permette", altrimenti si riprova fra un'ora.
        if len(coming):
            first = ~self.joined[coming] | self.always_on[coming]
            ok = self._diurnal_ok(t, coming) | first
            retry = coming[~ok]
            self.next_change[retry] = t + HOUR * self.rng.random(len(retry))
            coming = coming[ok]
            self.online[coming] = True
            self.joined[coming] = True
            self.session_start[coming] = t
            new = coming[self.first_online[coming] < 0]
            self.first_online[new] = t
            ends = np.where(self.always_on[coming], 1e18, t + self._session_len(len(coming)))
            self.next_change[coming] = ends
        if len(going_off):
            self.online[going_off] = False
            self.time_online[going_off] += t - self.session_start[going_off]
            self.last_online[going_off] = t
            self.next_change[going_off] = t + self._offline_len(len(going_off))
        return coming, going_off

    # ======================================================================== teste
    def _valid(self, now):
        return (self.dir_owner >= 0) & (now - self.dir_time <= self.p.head_max_age)

    def _place(self, ids, groups, now):
        """Prima scrittura (o casella persa): sceglie come pick_slot (prima le caselle libere
        nell'ordine della catena, poi la più vecchia). Restituisce le caselle."""
        ids = np.asarray(ids)
        groups = np.asarray(groups)
        out = np.full(len(ids), -1, np.int64)
        if not len(ids):
            return out
        valid = self._valid(now)
        nslots = self.dir_owner.shape[1]
        order = np.argsort(groups, kind="stable")
        gs = groups[order]
        bounds = np.flatnonzero(np.diff(gs)) + 1
        for chunk in np.split(order, bounds):
            g = groups[chunk[0]]
            free = np.flatnonzero(~valid[g])
            used = np.flatnonzero(valid[g])
            used = used[np.argsort(self.dir_time[g, used], kind="stable")]
            cand = np.concatenate([free, used])
            # Più scrittori che caselle: gli ultimi sovrascrivono di nuovo dall'inizio.
            take = cand[np.arange(len(chunk)) % nslots]
            victims = self.dir_owner[g, take]
            real = (victims >= 0) & (victims < self.n) & valid[g, take]
            vic = victims[real]
            vic = vic[~np.isin(vic, ids[chunk])]
            self.lost_heads_round += len(vic)
            self.head_slot[vic] = -1
            self.dir_owner[g, take] = ids[chunk]
            self.dir_time[g, take] = now
            out[chunk] = take
        # Scrittori che hanno ripreso la stessa casella più volte nel lotto: vale l'ultimo.
        lost_in_batch = self.dir_owner[groups, out] != ids
        real_lost = ids[lost_in_batch & (ids < self.n)]
        self.lost_heads_round += len(real_lost)
        out[lost_in_batch] = -1
        self.writes_total += len(ids)
        return out

    def _publish(self, users, now):
        """Scrive la testa di questi utenti: nella casella nota se è ancora loro, altrimenti
        ne sceglie una."""
        if not len(users):
            return
        s = self.head_slot[users]
        g = self.group[users]
        has = s >= 0
        mine = np.zeros(len(users), bool)
        mine[has] = self.dir_owner[g[has], s[has]] == users[has]
        keep = users[mine]
        self.dir_time[self.group[keep], self.head_slot[keep]] = now
        self.writes_total += len(keep)
        lost = users[has & ~mine]
        self.lost_heads_round += len(lost)
        place = users[~mine]
        if len(place):
            self.head_slot[place] = self._place(place, self.group[place], now)
        self.last_heartbeat[users] = now
        # Costo per chi scrive: lettura della casella (o della catena) e scrittura a set_count nodi.
        p = self.p
        msg = p.msg_overhead + p.head_bytes
        cost = (p.get_count + p.set_count) * msg * (1 + p.route_hops)
        self._add(users, cost, "teste_scrittura")
        self._add(place, p.head_shards * p.inspect_bytes, "teste_scrittura")  # catena letta per scegliere

    def _sybils(self, now):
        if not self.p.sybils:
            return
        need = (self.sybil_slot < 0) | (self.dir_owner[self.sybil_group, np.maximum(self.sybil_slot, 0)] != self.sybil_ids)
        idx = np.nonzero(need)[0]
        if len(idx):
            self.sybil_slot[idx] = self._place(self.sybil_ids[idx], self.sybil_group[idx], now)
        ok = ~need
        self.dir_time[self.sybil_group[ok], self.sybil_slot[ok]] = now

    def _vandals(self, now, seconds):
        p = self.p
        if not p.vandals:
            return
        k = self.rng.poisson(p.vandals * p.vandal_writes_per_min * seconds / 60)
        if not k:
            return
        g = self.rng.integers(0, p.head_groups, k)
        valid = self._valid(now)
        # Il vandalo colpisce caselle occupate (le vede leggendo la directory come tutti).
        for gi in np.unique(g):
            occ = np.nonzero(valid[gi])[0]
            if not len(occ):
                continue
            hit = self.rng.choice(occ, min(len(occ), int((g == gi).sum())), replace=False)
            victims = self.dir_owner[gi, hit]
            users = victims[(victims >= 0) & (victims < self.n)]
            self.lost_heads_round += len(users)
            self.head_slot[users] = -1
            self.dir_owner[gi, hit] = -2      # spazzatura: chi legge la tratta come casella vuota
            self.dir_time[gi, hit] = now
        self.writes_total += k

    # ======================================================================== giro di 10 minuti
    def _round(self, t, rnd):
        p = self.p
        on = np.nonzero(self.online)[0]
        n_on = len(on)
        self.writes_at[rnd] = self.writes_total
        self.feed_changes_at[rnd] = self.feed_changes_total

        # Segnali di vita (ogni 3 ore) e pseudonimi falsi.
        hb = on[t - self.last_heartbeat[on] >= p.heartbeat]
        self._publish(hb, t)
        self._sybils(t)

        # Testa sparita (sovrascritta o cancellata): chi è acceso e ha letto tutta la directory
        # la riscrive subito, se non l'ha già scritta negli ultimi 120 s (feed_loop).
        valid = self._valid(t)
        s_on, g_on = self.head_slot[on], self.group[on]
        has = s_on >= 0
        present_on = np.zeros(n_on, bool)
        present_on[has] = (self.dir_owner[g_on[has], s_on[has]] == on[has]) & valid[g_on[has], s_on[has]]
        gone = on[~present_on & ~self.eclipsed[g_on] & (t - self.last_heartbeat[on] > 120)]
        self._publish(gone, t)
        self.republished_round = len(gone)

        valid = self._valid(t)
        occupied = valid.sum(axis=1)
        # Lunghezza della catena letta in ogni gruppo: fino al primo shard non affollato.
        per_shard = valid.reshape(p.head_groups, p.head_shards, p.head_slots).sum(axis=2)
        crowded = per_shard * 4 >= p.head_slots * 3
        chain = np.ones(p.head_groups)
        for g in range(p.head_groups):
            c = 1
            while c < p.head_shards and crowded[g, c - 1]:
                c += 1
            chain[g] = c
        inspects = chain.sum()
        total_occupied = occupied.sum()

        # Letture: ogni nodo acceso ispeziona le catene e rilegge le caselle cambiate dal suo
        # ultimo giro (la copia locale di Veilid resta tra un avvio e l'altro).
        lr = self.last_read[on]
        first = lr < 0
        changed = np.full(n_on, float(total_occupied))
        if (~first).any():
            past = self.writes_at[(lr[~first] // p.sync_every).astype(np.int64)]
            changed[~first] = np.minimum(self.writes_total - past, total_occupied)
        ops = inspects + changed
        msg_inspect = p.get_count * (p.msg_overhead + p.inspect_bytes)
        msg_get = p.get_count * (p.msg_overhead + p.head_bytes)
        read_bytes = (inspects * msg_inspect + changed * msg_get) * (1 + p.route_hops)
        self._add(on, read_bytes, "teste_lettura")
        self.last_read[on] = t

        # Cosa vede un lettore: teste valide dei pubblicatori vivi, fuori dai gruppi eclissati.
        own_ok = valid & ~self.eclipsed[:, None]
        owners = self.dir_owner[own_ok]
        real = owners[(owners >= 0) & (owners < self.n)]
        last_act = np.where(self.online, t, self.last_online)
        live_pubs = np.nonzero(self.sharer & (t - last_act <= p.liveness))[0]
        visible = np.intersect1d(real, live_pubs, assume_unique=False)
        vis_frac = len(visible) / max(1, len(live_pubs))
        all_pubs = len(np.unique(real[self.sharer[real]])) + self.ghosts

        # Registri: blocchi nuovi da copiare. Cambi = aggiunte e tolte dei condivisori accesi.
        sh_on = on[self.sharer[on]]
        changes = self.rng.poisson(len(sh_on) * (p.adds_per_sharer_day + p.removes_per_sharer_day)
                                   * p.sync_every / DAY)
        self.feed_changes_total += changes
        # Ogni nodo copia i blocchi cambiati dal suo ultimo giro (stima: un blocco piccolo per
        # pubblicatore cambiato) e, se è nuovo, recupera i registri che non ha ancora.
        block_bytes = 4 * p.entry_bytes + 600
        fetch_time = 15.0 + (self.files[self.files > 0].mean() if self.sharer.any() else 0) * p.entry_bytes * 8 / 20e6
        per_round_fetch = p.fetch_parallel * p.sync_budget / max(fetch_time, 1.0)
        missing = np.maximum(all_pubs - self.known_pubs[on], 0)
        got = np.minimum(missing, per_round_fetch)
        self.known_pubs[on] += got
        self.known_pubs[on] = np.minimum(self.known_pubs[on], all_pubs)
        mean_feed = (self.files[self.sharer].mean() if self.sharer.any() else 0) * p.entry_bytes
        catch_bytes = got * (mean_feed + 600) + changes * block_bytes * vis_frac
        self._add(on, catch_bytes, "registri")
        # I fornitori dei blocchi: chi li conserva. Il traffico in uscita si spalma sui nodi accesi.
        if n_on:
            self._add(on, catch_bytes.sum() / n_on, "registri")

        # Tabelle delle richieste: ogni condivisore acceso osserva le tabelle dei gruppi dei
        # suoi file, e le controlla ogni max(3, min(30, n)) secondi anche se l'osservazione va.
        groups_watched = p.request_buckets * (1 - (1 - 1 / p.request_buckets) ** self.files[sh_on])
        interval = np.clip(groups_watched, 3, 30)
        polls = groups_watched / np.maximum(interval, 1) * p.sync_every
        poll_bytes = polls * p.get_count * (p.msg_overhead + p.inspect_bytes) * (1 + p.route_hops)
        self._add(sh_on, poll_bytes, "richieste_controlli")
        watchers_per_table = groups_watched.sum() / p.request_buckets

        # Directory dei relay: i relay accesi si annunciano ogni 10 minuti.
        relays_on = on[self.reachable[on]]
        dir_cap = p.dir_shards * p.dir_slots
        self._add(relays_on, (p.get_count + p.set_count) * (p.msg_overhead + 200) * (1 + p.route_hops), "directory_relay")
        dir_full = int(len(relays_on) > dir_cap)
        dir_reads = min(dir_cap, len(relays_on))
        self._add(on, (p.dir_shards * (p.msg_overhead + p.inspect_bytes)
                                + dir_reads * 0.2 * (p.msg_overhead + 200)) * p.get_count * (1 + p.route_hops), "directory_relay")

        # Base di Veilid: ping ai pari, test delle route di fondo, traffico non spiegato.
        peers = min(max(n_on - 1, 0), p.peers_target)
        base_bps = (peers * 2 * p.ping_bytes / p.ping_interval
                    + p.route_tests_per_min / 60 * 2 * p.msg_overhead * (1 + p.route_hops))
        extra = p.veilid_base_bps
        if p.veilid_base_scaling == "pari":
            extra *= peers / max(1, min(6, p.peers_target))
        elif p.veilid_base_scaling == "rete":
            extra *= n_on / 7
        self._add(on, (base_bps + extra) * p.sync_every, "veilid_base")

        # Carico dei record caldi. Ogni record è ospitato da set_count nodi: un record della
        # directory delle teste riceve un inspect da ogni lettore acceso a ogni giro (più le
        # letture delle caselle cambiate); una tabella delle richieste riceve i controlli
        # periodici di chi la osserva.
        per_req = p.msg_overhead + p.inspect_bytes
        head_req_round = n_on * p.get_count / p.set_count + changed.mean() * p.get_count / p.set_count / max(1, p.head_shards) if n_on else 0.0
        table_req_round = polls.sum() / p.request_buckets * p.get_count / p.set_count
        hot = max(head_req_round, table_req_round) / p.sync_every
        self.peak_record_load = max(self.peak_record_load, hot)
        used_records = int(chain.sum())
        if n_on:
            k_head = used_records * p.set_count
            k_tab = p.request_buckets * p.set_count
            hosts = self.rng.choice(on, k_head + k_tab)
            self._add(hosts[:k_head], np.full(k_head, head_req_round * per_req), "record_ospitati")
            self._add(hosts[k_head:], np.full(k_tab, table_req_round * per_req), "record_ospitati")

        # ------------------------------------------------ statistiche del giro
        active_week = np.nonzero(self.joined & ((t - np.where(self.online, t, self.last_online)) <= 7 * DAY))[0]
        present = 0.0
        if len(active_week):
            s = self.head_slot[active_week]
            g = self.group[active_week]
            okk = s >= 0
            hit = np.zeros(len(active_week), bool)
            hit[okk] = (self.dir_owner[g[okk], s[okk]] == active_week[okk]) & valid[g[okk], s[okk]]
            present = hit.mean()
        newcomers = on[(t - self.first_online[on]) <= DAY]
        cat_new = (self.known_pubs[newcomers] / max(1, all_pubs)).mean() if len(newcomers) else float("nan")
        online_time = self.time_online + np.where(self.online, t - self.session_start, 0)
        days_on = online_time / DAY
        mask = days_on > 0.02
        per_day = self.bytes_ctrl[mask] / days_on[mask] if mask.any() else np.zeros(1)
        rel_mask = self.reachable & mask
        rel_day = self.bytes_relay[rel_mask] / days_on[rel_mask] if rel_mask.any() else np.zeros(1)
        db = self.known_pubs * (self.files[self.sharer].mean() if self.sharer.any() else 0) * p.db_bytes_per_source
        db_on = db[on] if n_on else np.zeros(1)
        cap = self.disk_free_gb[on] * 1e9 * p.catalog_share if n_on else np.ones(1)
        row = Stats(
            t=t / DAY,
            utenti=int(self.joined.sum()),
            accesi=n_on,
            condividono_accesi=len(sh_on),
            relay_accesi=len(relays_on),
            teste_valide=int(total_occupied),
            teste_utenti_presenti=float(present),
            gruppi_pieni=int((occupied >= p.head_shards * p.head_slots).sum()),
            teste_perse_giro=int(self.lost_heads_round),
            pubblicatori_visibili=float(vis_frac),
            catalogo_nuovi=float(cat_new),
            letture_teste_giro=float(ops.mean()) if n_on else 0.0,
            byte_controllo_nodo_giorno_p50=float(np.percentile(per_day, 50)),
            byte_controllo_nodo_giorno_p95=float(np.percentile(per_day, 95)),
            byte_controllo_nodo_giorno_max=float(per_day.max()),
            carico_record_max_rps=float(hot),
            osservatori_per_tabella=float(watchers_per_table),
            ricerche_ok=self.search_ok / max(1, self.search_total),
            download_ok=self.dl_done / max(1, self.dl_done + self.dl_failed),
            download_interrotti=self.dl_interrupted / max(1, self.dl_done),
            download_tempo_mediano_s=float(np.median(self.dl_times)) if self.dl_times else float("nan"),
            relay_byte_giorno_p50=float(np.percentile(rel_day, 50)),
            relay_byte_giorno_max=float(rel_day.max()),
            db_catalogo_mb_p50=float(np.percentile(db_on, 50) / 1e6),
            db_catalogo_oltre_tetto=float((db_on > cap).mean()) if n_on else 0.0,
            directory_relay_piena=dir_full,
        )
        self.rows.append(row)
        self.lost_heads_round = 0
        self.search_ok = self.search_total = 0
        self.dl_done = self.dl_failed = self.dl_interrupted = 0
        self.dl_times = []

    # ======================================================================== download
    def _downloads(self, t, seconds):
        p = self.p
        on = np.nonzero(self.online)[0]
        if not len(on):
            return
        sh_on_frac = self.sharer[on].mean()
        online_frac = len(on) / max(1, self.joined.sum())
        # Ricerche: riuscita = la release cercata ha almeno una fonte accesa e visibile.
        k = self.rng.poisson(len(on) * p.searches_per_hour * seconds / HOUR)
        k = min(k, 2000)
        vis = self.rows[-1].pubblicatori_visibili if self.rows else 1.0
        if k:
            r = self._pick(k)
            live = self.rng.binomial(self.holders[r].astype(np.int64), min(1.0, online_frac * vis))
            self.search_total += k
            self.search_ok += int((live > 0).sum())
        # Download: fonti accese, banda (fino a 4 fonti, ognuna limitata dal relay a 8 Mbit/s),
        # interrotti se il richiedente si spegne prima della fine.
        k_true = self.rng.poisson(len(on) * p.downloads_per_hour * seconds / HOUR)
        k = min(k_true, 500)
        if not k:
            return
        weight = k_true / k   # ogni download campionato ne rappresenta `weight`
        r = self._pick(k)
        who = self.rng.choice(on, k)
        live = self.rng.binomial(self.holders[r].astype(np.int64), min(1.0, online_frac * vis))
        ok = live > 0
        # Relay disponibili: nodi raggiungibili accesi.
        relays = on[self.reachable[on]]
        if not len(relays):
            self.dl_failed += k
            return
        
        src = np.minimum(live, p.max_sources)
        up = np.minimum(self.rng.choice(self.up_mbit[on], k), p.relay_client_mbit)
        rate = np.minimum(src * up, self.down_mbit[who])
        dur = self.size_mb[r] * 8 / np.maximum(rate, 0.1) + 30   # +30 s: richiesta, offerta, relay
        remaining = np.where(self.always_on[who], 1e18, self.next_change[who] - t)
        # Un download interrotto dallo spegnimento riprende alla sessione dopo: conta come
        # riuscito ma "interrotto"; fallisce solo se non c'è nessuna fonte.
        done = ok
        self.dl_done += int(done.sum())
        self.dl_failed += int((~done).sum())
        self.dl_interrupted += int((ok & (dur > remaining)).sum())
        self.dl_times.extend(dur[done].tolist())
        # Copie nuove: chi condivide tiene il file condiviso.
        keep = done & self.sharer[who] & (self.rng.random(k) < p.keep_sharing)
        np.add.at(self.holders, r[keep], weight)
        # Traffico dei relay: ogni byte entra ed esce dal relay.
        rel = self.rng.choice(relays, int(done.sum()))
        np.add.at(self.bytes_relay, rel, weight * 2 * self.size_mb[r[done]] * 1e6)
        # Richiesta nella tabella del gruppo: una scrittura e una cancellazione.
        req = 2 * p.set_count * (p.msg_overhead + 300) * (1 + p.route_hops)
        self._add(who, np.full(k, req * weight), "richieste_scrittura")

    # ======================================================================== esecuzione
    def run(self, progress=None):
        p = self.p
        end = p.days * DAY
        steps = int(end // p.step)
        per_round = max(1, p.sync_every // p.step)
        for i in range(steps + 1):
            t = i * p.step
            coming, going = self._sessions(t)
            # Chi si accende scrive subito la testa; chi si spegne scrive "spento".
            self._publish(coming, t)
            self._publish(going, t)
            self._vandals(t, p.step)
            self._downloads(t, p.step)
            if i % per_round == 0:
                self._round(t, i // per_round)
                if progress and (i // per_round) % 144 == 0:
                    progress(t / DAY, self.rows[-1])
        return self.rows
