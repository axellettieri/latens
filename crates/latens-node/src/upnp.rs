//! Raggiungibilità dall'esterno: apertura automatica della porta (UPnP) e analisi degli indirizzi.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    time::Duration,
};

use igd_next::{aio::tokio::search_gateway, PortMappingProtocol, SearchOptions};
use serde::Serialize;

/// Cosa sappiamo di come gli altri possono raggiungerci.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Reachability {
    /// IPv4 della macchina nella rete locale.
    pub local_ipv4: Option<Ipv4Addr>,
    /// Router trovato via UPnP.
    pub gateway: Option<String>,
    /// IPv4 pubblico secondo il router.
    pub external_ipv4: Option<Ipv4Addr>,
    /// Porta aperta automaticamente sul router.
    pub upnp_mapped: bool,
    /// IPv4 pubblico direttamente sulla macchina, senza router in mezzo (VPS, server).
    pub direct_ipv4: bool,
    /// IPv6 globale della macchina, se c'è.
    pub ipv6: Option<Ipv6Addr>,
    /// Sintesi per l'interfaccia: verde, giallo o rosso.
    pub status: Status,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Porta aperta e IP pubblico: si può fare da relay dati.
    Verde,
    /// Raggiungibilità incerta: porta da aprire a mano, oppure solo IPv6.
    Giallo,
    /// Nessun ingresso possibile (CGNAT, nessun IPv6): solo rete dei messaggi.
    #[default]
    Rosso,
}

/// IPv4 privato o di CGNAT (100.64.0.0/10): da fuori non arriva nessuno.
pub fn is_non_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
}

/// Indirizzo locale usato per uscire verso `target` (nessun pacchetto viene inviato).
fn route_source(target: SocketAddr) -> Option<IpAddr> {
    let bind: SocketAddr = if target.is_ipv4() {
        "0.0.0.0:0".parse().ok()?
    } else {
        "[::]:0".parse().ok()?
    };
    let sock = UdpSocket::bind(bind).ok()?;
    sock.connect(target).ok()?;
    sock.local_addr().ok().map(|a| a.ip())
}

fn global_ipv6() -> Option<Ipv6Addr> {
    match route_source("[2001:4860:4860::8888]:53".parse().ok()?)? {
        IpAddr::V6(v6) => {
            let seg = v6.segments()[0];
            // 2000::/3 = unicast globale
            ((seg & 0xE000) == 0x2000).then_some(v6)
        }
        IpAddr::V4(_) => None,
    }
}

/// Cerca il router, apre la porta TCP e riassume la situazione. Non fallisce mai: in caso di
/// problemi lo dice nel riassunto.
pub async fn check_and_map(port: u16) -> Reachability {
    let mut r = Reachability {
        local_ipv4: match route_source("8.8.8.8:53".parse().unwrap()) {
            Some(IpAddr::V4(v4)) => Some(v4),
            _ => None,
        },
        ipv6: global_ipv6(),
        ..Default::default()
    };

    // La ricerca è un solo pacchetto UDP multicast: può perdersi, e con più schede di rete
    // (VPN, macchine virtuali) Windows può mandarlo su quella sbagliata. Si prova dalla
    // scheda che porta a Internet, poi da quella scelta dal sistema, infine chiedendo
    // direttamente all'indirizzo abituale del router (.1): una risposta a una richiesta
    // diretta passa anche dove il firewall blocca quelle al multicast.
    let router = r
        .local_ipv4
        .filter(|ip| ip.is_private())
        .map(|ip| Ipv4Addr::new(ip.octets()[0], ip.octets()[1], ip.octets()[2], 1));
    let mut found = None;
    for (bind, direct) in [
        (r.local_ipv4, None),
        (r.local_ipv4, router),
        (None, None),
    ] {
        let mut opts = SearchOptions::default();
        opts.timeout = Some(Duration::from_secs(4));
        if let Some(ip) = bind {
            opts.bind_addr = SocketAddr::new(IpAddr::V4(ip), 0);
        }
        if let Some(ip) = direct {
            opts.broadcast_address = SocketAddr::new(IpAddr::V4(ip), 1900);
        }
        if let Ok(gw) = search_gateway(opts).await {
            found = Some(gw);
            break;
        }
    }
    if let Some(gw) = found {
        r.gateway = Some(gw.addr.to_string());
        if let Ok(IpAddr::V4(ext)) = gw.get_external_ip().await {
            r.external_ipv4 = Some(ext);
        }
        if let Some(local) = r.local_ipv4 {
            let local = SocketAddr::new(IpAddr::V4(local), port);
            // Lease di 2 ore: viene rinnovato periodicamente finché il programma gira.
            r.upnp_mapped = gw
                .add_port(PortMappingProtocol::TCP, port, local, 7200, "Latens relay")
                .await
                .is_ok();
        }
    }

    // Nessun router con un IP pubblico, ma la macchina ne ha uno suo: un VPS o un server.
    if r.external_ipv4.is_none() {
        if let Some(local) = r.local_ipv4.filter(|ip| !is_non_public_v4(*ip)) {
            r.external_ipv4 = Some(local);
            r.direct_ipv4 = true;
        }
    }

    let public_v4 = r.external_ipv4.is_some_and(|ip| !is_non_public_v4(ip));
    (r.status, r.summary) = match (public_v4, r.upnp_mapped, r.ipv6) {
        (true, _, _) if r.direct_ipv4 => {
            (Status::Verde, crate::tr!("cli.upnp.direct_public_ip", port))
        }
        (true, true, _) => (
            Status::Verde,
            crate::tr!("cli.upnp.porta_aperta_automaticamente_sul_router", port),
        ),
        (true, false, _) => (
            Status::Giallo,
            crate::tr!(
                "cli.upnp.ip_pubblico_ma_porta_non",
                port,
                r.local_ipv4
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| crate::tr!("cli.upnp.this_pc"))
            ),
        ),
        (false, _, Some(_)) => (Status::Giallo, crate::tr!("cli.upnp.ipv6_only")),
        // Router muto: non si sa se l'IP è pubblico, e dire "CGNAT" sarebbe un'invenzione.
        (false, _, None) if r.gateway.is_none() => (
            Status::Giallo,
            crate::tr!("cli.upnp.no_gateway", port),
        ),
        (false, _, None) => (Status::Rosso, crate::tr!("cli.upnp.no_public_ip")),
    };
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn riconosce_cgnat_e_privati() {
        assert!(is_non_public_v4("100.64.1.2".parse().unwrap()));
        assert!(is_non_public_v4("100.127.255.255".parse().unwrap()));
        assert!(!is_non_public_v4("100.128.0.1".parse().unwrap()));
        assert!(is_non_public_v4("192.168.178.9".parse().unwrap()));
        assert!(!is_non_public_v4("217.160.210.204".parse().unwrap()));
    }
}
