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

    let mut opts = SearchOptions::default();
    opts.timeout = Some(Duration::from_secs(4));
    if let Ok(gw) = search_gateway(opts).await {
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

    let public_v4 = r.external_ipv4.is_some_and(|ip| !is_non_public_v4(ip));
    (r.status, r.summary) = match (public_v4, r.upnp_mapped, r.ipv6) {
        (true, true, _) => (Status::Verde, format!("porta {port} aperta automaticamente sul router: puoi fare da relay dati")),
        (true, false, _) => (
            Status::Giallo,
            format!("IP pubblico ma porta {port} non aperta in automatico: configura il redirect TCP sul router verso {}", r.local_ipv4.map(|i| i.to_string()).unwrap_or_else(|| "questo PC".into())),
        ),
        (false, _, Some(_)) => (
            Status::Giallo,
            "niente IPv4 pubblico (CGNAT o router non trovato), ma c'è IPv6: consenti l'ingresso sul firewall IPv6 del router".into(),
        ),
        (false, _, None) => (
            Status::Rosso,
            "nessun IP pubblico raggiungibile (probabile CGNAT): partecipi solo alla rete dei messaggi".into(),
        ),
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
