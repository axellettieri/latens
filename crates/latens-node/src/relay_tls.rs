//! TLS verso i relay (M9 della revisione di sicurezza).
//!
//! I contenuti sono già cifrati da un capo all'altro, ma lo scambio con il relay dice quali due
//! nodi sta collegando: in chiaro lo leggerebbe anche chi osserva la sua linea. Il relay non ha
//! né nome né certificato: si presenta con la chiave Ed25519 della sua identità (chiave pubblica
//! nuda, RFC 7250), la stessa con cui firma l'annuncio. Chi lo conosce dalla rubrica la pretende
//! già nell'handshake, quindi nessuno può mettersi in mezzo.
//!
//! La porta è una sola: il primo byte dice se arriva TLS o HTTP. L'HTTP in chiaro resta per i
//! relay di prova senza identità; un nodo lo usa solo verso il proprio relay e in locale.
//! Lo scambio di chiavi è ibrido post-quantistico (X25519MLKEM768) se lo è il fornitore
//! crittografico di iroh.

use std::{
    future::Future,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use anyhow::Result;
use iroh::dns::{BoxIter, DnsError, DnsResolver, Resolver, TxtRecordData};
use latens::proto::Bytes32;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls13_signature_with_raw_key, CryptoProvider},
    pki_types::{alg_id, CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime},
    sign::{public_key_to_spki, CertifiedKey, Signer, SigningKey},
    CertificateError, ClientConfig, DigitallySignedStruct, Error, PeerIncompatible, ServerConfig,
    SignatureAlgorithm, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite};

/// Una connessione, cifrata o no.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type BoxIo = Box<dyn Io>;

/// Primo byte di una connessione TLS (record di handshake).
pub const TLS_FIRST_BYTE: u8 = 0x16;
/// Tempo massimo per l'handshake.
pub const HANDSHAKE: Duration = Duration::from_secs(10);

/// Firma con l'identità di un relay.
#[derive(Clone)]
pub struct RelaySigner {
    public: Bytes32,
    sign: Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>,
}

impl RelaySigner {
    pub fn new(id: Arc<crate::relays::PowIdentity>) -> Self {
        Self {
            public: id.public(),
            sign: Arc::new(move |m| id.sign(m)),
        }
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        (self.sign)(msg)
    }
}

impl std::fmt::Debug for RelaySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RelaySigner")
    }
}

fn spki(key: &Bytes32) -> SubjectPublicKeyInfoDer<'static> {
    public_key_to_spki(&alg_id::ED25519, key)
}

impl SigningKey for RelaySigner {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(spki(&self.public))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

/// I messaggi firmati da TLS 1.3 cominciano con 64 spazi e una frase fissa: non si confondono
/// con quelli firmati altrove dalla stessa identità, che hanno ciascuno il suo prefisso.
impl Signer for RelaySigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok((self.sign)(message))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// Configurazione del server: solo TLS 1.3, nessun biglietto di ripresa (permetterebbe al
/// relay di collegare tra loro due connessioni dello stesso nodo).
pub fn server_config(signer: RelaySigner) -> Result<Arc<ServerConfig>> {
    let cert = CertificateDer::from(spki(&signer.public).as_ref().to_vec());
    let key = Arc::new(CertifiedKey::new(vec![cert], Arc::new(signer)));
    let mut c = ServerConfig::builder_with_provider(iroh_relay::tls::default_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(
            rustls::server::AlwaysResolvesServerRawPublicKeys::new(key),
        ));
    c.send_tls13_tickets = 0;
    Ok(Arc::new(c))
}

/// Chi ci si aspetta di trovare all'indirizzo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    /// Il relay con questa identità: qualunque altra chiave fa fallire l'handshake.
    Node(Bytes32),
    /// Identità non ancora nota (si sta leggendo il suo annuncio): TLS con qualunque chiave.
    Any,
    /// HTTP in chiaro: il nostro relay su localhost, o un relay di prova senza identità.
    Plain,
}

#[derive(Debug)]
struct Pinned {
    expected: Option<Bytes32>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let ok = intermediates.is_empty()
            && self
                .expected
                .is_none_or(|k| spki(&k).as_ref() == end_entity.as_ref());
        if ok {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

fn verifier(expected: Option<Bytes32>, provider: Arc<CryptoProvider>) -> Arc<Pinned> {
    Arc::new(Pinned { expected, provider })
}

fn expected(who: &Who) -> Option<Bytes32> {
    match who {
        Who::Node(k) => Some(*k),
        _ => None,
    }
}

/// La stessa verifica per i collegamenti fatti da iroh.
pub fn iroh_tls(who: &Who) -> iroh_relay::tls::CaTlsConfig {
    let expected = expected(who);
    iroh_relay::tls::CaTlsConfig::custom_server_cert_verifier(Arc::new(move |p| {
        Ok(verifier(expected, p) as Arc<dyn ServerCertVerifier>)
    }))
}

/// Si collega a un relay, controllando chi risponde.
pub async fn connect(addr: SocketAddr, who: &Who) -> Result<BoxIo> {
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    if *who == Who::Plain {
        return Ok(Box::new(tcp));
    }
    let provider = iroh_relay::tls::default_provider();
    let mut c = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier(expected(who), provider))
        .with_no_client_auth();
    c.resumption = rustls::client::Resumption::disabled();
    let s = tokio_rustls::TlsConnector::from(Arc::new(c))
        .connect(ServerName::from(addr.ip()), tcp)
        .await?;
    Ok(Box::new(s))
}

/// Dominio riservato che non esiste in nessun DNS.
const V6_SUFFIX: &str = ".invalid";

/// Nome per un indirizzo IPv6. iroh prende il nome del server TLS dall'host dell'URL, e per un
/// IPv6 le parentesi quadre glielo fanno rifiutare: nell'URL si mette questo nome, che
/// [`LocalNames`] ritraduce nell'indirizzo.
pub fn v6_name(ip: Ipv6Addr) -> String {
    format!("x{:032x}{V6_SUFFIX}", u128::from(ip))
}

fn v6_of(host: &str) -> Option<Ipv6Addr> {
    let hex = host
        .trim_end_matches('.')
        .strip_suffix(V6_SUFFIX)?
        .strip_prefix('x')
        .filter(|h| h.len() == 32)?;
    u128::from_str_radix(hex, 16).ok().map(Ipv6Addr::from)
}

/// Traduce solo i nomi di [`v6_name`], qui dentro: non chiede mai niente a un server DNS.
#[derive(Debug)]
struct LocalNames;

type Lookup<T> = Pin<Box<dyn Future<Output = Result<BoxIter<T>, DnsError>> + Send>>;

impl Resolver for LocalNames {
    fn lookup_ipv4(&self, host: String) -> Lookup<Ipv4Addr> {
        // Un IPv4 scritto in forma IPv6 (solo nei test: negli annunci non è ammesso).
        let v4 = v6_of(&host).and_then(|ip| ip.to_ipv4_mapped());
        Box::pin(async move { Ok(Box::new(v4.into_iter()) as BoxIter<_>) })
    }

    fn lookup_ipv6(&self, host: String) -> Lookup<Ipv6Addr> {
        let v6 = v6_of(&host).filter(|ip| ip.to_ipv4_mapped().is_none());
        Box::pin(async move { Ok(Box::new(v6.into_iter()) as BoxIter<_>) })
    }

    fn lookup_txt(&self, _host: String) -> Lookup<TxtRecordData> {
        Box::pin(async { Ok(Box::new(std::iter::empty()) as BoxIter<_>) })
    }

    fn clear_cache(&self) {}

    fn reset(&self) -> Box<dyn Resolver> {
        Box::new(LocalNames)
    }
}

/// Risolutore per gli endpoint che parlano solo con un relay.
pub fn local_names() -> DnsResolver {
    DnsResolver::custom(LocalNames)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nome_degli_ipv6() {
        for ip in ["2a02:2479:6f:d00::1", "::1", "ffff:ffff::ffff"] {
            let ip: Ipv6Addr = ip.parse().unwrap();
            let name = v6_name(ip);
            assert_eq!(v6_of(&name), Some(ip));
            assert!(ServerName::try_from(name.clone()).is_ok());
            assert!(format!("https://{name}:3340")
                .parse::<iroh::RelayUrl>()
                .is_ok());
        }
        for other in ["example.org", "x12.invalid", "relay.invalid"] {
            assert_eq!(v6_of(other), None);
        }
    }
}
