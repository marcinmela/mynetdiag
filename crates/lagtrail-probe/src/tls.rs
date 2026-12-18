//! The one TLS client configuration of the crate (ADR 018, ADR 026): `rustls` with the `ring`
//! provider and the system's certificate verifier, so a certificate the system trusts is trusted
//! here too, whether the bytes go over TCP (HTTPS, DNS over TLS and over HTTPS) or QUIC (DNS
//! over QUIC, HTTP/3).
//!
//! Configurations differ only in their ALPN list and are built once per list.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};

/// ALPN for HTTP/1.1 (HTTPS and DNS over HTTPS).
pub(crate) const ALPN_HTTP1: &[u8] = b"http/1.1";
/// ALPN for DNS over TLS (RFC 7858 registers "dot"; servers accept a ClientHello without it).
pub(crate) const ALPN_DOT: &[u8] = b"dot";
/// ALPN for DNS over QUIC (RFC 9250).
pub(crate) const ALPN_DOQ: &[u8] = b"doq";

type Cached = Result<Arc<rustls::ClientConfig>, String>;

/// The client configuration offering `alpn`, built once per list.
pub(crate) fn client_config(alpn: &[&[u8]]) -> Cached {
    static CONFIGS: OnceLock<Mutex<HashMap<Vec<Vec<u8>>, Cached>>> = OnceLock::new();
    let key: Vec<Vec<u8>> = alpn.iter().map(|a| a.to_vec()).collect();
    let mut configs = CONFIGS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    configs
        .entry(key.clone())
        .or_insert_with(|| build(key))
        .clone()
}

fn build(alpn: Vec<Vec<u8>>) -> Cached {
    use rustls_platform_verifier::BuilderVerifierExt;
    // `ring` has no post-quantum key exchange yet (hence the deprecation); for timing a
    // handshake that is acceptable, and it needs no CMake or NASM (ADR 018).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_platform_verifier()
        .map_err(|e| e.to_string())?
        .with_no_client_auth();
    config.alpn_protocols = alpn;
    Ok(Arc::new(config))
}

/// How a TLS handshake (or what followed it) failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TlsFailure {
    /// The server's certificate was not accepted.
    Certificate,
    /// Another TLS failure (no common version or cipher, an alert from the server).
    Tls,
    /// Not a TLS error: the socket failed underneath.
    Io,
}

/// What `err`, returned by a TLS stream, means, with a technical detail.
pub(crate) fn classify(err: &io::Error) -> (TlsFailure, String) {
    let tls = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    match tls {
        Some(rustls::Error::InvalidCertificate(cert)) => {
            (TlsFailure::Certificate, format!("{cert:?}"))
        }
        Some(other) => (TlsFailure::Tls, other.to_string()),
        None => (TlsFailure::Io, err.to_string()),
    }
}

/// The negotiated protocol version and cipher suite, as rustls names them.
pub(crate) fn session_info(session: &rustls::CommonState) -> (Option<String>, Option<String>) {
    let version = session
        .protocol_version()
        .map(|v| v.as_str().map_or_else(|| format!("{v:?}"), str::to_owned));
    let cipher = session.negotiated_cipher_suite().map(|s| {
        let suite = s.suite();
        suite
            .as_str()
            .map_or_else(|| format!("{suite:?}"), str::to_owned)
    });
    (version, cipher)
}
