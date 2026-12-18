//! A TCP or TLS connection for a transfer, with the same resolver, certificate verifier and
//! error kinds as [`crate::http_timing`].

use std::net::{IpAddr, SocketAddr};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use super::{HttpError, HttpErrorKind, HttpPhase};
use crate::http_timing::{self, Target, io_kind, tls_error};
use crate::limiter::PacketLimiter;

pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub(crate) type BoxIo = Box<dyn Io>;

pub(crate) fn fail(phase: HttpPhase, kind: HttpErrorKind, detail: Option<String>) -> HttpError {
    HttpError {
        phase,
        kind,
        detail,
    }
}

/// Splits an `http(s)://` or `ws(s)://` URL.
pub(crate) fn parse(url: &str) -> Option<Target> {
    let url = url.trim();
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("wss://") {
        http_timing::parse_url(&format!("https://{}", &url[6..]))
    } else if lower.starts_with("ws://") {
        http_timing::parse_url(&format!("http://{}", &url[5..]))
    } else {
        http_timing::parse_url(url)
    }
}

/// Resolves, connects and (for `https`/`wss`) does the TLS handshake. Takes one packet from
/// `limiter` before connecting. No timeout of its own: the caller bounds it.
pub(crate) async fn open(
    limiter: &PacketLimiter,
    target: &Target,
) -> Result<(BoxIo, SocketAddr), HttpError> {
    let address = match target.host.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, target.port),
        Err(_) => {
            let mut found = tokio::net::lookup_host((target.host.as_str(), target.port))
                .await
                .map_err(|e| {
                    fail(
                        HttpPhase::Dns,
                        HttpErrorKind::NameNotResolved,
                        Some(e.to_string()),
                    )
                })?;
            found
                .next()
                .ok_or_else(|| fail(HttpPhase::Dns, HttpErrorKind::NameNotResolved, None))?
        }
    };
    limiter.acquire().await;
    let stream = TcpStream::connect(address)
        .await
        .map_err(|e| fail(HttpPhase::Connect, io_kind(&e), Some(e.to_string())))?;
    let _ = stream.set_nodelay(true);
    if !target.https {
        return Ok((Box::new(stream), address));
    }
    let config = crate::tls::client_config(&[crate::tls::ALPN_HTTP1])
        .map_err(|e| fail(HttpPhase::Tls, HttpErrorKind::Tls, Some(e)))?;
    let name = rustls::pki_types::ServerName::try_from(target.host.clone()).map_err(|e| {
        fail(
            HttpPhase::Tls,
            HttpErrorKind::InvalidUrl,
            Some(e.to_string()),
        )
    })?;
    let tls = tokio_rustls::TlsConnector::from(config)
        .connect(name, stream)
        .await
        .map_err(|e| {
            let (kind, detail) = tls_error(&e);
            fail(HttpPhase::Tls, kind, Some(detail))
        })?;
    Ok((Box::new(tls), address))
}
