//! The fault lab's DNS over QUIC server (RFC 9250; S21, ADR 026).
//!
//! `lab.sh up --doq <this binary>` starts one per resolver address, in the internet's namespace:
//!
//! ```text
//! lab-doq --listen 192.0.2.53 --cert server.pem --key server.key --ready <file>
//! ```
//!
//! It accepts QUIC connections on UDP port 853 (ALPN `doq`), reads one length-prefixed query per
//! bidirectional stream and forwards it over TCP to the DNS server on port 53 of the same
//! address (`lab/servers/labsrv.py`), so the lab zone is defined in one place. Python's standard
//! library has no QUIC, hence a Rust binary. Every connection and upstream exchange has a time
//! limit.
//!
//! With `--alpn h3 --port 443` it is the web server's HTTP/3 endpoint for the QUIC test (F6,
//! S21 part 2): it completes the handshake and holds the connection until the client closes it.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const LIMIT: Duration = Duration::from_secs(10);

struct Args {
    listen: IpAddr,
    port: u16,
    alpn: String,
    cert: PathBuf,
    key: PathBuf,
    ready: PathBuf,
}

fn args() -> Option<Args> {
    let mut listen = None;
    let mut cert = None;
    let mut key = None;
    let mut ready = None;
    let mut port = 853;
    let mut alpn = "doq".to_string();
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next()?;
        match flag.as_str() {
            "--listen" => listen = value.parse().ok(),
            "--cert" => cert = Some(value.into()),
            "--key" => key = Some(value.into()),
            "--ready" => ready = Some(value.into()),
            "--port" => port = value.parse().ok()?,
            "--alpn" => alpn = value,
            _ => return None,
        }
    }
    Some(Args {
        listen: listen?,
        port,
        alpn,
        cert: cert?,
        key: key?,
        ready: ready?,
    })
}

fn main() -> ExitCode {
    let Some(args) = args() else {
        eprintln!(
            "usage: lab-doq --listen <address> [--port 853] [--alpn doq|h3] --cert <pem> \
             --key <pem> --ready <file>"
        );
        return ExitCode::from(2);
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("lab-doq: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(serve(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lab-doq: {e}");
            ExitCode::FAILURE
        }
    }
}

type Error = Box<dyn std::error::Error + Send + Sync>;

async fn serve(args: Args) -> Result<(), Error> {
    let certs = CertificateDer::pem_file_iter(&args.cert)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&args.key)?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    tls.alpn_protocols = vec![args.alpn.as_bytes().to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let endpoint = quinn::Endpoint::server(config, SocketAddr::new(args.listen, args.port))?;
    let doq = args.alpn == "doq";
    std::fs::write(&args.ready, b"")?;
    let upstream = SocketAddr::new(args.listen, 53);
    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            let Ok(Ok(connection)) = tokio::time::timeout(LIMIT, incoming).await else {
                return;
            };
            if !doq {
                // HTTP/3: the handshake is the test; hold the connection until it closes.
                let _ = tokio::time::timeout(LIMIT, connection.closed()).await;
                return;
            }
            while let Ok(Ok((send, recv))) =
                tokio::time::timeout(LIMIT, connection.accept_bi()).await
            {
                tokio::spawn(async move {
                    if let Err(e) = tokio::time::timeout(LIMIT, stream(send, recv, upstream)).await
                    {
                        eprintln!("lab-doq: stream: {e}");
                    }
                });
            }
        });
    }
    Ok(())
}

/// One query: read it, ask the TCP server, answer on the same stream.
async fn stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    upstream: SocketAddr,
) -> Result<(), Error> {
    let query = recv.read_to_end(65_537).await?;
    let mut tcp = TcpStream::connect(upstream).await?;
    tcp.write_all(&query).await?;
    let mut len = [0u8; 2];
    tcp.read_exact(&mut len).await?;
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(len))];
    tcp.read_exact(&mut answer).await?;
    send.write_all(&len).await?;
    send.write_all(&answer).await?;
    send.finish()?;
    // Let the client read the answer before the stream is dropped.
    let _ = send.stopped().await;
    Ok(())
}
