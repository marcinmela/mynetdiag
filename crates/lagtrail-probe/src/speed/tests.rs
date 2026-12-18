//! Transfers against loopback servers: a small ndt7 server (the parts of the spec the client
//! relies on, written from the spec rather than from the client) and a plain HTTP server.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::http::HttpServer;
use super::ndt7::{self, Ndt7Server};
use super::ws::{self, Event, Reader};
use super::*;
use crate::limiter::PacketLimiter;

fn limiter() -> PacketLimiter {
    PacketLimiter::new(100, 10)
}

#[derive(Clone, Copy)]
enum Answer {
    /// Upgrade and run the test.
    Upgrade,
    /// Refuse with this status.
    Refuse(u16),
}

/// What the fake server saw.
#[derive(Default)]
struct Seen {
    connections: AtomicU64,
    upload_bytes: AtomicU64,
}

async fn read_head(s: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut b).await.unwrap_or(0) == 0 {
            break;
        }
        head.push(b[0]);
    }
    String::from_utf8_lossy(&head).into_owned()
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// An unmasked server frame.
fn server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x80 | opcode];
    if payload.len() < 126 {
        out.push(payload.len() as u8);
    } else if payload.len() <= 65535 {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

fn measurement(elapsed: Duration, acked: u64, received: u64) -> Vec<u8> {
    // ConnectionInfo carries the client's address on real servers; the client must not need it.
    let json = format!(
        r#"{{"ConnectionInfo":{{"Client":"192.0.2.1:50000","Server":"198.51.100.7:443","UUID":"x"}},"Origin":"server","Test":"t","TCPInfo":{{"ElapsedTime":{},"MinRTT":4000,"RTT":25000,"RTTVar":3000,"BytesAcked":{acked},"BytesReceived":{received},"BytesSent":{acked},"BytesRetrans":0}}}}"#,
        elapsed.as_micros()
    );
    server_frame(ws::OP_TEXT, json.as_bytes())
}

async fn ndt7_session(mut s: TcpStream, answer: Answer, seen: Arc<Seen>, test_time: Duration) {
    seen.connections.fetch_add(1, Ordering::Relaxed);
    let head = read_head(&mut s).await;
    if let Answer::Refuse(code) = answer {
        let _ = s
            .write_all(format!("HTTP/1.1 {code} No\r\nContent-Length: 0\r\n\r\n").as_bytes())
            .await;
        return;
    }
    let key = header(&head, "sec-websocket-key")
        .unwrap_or_default()
        .to_owned();
    assert_eq!(
        header(&head, "sec-websocket-protocol"),
        Some(ndt7::PROTOCOL)
    );
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: {}\r\n\r\n",
        ws::accept_key(&key),
        ndt7::PROTOCOL
    );
    s.write_all(response.as_bytes()).await.unwrap();
    let started = Instant::now();
    let (mut rd, mut wr) = s.into_split();
    let download = head.starts_with("GET /ndt/v7/download");
    if download {
        // A reader notes the client's close; the writer sends whole frames until then.
        let closing = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let c2 = closing.clone();
        tokio::spawn(async move {
            let mut reader = Reader::default();
            let mut events = Vec::new();
            let mut buf = vec![0u8; 4096];
            while let Ok(n) = rd.read(&mut buf).await {
                if n == 0 || reader.feed(&buf[..n], &mut events).is_err() {
                    break;
                }
                if events.drain(..).any(|e| e == Event::Close) {
                    break;
                }
            }
            c2.store(true, Ordering::Relaxed);
        });
        let block = server_frame(ws::OP_BINARY, &[7u8; 32 * 1024]);
        let mut sent = 0u64;
        let mut last_measure = Instant::now();
        while !closing.load(Ordering::Relaxed) && started.elapsed() < test_time {
            if last_measure.elapsed() >= Duration::from_millis(100) {
                last_measure = Instant::now();
                if wr
                    .write_all(&measurement(started.elapsed(), sent, 0))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            if wr.write_all(&block).await.is_err() {
                return;
            }
            sent += 32 * 1024;
            // About 250 Mbit/s, so tests end by time rather than by the 2 GiB cap.
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let _ = wr.write_all(&measurement(started.elapsed(), sent, 0)).await;
        let _ = wr.write_all(&server_frame(ws::OP_CLOSE, &[3, 232])).await;
        return;
    }
    let mut reader = Reader::default();
    let mut events = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut received = 0u64;
    let mut last_measure = Instant::now();
    loop {
        if started.elapsed() >= test_time {
            let _ = wr.write_all(&server_frame(ws::OP_CLOSE, &[3, 232])).await;
            return;
        }
        if last_measure.elapsed() >= Duration::from_millis(100) {
            last_measure = Instant::now();
            if wr
                .write_all(&measurement(started.elapsed(), 0, received))
                .await
                .is_err()
            {
                return;
            }
        }
        let n = match rd.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        if reader.feed(&buf[..n], &mut events).is_err() {
            return;
        }
        for e in events.drain(..) {
            match e {
                Event::Binary(k) => {
                    received += k as u64;
                    seen.upload_bytes.fetch_add(k as u64, Ordering::Relaxed);
                }
                Event::Close => {
                    let _ = wr
                        .write_all(&measurement(started.elapsed(), 0, received))
                        .await;
                    let _ = wr.write_all(&server_frame(ws::OP_CLOSE, &[3, 232])).await;
                    return;
                }
                _ => {}
            }
        }
    }
}

async fn ndt7_server(answer: Answer, test_time: Duration) -> (SocketAddr, Arc<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            tokio::spawn(ndt7_session(s, answer, s2.clone(), test_time));
        }
    });
    (addr, seen)
}

fn server(addr: SocketAddr) -> Ndt7Server {
    Ndt7Server::custom(&format!("ws://{addr}")).unwrap()
}

fn no_progress() -> impl FnMut(Progress) + Send {
    |_| {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ndt7_download_counts_bytes_and_keeps_the_servers_view() {
    let (addr, _) = ndt7_server(Answer::Upgrade, Duration::from_secs(10)).await;
    let mut reports = 0;
    let mut progress = |p: Progress| {
        assert_eq!(p.direction, Direction::Download);
        reports += 1;
    };
    let r = ndt7::download(
        &limiter(),
        &server(addr),
        TransferSpec::new(Duration::from_millis(600), u64::MAX),
        &CancellationToken::new(),
        &mut progress,
    )
    .await;
    assert_eq!(r.stop, StopReason::Completed, "{r:?}");
    assert!(r.error.is_none());
    assert!(r.bytes > 0);
    assert!(r.elapsed >= Duration::from_millis(550), "{:?}", r.elapsed);
    assert!(r.client_bps.unwrap() > 0.0);
    let tcp = r.server_tcp.unwrap();
    assert_eq!(tcp.min_rtt, Some(Duration::from_millis(4)));
    assert_eq!(tcp.rtt, Some(Duration::from_millis(25)));
    assert!(r.server_bps.is_some());
    assert!(!r.timeline.is_empty());
    assert!(reports >= 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ndt7_download_stops_at_the_byte_limit_and_when_the_server_ends() {
    let (addr, _) = ndt7_server(Answer::Upgrade, Duration::from_secs(10)).await;
    let r = ndt7::download(
        &limiter(),
        &server(addr),
        TransferSpec::new(Duration::from_secs(5), 300_000),
        &CancellationToken::new(),
        &mut no_progress(),
    )
    .await;
    assert_eq!(r.stop, StopReason::ByteLimit);
    assert!(
        r.bytes >= 300_000 && r.bytes < 300_000 + 128 * 1024,
        "{}",
        r.bytes
    );
    // A server that ends the test early.
    let (addr, _) = ndt7_server(Answer::Upgrade, Duration::from_millis(300)).await;
    let r = ndt7::download(
        &limiter(),
        &server(addr),
        TransferSpec::new(Duration::from_secs(5), u64::MAX),
        &CancellationToken::new(),
        &mut no_progress(),
    )
    .await;
    assert_eq!(r.stop, StopReason::Completed);
    assert!(r.elapsed < Duration::from_secs(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ndt7_upload_sends_masked_messages_and_takes_the_servers_rate() {
    let (addr, seen) = ndt7_server(Answer::Upgrade, Duration::from_secs(10)).await;
    let r = ndt7::upload(
        &limiter(),
        &server(addr),
        TransferSpec::new(Duration::from_millis(600), u64::MAX),
        &CancellationToken::new(),
        &mut no_progress(),
    )
    .await;
    assert_eq!(r.stop, StopReason::Completed, "{r:?}");
    assert!(r.bytes > 0);
    let at_server = seen.upload_bytes.load(Ordering::Relaxed);
    // Everything the client counted reached the server (frames finish before the close).
    assert!(at_server >= r.bytes, "{at_server} < {}", r.bytes);
    assert!(r.server_bps.is_some());
    assert_eq!(r.rate_bps(), r.server_bps);
}

#[test]
fn upload_messages_grow_as_the_spec_says() {
    assert_eq!(ndt7::next_message_size(8192, 0), 8192);
    assert_eq!(ndt7::next_message_size(8192, 16 * 8192), 8192);
    assert_eq!(ndt7::next_message_size(8192, 16 * 8192 + 16), 16384);
    assert_eq!(ndt7::next_message_size(1 << 20, u64::MAX), 1 << 20);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_upgrade_fails_and_cancel_stops_at_once() {
    let (addr, _) = ndt7_server(Answer::Refuse(403), Duration::from_secs(10)).await;
    let r = ndt7::download(
        &limiter(),
        &server(addr),
        TransferSpec::new(Duration::from_secs(1), u64::MAX),
        &CancellationToken::new(),
        &mut no_progress(),
    )
    .await;
    assert_eq!(r.stop, StopReason::Failed);
    let e = r.error.unwrap();
    assert_eq!(
        (e.phase, e.kind),
        (HttpPhase::Response, HttpErrorKind::Protocol)
    );
    assert_eq!(e.detail.as_deref(), Some("status 403"));

    let (addr, _) = ndt7_server(Answer::Upgrade, Duration::from_secs(10)).await;
    let cancel = CancellationToken::new();
    let c2 = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        c2.cancel();
    });
    let begun = Instant::now();
    let r = ndt7::upload(
        &limiter(),
        &server(addr),
        TransferSpec::new(Duration::from_secs(10), u64::MAX),
        &cancel,
        &mut no_progress(),
    )
    .await;
    assert_eq!(r.stop, StopReason::Cancelled);
    assert!(begun.elapsed() < Duration::from_secs(3));
}

#[test]
fn locate_answers_are_parsed_and_tokens_stay_out_of_logs() {
    let body = br#"{"results":[
        {"machine":"mlab1-abc01.example.com","location":{"city":"Example","country":"XX"},
         "urls":{"ws:///ndt/v7/download":"ws://ndt-a.example.com/ndt/v7/download?access_token=FAKE-TOKEN",
                 "wss:///ndt/v7/download":"wss://ndt-a.example.com/ndt/v7/download?access_token=FAKE-TOKEN",
                 "wss:///ndt/v7/upload":"wss://ndt-a.example.com/ndt/v7/upload?access_token=FAKE-TOKEN"}},
        {"machine":"no-wss.example.com","urls":{"ws:///ndt/v7/download":"ws://x.example.com/"}}
    ]}"#;
    let servers = ndt7::parse_locate(body, "1.2.3").unwrap();
    assert_eq!(servers.len(), 1);
    let s = &servers[0];
    assert_eq!(s.machine, "mlab1-abc01.example.com");
    assert_eq!(
        s.download_url,
        "wss://ndt-a.example.com/ndt/v7/download?access_token=FAKE-TOKEN&client_name=lagtrail&client_version=1.2.3"
    );
    assert!(!format!("{s:?}").contains("FAKE-TOKEN"));
    // A URL that already names the client is left as it is.
    let named = br#"{"results":[{"machine":"m.example.com","urls":{
        "wss:///ndt/v7/download":"wss://m.example.com/ndt/v7/download?access_token=FAKE-TOKEN&client_name=x",
        "wss:///ndt/v7/upload":"wss://m.example.com/ndt/v7/upload?client_name=x"}}]}"#;
    let s = &ndt7::parse_locate(named, "1").unwrap()[0];
    assert_eq!(s.upload_url.matches("client_name=").count(), 1);
    assert_eq!(
        ndt7::parse_locate(br#"{"results":[]}"#, "1"),
        Err(ndt7::LocateError::Format)
    );
    assert_eq!(
        ndt7::parse_locate(b"<html>", "1"),
        Err(ndt7::LocateError::Format)
    );
}

#[test]
fn own_ndt7_servers_are_given_by_base_url() {
    let s = Ndt7Server::custom("wss://ndt.example.com/").unwrap();
    assert_eq!(s.download_url, "wss://ndt.example.com/ndt/v7/download");
    assert_eq!(s.upload_url, "wss://ndt.example.com/ndt/v7/upload");
    assert!(Ndt7Server::custom("https://ndt.example.com").is_none());
    assert!(Ndt7Server::custom("ws://ndt.example.com/path").is_none());
}

#[test]
fn server_measurements_are_read_without_the_clients_address() {
    let text = r#"{"ConnectionInfo":{"Client":"192.0.2.1:1"},"TCPInfo":{"ElapsedTime":2000000,"BytesAcked":2500000,"BytesReceived":0,"MinRTT":1500}}"#;
    let t = ndt7::parse_measurement(text).unwrap();
    assert_eq!(t.rate_bps(Direction::Download), Some(10_000_000.0));
    assert_eq!(t.min_rtt, Some(Duration::from_micros(1500)));
    assert!(ndt7::parse_measurement(r#"{"AppInfo":{"NumBytes":1}}"#).is_none());
}

// --- HTTP server option ---

async fn read_chunked<R: AsyncRead + Unpin>(r: &mut R, pending: &mut Vec<u8>) -> Option<u64> {
    // Returns the body size, reading chunk by chunk.
    let mut total = 0u64;
    loop {
        let line = loop {
            if let Some(i) = pending.windows(2).position(|w| w == b"\r\n") {
                let line = String::from_utf8_lossy(&pending[..i]).into_owned();
                pending.drain(..i + 2);
                break line;
            }
            let mut b = [0u8; 8192];
            let n = r.read(&mut b).await.ok()?;
            if n == 0 {
                return None;
            }
            pending.extend_from_slice(&b[..n]);
        };
        let size = u64::from_str_radix(line.trim(), 16).ok()?;
        let need = size as usize + 2;
        while pending.len() < need {
            let mut b = vec![0u8; 64 * 1024];
            let n = r.read(&mut b).await.ok()?;
            if n == 0 {
                return None;
            }
            pending.extend_from_slice(&b[..n]);
        }
        pending.drain(..need);
        total += size;
        if size == 0 {
            return Some(total);
        }
    }
}

async fn http_session<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, uploaded: Arc<AtomicU64>) {
    let mut pending = Vec::new();
    loop {
        // Request head.
        let head = loop {
            if let Some(i) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&pending[..i]).into_owned();
                pending.drain(..i + 4);
                break head;
            }
            let mut b = [0u8; 4096];
            match s.read(&mut b).await {
                Ok(0) | Err(_) => return,
                Ok(n) => pending.extend_from_slice(&b[..n]),
            }
        };
        if head.starts_with("POST") {
            let Some(n) = read_chunked(&mut s, &mut pending).await else {
                return;
            };
            uploaded.fetch_add(n, Ordering::Relaxed);
            if s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
        } else if head.starts_with("GET /missing") {
            let _ = s
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await;
        } else {
            let size = 512 * 1024;
            if s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n").as_bytes())
                .await
                .is_err()
            {
                return;
            }
            let block = vec![1u8; 64 * 1024];
            for _ in 0..size / block.len() {
                if s.write_all(&block).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    }
}

async fn http_server() -> (SocketAddr, Arc<AtomicU64>, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let uploaded = Arc::new(AtomicU64::new(0));
    let connections = Arc::new(AtomicU64::new(0));
    let (u2, c2) = (uploaded.clone(), connections.clone());
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            c2.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(http_session(s, u2.clone()));
        }
    });
    (addr, uploaded, connections)
}

fn http_target(addr: SocketAddr, streams: u8) -> HttpServer {
    HttpServer {
        download_url: format!("http://{addr}/download"),
        upload_url: Some(format!("http://{addr}/upload")),
        streams,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_download_uses_parallel_streams_and_repeats_requests() {
    let (addr, _, connections) = http_server().await;
    let r = http::download(
        &limiter(),
        &http_target(addr, 3),
        TransferSpec::new(Duration::from_millis(500), u64::MAX),
        &CancellationToken::new(),
        &mut no_progress(),
    )
    .await;
    assert_eq!(r.stop, StopReason::Completed, "{r:?}");
    assert_eq!(r.streams, 3);
    assert_eq!(connections.load(Ordering::Relaxed), 3);
    // Several 512 KiB answers per connection.
    assert!(r.bytes > 3 * 512 * 1024, "{}", r.bytes);
    assert!(r.client_bps.unwrap() > 0.0);
    assert!(r.server_bps.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_upload_waits_for_the_servers_answer_and_respects_the_limit() {
    let (addr, uploaded, _) = http_server().await;
    let r = http::upload(
        &limiter(),
        &http_target(addr, 2),
        TransferSpec::new(Duration::from_millis(500), 3 << 20),
        &CancellationToken::new(),
        &mut no_progress(),
    )
    .await;
    assert!(
        matches!(r.stop, StopReason::ByteLimit | StopReason::Completed),
        "{r:?}"
    );
    // What the client counted, the server received (time ran until it answered).
    let at_server = uploaded.load(Ordering::Relaxed);
    assert_eq!(at_server, r.bytes);
    assert!(r.bytes >= 3 << 20 || r.stop == StopReason::Completed);
    assert!(r.bytes <= 3 << 20, "{}", r.bytes);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_errors_are_reported() {
    let (addr, _, _) = http_server().await;
    let mut server = http_target(addr, 1);
    server.upload_url = None;
    let r = http::upload(
        &limiter(),
        &server,
        TransferSpec::new(Duration::from_millis(300), u64::MAX),
        &CancellationToken::new(),
        &mut no_progress(),
    )
    .await;
    assert_eq!(r.error.unwrap().kind, HttpErrorKind::InvalidUrl);
    server.download_url = format!("http://{addr}/missing");
    let r = http::download(
        &limiter(),
        &server,
        TransferSpec::new(Duration::from_millis(300), u64::MAX),
        &CancellationToken::new(),
        &mut no_progress(),
    )
    .await;
    assert_eq!(r.stop, StopReason::Failed);
    assert_eq!(r.error.unwrap().detail.as_deref(), Some("status 404"));
    // Nothing listens.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = closed.local_addr().unwrap();
    drop(closed);
    let r = http::download(
        &limiter(),
        &http_target(dead, 2),
        TransferSpec::new(Duration::from_millis(300), u64::MAX),
        &CancellationToken::new(),
        &mut no_progress(),
    )
    .await;
    assert_eq!(r.stop, StopReason::Failed);
    assert_eq!(r.error.unwrap().kind, HttpErrorKind::ConnectionRefused);
    assert!(
        HttpServer {
            download_url: "ftp://example.com/".into(),
            upload_url: None,
            streams: 4
        }
        .validate()
        .is_err()
    );
}
